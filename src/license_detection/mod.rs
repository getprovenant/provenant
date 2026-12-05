// SPDX-FileCopyrightText: nexB Inc. and others
// ScanCode is a trademark of nexB Inc.
// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0
// Derived from ScanCode Toolkit (Apache-2.0); modified. See NOTICE.

//! License Detection Engine

pub mod aho_match;
pub mod automaton;
pub mod build_policy;
pub mod dataset;
pub(crate) mod detection;
pub mod embedded;
pub mod license_cache;
mod position_set;
mod token_multiset;
mod token_set;

#[cfg(test)]
mod embedded_test;
pub mod expression;
#[cfg(feature = "golden-tests")]
pub mod golden_utils;
pub mod hash_match;
pub mod index;
mod match_refine;
pub mod models;
pub mod query;
pub mod rules;
pub mod seq_match;
pub(crate) mod spdx_exceptions;
pub mod spdx_key_canonicalization;
pub mod spdx_lid;
pub mod spdx_mapping;
#[cfg(test)]
pub(crate) mod test_utils;
pub mod tokenize;
pub mod unknown_match;

use crate::cancel::CancelToken;
use bit_set::BitSet;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;

use crate::license_detection::build_policy::EMBEDDED_LICENSE_INDEX_SOURCE;
use crate::license_detection::dataset::{
    CUSTOM_LICENSE_DATASET_SOURCE, LoadedLicenseDataset, compute_dataset_fingerprint_string,
    load_license_dataset_from_root,
};
use crate::license_detection::embedded::index::{
    load_embedded_artifact_metadata_from_bytes, load_loader_snapshot_from_bytes,
};
use crate::license_detection::index::build_index_from_loaded;
use crate::license_detection::license_cache::{
    LicenseCacheConfig, LicenseCacheNamespace, cache_file_size, compute_artifact_fingerprint,
    compute_rules_fingerprint, delete_cache, load_cached_index, save_cached_index,
};
use crate::license_detection::query::Query;
use crate::license_detection::spdx_mapping::{SpdxMapping, build_spdx_mapping};
use crate::models::LicenseIndexProvenance;
use crate::utils::text::strip_utf8_bom_str;

use crate::license_detection::detection::{
    attach_source_path_to_detections, empty_detection, populate_detection_from_group_with_spdx,
    split_groups_across_frontmatter_boundary,
};

/// Path to the license rules directory in the reference scancode-toolkit submodule.
/// Used by test code and the xtask generate-license-loader-artifact binary.
#[allow(dead_code)]
pub const SCANCODE_LICENSES_RULES_PATH: &str =
    "reference/scancode-toolkit/src/licensedcode/data/rules";

/// Path to the licenses directory in the reference scancode-toolkit submodule.
/// Used by test code and the xtask generate-license-loader-artifact binary.
#[allow(dead_code)]
pub const SCANCODE_LICENSES_LICENSES_PATH: &str =
    "reference/scancode-toolkit/src/licensedcode/data/licenses";

/// Path to the license data directory in the reference scancode-toolkit submodule.
/// Used by test code and the xtask generate-license-loader-artifact binary.
#[allow(dead_code)]
pub const SCANCODE_LICENSES_DATA_PATH: &str = "reference/scancode-toolkit/src/licensedcode/data";

pub const DEFAULT_LICENSEDB_URL_TEMPLATE: &str = "https://scancode-licensedb.aboutcode.org/{}";
#[derive(Debug, Clone, thiserror::Error)]
pub(crate) enum LicenseDetectionError {
    #[error("license detection timed out")]
    Timeout,
}

pub(crate) use detection::{
    LicenseDetection, group_matches_by_region, post_process_detections, sort_matches_by_line,
};
pub use models::LicenseMatch;
pub use models::MatcherKind;

pub use aho_match::aho_match;
pub use hash_match::hash_match;
pub use match_refine::{
    filter_invalid_contained_unknown_matches, merge_overlapping_matches, refine_matches,
    refine_matches_without_false_positive_filter, split_weak_matches,
};
pub use position_set::PositionSet;
pub use spdx_lid::spdx_lid_match;
pub use token_multiset::TokenMultiset;
pub use token_set::{HighBitset, TokenSet};
pub use unknown_match::unknown_match;

use self::seq_match::{
    MAX_NEAR_DUPE_CANDIDATES, select_seq_candidates_with_cancel,
    seq_match_with_candidates_and_cancel,
};

/// License detection engine that orchestrates the detection pipeline.
///
/// The engine loads license rules and builds an index for efficient matching.
/// It supports multiple matching strategies (hash, SPDX-LID, Aho-Corasick, sequence)
/// and combines their results into final license detections.
#[derive(Debug, Clone)]
pub struct LicenseDetectionEngine {
    index: Arc<index::LicenseIndex>,
    spdx_mapping: SpdxMapping,
    spdx_license_list_version: Option<String>,
    license_index_provenance: Option<LicenseIndexProvenance>,
}

const MAX_DETECTION_SIZE: usize = 10 * 1024 * 1024; // 10MB
const MAX_REGULAR_SEQ_CANDIDATES: usize = 70;

/// Upper bound on the token length of a query run that is handed to the
/// approximate sequence matcher.
///
/// Sequence matching is the difflib-derived longest-common-substring aligner
/// (see `seq_match`). On a single very large query run it degrades toward
/// quadratic time when a handful of "legalese" tokens (e.g. `gnu`, `variant`,
/// `releases`) recur thousands of times, as happens in big generated data files
/// and lockfiles (e.g. uv's 2.6 MB `download-metadata.json`, which tokenizes to
/// a single ~232k-token run). Such a run cannot be a license: the largest
/// license text in the index is well under 15k tokens, and the largest genuine
/// query runs observed across real source/license files stay under ~22k tokens.
///
/// Above this bound we skip only the *approximate* sequence matcher for that
/// run. Exact matching (hash, SPDX-LID, Aho-Corasick) has already run and is
/// unaffected, so verbatim and near-verbatim licenses embedded in a large file
/// are still detected; only fuzzy alignment against an implausibly large,
/// license-free run is bypassed. The ceiling is intentionally generous (several
/// times both the largest rule and the largest legitimate run) so it never
/// trims detection on real license-bearing content.
const MAX_SEQ_QUERY_RUN_TOKENS: usize = 50_000;
const MAX_REDUNDANT_SEQ_CONTAINER_BOUNDARY_GAP: usize = 8;
const MAX_REDUNDANT_SEQ_CONTAINER_UNMATCHED_GAP: usize = 2;

pub(crate) fn ensure_not_cancelled(
    cancel: Option<&CancelToken>,
) -> Result<(), LicenseDetectionError> {
    if crate::cancel::is_cancelled(cancel) {
        Err(LicenseDetectionError::Timeout)
    } else {
        Ok(())
    }
}

fn truncate_detection_text(clean_text: &str) -> &str {
    if clean_text.len() <= MAX_DETECTION_SIZE {
        return clean_text;
    }

    log::debug!(
        "Content size {} exceeds limit {}, truncating for detection",
        clean_text.len(),
        MAX_DETECTION_SIZE
    );

    let boundary = clean_text.floor_char_boundary(MAX_DETECTION_SIZE);
    &clean_text[..boundary]
}

fn query_span_for_match(m: &LicenseMatch) -> Option<models::PositionSpan> {
    (!m.query_span().is_empty()).then(|| m.query_span().clone())
}

fn has_full_match_coverage(m: &LicenseMatch) -> bool {
    m.coverage() == 100.0
}

fn is_redundant_same_expression_seq_container(
    container: &LicenseMatch,
    candidate_contained_matches: &[LicenseMatch],
) -> bool {
    let container_is_redundant_coverage =
        has_full_match_coverage(container) || container.coverage() >= 99.0;
    if container.matcher != MatcherKind::Seq || !container_is_redundant_coverage {
        return false;
    }

    let container_qspan_set = container.qspan_set();

    let mut contained: Vec<&LicenseMatch> = candidate_contained_matches
        .iter()
        .filter(|m| {
            m.matcher == MatcherKind::Aho
                && has_full_match_coverage(m)
                && m.license_expression == container.license_expression
                && m.overlaps_with(&container_qspan_set)
        })
        .collect();

    if contained.len() < 2 {
        return false;
    }

    let material_children = contained.iter().filter(|m| m.matched_length > 1).count();
    if material_children < 2 {
        return false;
    }

    contained.sort_by_key(|m| m.qspan_bounds());

    let mut child_union = PositionSet::new();
    for m in &contained {
        child_union.extend_from_span(m.query_span());
    }

    let container_only_positions = container_qspan_set.difference(&child_union);
    let child_only_positions = child_union.difference(&container_qspan_set);

    let mut bridge_positions = BitSet::new();
    for pair in contained.windows(2) {
        let (_, previous_end) = pair[0].qspan_bounds();
        let (next_start, _) = pair[1].qspan_bounds();

        if next_start < previous_end {
            return false;
        }

        for pos in previous_end..next_start {
            bridge_positions.insert(pos);
        }
    }

    let container_only_boundary_positions = container_only_positions
        .iter()
        .filter(|&pos| !bridge_positions.contains(pos))
        .count();

    if container_only_positions.len() == 1
        && container_only_boundary_positions == 0
        && child_only_positions.is_empty()
    {
        return false;
    }

    if child_only_positions.is_empty()
        && container_only_positions.len() == container_only_boundary_positions
        && container_only_boundary_positions <= 3
    {
        let earliest_child = contained
            .iter()
            .map(|m| m.qspan_bounds().0)
            .min()
            .unwrap_or(usize::MAX);
        let latest_child = contained
            .iter()
            .map(|m| m.qspan_bounds().1.saturating_sub(1))
            .max()
            .unwrap_or(0);

        let is_one_sided_boundary = container_only_positions
            .iter()
            .all(|pos| pos < earliest_child)
            || container_only_positions
                .iter()
                .all(|pos| pos > latest_child);

        if is_one_sided_boundary {
            return false;
        }
    }

    let max_container_only_positions =
        MAX_REDUNDANT_SEQ_CONTAINER_BOUNDARY_GAP * contained.len() + 1;
    let max_container_boundary_positions =
        MAX_REDUNDANT_SEQ_CONTAINER_BOUNDARY_GAP * (contained.len() - 1);
    let max_child_only_positions = MAX_REDUNDANT_SEQ_CONTAINER_UNMATCHED_GAP + 1;

    container_only_positions.len() <= max_container_only_positions
        && container_only_boundary_positions <= max_container_boundary_positions
        && child_only_positions.len() <= max_child_only_positions
}

fn filter_redundant_same_expression_seq_containers(
    seq_matches: Vec<LicenseMatch>,
    candidate_contained_matches: &[LicenseMatch],
) -> Vec<LicenseMatch> {
    seq_matches
        .into_iter()
        .filter(|m| !is_redundant_same_expression_seq_container(m, candidate_contained_matches))
        .collect()
}

/// Fully-matched exact matches ordered by start position, so a wrapper only
/// examines the exact matches near its own span.
struct ExactMatchIndex {
    entries: Vec<(usize, usize)>,
    max_extent: usize,
}

impl ExactMatchIndex {
    fn new(candidate_contained_matches: &[LicenseMatch]) -> Self {
        let mut entries = Vec::new();
        let mut max_extent = 0;
        for (index, m) in candidate_contained_matches.iter().enumerate() {
            if m.matcher == aho_match::MATCH_AHO && has_full_match_coverage(m) {
                let (start, end) = m.qspan_bounds();
                entries.push((start, index));
                max_extent = max_extent.max(end - start);
            }
        }
        entries.sort_unstable();
        Self {
            entries,
            max_extent,
        }
    }

    /// Indices, in original order, of the exact matches that may overlap `start..end`.
    fn near(&self, start: usize, end: usize) -> Vec<usize> {
        let first = self
            .entries
            .partition_point(|&(s, _)| s < start.saturating_sub(self.max_extent));
        let last = self.entries.partition_point(|&(s, _)| s < end);
        let mut indices: Vec<usize> = self.entries[first..last].iter().map(|&(_, i)| i).collect();
        indices.sort_unstable();
        indices
    }
}

fn is_redundant_low_coverage_composite_seq_wrapper(
    container: &LicenseMatch,
    candidate_contained_matches: &[LicenseMatch],
    exact_matches: &ExactMatchIndex,
) -> bool {
    // Provenant-specific tuning (no ScanCode equivalent): only very-low-coverage seq
    // wrappers are eligible for redundant-composite dropping. A seq match at or above
    // 30.0 coverage carries enough of its own signal to keep regardless of the contained
    // exact matches it spans.
    if container.matcher != seq_match::MATCH_SEQ || container.coverage() >= 30.0 {
        return false;
    }

    let container_qspan_set = container.qspan_set();

    let (container_start, container_end) = container.qspan_bounds();
    let children: Vec<&LicenseMatch> = exact_matches
        .near(container_start, container_end)
        .into_iter()
        .map(|index| &candidate_contained_matches[index])
        .filter(|m| {
            m.matcher == aho_match::MATCH_AHO
                && has_full_match_coverage(m)
                && m.license_expression != container.license_expression
                && m.overlaps_with(&container_qspan_set)
        })
        .collect();

    if children.len() < 2 {
        return false;
    }

    let unique_expressions: HashSet<&str> = children
        .iter()
        .map(|m| m.license_expression.as_str())
        .collect();
    if unique_expressions.len() < 2 {
        return false;
    }

    let mut child_union = PositionSet::new();
    for m in &children {
        child_union.extend_from_span(m.query_span());
    }

    let container_only_positions = container_qspan_set.difference(&child_union);
    let child_only_positions = child_union.difference(&container_qspan_set);

    let mut sorted_children = children;
    sorted_children.sort_by_key(|m| m.qspan_bounds());

    let mut bridge_positions = BitSet::new();
    for pair in sorted_children.windows(2) {
        let (_, previous_end) = pair[0].qspan_bounds();
        let (next_start, _) = pair[1].qspan_bounds();
        for pos in previous_end..next_start {
            bridge_positions.insert(pos);
        }
    }

    let container_only_boundary_positions = container_only_positions
        .iter()
        .filter(|&pos| !bridge_positions.contains(pos))
        .count();

    child_only_positions.is_empty()
        && container_only_positions.len() <= MAX_REDUNDANT_SEQ_CONTAINER_BOUNDARY_GAP
        && container_only_boundary_positions <= MAX_REDUNDANT_SEQ_CONTAINER_BOUNDARY_GAP
}

fn filter_redundant_low_coverage_composite_seq_wrappers(
    seq_matches: Vec<LicenseMatch>,
    candidate_contained_matches: &[LicenseMatch],
) -> Vec<LicenseMatch> {
    let exact_matches = ExactMatchIndex::new(candidate_contained_matches);
    seq_matches
        .into_iter()
        .filter(|m| {
            !is_redundant_low_coverage_composite_seq_wrapper(
                m,
                candidate_contained_matches,
                &exact_matches,
            )
        })
        .collect()
}

fn subtract_spdx_match_qspans(
    query: &mut Query<'_>,
    matched_qspans: &mut Vec<models::PositionSpan>,
    aho_extra_matchables: &mut PositionSet,
    spdx_matches: &[LicenseMatch],
) {
    for m in spdx_matches {
        let Some(span) = query_span_for_match(m) else {
            continue;
        };

        aho_extra_matchables.extend_from_span(&span);
        query.subtract(&span);

        if has_full_match_coverage(m) {
            matched_qspans.push(span);
        }
    }
}

fn merge_and_prepare_aho_matches(
    index: &index::LicenseIndex,
    query: &mut Query<'_>,
    matched_qspans: &mut Vec<models::PositionSpan>,
    refined_aho: &[LicenseMatch],
) -> (Vec<LicenseMatch>, bool) {
    let merged_aho = merge_overlapping_matches(refined_aho);
    let mut saw_long_exact_license_text_match = false;

    for m in &merged_aho {
        let Some(span) = query_span_for_match(m) else {
            continue;
        };

        if has_full_match_coverage(m) {
            matched_qspans.push(span.clone());
        }

        if index.rule(m.rid).is_some_and(|rule| rule.is_license_text())
            && m.rule_length > 120
            && m.coverage() > 98.0
        {
            query.subtract(&span);
            saw_long_exact_license_text_match = true;
        }
    }

    (merged_aho, saw_long_exact_license_text_match)
}

fn collect_whole_query_exact_followup_matches(
    index: &index::LicenseIndex,
    query: &mut Query<'_>,
    matched_qspans: &mut Vec<models::PositionSpan>,
    whole_run: &query::QueryRun<'_>,
    enable_sequence_matching: bool,
    cancel: Option<&CancelToken>,
) -> Result<Vec<LicenseMatch>, LicenseDetectionError> {
    if !enable_sequence_matching {
        return Ok(Vec::new());
    }

    let mut seq_all_matches = Vec::new();

    // Skip the near-duplicate whole-run sequence pass for implausibly large
    // runs; see `MAX_SEQ_QUERY_RUN_TOKENS`. Exact matchers have already run.
    if whole_run.tokens().len() > MAX_SEQ_QUERY_RUN_TOKENS {
        return Ok(seq_all_matches);
    }

    if whole_run.is_matchable(false, matched_qspans) {
        let near_dupe_candidates = if cancel.is_some() {
            select_seq_candidates_with_cancel(
                index,
                whole_run,
                true,
                MAX_NEAR_DUPE_CANDIDATES,
                cancel,
            )?
        } else {
            self::seq_match::select_seq_candidates(index, whole_run, true, MAX_NEAR_DUPE_CANDIDATES)
        };

        if !near_dupe_candidates.is_empty() {
            let near_dupe_matches = if cancel.is_some() {
                seq_match_with_candidates_and_cancel(
                    index,
                    whole_run,
                    &near_dupe_candidates,
                    cancel,
                )?
            } else {
                self::seq_match::seq_match_with_candidates(index, whole_run, &near_dupe_candidates)
            };

            for m in &near_dupe_matches {
                if !m.query_span().is_empty() {
                    let span = m.query_span().clone();
                    query.subtract(&span);
                    matched_qspans.push(span);
                }
            }

            seq_all_matches.extend(near_dupe_matches);
        }
    }

    Ok(seq_all_matches)
}

fn collect_regular_seq_matches(
    index: &index::LicenseIndex,
    query: &Query<'_>,
    matched_qspans: &[models::PositionSpan],
    candidate_contained_matches: &[LicenseMatch],
    cancel: Option<&CancelToken>,
) -> Result<Vec<LicenseMatch>, LicenseDetectionError> {
    let mut seq_all_matches = Vec::new();

    for (query_run_index, query_run) in query.query_runs().into_iter().enumerate() {
        if query_run_index % 8 == 0 {
            ensure_not_cancelled(cancel)?;
        }

        if !query_run.is_matchable(false, matched_qspans) {
            continue;
        }

        // Skip approximate sequence matching for implausibly large runs; see
        // `MAX_SEQ_QUERY_RUN_TOKENS`. Exact matchers have already run.
        if query_run.tokens().len() > MAX_SEQ_QUERY_RUN_TOKENS {
            continue;
        }

        let candidates = if cancel.is_some() {
            select_seq_candidates_with_cancel(
                index,
                &query_run,
                false,
                MAX_REGULAR_SEQ_CANDIDATES,
                cancel,
            )?
        } else {
            self::seq_match::select_seq_candidates(
                index,
                &query_run,
                false,
                MAX_REGULAR_SEQ_CANDIDATES,
            )
        };
        if !candidates.is_empty() {
            let matches = if cancel.is_some() {
                seq_match_with_candidates_and_cancel(index, &query_run, &candidates, cancel)?
            } else {
                self::seq_match::seq_match_with_candidates(index, &query_run, &candidates)
            };
            seq_all_matches.extend(matches);
        }
    }

    let merged_seq = merge_overlapping_matches(&seq_all_matches);
    let filtered_same_expression =
        filter_redundant_same_expression_seq_containers(merged_seq, candidate_contained_matches);
    Ok(filter_redundant_low_coverage_composite_seq_wrappers(
        filtered_same_expression,
        candidate_contained_matches,
    ))
}

/// Callback invoked once when engine initialization begins a cold index build
/// (cache miss, `--reindex`, or an invalidated cache) rather than loading the
/// rkyv cache. Lets the caller surface a one-time latency notice at exactly the
/// right moment without the detection layer depending on the CLI progress type.
pub type ColdBuildNotify<'a> = &'a dyn Fn();

impl LicenseDetectionEngine {
    /// Create a new license detection engine from a pre-built license index.
    ///
    /// This is an internal constructor used by `from_directory()` and `from_embedded()`.
    /// It builds the SPDX mapping from the licenses in the index.
    fn from_index(
        index: index::LicenseIndex,
        spdx_license_list_version: Option<String>,
        license_index_provenance: Option<LicenseIndexProvenance>,
    ) -> Result<Self> {
        let mut license_vec: Vec<_> = index.licenses_by_key.values().cloned().collect();
        license_vec.sort_by(|a, b| a.key.cmp(&b.key));
        let spdx_mapping = build_spdx_mapping(&license_vec);

        Ok(Self {
            index: Arc::new(index),
            spdx_mapping,
            spdx_license_list_version,
            license_index_provenance,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_test_index(index: index::LicenseIndex) -> Self {
        Self::from_index(index, None, None).expect("test index should build license engine")
    }

    #[cfg(test)]
    pub(crate) fn from_test_index_with_provenance(
        index: index::LicenseIndex,
        license_index_provenance: LicenseIndexProvenance,
    ) -> Self {
        Self::from_index(index, None, Some(license_index_provenance))
            .expect("test index should build license engine")
    }

    /// Create a new license detection engine from the embedded license index.
    ///
    /// Convenience method that uses the default Provenant cache root and does
    /// not force a reindex.
    pub fn from_embedded() -> Result<Self> {
        let cache_config =
            LicenseCacheConfig::new(LicenseCacheConfig::default_root_dir(), false, true);
        Self::from_embedded_with_cache(&cache_config, None)
    }

    /// Create a new license detection engine from the embedded license index.
    ///
    /// This method loads the build-time embedded license artifact and constructs
    /// the runtime license index. This eliminates the runtime dependency on the
    /// ScanCode rules directory.
    ///
    /// If a valid cache exists (matching fingerprint), the index is loaded from
    /// the rkyv cache file instead of being rebuilt from scratch.
    ///
    /// # Arguments
    /// * `cache_config` - Cache configuration (directory and reindex flag)
    /// * `on_cold_build` - Optional callback fired once if the index is rebuilt
    ///   from scratch instead of loaded from cache (see [`ColdBuildNotify`])
    ///
    /// # Returns
    /// A Result containing the engine or an error
    pub fn from_embedded_with_cache(
        cache_config: &LicenseCacheConfig,
        on_cold_build: Option<ColdBuildNotify<'_>>,
    ) -> Result<Self> {
        let artifact_bytes = include_bytes!("../../resources/license_detection/license_index.zst");
        let fingerprint = compute_artifact_fingerprint(artifact_bytes);
        let artifact_metadata = load_embedded_artifact_metadata_from_bytes(artifact_bytes)
            .map_err(|e| {
                anyhow::anyhow!("Failed to load embedded license artifact metadata: {}", e)
            })?;
        debug_assert_eq!(
            artifact_metadata.license_index_provenance.source,
            EMBEDDED_LICENSE_INDEX_SOURCE
        );
        let spdx_version = Some(artifact_metadata.spdx_license_list_version.clone());
        let provenance = Some(artifact_metadata.license_index_provenance.clone());

        if !cache_config.reindex {
            let start = Instant::now();
            if let Some(cached) =
                load_cached_index(cache_config, LicenseCacheNamespace::Embedded, &fingerprint)?
            {
                log::debug!(
                    "License index loaded from rkyv cache in {:.2}s",
                    start.elapsed().as_secs_f64()
                );
                return Self::from_index(cached, spdx_version, provenance);
            }
        } else {
            delete_cache(cache_config, LicenseCacheNamespace::Embedded, &fingerprint)?;
        }

        // Cache miss (or forced reindex): a cold build is about to happen.
        if let Some(notify) = on_cold_build {
            notify();
        }

        let snapshot = load_loader_snapshot_from_bytes(artifact_bytes)
            .map_err(|e| anyhow::anyhow!("Failed to load embedded license index: {}", e))?;
        let spdx_version = Some(snapshot.metadata.spdx_license_list_version.clone());
        let provenance = Some(snapshot.metadata.license_index_provenance.clone());

        let start = Instant::now();
        let index = build_index_from_loaded(snapshot.rules, snapshot.licenses, false);
        log::debug!(
            "License index built from embedded artifact in {:.2}s",
            start.elapsed().as_secs_f64()
        );

        let mut index = index;
        index.spdx_license_list_version = spdx_version.clone();
        if let Err(e) = save_cached_index(
            cache_config,
            LicenseCacheNamespace::Embedded,
            &index,
            &fingerprint,
        ) {
            log::warn!("Failed to save license index cache: {e}");
        } else if let Some(size) =
            cache_file_size(cache_config, LicenseCacheNamespace::Embedded, &fingerprint)
        {
            log::debug!(
                "License index cache saved ({:.1} MB)",
                size as f64 / 1_048_576.0
            );
        }

        Self::from_index(index, spdx_version, provenance)
    }

    /// Create a new license detection engine from a license dataset root.
    ///
    /// Convenience method that uses the default Provenant cache root and does
    /// not force a reindex.
    pub fn from_directory(rules_path: &Path) -> Result<Self> {
        let cache_config =
            LicenseCacheConfig::new(LicenseCacheConfig::default_root_dir(), false, true);
        Self::from_directory_with_cache(rules_path, &cache_config, None)
    }

    /// Create a new license detection engine from a directory of license rules.
    ///
    /// If a valid cache exists (matching fingerprint of the dataset), the index is
    /// loaded from the rkyv cache file instead of being rebuilt from scratch.
    ///
    /// # Arguments
    /// * `rules_path` - Path to dataset root containing rules/ and licenses/
    /// * `cache_config` - Cache configuration (directory and reindex flag)
    /// * `on_cold_build` - Optional callback fired once if the index is rebuilt
    ///   from scratch instead of loaded from cache (see [`ColdBuildNotify`])
    ///
    /// # Returns
    /// A Result containing the engine or an error
    pub fn from_directory_with_cache(
        rules_path: &Path,
        cache_config: &LicenseCacheConfig,
        on_cold_build: Option<ColdBuildNotify<'_>>,
    ) -> Result<Self> {
        let LoadedLicenseDataset {
            manifest,
            rules: loaded_rules,
            licenses: loaded_licenses,
        } = load_license_dataset_from_root(rules_path)?;

        let fingerprint = compute_rules_fingerprint(&loaded_rules, &loaded_licenses)?;
        let provenance = Some(LicenseIndexProvenance {
            source: CUSTOM_LICENSE_DATASET_SOURCE.to_string(),
            dataset_fingerprint: compute_dataset_fingerprint_string(
                &loaded_rules,
                &loaded_licenses,
            )?,
            ignored_rules: vec![],
            ignored_licenses: vec![],
            ignored_rules_due_to_licenses: vec![],
            added_rules: vec![],
            replaced_rules: vec![],
            added_licenses: vec![],
            replaced_licenses: vec![],
        });

        if !cache_config.reindex {
            let start = Instant::now();
            if let Some(cached) = load_cached_index(
                cache_config,
                LicenseCacheNamespace::CustomRules,
                &fingerprint,
            )? {
                log::debug!(
                    "License index loaded from rkyv cache in {:.2}s",
                    start.elapsed().as_secs_f64()
                );
                return Self::from_index(
                    cached,
                    Some(manifest.spdx_license_list_version),
                    provenance,
                );
            }
        } else {
            delete_cache(
                cache_config,
                LicenseCacheNamespace::CustomRules,
                &fingerprint,
            )?;
        }

        // Cache miss (or forced reindex): a cold build is about to happen.
        if let Some(notify) = on_cold_build {
            notify();
        }

        let start = Instant::now();
        let index = build_index_from_loaded(loaded_rules, loaded_licenses, false);
        log::debug!(
            "License index built from custom dataset in {:.2}s",
            start.elapsed().as_secs_f64()
        );

        if let Err(e) = save_cached_index(
            cache_config,
            LicenseCacheNamespace::CustomRules,
            &index,
            &fingerprint,
        ) {
            log::warn!("Failed to save license index cache: {e}");
        } else if let Some(size) = cache_file_size(
            cache_config,
            LicenseCacheNamespace::CustomRules,
            &fingerprint,
        ) {
            log::debug!(
                "License index cache saved ({:.1} MB)",
                size as f64 / 1_048_576.0
            );
        }

        Self::from_index(index, Some(manifest.spdx_license_list_version), provenance)
    }

    pub fn embedded_spdx_license_list_version() -> Result<String> {
        let artifact_bytes = include_bytes!("../../resources/license_detection/license_index.zst");
        Ok(load_embedded_artifact_metadata_from_bytes(artifact_bytes)
            .map_err(|e| {
                anyhow::anyhow!("Failed to load embedded license artifact metadata: {}", e)
            })?
            .spdx_license_list_version)
    }

    pub fn detect_with_kind(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
    ) -> Result<Vec<LicenseDetection>> {
        self.detect_with_kind_with_score_and_cancel_with_options(
            text,
            unknown_licenses,
            binary_derived,
            true,
            0.0,
            None,
        )
        .map_err(Into::into)
    }

    pub fn detect_with_kind_with_score(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
        min_score: f32,
    ) -> Result<Vec<LicenseDetection>> {
        self.detect_with_kind_with_score_and_cancel_with_options(
            text,
            unknown_licenses,
            binary_derived,
            true,
            min_score,
            None,
        )
        .map_err(Into::into)
    }

    pub(crate) fn detect_with_kind_with_score_and_cancel_with_options(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
        enable_sequence_matching: bool,
        min_score: f32,
        cancel: Option<&CancelToken>,
    ) -> Result<Vec<LicenseDetection>, LicenseDetectionError> {
        ensure_not_cancelled(cancel)?;
        let clean_text = strip_utf8_bom_str(text);

        let content = truncate_detection_text(clean_text);

        ensure_not_cancelled(cancel)?;
        let mut query = if cancel.is_some() {
            Query::from_extracted_text_with_cancel(content, &self.index, binary_derived, cancel)?
        } else {
            Query::from_extracted_text(content, &self.index, binary_derived)?
        };
        let whole_query_run = query.whole_query_run();

        let mut all_matches = Vec::new();
        let mut candidate_contained_matches = Vec::new();
        let mut aho_extra_matchables = PositionSet::new();
        let mut matched_qspans: Vec<models::PositionSpan> = Vec::new();

        // Phase 1a: Hash matching
        // Python returns immediately if hash matches found (index.py:987-991)
        {
            ensure_not_cancelled(cancel)?;
            let hash_matches = hash_match(&self.index, &whole_query_run);

            if !hash_matches.is_empty() {
                let mut matches = hash_matches;
                sort_matches_by_line(&mut matches);

                let groups = split_groups_across_frontmatter_boundary(
                    group_matches_by_region(&matches),
                    Some(content),
                );
                let detections: Vec<LicenseDetection> = groups
                    .iter()
                    .map(|group| {
                        let mut detection = empty_detection();
                        populate_detection_from_group_with_spdx(
                            &mut detection,
                            group,
                            &self.spdx_mapping,
                            Some(content),
                        );
                        detection
                    })
                    .collect();

                return Ok(post_process_detections(detections, min_score));
            }
        }

        // Phase 1b: SPDX-LID matching
        {
            ensure_not_cancelled(cancel)?;
            let spdx_matches = spdx_lid_match(&self.index, &query);
            subtract_spdx_match_qspans(
                &mut query,
                &mut matched_qspans,
                &mut aho_extra_matchables,
                &spdx_matches,
            );
            all_matches.extend(spdx_matches);
        }

        // Phase 1c: Aho-Corasick matching
        {
            ensure_not_cancelled(cancel)?;
            let aho_matches = if aho_extra_matchables.is_empty() {
                if cancel.is_some() {
                    aho_match::aho_match_with_cancel(&self.index, &whole_query_run, cancel)?
                } else {
                    aho_match(&self.index, &whole_query_run)
                }
            } else {
                if cancel.is_some() {
                    aho_match::aho_match_with_extra_matchables(
                        &self.index,
                        &whole_query_run,
                        Some(&aho_extra_matchables),
                        cancel,
                    )?
                } else {
                    aho_match::aho_match_with_extra_matchables(
                        &self.index,
                        &whole_query_run,
                        Some(&aho_extra_matchables),
                        None,
                    )?
                }
            };

            // Python's get_exact_matches() calls refine_matches with merge=False
            // This applies quality filters including required phrase filtering
            let refined_aho = match_refine::refine_aho_matches(&self.index, aho_matches, &query);
            candidate_contained_matches.extend(refined_aho.clone());
            let (merged_aho, _) = merge_and_prepare_aho_matches(
                &self.index,
                &mut query,
                &mut matched_qspans,
                &refined_aho,
            );
            all_matches.extend(merged_aho);

            let whole_query_followup = collect_whole_query_exact_followup_matches(
                &self.index,
                &mut query,
                &mut matched_qspans,
                &whole_query_run,
                enable_sequence_matching,
                cancel,
            )?;
            all_matches.extend(whole_query_followup);

            if enable_sequence_matching {
                let merged_seq = collect_regular_seq_matches(
                    &self.index,
                    &query,
                    &matched_qspans,
                    &candidate_contained_matches,
                    cancel,
                )?;
                all_matches.extend(merged_seq);
            }
        }

        // Step 1: Initial refine WITHOUT false positive filtering
        // Python: refine_matches with filter_false_positive=False (index.py:1073-1080)
        ensure_not_cancelled(cancel)?;
        let merged_matches =
            refine_matches_without_false_positive_filter(&self.index, all_matches, &query);

        // Step 2: Unknown detection and weak match handling
        // Python: index.py:1079-1118 - only runs when unknown_licenses=True
        let refined_matches = if unknown_licenses {
            // Split weak from good - Python: index.py:1083
            let (good_matches, weak_matches) = split_weak_matches(&self.index, &merged_matches);

            // Unknown detection on uncovered regions - Python: index.py:1093-1114
            let unknown_matches = unknown_match(&self.index, &query, &good_matches);
            let filtered_unknown =
                filter_invalid_contained_unknown_matches(&unknown_matches, &good_matches);

            let mut all_matches = good_matches;
            all_matches.extend(filtered_unknown);
            // reinject weak matches and let refine matches keep the bests
            // Python: index.py:1117-1118
            all_matches.extend(weak_matches);
            all_matches
        } else {
            merged_matches
        };

        // Step 5: Final refine WITH false positive filtering - Python: index.py:1130-1145
        ensure_not_cancelled(cancel)?;
        let refined = refine_matches(&self.index, refined_matches, &query);

        let mut sorted = refined;
        sort_matches_by_line(&mut sorted);

        let groups = split_groups_across_frontmatter_boundary(
            group_matches_by_region(&sorted),
            Some(content),
        );

        let detections: Vec<LicenseDetection> = groups
            .iter()
            .map(|group| {
                let mut detection = empty_detection();
                populate_detection_from_group_with_spdx(
                    &mut detection,
                    group,
                    &self.spdx_mapping,
                    Some(content),
                );
                detection
            })
            .collect();

        let detections = post_process_detections(detections, min_score);

        ensure_not_cancelled(cancel)?;
        Ok(detections)
    }

    pub fn detect_with_kind_and_source(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
        source_path: &str,
    ) -> Result<Vec<LicenseDetection>> {
        self.detect_with_kind_and_source_with_cancel_and_options(
            text,
            unknown_licenses,
            binary_derived,
            source_path,
            true,
            None,
        )
        .map_err(Into::into)
    }

    pub(crate) fn detect_with_kind_and_source_with_cancel_and_options(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
        source_path: &str,
        enable_sequence_matching: bool,
        cancel: Option<&CancelToken>,
    ) -> Result<Vec<LicenseDetection>, LicenseDetectionError> {
        let mut detections = self.detect_with_kind_with_score_and_cancel_with_options(
            text,
            unknown_licenses,
            binary_derived,
            enable_sequence_matching,
            0.0,
            cancel,
        )?;
        attach_source_path_to_detections(&mut detections, source_path);
        Ok(detections)
    }

    pub fn detect_with_kind_and_source_with_score(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
        source_path: &str,
        min_score: f32,
    ) -> Result<Vec<LicenseDetection>> {
        self.detect_with_kind_and_source_with_score_options(
            text,
            unknown_licenses,
            binary_derived,
            source_path,
            true,
            min_score,
        )
    }

    pub fn detect_with_kind_and_source_with_options(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
        source_path: &str,
        enable_sequence_matching: bool,
    ) -> Result<Vec<LicenseDetection>> {
        self.detect_with_kind_and_source_with_score_options(
            text,
            unknown_licenses,
            binary_derived,
            source_path,
            enable_sequence_matching,
            0.0,
        )
    }

    pub fn detect_with_kind_and_source_with_score_options(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
        source_path: &str,
        enable_sequence_matching: bool,
        min_score: f32,
    ) -> Result<Vec<LicenseDetection>> {
        let mut detections = self.detect_with_kind_with_score_and_cancel_with_options(
            text,
            unknown_licenses,
            binary_derived,
            enable_sequence_matching,
            min_score,
            None,
        )?;
        attach_source_path_to_detections(&mut detections, source_path);
        Ok(detections)
    }

    /// Detect licenses and return raw matches (like Python's idx.match()).
    ///
    /// This is primarily used by golden tests and maintenance tooling that need
    /// raw match sequences before grouping or post-processing into detections.
    #[cfg(any(test, feature = "golden-tests"))]
    pub fn detect_matches_with_kind(
        &self,
        text: &str,
        unknown_licenses: bool,
        binary_derived: bool,
    ) -> Result<Vec<LicenseMatch>> {
        let clean_text = strip_utf8_bom_str(text);

        let content = truncate_detection_text(clean_text);

        let mut query = Query::from_extracted_text(content, &self.index, binary_derived)?;
        let whole_query_run = query.whole_query_run();

        let mut all_matches = Vec::new();
        let mut candidate_contained_matches = Vec::new();
        let mut aho_extra_matchables = PositionSet::new();
        let mut matched_qspans: Vec<models::PositionSpan> = Vec::new();

        // Phase 1a: Hash matching
        {
            let hash_matches = hash_match(&self.index, &whole_query_run);

            if !hash_matches.is_empty() {
                let mut matches = hash_matches;
                sort_matches_by_line(&mut matches);
                return Ok(matches);
            }
        }

        // Phase 1b: SPDX-LID matching
        {
            let spdx_matches = spdx_lid_match(&self.index, &query);
            subtract_spdx_match_qspans(
                &mut query,
                &mut matched_qspans,
                &mut aho_extra_matchables,
                &spdx_matches,
            );
            all_matches.extend(spdx_matches);
        }

        // Phase 1c: Aho-Corasick matching
        {
            let aho_matches = if aho_extra_matchables.is_empty() {
                aho_match(&self.index, &whole_query_run)
            } else {
                aho_match::aho_match_with_extra_matchables(
                    &self.index,
                    &whole_query_run,
                    Some(&aho_extra_matchables),
                    None,
                )?
            };
            let refined_aho = match_refine::refine_aho_matches(&self.index, aho_matches, &query);
            candidate_contained_matches.extend(refined_aho.clone());
            let (merged_aho, _) = merge_and_prepare_aho_matches(
                &self.index,
                &mut query,
                &mut matched_qspans,
                &refined_aho,
            );
            all_matches.extend(merged_aho);

            let whole_query_followup = collect_whole_query_exact_followup_matches(
                &self.index,
                &mut query,
                &mut matched_qspans,
                &whole_query_run,
                true,
                None,
            )?;
            all_matches.extend(whole_query_followup);

            let merged_seq = collect_regular_seq_matches(
                &self.index,
                &query,
                &matched_qspans,
                &candidate_contained_matches,
                None,
            )?;
            all_matches.extend(merged_seq);
        }

        // Step 1: Initial refine WITHOUT false positive filtering
        let merged_matches =
            refine_matches_without_false_positive_filter(&self.index, all_matches, &query);

        // Step 2: Unknown detection and weak match handling
        let refined_matches = if unknown_licenses {
            let (good_matches, weak_matches) = split_weak_matches(&self.index, &merged_matches);
            let unknown_matches = unknown_match(&self.index, &query, &good_matches);
            let filtered_unknown =
                filter_invalid_contained_unknown_matches(&unknown_matches, &good_matches);

            let mut all_matches = good_matches;
            all_matches.extend(filtered_unknown);
            all_matches.extend(weak_matches);
            all_matches
        } else {
            merged_matches
        };

        // Step 3: Final refine WITH false positive filtering - Python: index.py:1130-1145
        let refined = refine_matches(&self.index, refined_matches, &query);

        let mut sorted = refined;
        sort_matches_by_line(&mut sorted);

        // Return raw matches (NOT grouped) - this is Python's idx.match() behavior
        Ok(sorted)
    }

    /// Get a reference to the license index.
    pub fn index(&self) -> &index::LicenseIndex {
        &self.index
    }

    pub fn spdx_license_list_version(&self) -> Option<&str> {
        self.spdx_license_list_version.as_deref()
    }

    pub fn license_index_provenance(&self) -> Option<&LicenseIndexProvenance> {
        self.license_index_provenance.as_ref()
    }

    /// Get a reference to the SPDX mapping.
    #[cfg(test)]
    pub fn spdx_mapping(&self) -> &SpdxMapping {
        &self.spdx_mapping
    }
}

pub fn detect_scancode_spdx_license_list_version(search_path: &Path) -> Result<Option<String>> {
    for ancestor in search_path.ancestors() {
        let candidate = ancestor.join("scancode_config.py");
        if candidate.is_file() {
            let config = fs::read_to_string(&candidate)?;
            return Ok(parse_scancode_spdx_license_list_version(&config));
        }
    }

    Ok(None)
}

fn parse_scancode_spdx_license_list_version(config: &str) -> Option<String> {
    config.lines().find_map(|line| {
        let trimmed = line.trim();
        let (_, value) = trimmed.split_once('=')?;
        (trimmed.starts_with("spdx_license_list_version")).then(|| {
            value
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string()
        })
    })
}

#[cfg(test)]
mod tests;
