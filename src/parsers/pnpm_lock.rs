// SPDX-FileCopyrightText: nexB Inc. and others
// ScanCode is a trademark of nexB Inc.
// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0
// Derived from ScanCode Toolkit (Apache-2.0); modified. See NOTICE.

//! Parser for pnpm-lock.yaml lockfiles.
//!
//! Extracts resolved dependency information from pnpm lockfiles supporting
//! multiple format versions (v5, v6, v9+).
//!
//! # Supported Formats
//! - pnpm-lock.yaml (v5.x, v6.x, v9.x)
//!
//! # Key Features
//! - Multi-version format support (v5, v6, v9)
//! - Dev/runtime classification from `importers` and `snapshots` (v9)
//! - Nested dependency edges and optional flags from `snapshots` (v9)
//! - Development and optional dependency tracking
//! - Integrity hash extraction (sha512, sha256, md5)
//! - Package URL (purl) generation for scoped packages
//! - Nested dependency resolution
//!
//! # Implementation Notes
//! - v9: `@scope/name@version` package keys; `snapshots` keys add peer/patch suffixes
//! - v6: `/@scope/name@version(peers)` package keys
//! - v5: `/@scope/name/version_peers` package keys
//! - Non-registry packages (directory, tarball, git) carry a reference instead of a version
//! - A leading package-manager lock document is skipped in favor of the project lock

use crate::models::{
    DatasourceId, Dependency, Md5Digest, PackageData, PackageType, ResolvedPackage, Sha1Digest,
    Sha256Digest, Sha512Digest,
};
use crate::parsers::utils::{
    CappedIterExt, MAX_ITERATION_COUNT, capped_iteration_limit, npm_purl, parse_sri,
    read_file_to_string, truncate_field,
};
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use yaml_serde::{Mapping, Value};

use super::PackageParser;
use super::metadata::ParserMetadata;
use super::yarn_lock::extract_namespace_and_name;

/// pnpm lockfile parser supporting v5, v6, and v9 formats.
///
/// Extracts pinned dependency versions from pnpm-lock.yaml and shrinkwrap.yaml files.
pub struct PnpmLockParser;

impl PackageParser for PnpmLockParser {
    const PACKAGE_TYPE: PackageType = PackageType::PnpmLock;

    fn metadata() -> Vec<ParserMetadata> {
        vec![ParserMetadata {
            description: "pnpm lockfile",
            file_patterns: &["**/pnpm-lock.yaml", "**/shrinkwrap.yaml"],
            package_type: "npm",
            primary_language: "JavaScript",
            documentation_url: Some("https://pnpm.io/next/git#lockfile-compatibility"),
        }]
    }

    fn is_match(path: &Path) -> bool {
        path.file_name()
            .and_then(|name| name.to_str())
            .map(|name| name == "pnpm-lock.yaml" || name == "shrinkwrap.yaml")
            .unwrap_or(false)
    }

    fn extract_packages(path: &Path) -> Vec<PackageData> {
        let content = match read_file_to_string(path, None) {
            Ok(content) => content,
            Err(e) => {
                crate::parser_warn!("Failed to read pnpm lockfile at {:?}: {}", path, e);
                return vec![default_package_data()];
            }
        };

        let lock_data = match load_project_lockfile(&content) {
            Ok(data) => data,
            Err(e) => {
                crate::parser_warn!("Failed to parse pnpm lockfile at {:?}: {}", path, e);
                return vec![default_package_data()];
            }
        };

        vec![parse_pnpm_lockfile(&lock_data)]
    }
}

/// Returns a default empty PackageData for error cases
fn default_package_data() -> PackageData {
    PackageData {
        package_type: Some(PnpmLockParser::PACKAGE_TYPE),
        extra_data: Some(std::collections::HashMap::new()),
        datasource_id: Some(DatasourceId::PnpmLockYaml),
        ..Default::default()
    }
}

/// Returns the project lock from a stream that may start with pnpm's package-manager lock.
fn load_project_lockfile(content: &str) -> Result<Value, yaml_serde::Error> {
    let mut project = Value::Null;
    // `?` leaves at the first error: a failed stream keeps yielding the same failure.
    for document in yaml_serde::Deserializer::from_str(content).capped("pnpm lockfile documents") {
        let document = Value::deserialize(document)?;
        if document.is_null() || is_package_manager_lockfile(&document) {
            continue;
        }
        if project.get("packages").is_some() {
            crate::parser_warn!(
                "Multiple pnpm project lock documents found; only the last one is reported"
            );
        }
        project = document;
    }
    Ok(project)
}

/// Whether a document locks only pnpm itself and its config dependencies, not the project.
fn is_package_manager_lockfile(document: &Value) -> bool {
    let Some(importers) = document.get("importers").and_then(Value::as_mapping) else {
        return false;
    };
    !importers.is_empty()
        && importers.iter().all(|(_, importer)| {
            importer.as_mapping().is_some_and(|fields| {
                !fields.is_empty()
                    && fields.iter().all(|(field, _)| {
                        matches!(
                            field.as_str(),
                            Some("configDependencies" | "packageManagerDependencies")
                        )
                    })
            })
        })
}

/// Maps v9 `packages` keys to whether they are dev-only; keys no importer reaches are absent.
fn classify_dev_packages_v9(lock_data: &Value) -> HashMap<String, bool> {
    let snapshots = lock_data.get("snapshots").and_then(Value::as_mapping);
    let mut prod_roots = HashSet::new();
    let mut dev_roots = HashSet::new();

    if let Some(importers) = lock_data.get("importers").and_then(Value::as_mapping) {
        let importer_limit = capped_iteration_limit(importers.len(), "pnpm lockfile importers");
        for (_importer_path, importer) in importers.iter().take(importer_limit) {
            for section in ["dependencies", "optionalDependencies"] {
                collect_importer_roots(importer, section, snapshots, &mut prod_roots);
            }
            collect_importer_roots(importer, "devDependencies", snapshots, &mut dev_roots);
        }
    }

    let mut graph: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(snapshots_map) = snapshots {
        let snapshot_limit = capped_iteration_limit(snapshots_map.len(), "pnpm lockfile snapshots");
        for (key, data) in snapshots_map.iter().take(snapshot_limit) {
            let Some(key) = key.as_str() else {
                continue;
            };
            let mut children = Vec::new();
            for section in ["dependencies", "optionalDependencies"] {
                if let Some(deps) = data.get(section).and_then(Value::as_mapping) {
                    let limit = capped_iteration_limit(deps.len(), "pnpm snapshot dependencies");
                    for (name, version) in deps.iter().take(limit) {
                        if let (Some(name), Some(version)) = (name.as_str(), version.as_str()) {
                            children.push(snapshot_key_v9(snapshots, name, version));
                        }
                    }
                }
            }
            graph.insert(key.to_string(), children);
        }
    }

    let mut dev_status = HashMap::new();
    let Some(packages) = lock_data.get("packages").and_then(Value::as_mapping) else {
        return dev_status;
    };
    // Production runs last so that any production path overrides a dev one.
    for (roots, is_dev) in [(dev_roots, true), (prod_roots, false)] {
        for snapshot_key in reachable_snapshots(&graph, roots) {
            dev_status.insert(package_key_v9(packages, &snapshot_key).to_string(), is_dev);
        }
    }

    dev_status
}

fn collect_importer_roots(
    importer: &Value,
    section: &str,
    snapshots: Option<&Mapping>,
    roots: &mut HashSet<String>,
) {
    if let Some(deps) = importer.get(section).and_then(Value::as_mapping) {
        let limit = capped_iteration_limit(deps.len(), "pnpm importer dependencies");
        for (name, data) in deps.iter().take(limit) {
            if let (Some(name), Some(version)) =
                (name.as_str(), data.get("version").and_then(Value::as_str))
            {
                roots.insert(snapshot_key_v9(snapshots, name, version));
            }
        }
    }
}

/// The `snapshots` key a v9 dependency points at; an aliased value is already a full key.
fn snapshot_key_v9(snapshots: Option<&Mapping>, name: &str, version: &str) -> String {
    let key = format!("{name}@{version}");
    match snapshots {
        Some(map) if !map.contains_key(key.as_str()) && map.contains_key(version) => {
            version.to_string()
        }
        _ => key,
    }
}

/// The `packages` key a v9 `snapshots` key is a variant of.
fn package_key_v9<'a>(packages: &Mapping, snapshot_key: &'a str) -> &'a str {
    if packages.contains_key(snapshot_key) {
        snapshot_key
    } else {
        strip_peer_suffix(snapshot_key)
    }
}

/// Groups v9 `snapshots` entries, one per peer variant, under their `packages` key.
fn group_snapshots_v9(lock_data: &Value) -> HashMap<&str, Vec<&Value>> {
    let mut groups: HashMap<&str, Vec<&Value>> = HashMap::new();
    if let (Some(packages), Some(snapshots)) = (
        lock_data.get("packages").and_then(Value::as_mapping),
        lock_data.get("snapshots").and_then(Value::as_mapping),
    ) {
        let limit = capped_iteration_limit(snapshots.len(), "pnpm lockfile snapshot variants");
        for (key, data) in snapshots.iter().take(limit) {
            if let Some(key) = key.as_str() {
                groups
                    .entry(package_key_v9(packages, key))
                    .or_default()
                    .push(data);
            }
        }
    }
    groups
}

/// What the dependency graph, rather than the `packages` entry, records about a v9 package.
#[derive(Default)]
pub struct GraphFacts {
    pub is_dev: Option<bool>,
    pub is_optional: Option<bool>,
    pub is_direct: Option<bool>,
    pub dependencies: Vec<Dependency>,
}

fn graph_facts_v9(is_dev: Option<bool>, variants: &[&Value]) -> GraphFacts {
    // A package is optional only when every one of its peer variants is.
    let is_optional = (!variants.is_empty()).then(|| {
        variants
            .iter()
            .all(|variant| variant.get("optional").and_then(Value::as_bool) == Some(true))
    });
    GraphFacts {
        is_dev,
        is_optional,
        dependencies: merge_snapshot_dependencies(variants),
        ..GraphFacts::default()
    }
}

/// Unions the edges of all peer variants, marking those that only some variants have.
fn merge_snapshot_dependencies(variants: &[&Value]) -> Vec<Dependency> {
    struct Edge<'a> {
        name: &'a str,
        value: &'a str,
        scope: Option<&'static str>,
        values_differ: bool,
        variant_count: usize,
    }

    let mut edges: Vec<Edge> = Vec::new();
    let mut positions = HashMap::new();
    for variant in variants {
        for (section, scope) in [
            ("dependencies", None),
            ("optionalDependencies", Some("optional")),
        ] {
            let Some(deps) = variant.get(section).and_then(Value::as_mapping) else {
                continue;
            };
            let limit = capped_iteration_limit(deps.len(), "pnpm snapshot nested dependencies");
            for (name, value) in deps.iter().take(limit) {
                let (Some(name), Some(value)) = (name.as_str(), value.as_str()) else {
                    continue;
                };
                // Targets that differ only in their own peer suffix are the same edge.
                let position = *positions
                    .entry((section, name, strip_peer_suffix(value)))
                    .or_insert_with(|| {
                        edges.push(Edge {
                            name,
                            value,
                            scope,
                            values_differ: false,
                            variant_count: 0,
                        });
                        edges.len() - 1
                    });
                let edge = &mut edges[position];
                edge.values_differ |= edge.value != value;
                edge.variant_count += 1;
            }
        }
    }

    edges
        .into_iter()
        .filter_map(|edge| {
            let value = if edge.values_differ {
                strip_peer_suffix(edge.value)
            } else {
                edge.value
            };
            let mut dependency = create_simple_dependency(
                Some(edge.name),
                Some(value),
                edge.scope.map(str::to_string),
                "9",
            )?;
            if edge.variant_count < variants.len() {
                dependency.extra_data = Some(HashMap::from([(
                    "peer_variant_specific".to_string(),
                    serde_json::Value::Bool(true),
                )]));
            }
            Some(dependency)
        })
        .collect()
}

fn reachable_snapshots(
    graph: &HashMap<String, Vec<String>>,
    roots: HashSet<String>,
) -> HashSet<String> {
    let mut queue: VecDeque<String> = roots.iter().cloned().collect();
    let mut reachable = roots;
    let mut iterations: usize = 0;
    while let Some(current) = queue.pop_front() {
        iterations += 1;
        if iterations > MAX_ITERATION_COUNT {
            crate::parser_warn!(
                "Truncated pnpm dev/prod reachability traversal at {} iterations (MAX_ITERATION_COUNT); dev classification may be incomplete",
                MAX_ITERATION_COUNT
            );
            break;
        }
        for child in graph.get(&current).into_iter().flatten() {
            if reachable.insert(child.clone()) {
                queue.push_back(child.clone());
            }
        }
    }
    reachable
}

/// Drops the trailing balanced `(...)` peer and patch groups of a dependency key.
fn strip_peer_suffix(key: &str) -> &str {
    let mut depth = 0usize;
    let mut end = key.len();
    for (index, byte) in key.bytes().enumerate().rev() {
        match byte {
            b')' => depth += 1,
            b'(' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    end = index;
                }
            }
            _ if depth == 0 => break,
            _ => {}
        }
    }
    &key[..end]
}

/// The cleaned `packages` keys that importers declare, or `None` when the lock lists no importers.
fn collect_direct_keys(lock_data: &Value, lockfile_version: &str) -> Option<HashSet<String>> {
    const SECTIONS: [&str; 3] = ["dependencies", "devDependencies", "optionalDependencies"];
    let importers = lock_data.get("importers").and_then(Value::as_mapping);
    let mut scopes: Vec<&Value> = importers
        .into_iter()
        .flat_map(|importers| {
            let limit = capped_iteration_limit(importers.len(), "pnpm lockfile importers");
            importers.iter().take(limit).map(|(_, importer)| importer)
        })
        .collect();
    // Single-project v5 and v6 locks keep the importer fields at the document root.
    scopes.push(lock_data);

    let has_importers = importers.is_some_and(|importers| !importers.is_empty())
        || SECTIONS
            .iter()
            .any(|section| lock_data.get(*section).is_some());
    if !has_importers {
        return None;
    }

    let packages = lock_data.get("packages").and_then(Value::as_mapping);
    let snapshots = lock_data.get("snapshots").and_then(Value::as_mapping);
    let mut keys = HashSet::new();
    for scope in scopes {
        for section in SECTIONS {
            let Some(deps) = scope.get(section).and_then(Value::as_mapping) else {
                continue;
            };
            let limit = capped_iteration_limit(deps.len(), "pnpm importer dependencies");
            for (name, entry) in deps.iter().take(limit) {
                let Some(name) = name.as_str() else {
                    continue;
                };
                let Some(value) = entry
                    .as_str()
                    .or_else(|| entry.get("version").and_then(Value::as_str))
                else {
                    continue;
                };
                if let Some(key) =
                    importer_target_key(name, value, lockfile_version, packages, snapshots)
                {
                    keys.insert(key);
                }
            }
        }
    }
    Some(keys)
}

/// The cleaned `packages` key an importer dependency points at; workspace links have none.
fn importer_target_key(
    name: &str,
    value: &str,
    lockfile_version: &str,
    packages: Option<&Mapping>,
    snapshots: Option<&Mapping>,
) -> Option<String> {
    if value.starts_with("link:") {
        return None;
    }
    if lockfile_version.starts_with('9') {
        let key = snapshot_key_v9(snapshots, name, value);
        return Some(package_key_v9(packages?, &key).to_string());
    }
    let is_key = value.contains('/') || value.starts_with("file:");
    let key = match (is_key, lockfile_version.starts_with('6')) {
        (true, _) => value.to_string(),
        (false, true) => format!("/{name}@{value}"),
        (false, false) => format!("/{name}/{value}"),
    };
    Some(clean_purl_fields(&key, lockfile_version))
}

/// The identity a pre-v9 `file:` package entry records, keyed by its cleaned `packages` key.
fn collect_local_targets(
    packages: &Mapping,
    lockfile_version: &str,
) -> HashMap<String, (Option<String>, String, Option<String>)> {
    let limit = capped_iteration_limit(packages.len(), "pnpm lockfile local packages");
    packages
        .iter()
        .take(limit)
        .filter_map(|(key, data)| {
            let key = clean_purl_fields(key.as_str()?, lockfile_version);
            if !key.starts_with("file:") {
                return None;
            }
            let identity = identify_entry(&key, data, lockfile_version)?;
            Some((key, (identity.namespace, identity.name, identity.version)))
        })
        .collect()
}

/// Points a pre-v9 `file:` edge at the package its lock entry records instead of its local alias.
fn resolve_local_edges(
    dependency: &mut Dependency,
    local_targets: &HashMap<String, (Option<String>, String, Option<String>)>,
    lockfile_version: &str,
) {
    let Some(resolved) = dependency.resolved_package.as_mut() else {
        return;
    };
    for edge in &mut resolved.dependencies {
        let Some(requirement) = edge
            .extracted_requirement
            .as_deref()
            .filter(|requirement| requirement.starts_with("file:"))
        else {
            continue;
        };
        let key = clean_purl_fields(requirement, lockfile_version);
        if let Some((namespace, name, version)) = local_targets.get(&key) {
            edge.purl = create_purl(namespace, name, version.as_deref());
            edge.is_pinned = Some(version.is_some());
        }
    }
}

/// Whether `parse_purl_fields` knows how to decode keys for this lockfile
/// version. v5, v6, and v9 are the supported shapes; anything else makes every
/// package key unparseable.
fn is_supported_lockfile_version(lockfile_version: &str) -> bool {
    lockfile_version.starts_with('5')
        || lockfile_version.starts_with('6')
        || lockfile_version.starts_with('9')
}

/// Parse pnpm lockfile and extract package data
fn parse_pnpm_lockfile(lock_data: &Value) -> PackageData {
    let lockfile_version = detect_pnpm_version(lock_data);

    let mut result = default_package_data();
    result.package_type = Some(PackageType::PnpmLock);

    // v5/v6 record flags and edges per package; v9 keeps them in the dependency graph.
    let is_v9 = lockfile_version.starts_with('9');
    let (dev_status_v9, snapshots_v9) = if is_v9 {
        (
            classify_dev_packages_v9(lock_data),
            group_snapshots_v9(lock_data),
        )
    } else {
        (HashMap::new(), HashMap::new())
    };

    let direct_keys = collect_direct_keys(lock_data, &lockfile_version);

    // Extract packages based on version
    if let Some(packages_map) = lock_data.get("packages").and_then(|v| v.as_mapping()) {
        // An unrecognised lockfile version makes every key unparseable. Warn
        // once here (with the entry count) instead of once per entry, which
        // would otherwise be both a warning storm and misleading per key.
        if !is_supported_lockfile_version(&lockfile_version) && !packages_map.is_empty() {
            crate::parser_warn!(
                "Skipping {} pnpm lockfile package entries: unsupported lockfileVersion {:?}",
                packages_map.len(),
                lockfile_version
            );
            return result;
        }

        let local_targets = if is_v9 {
            HashMap::new()
        } else {
            collect_local_targets(packages_map, &lockfile_version)
        };

        let limit = capped_iteration_limit(packages_map.len(), "pnpm lockfile packages");
        for (purl_fields, data) in packages_map.iter().take(limit) {
            let purl_fields_str = match purl_fields.as_str() {
                Some(s) => s,
                None => continue,
            };

            // Clean purl_fields based on version
            let clean_purl_fields = clean_purl_fields(purl_fields_str, &lockfile_version);

            let mut graph = if is_v9 {
                graph_facts_v9(
                    dev_status_v9.get(purl_fields_str).copied(),
                    snapshots_v9.get(purl_fields_str).map_or(&[], Vec::as_slice),
                )
            } else {
                GraphFacts::default()
            };
            graph.is_direct = direct_keys
                .as_ref()
                .map(|keys| keys.contains(&clean_purl_fields));

            // Extract package info and create dependency
            if let Some(mut dependency) =
                extract_dependency(&clean_purl_fields, data, &lockfile_version, graph)
            {
                resolve_local_edges(&mut dependency, &local_targets, &lockfile_version);
                result.dependencies.push(dependency);
            }
        }
    }

    result
}

/// Detect pnpm lockfile version from the lock data
pub fn detect_pnpm_version(lock_data: &Value) -> String {
    if let Some(version) = lock_data.get("lockfileVersion") {
        if let Some(version_str) = version.as_str() {
            return version_str.to_string();
        }
        if let Some(version_num) = version.as_i64() {
            return version_num.to_string();
        }
        if let Some(version_float) = version.as_f64() {
            return version_float.to_string();
        }
    }

    if let Some(version) = lock_data.get("shrinkwrapVersion") {
        if let Some(version_str) = version.as_str() {
            if let Some(minor_str) = lock_data
                .get("shrinkwrapMinorVersion")
                .and_then(|v| v.as_str())
            {
                return format!("{}.{}", version_str, minor_str);
            }
            return version_str.to_string();
        }
        if let Some(version_num) = version.as_i64() {
            if let Some(minor_num) = lock_data
                .get("shrinkwrapMinorVersion")
                .and_then(|v| v.as_i64())
            {
                return format!("{}.{}", version_num, minor_num);
            }
            return version_num.to_string();
        }
    }

    "5.0".to_string()
}

/// Clean purl_fields based on lockfile version
pub fn clean_purl_fields(purl_fields: &str, lockfile_version: &str) -> String {
    let cleaned = if lockfile_version.starts_with('6') && purl_fields.starts_with("file:") {
        // Directory names may contain parentheses, so only trailing peer groups are dropped.
        strip_peer_suffix(purl_fields).to_string()
    } else if lockfile_version.starts_with('6') {
        purl_fields
            .split('(')
            .next()
            .unwrap_or(purl_fields)
            .to_string()
    } else if lockfile_version.starts_with('5') {
        // v5 format: /<name>/<version>_<peer_hash> or /@scope/name/version_<peer_hash>
        // _<peer_hash> is optional
        let components: Vec<&str> = purl_fields.split('/').collect();

        if let Some(last_component) = components.last() {
            if last_component.contains('_') {
                // Need to determine where version ends and peer hash begins
                // Strategy: Find the first underscore that comes AFTER a valid semver pattern
                // Semver pattern: digits.digits.digits (possibly with -prerelease or +build)

                // Try to find version pattern: look for pattern like "1.2.3" followed by underscore
                // We'll iterate through possible split points and check if the left part looks like a version
                let parts: Vec<&str> = last_component.split('_').collect();
                for i in 1..=parts.len() {
                    let potential_version = parts[..i].join("_");

                    if is_likely_version(&potential_version) {
                        // Found the version, reconstruct path without peer hash
                        let mut result_components = components[..components.len() - 1].to_vec();
                        result_components.push(&potential_version);
                        return result_components
                            .join("/")
                            .strip_prefix('/')
                            .unwrap_or(&result_components.join("/"))
                            .to_string();
                    }
                }

                // Fallback: if no version pattern found, assume no peer hash (keep everything)
                purl_fields.to_string()
            } else {
                purl_fields.to_string()
            }
        } else {
            purl_fields.to_string()
        }
    } else {
        purl_fields.to_string()
    };

    cleaned.strip_prefix('/').unwrap_or(&cleaned).to_string()
}

/// Check if a string looks like a semantic version
///
/// A version typically:
/// - Contains at least one dot (e.g., "1.0", "1.2.3")
/// - Starts with a digit
/// - May contain hyphens for prerelease (e.g., "1.0.0-alpha")
/// - May contain plus for build metadata (e.g., "1.0.0+build")
fn is_likely_version(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }

    // Must start with a digit
    if !s
        .chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
    {
        return false;
    }

    // Must contain at least one dot (for major.minor or major.minor.patch)
    if !s.contains('.') {
        return false;
    }

    // Check if it matches a basic version pattern
    // Split by '-' or '+' to get the core version part
    let core_version = s.split(&['-', '+'][..]).next().unwrap_or(s);

    // Core version should be digits separated by dots
    let parts: Vec<&str> = core_version.split('.').collect();
    if parts.is_empty() {
        return false;
    }

    // Each part should be numeric (allowing leading zeros)
    for part in parts {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }

    true
}

fn parse_nested_dependencies(data: &Value, lockfile_version: &str) -> Vec<Dependency> {
    let mut all_dependencies = Vec::new();

    if let Some(deps) = data.get("dependencies").and_then(|v| v.as_mapping()) {
        let limit = capped_iteration_limit(deps.len(), "pnpm nested dependencies");
        for (name, version) in deps.iter().take(limit) {
            if let Some(dep) =
                create_simple_dependency(name.as_str(), version.as_str(), None, lockfile_version)
            {
                all_dependencies.push(dep);
            }
        }
    }

    if let Some(dev_deps) = data.get("devDependencies").and_then(|v| v.as_mapping()) {
        let limit = capped_iteration_limit(dev_deps.len(), "pnpm nested devDependencies");
        for (name, version) in dev_deps.iter().take(limit) {
            if let Some(dep) = create_simple_dependency(
                name.as_str(),
                version.as_str(),
                Some("dev".to_string()),
                lockfile_version,
            ) {
                all_dependencies.push(dep);
            }
        }
    }

    if let Some(peer_deps) = data.get("peerDependencies").and_then(|v| v.as_mapping()) {
        let meta = data.get("peerDependenciesMeta");
        let limit = capped_iteration_limit(peer_deps.len(), "pnpm nested peerDependencies");
        for (name, version) in peer_deps.iter().take(limit) {
            if let Some(mut dep) = create_simple_dependency(
                name.as_str(),
                version.as_str(),
                Some("peer".to_string()),
                lockfile_version,
            ) {
                let is_optional = name
                    .as_str()
                    .and_then(|name| meta?.get(name)?.get("optional")?.as_bool());
                dep.is_optional = Some(is_optional == Some(true));
                all_dependencies.push(dep);
            }
        }
    }

    if let Some(opt_deps) = data
        .get("optionalDependencies")
        .and_then(|v| v.as_mapping())
    {
        let limit = capped_iteration_limit(opt_deps.len(), "pnpm nested optionalDependencies");
        for (name, version) in opt_deps.iter().take(limit) {
            if let Some(dep) = create_simple_dependency(
                name.as_str(),
                version.as_str(),
                Some("optional".to_string()),
                lockfile_version,
            ) {
                all_dependencies.push(dep);
            }
        }
    }

    all_dependencies
}

fn create_simple_dependency(
    name: Option<&str>,
    value: Option<&str>,
    scope: Option<String>,
    lockfile_version: &str,
) -> Option<Dependency> {
    let name = name?;
    let value = value?;

    let (namespace, pkg_name, version) = if scope.as_deref() == Some("peer") {
        // A peer value is a declared range, so only a complete version pins it.
        declared_reference(name, is_exact_version(value).then_some(value))
    } else {
        resolve_nested_reference(name, value, lockfile_version)
    };
    let namespace = namespace.map(truncate_field);
    let pkg_name = truncate_field(pkg_name);
    let version = version.map(truncate_field);
    let purl = create_purl(&namespace, &pkg_name, version.as_deref());

    let is_runtime = scope.as_deref() != Some("dev");
    let is_optional = scope.as_deref() == Some("optional");

    Some(Dependency {
        purl,
        extracted_requirement: Some(truncate_field(value.to_string())),
        scope,
        is_runtime: Some(is_runtime),
        is_optional: Some(is_optional),
        is_pinned: Some(version.is_some()),
        is_direct: Some(false),
        resolved_package: None,
        extra_data: None,
    })
}

/// The namespace, name and version of a dependency under its declared name.
fn declared_reference(
    name: &str,
    version: Option<&str>,
) -> (Option<String>, String, Option<String>) {
    let (namespace, pkg_name) = extract_namespace_and_name(name);
    (
        (!namespace.is_empty()).then_some(namespace),
        pkg_name,
        version.map(str::to_string),
    )
}

/// Whether `value` is a complete `major.minor.patch` version rather than a range.
fn is_exact_version(value: &str) -> bool {
    let core = value.split(['-', '+']).next().unwrap_or(value);
    is_likely_version(value)
        && core.split('.').count() == 3
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
}

/// Identifies the namespace, name and version a dependency value points at, following aliases.
fn resolve_nested_reference(
    name: &str,
    value: &str,
    lockfile_version: &str,
) -> (Option<String>, String, Option<String>) {
    if let Some(version) = registry_version(value, lockfile_version) {
        return declared_reference(name, Some(version));
    }

    // An alias is written as the target's package key, which starts with `/` before v9.
    let is_v9 = lockfile_version.starts_with('9');
    if is_v9 || value.starts_with('/') {
        let key = clean_purl_fields(value, lockfile_version);
        if let Some((namespace, pkg_name, reference)) = parse_purl_fields(&key, lockfile_version)
            && !pkg_name.contains(':')
        {
            let version = registry_version(&reference, lockfile_version);
            // A v9 alias names its target even when the target has no registry version.
            if is_v9 || version.is_some() {
                return (namespace, pkg_name, version.map(str::to_string));
            }
        }
    }

    declared_reference(name, None)
}

/// The version in `value` without its peer or patch suffix, unless it is a path, URL or alias.
fn registry_version<'a>(value: &'a str, lockfile_version: &str) -> Option<&'a str> {
    let suffix_start = if lockfile_version.starts_with('5') {
        '_'
    } else {
        '('
    };
    let version = value.split(suffix_start).next().unwrap_or(value);
    (!version.is_empty() && !version.contains([':', '/', '@'])).then_some(version)
}

struct EntryIdentity {
    namespace: Option<String>,
    name: String,
    version: Option<String>,
    requirement: String,
}

fn identify_entry(key: &str, data: &Value, lockfile_version: &str) -> Option<EntryIdentity> {
    let recorded_version = data.get("version").and_then(Value::as_str);
    let is_v9 = lockfile_version.starts_with('9');

    // Before v9, pnpm records `name` on entries whose key is not a `/name/version` path.
    if !is_v9 && let Some(recorded_name) = data.get("name").and_then(Value::as_str) {
        let (namespace, name) = extract_namespace_and_name(recorded_name);
        return Some(EntryIdentity {
            namespace: (!namespace.is_empty()).then_some(namespace),
            name,
            version: recorded_version.map(str::to_string),
            requirement: key.to_string(),
        });
    }

    let (namespace, name, reference) = parse_purl_fields(key, lockfile_version)?;
    if name.contains(':') {
        return None;
    }
    // `clean_purl_fields` already removed any suffix from v5/v6 keys.
    let registry = if is_v9 {
        registry_version(&reference, lockfile_version)
    } else {
        (!reference.contains([':', '/'])).then_some(reference.as_str())
    };
    let (version, requirement) = match registry {
        Some(version) => (Some(version.to_string()), version.to_string()),
        None if is_v9 => (recorded_version.map(str::to_string), reference),
        None => return None,
    };

    Some(EntryIdentity {
        namespace,
        name,
        version,
        requirement,
    })
}

/// Extract dependency from package data
pub fn extract_dependency(
    clean_purl_fields: &str,
    data: &Value,
    lockfile_version: &str,
    graph: GraphFacts,
) -> Option<Dependency> {
    let identity = match identify_entry(clean_purl_fields, data, lockfile_version) {
        Some(identity) => identity,
        None => {
            // Only warn per entry for a supported version, where a None means a
            // genuinely malformed key. Unsupported versions are reported once
            // (with the entry count) by the caller, not per entry here.
            if is_supported_lockfile_version(lockfile_version) {
                crate::parser_warn!(
                    "Skipping pnpm lockfile entry with unparseable key {:?} (lockfileVersion {})",
                    clean_purl_fields,
                    lockfile_version
                );
            }
            return None;
        }
    };
    let namespace = identity.namespace.map(truncate_field);
    let name = truncate_field(identity.name);
    let version = identity.version.map(truncate_field);
    let requirement = truncate_field(identity.requirement);

    // Create PURL
    let purl = create_purl(&namespace, &name, version.as_deref());

    // Extract integrity hash from resolution
    let (sha1, sha256, sha512, md5) = if let Some(resolution) = data.get("resolution") {
        if let Some(integrity) = resolution.get("integrity") {
            if let Some(integrity_str) = integrity.as_str() {
                parse_integrity(integrity_str)
            } else {
                (None, None, None, None)
            }
        } else {
            (None, None, None, None)
        }
    } else {
        (None, None, None, None)
    };

    // Extract pnpm-specific fields for extra_data
    let mut extra_data = std::collections::HashMap::new();

    if let (Some(_has_bin), Some(true)) = (
        data.get("hasBin"),
        data.get("hasBin").and_then(|v| v.as_bool()),
    ) {
        extra_data.insert("hasBin".to_string(), serde_json::Value::Bool(true));
    }

    if data.get("requiresBuild").and_then(|v| v.as_bool()) == Some(true) {
        extra_data.insert("requiresBuild".to_string(), serde_json::Value::Bool(true));
    }

    // v9 has no per-package flags, so what the graph does not prove stays unknown.
    let flag = |name: &str| data.get(name).and_then(Value::as_bool);
    let (is_dev, is_optional) = if lockfile_version.starts_with('9') {
        (graph.is_dev, graph.is_optional.or_else(|| flag("optional")))
    } else {
        (
            Some(flag("dev").unwrap_or(false)),
            Some(flag("optional").unwrap_or(false)),
        )
    };

    if is_optional == Some(true) {
        extra_data.insert("optional".to_string(), serde_json::Value::Bool(true));
    }

    if is_dev == Some(true) {
        extra_data.insert("dev".to_string(), serde_json::Value::Bool(true));
    }

    // Determine scope based on dev/optional flags
    let scope = if is_dev == Some(true) {
        Some("dev".to_string())
    } else if is_optional == Some(true) {
        Some("optional".to_string())
    } else {
        None
    };

    // Dev dependencies are not runtime dependencies
    let is_runtime = is_dev.map(|dev| !dev);

    let mut all_dependencies = parse_nested_dependencies(data, lockfile_version);
    all_dependencies.extend(graph.dependencies);

    let download_url = data
        .get("resolution")
        .and_then(|resolution| resolution.get("tarball"))
        .and_then(Value::as_str)
        .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
        .map(|url| truncate_field(url.to_string()));

    let resolved_package = ResolvedPackage {
        primary_language: Some("JavaScript".to_string()),
        download_url,
        sha1: sha1.and_then(|h| Sha1Digest::from_hex(&h).ok()),
        sha256: sha256.and_then(|h| Sha256Digest::from_hex(&h).ok()),
        sha512: sha512.and_then(|h| Sha512Digest::from_hex(&h).ok()),
        md5: md5.and_then(|h| Md5Digest::from_hex(&h).ok()),
        is_virtual: true,
        extra_data: None,
        dependencies: all_dependencies,
        repository_homepage_url: None,
        repository_download_url: None,
        api_data_url: None,
        datasource_id: Some(DatasourceId::PnpmLockYaml),
        purl: None,
        ..ResolvedPackage::new(
            PackageType::Npm,
            namespace.clone().unwrap_or_default(),
            name.clone(),
            version.clone().unwrap_or_default(),
        )
    };

    let dependency = Dependency {
        purl,
        extracted_requirement: Some(requirement),
        scope,
        is_runtime,
        is_optional,
        is_pinned: Some(version.is_some()),
        is_direct: graph.is_direct,
        resolved_package: Some(Box::new(resolved_package)),
        extra_data: if extra_data.is_empty() {
            None
        } else {
            Some(extra_data)
        },
    };

    Some(dependency)
}

/// Parse namespace, name, and version from purl_fields based on lockfile version
pub fn parse_purl_fields(
    clean_purl_fields: &str,
    lockfile_version: &str,
) -> Option<(Option<String>, String, String)> {
    let sections: Vec<&str> = clean_purl_fields.split('/').collect();

    if lockfile_version.starts_with('6') {
        let last_at_pos = clean_purl_fields.rfind('@')?;
        let version = clean_purl_fields[last_at_pos + 1..].to_string();
        let name_part = &clean_purl_fields[..last_at_pos];

        if let Some(stripped) = name_part.strip_prefix('@') {
            let parts: Vec<&str> = stripped.split('/').collect();
            if parts.len() == 2 {
                Some((
                    Some(format!("@{}", parts[0])),
                    parts[1].to_string(),
                    version,
                ))
            } else {
                None
            }
        } else if name_part.contains('/') {
            let parts: Vec<&str> = name_part.split('/').collect();
            if parts.len() == 2 && parts[0].starts_with('@') {
                Some((Some(parts[0].to_string()), parts[1].to_string(), version))
            } else if parts.len() == 2 {
                Some((None, format!("{}/{}", parts[0], parts[1]), version))
            } else {
                Some((None, name_part.to_string(), version))
            }
        } else {
            Some((None, name_part.to_string(), version))
        }
    } else if lockfile_version.starts_with('9') {
        // The reference may itself contain `@`, so split at the first one after a scope marker.
        let (separator, _) = clean_purl_fields
            .match_indices('@')
            .find(|(index, _)| *index > 0)?;
        let name_part = &clean_purl_fields[..separator];
        let version = clean_purl_fields[separator + 1..].to_string();
        if version.is_empty() {
            return None;
        }

        if let Some(stripped) = name_part.strip_prefix('@') {
            let parts: Vec<&str> = stripped.split('/').collect();
            if parts.len() == 2 {
                Some((
                    Some(format!("@{}", parts[0])),
                    parts[1].to_string(),
                    version,
                ))
            } else {
                None
            }
        } else if name_part.contains(['/', ':']) {
            None
        } else {
            Some((None, name_part.to_string(), version))
        }
    } else if lockfile_version.starts_with('5') {
        if sections.len() == 4 && sections[0].is_empty() && sections[1].starts_with('@') {
            let scope = sections[1];
            let name = sections[2];
            let version = sections[3].to_string();
            Some((Some(scope.to_string()), name.to_string(), version))
        } else if sections.len() == 4 && sections[0].is_empty() && !sections[1].starts_with('@') {
            let name = sections[1];
            let version = sections[2].to_string();
            Some((None, name.to_string(), version))
        } else if sections.len() == 3 && sections[0].starts_with('@') {
            let scope = sections[0];
            let name = sections[1];
            let version = sections[2].to_string();
            Some((Some(scope.to_string()), name.to_string(), version))
        } else if sections.len() == 2 {
            let name = sections[0];
            let version = sections[1].to_string();
            Some((None, name.to_string(), version))
        } else {
            None
        }
    } else {
        None
    }
}

/// Builds the npm PURL for a lockfile entry, or `None` when the components
/// cannot form one.
pub fn create_purl(
    namespace: &Option<String>,
    name: &str,
    version: Option<&str>,
) -> Option<String> {
    let full_name = match namespace {
        Some(ns) if !ns.is_empty() => {
            let ns_with_at = if ns.starts_with('@') {
                ns.clone()
            } else {
                format!("@{}", ns)
            };
            format!("{}/{}", ns_with_at, name)
        }
        _ => name.to_string(),
    };
    npm_purl(&full_name, version)
}

fn parse_integrity(
    integrity: &str,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let (algo, hex_digest) = match parse_sri(integrity) {
        Some(pair) => pair,
        None => return (None, None, None, None),
    };

    let algo_lower = algo.to_lowercase();
    if algo_lower.contains("sha1") {
        (Some(hex_digest), None, None, None)
    } else if algo_lower.contains("sha256") {
        (None, Some(hex_digest), None, None)
    } else if algo_lower.contains("sha512") {
        (None, None, Some(hex_digest), None)
    } else if algo_lower.contains("md5") {
        (None, None, None, Some(hex_digest))
    } else {
        (None, None, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_pnpm_version_v5() {
        let yaml = "lockfileVersion: 5.4\n";
        let data: Value = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(detect_pnpm_version(&data), "5.4");
    }

    #[test]
    fn test_detect_pnpm_version_v6() {
        let yaml = "lockfileVersion: '6.0'\n";
        let data: Value = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(detect_pnpm_version(&data), "6.0");
    }

    #[test]
    fn test_detect_pnpm_version_v9() {
        let yaml = "lockfileVersion: '9.0'\n";
        let data: Value = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(detect_pnpm_version(&data), "9.0");
    }

    #[test]
    fn test_clean_purl_fields_v6() {
        let purl_fields = "@babel/runtime@7.18.9(react@18.0.0)";
        assert_eq!(
            clean_purl_fields(purl_fields, "6.0"),
            "@babel/runtime@7.18.9"
        );

        let purl_fields = "@babel/runtime@7.18.9(";
        assert_eq!(
            clean_purl_fields(purl_fields, "6.0"),
            "@babel/runtime@7.18.9"
        );
    }

    #[test]
    fn test_clean_purl_fields_v5() {
        let purl_fields = "/_/@headlessui/react/1.6.6_biqbaboplfbrettd7655fr4n2y";
        assert_eq!(
            clean_purl_fields(purl_fields, "5.0"),
            "_/@headlessui/react/1.6.6"
        );
    }

    #[test]
    fn test_clean_purl_fields_v9() {
        let purl_fields = "@babel/helper-string-parser@7.24.8";
        assert_eq!(
            clean_purl_fields(purl_fields, "9.0"),
            "@babel/helper-string-parser@7.24.8"
        );
    }

    #[test]
    fn test_parse_purl_fields_v6_scoped() {
        let (namespace, name, version) = parse_purl_fields("@babel/runtime@7.18.9", "6.0").unwrap();
        assert_eq!(namespace, Some("@babel".to_string()));
        assert_eq!(name, "runtime".to_string());
        assert_eq!(version, "7.18.9".to_string());
    }

    #[test]
    fn test_parse_purl_fields_v9_scoped() {
        let (namespace, name, version) =
            parse_purl_fields("@babel/helper-string-parser@7.24.8", "9.0").unwrap();
        assert_eq!(namespace, Some("@babel".to_string()));
        assert_eq!(name, "helper-string-parser".to_string());
        assert_eq!(version, "7.24.8".to_string());
    }

    #[test]
    fn test_parse_purl_fields_v9_non_scoped() {
        let (namespace, name, version) =
            parse_purl_fields("anve-upload-upyun@1.0.8", "9.0").unwrap();
        assert_eq!(namespace, None);
        assert_eq!(name, "anve-upload-upyun".to_string());
        assert_eq!(version, "1.0.8".to_string());
    }

    #[test]
    fn test_parse_purl_fields_v5_scoped() {
        let (namespace, name, version) = parse_purl_fields("@babel/runtime/7.18.9", "5.0").unwrap();
        assert_eq!(namespace, Some("@babel".to_string()));
        assert_eq!(name, "runtime".to_string());
        assert_eq!(version, "7.18.9".to_string());
    }

    #[test]
    fn test_parse_integrity() {
        let (sha1, sha256, sha512, md5) = parse_integrity(
            "sha512-9NET910DNaIPngYnLLPeg+Ogzqsi9uM4mSboU5y6p8S5DzMTVEsJZrawi+BoDNUVBa2DhJqQYUFvMDfgU062LQ==",
        );
        assert!(sha1.is_none());
        assert!(sha256.is_none());
        assert!(sha512.is_some());
        assert!(md5.is_none());

        let (sha1, sha256, sha512, md5) = parse_integrity("sha1-w7M6te42DYbg5ijwRorn7yfWVN8=");
        assert!(sha1.is_some());
        assert!(sha256.is_none());
        assert!(sha512.is_none());
        assert!(md5.is_none());
    }
}
