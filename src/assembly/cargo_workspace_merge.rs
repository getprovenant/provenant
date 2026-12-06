// SPDX-FileCopyrightText: nexB Inc. and others
// ScanCode is a trademark of nexB Inc.
// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0
// Derived from ScanCode Toolkit (Apache-2.0); modified. See NOTICE.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use log::{debug, warn};

use crate::models::{
    DatasourceId, Dependency, FileInfo, Package, PackageData, PackageUid, TopLevelDependency,
};
use crate::parsers::utils::{MAX_FIELD_LENGTH, simple_purl};
use crate::parsers::{CARGO_ALIAS_KEY, is_cargo_version_pinned, renamed_cargo_package};

pub(super) struct CargoWorkspaceRootHint {
    pub(super) root_dir: PathBuf,
    pub(super) root_cargo_toml_idx: usize,
    pub(super) root_cargo_lock_idx: Option<usize>,
    pub(super) members: Vec<String>,
    pub(super) exclude: Vec<String>,
    pub(super) workspace_data: WorkspaceData,
}

pub(super) struct CargoWorkspaceMemberDomain {
    pub(super) manifest_idx: usize,
    pub(super) cargo_lock_idx: Option<usize>,
    pub(super) dir_path: PathBuf,
}

pub(super) struct CargoWorkspaceDomain {
    pub(super) root_dir: PathBuf,
    pub(super) root_cargo_toml_idx: usize,
    pub(super) root_cargo_lock_idx: Option<usize>,
    pub(super) members: Vec<CargoWorkspaceMemberDomain>,
    pub(super) exclude: Vec<String>,
    pub(super) workspace_data: WorkspaceData,
}

pub(super) struct WorkspaceData {
    package: HashMap<String, serde_json::Value>,
    dependencies: HashMap<String, serde_json::Value>,
}

pub(super) fn collect_cargo_workspace_hints(files: &[FileInfo]) -> Vec<CargoWorkspaceRootHint> {
    let mut roots = Vec::new();

    for (idx, file) in files.iter().enumerate() {
        let path = Path::new(&file.path);
        let file_name = if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            name
        } else {
            continue;
        };

        if !file_name.eq_ignore_ascii_case("cargo.toml") {
            continue;
        }

        for pkg_data in &file.package_data {
            if pkg_data.datasource_id != Some(DatasourceId::CargoToml) {
                continue;
            }

            if let Some(workspace_info) = extract_workspace_info(pkg_data)
                && let Some(parent) = path.parent()
            {
                roots.push(CargoWorkspaceRootHint {
                    root_dir: parent.to_path_buf(),
                    root_cargo_toml_idx: idx,
                    root_cargo_lock_idx: find_cargo_lock_index(files, parent),
                    members: workspace_info.members,
                    exclude: workspace_info.exclude,
                    workspace_data: workspace_info.data,
                });
            }
        }
    }

    roots
}

pub(super) fn plan_cargo_workspace_domains(
    files: &[FileInfo],
    _dir_files: &HashMap<PathBuf, Vec<usize>>,
    workspace_hints: &[&CargoWorkspaceRootHint],
) -> Vec<CargoWorkspaceDomain> {
    let mut domains = Vec::new();

    for workspace_hint in workspace_hints {
        let member_indices = discover_members(files, workspace_hint);

        if member_indices.is_empty() {
            debug!(
                "No workspace members found for patterns {:?} in {:?}",
                workspace_hint.members, workspace_hint.root_dir
            );
            continue;
        }

        let members = member_indices
            .into_iter()
            .map(|manifest_idx| {
                let dir_path = Path::new(&files[manifest_idx].path)
                    .parent()
                    .expect("cargo workspace member manifest must have a parent directory")
                    .to_path_buf();

                CargoWorkspaceMemberDomain {
                    manifest_idx,
                    cargo_lock_idx: find_cargo_lock_index(files, &dir_path),
                    dir_path,
                }
            })
            .collect();

        domains.push(CargoWorkspaceDomain {
            root_dir: workspace_hint.root_dir.clone(),
            root_cargo_toml_idx: workspace_hint.root_cargo_toml_idx,
            root_cargo_lock_idx: workspace_hint.root_cargo_lock_idx,
            members,
            exclude: workspace_hint.exclude.clone(),
            workspace_data: WorkspaceData {
                package: workspace_hint.workspace_data.package.clone(),
                dependencies: workspace_hint.workspace_data.dependencies.clone(),
            },
        });
    }

    domains.sort_by(|left, right| left.root_dir.cmp(&right.root_dir));
    domains
}

fn find_cargo_lock_index(files: &[FileInfo], dir: &Path) -> Option<usize> {
    files.iter().position(|file| {
        let path = Path::new(&file.path);
        path.parent() == Some(dir)
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("cargo.lock"))
    })
}

struct WorkspaceInfo {
    members: Vec<String>,
    exclude: Vec<String>,
    data: WorkspaceData,
}

fn extract_workspace_info(pkg_data: &PackageData) -> Option<WorkspaceInfo> {
    let workspace_value = pkg_data.extra_data.as_ref()?.get("workspace")?;

    let string_array = |key: &str| -> Vec<String> {
        workspace_value
            .get(key)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    let members = string_array("members");

    if members.is_empty() {
        return None;
    }

    Some(WorkspaceInfo {
        members,
        exclude: string_array("exclude"),
        data: workspace_data_from(workspace_value),
    })
}

fn workspace_data_from(workspace_value: &serde_json::Value) -> WorkspaceData {
    let table = |key: &str| -> HashMap<String, serde_json::Value> {
        workspace_value
            .get(key)
            .and_then(|v| v.as_object())
            .map(|object| {
                object
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect()
            })
            .unwrap_or_default()
    };

    WorkspaceData {
        package: table("package"),
        dependencies: table("dependencies"),
    }
}

/// Resolves what a `[workspace]` manifest inherits from itself, with or without `members`.
pub(super) fn apply_cargo_root_self_inheritance(files: &mut [FileInfo]) {
    for file in files.iter_mut() {
        let Some(pkg_data) = file.package_data.iter_mut().find(|pkg| {
            pkg.datasource_id == Some(DatasourceId::CargoToml)
                && pkg
                    .extra_data
                    .as_ref()
                    .is_some_and(|extra| extra.contains_key("workspace"))
        }) else {
            continue;
        };
        let Some(workspace_data) = pkg_data
            .extra_data
            .as_ref()
            .and_then(|extra| extra.get("workspace"))
            .map(workspace_data_from)
        else {
            continue;
        };
        let resolved_license = resolve_workspace_license(&workspace_data);
        apply_manifest_inheritance(
            pkg_data,
            &file.path,
            Path::new(""),
            &workspace_data,
            resolved_license.as_ref(),
        );
    }
}

fn apply_manifest_inheritance(
    pkg_data: &mut PackageData,
    datafile_path: &str,
    member_dir: &Path,
    workspace_data: &WorkspaceData,
    resolved_license: Option<&ResolvedWorkspaceLicense>,
) {
    apply_workspace_inheritance(pkg_data, member_dir, workspace_data, resolved_license);
    // Inherited detections are cloned in with `from_file: None`; backfill the
    // manifest path here since parser-time provenance enrichment has already run.
    for detection in &mut pkg_data.license_detections {
        crate::models::file_info::enrich_license_detection_provenance(detection, datafile_path);
    }
}

/// The manifest's directory relative to the workspace root.
fn member_dir_from_root<'a>(datafile_path: &'a str, root_dir: &Path) -> &'a Path {
    Path::new(datafile_path)
        .parent()
        .and_then(|dir| dir.strip_prefix(root_dir).ok())
        .unwrap_or(Path::new(""))
}

pub(super) fn apply_cargo_workspace_domain(
    workspace_root: &CargoWorkspaceDomain,
    files: &mut [FileInfo],
    packages: &mut Vec<Package>,
    dependencies: &mut Vec<TopLevelDependency>,
) {
    // Normalize the workspace license once; every member shares the same license
    // string, so per-member SPDX normalization would be wasteful on large workspaces.
    let resolved_license = resolve_workspace_license(&workspace_root.workspace_data);

    // Resolve workspace inheritance onto the file-level member and root manifests so
    // the declared license (and other inherited fields) appear in file output and
    // survive the later package/file license resync, matching ScanCode's
    // per-manifest resolution.
    let mut manifest_indices: Vec<usize> = workspace_root
        .members
        .iter()
        .map(|member| member.manifest_idx)
        .collect();
    manifest_indices.push(workspace_root.root_cargo_toml_idx);
    for idx in manifest_indices {
        let file = &mut files[idx];
        if let Some(pkg_data) = file
            .package_data
            .iter_mut()
            .find(|pkg| pkg.datasource_id == Some(DatasourceId::CargoToml))
        {
            apply_manifest_inheritance(
                pkg_data,
                &file.path,
                member_dir_from_root(&file.path, &workspace_root.root_dir),
                &workspace_root.workspace_data,
                resolved_license.as_ref(),
            );
        }
    }

    let keep_root_package = root_workspace_manifest_is_package(files, workspace_root);
    let mut root_package_uid = None;
    if !keep_root_package {
        remove_root_package(
            files,
            workspace_root.root_cargo_toml_idx,
            packages,
            dependencies,
        );
    } else if let Some((pkg, deps)) = create_root_package(files, workspace_root) {
        root_package_uid = Some(pkg.package_uid.clone());
        packages.push(pkg);
        dependencies.extend(deps);
    }
    remove_member_packages(
        files,
        &workspace_root
            .members
            .iter()
            .map(|member| member.manifest_idx)
            .collect::<Vec<_>>(),
        packages,
        dependencies,
    );

    let member_packages = create_member_packages(files, &workspace_root.members);

    let mut member_uids: Vec<PackageUid> = member_packages
        .iter()
        .map(|(pkg, _deps)| pkg.package_uid.clone())
        .collect();

    if let Some(root_uid) = &root_package_uid {
        member_uids.push(root_uid.clone());
    }

    for (pkg, deps) in member_packages {
        packages.push(pkg);
        dependencies.extend(deps);
    }

    if !keep_root_package && let Some(root_lock_idx) = workspace_root.root_cargo_lock_idx {
        hoist_root_lock_dependencies(files, root_lock_idx, dependencies);
    }

    assign_for_packages(
        files,
        workspace_root,
        &member_uids,
        root_package_uid.as_ref(),
    );
}

fn root_workspace_manifest_is_package(
    files: &[FileInfo],
    workspace_root: &CargoWorkspaceDomain,
) -> bool {
    files[workspace_root.root_cargo_toml_idx]
        .package_data
        .iter()
        .any(|pkg| pkg.datasource_id == Some(DatasourceId::CargoToml) && pkg.purl.is_some())
}

fn discover_members(files: &[FileInfo], workspace_root: &CargoWorkspaceRootHint) -> Vec<usize> {
    let mut member_indices = Vec::new();

    for (idx, file) in files.iter().enumerate() {
        let path = Path::new(&file.path);

        if !path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("cargo.toml"))
        {
            continue;
        }

        if !path.starts_with(&workspace_root.root_dir) {
            continue;
        }

        if idx == workspace_root.root_cargo_toml_idx {
            continue;
        }

        let has_valid_package = file
            .package_data
            .iter()
            .any(|pkg| pkg.datasource_id == Some(DatasourceId::CargoToml) && pkg.purl.is_some());
        if !has_valid_package {
            continue;
        }

        let relative_path = if let Ok(rel) = path.strip_prefix(&workspace_root.root_dir) {
            rel
        } else {
            continue;
        };

        let mut matched = false;
        for pattern in &workspace_root.members {
            if matches_member_pattern(relative_path, pattern) {
                matched = true;
                break;
            }
        }

        if matched
            && !workspace_root
                .exclude
                .iter()
                .any(|pattern| matches_exclude_pattern(relative_path, pattern))
        {
            member_indices.push(idx);
        }
    }

    member_indices
}

fn matches_member_pattern(path: &Path, pattern: &str) -> bool {
    let parent_str = path
        .parent()
        .and_then(|parent| parent.to_str())
        .unwrap_or("");
    let pattern = super::path_identity::strip_declared_dot_slash(pattern);
    if pattern.is_empty() {
        return false;
    }

    if !pattern.contains('*') {
        return parent_str == pattern;
    }

    if let Ok(glob_pattern) = glob::Pattern::new(pattern) {
        return glob_pattern.matches(parent_str);
    }

    false
}

/// Whether the manifest's directory, or any directory above it, is named by an `exclude` entry.
fn matches_exclude_pattern(manifest_path: &Path, pattern: &str) -> bool {
    let pattern = super::path_identity::strip_declared_dot_slash(pattern).trim_end_matches('/');
    if pattern.is_empty() {
        return false;
    }
    let glob_pattern = glob::Pattern::new(pattern).ok();
    manifest_path
        .ancestors()
        .skip(1)
        .filter(|dir| !dir.as_os_str().is_empty())
        .any(|dir| match &glob_pattern {
            Some(glob) if pattern.contains(['*', '?', '[']) => glob.matches_path(dir),
            _ => dir == Path::new(pattern),
        })
}

fn remove_root_package(
    files: &[FileInfo],
    root_idx: usize,
    packages: &mut Vec<Package>,
    dependencies: &mut Vec<TopLevelDependency>,
) {
    let root_file = &files[root_idx];
    let root_purl = root_file
        .package_data
        .iter()
        .find(|pkg| pkg.datasource_id == Some(DatasourceId::CargoToml))
        .and_then(|pkg| pkg.purl.as_ref())
        .cloned();

    let Some(purl) = root_purl else {
        return;
    };

    let mut removed_uid = None;
    packages.retain(|pkg| {
        if pkg.purl.as_ref() == Some(&purl) {
            removed_uid = Some(pkg.package_uid.clone());
            false
        } else {
            true
        }
    });

    if let Some(uid) = &removed_uid {
        dependencies.retain(|dep| dep.for_package_uid.as_ref() != Some(uid));
    }
}

fn remove_member_packages(
    files: &[FileInfo],
    member_indices: &[usize],
    packages: &mut Vec<Package>,
    dependencies: &mut Vec<TopLevelDependency>,
) {
    let member_paths: Vec<&str> = member_indices
        .iter()
        .map(|&idx| files[idx].path.as_str())
        .collect();

    let removed_uids: Vec<PackageUid> = packages
        .iter()
        .filter(|pkg| {
            pkg.datafile_paths
                .iter()
                .any(|dp| member_paths.contains(&dp.as_str()))
        })
        .map(|pkg| pkg.package_uid.clone())
        .collect();

    packages.retain(|pkg| !removed_uids.contains(&pkg.package_uid));
    dependencies.retain(|dep| {
        dep.for_package_uid
            .as_ref()
            .is_none_or(|uid| !removed_uids.contains(uid))
    });
}

fn create_member_packages(
    files: &[FileInfo],
    members: &[CargoWorkspaceMemberDomain],
) -> Vec<(Package, Vec<TopLevelDependency>)> {
    let mut results = Vec::new();

    for member in members {
        let file = &files[member.manifest_idx];

        let pkg_data =
            if let Some(pkg) = file.package_data.iter().find(|pkg| {
                pkg.datasource_id == Some(DatasourceId::CargoToml) && pkg.purl.is_some()
            }) {
                pkg
            } else {
                continue;
            };

        let datafile_path = file.path.clone();
        let datasource_id = DatasourceId::CargoToml;
        let mut package = Package::from_package_data(pkg_data, datafile_path.clone());

        let matched_lock_package_data = member
            .cargo_lock_idx
            .and_then(|idx| lock_package_data_for_member(files, idx, pkg_data));

        let lock_dependencies_source = member.cargo_lock_idx.and_then(|idx| {
            matched_lock_package_data.or_else(|| first_cargo_lock_package_data(files, idx))
        });

        if let Some(lock_pkg_data) = matched_lock_package_data {
            package.update(
                lock_pkg_data,
                files[member.cargo_lock_idx.expect("lock index")]
                    .path
                    .clone(),
            );
        }

        let for_package_uid = Some(package.package_uid.clone());

        let mut deps: Vec<TopLevelDependency> = pkg_data
            .dependencies
            .iter()
            .filter(|dep| super::is_reportable_dependency(dep))
            .map(|dep| {
                TopLevelDependency::from_dependency(
                    dep,
                    datafile_path.clone(),
                    datasource_id,
                    for_package_uid.clone(),
                )
            })
            .collect();

        if let Some(lock_idx) = member.cargo_lock_idx
            && let Some(lock_pkg_data) = lock_dependencies_source
        {
            deps.extend(
                lock_pkg_data
                    .dependencies
                    .iter()
                    .filter(|dep| super::is_reportable_dependency(dep))
                    .map(|dep| {
                        TopLevelDependency::from_dependency(
                            dep,
                            files[lock_idx].path.clone(),
                            DatasourceId::CargoLock,
                            for_package_uid.clone(),
                        )
                    }),
            );
        }

        results.push((package, deps));
    }

    results
}

fn create_root_package(
    files: &[FileInfo],
    workspace_root: &CargoWorkspaceDomain,
) -> Option<(Package, Vec<TopLevelDependency>)> {
    let file = &files[workspace_root.root_cargo_toml_idx];
    let pkg_data = file
        .package_data
        .iter()
        .find(|pkg| pkg.datasource_id == Some(DatasourceId::CargoToml) && pkg.purl.is_some())?;

    let datafile_path = file.path.clone();
    let datasource_id = DatasourceId::CargoToml;
    let mut package = Package::from_package_data(pkg_data, datafile_path.clone());

    let matched_lock_package_data = workspace_root
        .root_cargo_lock_idx
        .and_then(|idx| lock_package_data_for_member(files, idx, pkg_data));

    let lock_dependencies_source = workspace_root.root_cargo_lock_idx.and_then(|idx| {
        matched_lock_package_data.or_else(|| first_cargo_lock_package_data(files, idx))
    });

    if let Some(lock_pkg_data) = matched_lock_package_data {
        package.update(
            lock_pkg_data,
            files[workspace_root.root_cargo_lock_idx.expect("lock index")]
                .path
                .clone(),
        );
    }

    let for_package_uid = Some(package.package_uid.clone());
    let mut deps: Vec<TopLevelDependency> = pkg_data
        .dependencies
        .iter()
        .filter(|dep| super::is_reportable_dependency(dep))
        .map(|dep| {
            TopLevelDependency::from_dependency(
                dep,
                datafile_path.clone(),
                datasource_id,
                for_package_uid.clone(),
            )
        })
        .collect();

    if let Some(lock_idx) = workspace_root.root_cargo_lock_idx
        && let Some(lock_pkg_data) = lock_dependencies_source
    {
        deps.extend(
            lock_pkg_data
                .dependencies
                .iter()
                .filter(|dep| super::is_reportable_dependency(dep))
                .map(|dep| {
                    TopLevelDependency::from_dependency(
                        dep,
                        files[lock_idx].path.clone(),
                        DatasourceId::CargoLock,
                        for_package_uid.clone(),
                    )
                }),
        );
    }

    Some((package, deps))
}

fn lock_package_data_for_member<'a>(
    files: &'a [FileInfo],
    lock_idx: usize,
    pkg_data: &PackageData,
) -> Option<&'a PackageData> {
    files[lock_idx].package_data.iter().find(|lock_pkg_data| {
        lock_pkg_data.datasource_id == Some(DatasourceId::CargoLock)
            && cargo_package_identity_matches(lock_pkg_data, pkg_data)
    })
}

fn first_cargo_lock_package_data(files: &[FileInfo], lock_idx: usize) -> Option<&PackageData> {
    files[lock_idx]
        .package_data
        .iter()
        .find(|lock_pkg_data| lock_pkg_data.datasource_id == Some(DatasourceId::CargoLock))
}

fn cargo_package_identity_matches(left: &PackageData, right: &PackageData) -> bool {
    left.name == right.name && left.version == right.version
}

fn hoist_root_lock_dependencies(
    files: &[FileInfo],
    root_lock_idx: usize,
    dependencies: &mut Vec<TopLevelDependency>,
) {
    let file = &files[root_lock_idx];

    for pkg_data in &file.package_data {
        if pkg_data.datasource_id != Some(DatasourceId::CargoLock) {
            continue;
        }

        dependencies.extend(
            pkg_data
                .dependencies
                .iter()
                .filter(|dep| super::is_reportable_dependency(dep))
                .map(|dep| {
                    TopLevelDependency::from_dependency(
                        dep,
                        file.path.clone(),
                        DatasourceId::CargoLock,
                        None,
                    )
                }),
        );
    }
}

/// Workspace-inherited license normalized once so it can be cloned onto every
/// member without re-running SPDX normalization per manifest.
struct ResolvedWorkspaceLicense {
    statement: String,
    declared_expression: Option<String>,
    declared_expression_spdx: Option<String>,
    detections: Vec<crate::models::LicenseDetection>,
}

/// Normalize the workspace `[workspace.package].license`, if any, a single time.
fn resolve_workspace_license(workspace_data: &WorkspaceData) -> Option<ResolvedWorkspaceLicense> {
    use crate::parsers::license_normalization::{
        DeclaredLicenseMatchMetadata, build_declared_license_data, empty_declared_license_data,
        normalize_spdx_expression,
    };

    let license_str = workspace_data.package.get("license")?.as_str()?;
    let (declared_expression, declared_expression_spdx, detections) =
        normalize_spdx_expression(license_str)
            .map(|normalized| {
                build_declared_license_data(
                    normalized,
                    DeclaredLicenseMatchMetadata::single_line(license_str),
                )
            })
            .unwrap_or_else(empty_declared_license_data);

    Some(ResolvedWorkspaceLicense {
        statement: license_str.to_string(),
        declared_expression,
        declared_expression_spdx,
        detections,
    })
}

/// Returns true when the member manifest recorded `<field> = { workspace = true }`,
/// stored by the parser as the literal marker string `"workspace"`.
fn has_workspace_marker(extra_data: &HashMap<String, serde_json::Value>, field: &str) -> bool {
    extra_data.get(field).and_then(|v| v.as_str()) == Some("workspace")
}

fn apply_workspace_inheritance(
    pkg_data: &mut PackageData,
    member_dir: &Path,
    workspace_data: &WorkspaceData,
    resolved_license: Option<&ResolvedWorkspaceLicense>,
) {
    use packageurl::PackageUrl;

    resolve_workspace_dependencies(
        &mut pkg_data.dependencies,
        member_dir,
        &workspace_data.dependencies,
    );

    let extra_data = if let Some(ed) = &mut pkg_data.extra_data {
        ed
    } else {
        return;
    };

    // Each `<field> = { workspace = true }` marker is consumed unconditionally
    // once observed, even when the workspace root does not actually declare that
    // field. Leaving the marker in place would surface the literal token
    // "workspace" as the field value (e.g. an author named "workspace"); an
    // unresolvable inherited field must be omitted instead.
    if has_workspace_marker(extra_data, "version") {
        if let Some(version_str) = workspace_data
            .package
            .get("version")
            .and_then(|v| v.as_str())
        {
            pkg_data.version = Some(version_str.to_string());
        }
        extra_data.remove("version");
    }

    if has_workspace_marker(extra_data, "license") {
        if let Some(resolved) = resolved_license {
            pkg_data.extracted_license_statement = Some(resolved.statement.clone());
            pkg_data.declared_license_expression = resolved.declared_expression.clone();
            pkg_data.declared_license_expression_spdx = resolved.declared_expression_spdx.clone();
            pkg_data.license_detections = resolved.detections.clone();
        }
        extra_data.remove("license");
    }

    if has_workspace_marker(extra_data, "homepage") {
        if let Some(homepage_str) = workspace_data
            .package
            .get("homepage")
            .and_then(|v| v.as_str())
        {
            pkg_data.homepage_url = Some(homepage_str.to_string());
        }
        extra_data.remove("homepage");
    }

    if has_workspace_marker(extra_data, "repository") {
        if let Some(repo_str) = workspace_data
            .package
            .get("repository")
            .and_then(|v| v.as_str())
        {
            pkg_data.vcs_url = Some(repo_str.to_string());
        }
        extra_data.remove("repository");
    }

    if has_workspace_marker(extra_data, "categories") {
        if let Some(categories_arr) = workspace_data
            .package
            .get("categories")
            .and_then(|v| v.as_array())
        {
            let categories: Vec<String> = categories_arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.to_string())
                .collect();
            pkg_data.keywords.extend(categories);
        }
        extra_data.remove("categories");
    }

    if has_workspace_marker(extra_data, "edition") {
        if let Some(edition_str) = workspace_data
            .package
            .get("edition")
            .and_then(|v| v.as_str())
        {
            extra_data.insert("rust_edition".to_string(), serde_json::json!(edition_str));
        }
        extra_data.remove("edition");
    }

    if has_workspace_marker(extra_data, "rust-version") {
        if let Some(rust_version_str) = workspace_data
            .package
            .get("rust-version")
            .and_then(|v| v.as_str())
        {
            extra_data.insert(
                "rust_version".to_string(),
                serde_json::json!(rust_version_str),
            );
        }
        extra_data.remove("rust-version");
    }

    if has_workspace_marker(extra_data, "authors") {
        if let Some(authors_arr) = workspace_data
            .package
            .get("authors")
            .and_then(|v| v.as_array())
        {
            use crate::parsers::utils::split_name_email;
            let parties: Vec<crate::models::Party> = authors_arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(|author_str| {
                    let (name, email) = split_name_email(author_str);
                    crate::models::Party {
                        r#type: None,
                        role: Some("author".to_string()),
                        name,
                        email,
                        url: None,
                        organization: None,
                        organization_url: None,
                        timezone: None,
                    }
                })
                .collect();
            pkg_data.parties = parties;
        }
        extra_data.remove("authors");
    }

    if has_workspace_marker(extra_data, "readme") {
        if let Some(readme_str) = workspace_data
            .package
            .get("readme")
            .and_then(|v| v.as_str())
        {
            extra_data.insert("readme_file".to_string(), serde_json::json!(readme_str));
        }
        extra_data.remove("readme");
    }

    if has_workspace_marker(extra_data, "description") {
        if let Some(description_str) = workspace_data
            .package
            .get("description")
            .and_then(|v| v.as_str())
        {
            pkg_data.description = Some(description_str.to_string());
        }
        extra_data.remove("description");
    }

    if has_workspace_marker(extra_data, "keywords") {
        if let Some(keywords_arr) = workspace_data
            .package
            .get("keywords")
            .and_then(|v| v.as_array())
        {
            let keywords: Vec<String> = keywords_arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.to_string())
                .collect();
            pkg_data.keywords.extend(keywords);
        }
        extra_data.remove("keywords");
    }

    if has_workspace_marker(extra_data, "documentation") {
        if let Some(documentation_str) = workspace_data
            .package
            .get("documentation")
            .and_then(|v| v.as_str())
        {
            extra_data.insert(
                "documentation_url".to_string(),
                serde_json::json!(documentation_str),
            );
        }
        extra_data.remove("documentation");
    }

    if has_workspace_marker(extra_data, "license-file") {
        if let Some(license_file_str) = workspace_data
            .package
            .get("license-file")
            .and_then(|v| v.as_str())
        {
            extra_data.insert(
                "license_file".to_string(),
                serde_json::json!(license_file_str),
            );
        }
        extra_data.remove("license-file");
    }

    if has_workspace_marker(extra_data, "publish") {
        if let Some(false) = workspace_data
            .package
            .get("publish")
            .and_then(|v| v.as_bool())
        {
            pkg_data.is_private = true;
        }
        extra_data.remove("publish");
    }

    // `include` / `exclude` have no domain field; consume the marker so the literal
    // token "workspace" cannot leak into output.
    for field in ["include", "exclude"] {
        if has_workspace_marker(extra_data, field) {
            extra_data.remove(field);
        }
    }

    if let (Some(name), Some(version)) = (&pkg_data.name, &pkg_data.version)
        && let Ok(purl) = PackageUrl::new("cargo", name)
    {
        let mut purl = purl;
        let _ = purl.with_version(version);
        pkg_data.purl = Some(purl.to_string());

        pkg_data.repository_download_url = Some(format!(
            "https://crates.io/api/v1/crates/{}/{}/download",
            name, version
        ));
    }
}

/// Source keys a `{ workspace = true }` dependency can only take from the workspace entry.
const WORKSPACE_DEPENDENCY_SOURCE_KEYS: &[&str] =
    &["git", "branch", "tag", "rev", "registry", "path"];

/// Fills `{ workspace = true }` dependencies from `[workspace.dependencies]`; safe to repeat.
fn resolve_workspace_dependencies(
    dependencies: &mut [Dependency],
    member_dir: &Path,
    workspace_dependencies: &HashMap<String, serde_json::Value>,
) {
    // Every referencing dependency owns a copy of what it inherits in scan output.
    let mut remaining_bytes = MAX_FIELD_LENGTH;

    for dep in dependencies {
        let Some(extra_data) = &mut dep.extra_data else {
            continue;
        };
        if extra_data.get("workspace").and_then(|v| v.as_bool()) != Some(true) {
            continue;
        }

        // Once a rename is applied the purl names the real crate, so a repeat pass keys off the alias.
        let Some(key) = extra_data
            .get(CARGO_ALIAS_KEY)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| dep.purl.as_deref().and_then(extract_cargo_dep_name))
        else {
            continue;
        };
        let Some(entry) = workspace_dependencies.get(&key) else {
            continue;
        };
        let Some(remaining) = remaining_bytes.checked_sub(inherited_entry_bytes(entry)) else {
            warn!("Cargo inherited dependency byte limit reached; remaining entries not inherited");
            break;
        };
        remaining_bytes = remaining;

        // Cargo ignores a member-level version, source, or package on an inherited entry.
        let version = entry
            .as_str()
            .or_else(|| entry.get("version").and_then(|v| v.as_str()));
        dep.extracted_requirement = version.map(str::to_string);
        dep.is_pinned = Some(version.is_some_and(is_cargo_version_pinned));
        extra_data.remove("version");
        extra_data.remove("package");

        for &field in WORKSPACE_DEPENDENCY_SOURCE_KEYS {
            match entry.get(field).and_then(|v| v.as_str()) {
                Some(value) => {
                    let value = if field == "path" {
                        rebase_workspace_path(value, member_dir)
                    } else {
                        value.to_string()
                    };
                    extra_data.insert(field.to_string(), serde_json::json!(value));
                }
                None => {
                    extra_data.remove(field);
                }
            }
        }

        merge_inherited_features(extra_data, entry);
        merge_inherited_default_features(extra_data, entry);

        if let Some(package) =
            renamed_cargo_package(&key, entry.get("package").and_then(|v| v.as_str()))
            && let Some(purl) = simple_purl("cargo", package, None)
        {
            dep.purl = Some(purl);
            extra_data.insert("package".to_string(), serde_json::json!(package));
            extra_data.insert(CARGO_ALIAS_KEY.to_string(), serde_json::json!(key));
        }
    }
}

/// Approximate size of what one dependency copies out of its workspace entry.
fn inherited_entry_bytes(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(text) => text.len() + 1,
        serde_json::Value::Array(items) => items.iter().map(inherited_entry_bytes).sum(),
        serde_json::Value::Object(table) => table.values().map(inherited_entry_bytes).sum(),
        _ => 1,
    }
}

/// Rewrites a root-relative `path` to read from the member's directory, as Cargo does.
fn rebase_workspace_path(path: &str, member_dir: &Path) -> String {
    if member_dir.as_os_str().is_empty() || Path::new(path).is_absolute() {
        return path.to_string();
    }
    let member: Vec<String> = member_dir
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    let mut target: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if target.last().is_some_and(|last| *last != "..") => {
                target.pop();
            }
            other => target.push(other),
        }
    }
    let common = member
        .iter()
        .zip(&target)
        .take_while(|(left, right)| left.as_str() == **right)
        .count();
    let rebased: Vec<&str> = std::iter::repeat_n("..", member.len() - common)
        .chain(target[common..].iter().copied())
        .collect();
    if rebased.is_empty() {
        ".".to_string()
    } else {
        rebased.join("/")
    }
}

/// Member features add to the workspace entry's features.
fn merge_inherited_features(
    extra_data: &mut HashMap<String, serde_json::Value>,
    entry: &serde_json::Value,
) {
    let Some(inherited) = entry.get("features").and_then(|v| v.as_array()) else {
        return;
    };

    let own = extra_data.get("features").and_then(|v| v.as_array());
    let mut seen = HashSet::new();
    let merged: Vec<String> = inherited
        .iter()
        .chain(own.into_iter().flatten())
        .filter_map(|v| v.as_str())
        .filter(|feature| seen.insert(*feature))
        .map(str::to_string)
        .collect();
    extra_data.insert("features".to_string(), serde_json::json!(merged));
}

/// A member can only turn default features back on; its `false` never overrides the workspace.
fn merge_inherited_default_features(
    extra_data: &mut HashMap<String, serde_json::Value>,
    entry: &serde_json::Value,
) {
    const KEY: &str = "default-features";
    const LEGACY_KEY: &str = "default_features";

    let own = [KEY, LEGACY_KEY]
        .into_iter()
        .filter_map(|key| extra_data.remove(key))
        .find_map(|value| value.as_bool());
    let inherited = entry
        .get(KEY)
        .or_else(|| entry.get(LEGACY_KEY))
        .and_then(|v| v.as_bool());
    if let Some(value) = own.filter(|own| *own).or(inherited) {
        extra_data.insert(KEY.to_string(), serde_json::json!(value));
    }
}

fn extract_cargo_dep_name(purl: &str) -> Option<String> {
    let after_type = purl.strip_prefix("pkg:cargo/")?;
    let without_query = after_type.split('?').next().unwrap_or(after_type);
    let name_part = without_query.split('@').next().unwrap_or(without_query);
    Some(name_part.to_string())
}

fn assign_for_packages(
    files: &mut [FileInfo],
    workspace_root: &CargoWorkspaceDomain,
    member_uids: &[PackageUid],
    root_package_uid: Option<&PackageUid>,
) {
    let mut member_dirs: Vec<PathBuf> = Vec::new();
    member_dirs.extend(
        workspace_root
            .members
            .iter()
            .map(|member| member.dir_path.clone()),
    );

    for file in files.iter_mut() {
        let path = Path::new(&file.path);
        let Ok(relative) = path.strip_prefix(&workspace_root.root_dir) else {
            continue;
        };

        // Excluded trees are not part of the workspace, so their ownership stays as assembled.
        if workspace_root
            .exclude
            .iter()
            .any(|pattern| matches_exclude_pattern(relative, pattern))
        {
            continue;
        }

        file.for_packages.clear();

        let mut assigned = false;
        for (i, member_dir) in member_dirs.iter().enumerate() {
            if path.starts_with(member_dir) {
                file.for_packages.push(member_uids[i].clone());
                assigned = true;
                break;
            }
        }

        if assigned {
            continue;
        }

        if let Some(first_component) = relative.components().next()
            && first_component.as_os_str() == "target"
        {
            continue;
        }

        if let Some(root_uid) = root_package_uid {
            file.for_packages.push(root_uid.clone());
            continue;
        }

        for uid in member_uids {
            file.for_packages.push(uid.clone());
        }
    }
}

#[cfg(test)]
mod matches_member_pattern_tests {
    use super::*;

    #[test]
    fn matches_member_pattern_strips_declared_dot_slash() {
        let path = Path::new("crates/foo/Cargo.toml");
        assert!(matches_member_pattern(path, "crates/foo"));
        assert!(
            matches_member_pattern(path, "./crates/foo"),
            "declared `./crates/foo` must match the same member as `crates/foo`"
        );
        assert!(matches_member_pattern(path, "crates/*"));
        assert!(
            matches_member_pattern(path, "./crates/*"),
            "declared `./crates/*` must match the same members as `crates/*`"
        );
    }

    #[test]
    fn exclude_matches_literal_ancestors_and_globs_but_not_siblings() {
        let path = Path::new("crates/legacy/inner/Cargo.toml");
        assert!(matches_exclude_pattern(path, "crates/legacy"));
        assert!(matches_exclude_pattern(path, "./crates/legacy/"));
        assert!(matches_exclude_pattern(path, "crates/legacy/inner"));
        assert!(matches_exclude_pattern(path, "crates/leg*"));
        assert!(!matches_exclude_pattern(path, "crates/leg"));
        assert!(!matches_exclude_pattern(path, "crates/other"));
        assert!(!matches_exclude_pattern(path, ""));
    }
}

#[cfg(test)]
mod rebase_workspace_path_tests {
    use super::*;

    #[test]
    fn rebases_root_relative_paths_onto_the_member_directory() {
        let member = Path::new("crates/app");
        for (declared, expected) in [
            ("crates/util", "../util"),
            ("./vendor/util", "../../vendor/util"),
            ("../shared", "../../../shared"),
            ("crates/app", "."),
            ("/abs/util", "/abs/util"),
        ] {
            assert_eq!(
                rebase_workspace_path(declared, member),
                expected,
                "{declared}"
            );
        }
        assert_eq!(
            rebase_workspace_path("crates/util", Path::new("")),
            "crates/util"
        );
    }
}

#[cfg(test)]
mod resolve_workspace_dependencies_tests {
    use super::*;

    #[test]
    fn bounds_the_bytes_copied_from_workspace_entries() {
        let inheriting = || Dependency {
            purl: Some("pkg:cargo/big".to_string()),
            extracted_requirement: None,
            scope: None,
            is_runtime: None,
            is_optional: None,
            is_pinned: None,
            is_direct: None,
            resolved_package: None,
            extra_data: Some(HashMap::from([(
                "workspace".to_string(),
                serde_json::json!(true),
            )])),
        };
        let entry = serde_json::json!({ "git": "x".repeat(MAX_FIELD_LENGTH / 2 + 1) });
        let mut dependencies = [inheriting(), inheriting()];

        resolve_workspace_dependencies(
            &mut dependencies,
            Path::new(""),
            &HashMap::from([("big".to_string(), entry)]),
        );

        let inherited = dependencies.map(|dep| dep.extra_data.unwrap().contains_key("git"));
        assert_eq!(inherited, [true, false]);
    }
}
