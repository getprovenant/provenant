// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;

    use super::super::scan_test_utils::{
        assert_dependency_present, assert_file_links_to_package, scan_and_assemble,
    };
    use crate::models::{DatasourceId, PackageType, TopLevelDependency};

    #[test]
    fn cargo_target_dependencies_survive_assembly() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            r#"[package]
name = "demo"
version = "1.0.0"
[target.'cfg(windows)'.dependencies]
shared = "1"
[target.x86_64-unknown-linux-gnu.dev-dependencies]
shared = "2"
[target.'cfg(unix)'.build-dependencies]
builder = "3"
"#,
        )
        .unwrap();
        let (_, result) = scan_and_assemble(dir.path());
        assert_eq!(result.dependencies.len(), 3);
        for (purl, scope, target, runtime) in [
            ("pkg:cargo/shared", "dependencies", "cfg(windows)", true),
            (
                "pkg:cargo/shared",
                "dev-dependencies",
                "x86_64-unknown-linux-gnu",
                false,
            ),
            (
                "pkg:cargo/builder",
                "build-dependencies",
                "cfg(unix)",
                false,
            ),
        ] {
            assert!(result.dependencies.iter().any(|dep| {
                dep.purl.as_deref() == Some(purl)
                    && dep.scope.as_deref() == Some(scope)
                    && dep.is_runtime == Some(runtime)
                    && dep
                        .extra_data
                        .as_ref()
                        .and_then(|data| data.get("target"))
                        .and_then(|value| value.as_str())
                        == Some(target)
            }));
        }
    }

    fn dependency_by_alias<'a>(
        dependencies: &'a [TopLevelDependency],
        datafile: &str,
        alias: &str,
    ) -> &'a TopLevelDependency {
        dependencies
            .iter()
            .find(|dep| {
                dep.datafile_path.ends_with(datafile)
                    && dep
                        .extra_data
                        .as_ref()
                        .and_then(|data| data.get("alias"))
                        .and_then(|value| value.as_str())
                        == Some(alias)
            })
            .unwrap_or_else(|| panic!("missing dependency aliased `{alias}` from {datafile}"))
    }

    #[test]
    fn cargo_renamed_dependencies_assemble_under_the_real_crate_name() {
        let (_, result) = scan_and_assemble(Path::new("testdata/cargo/renamed-deps"));

        for (alias, purl, scope) in [
            ("my_regex", "pkg:cargo/regex", "dependencies"),
            ("my_git", "pkg:cargo/realgit", "dependencies"),
            ("table_alias", "pkg:cargo/anyhow", "dependencies"),
            ("dev_alias", "pkg:cargo/serde", "dev-dependencies"),
            ("build_alias", "pkg:cargo/cc", "build-dependencies"),
            ("unix_alias", "pkg:cargo/libc", "dependencies"),
        ] {
            let dep = dependency_by_alias(&result.dependencies, "Cargo.toml", alias);
            assert_eq!(dep.purl.as_deref(), Some(purl), "alias `{alias}`");
            assert_eq!(dep.scope.as_deref(), Some(scope), "alias `{alias}`");
            assert!(
                dep.dependency_uid.to_string().starts_with(purl),
                "alias `{alias}`"
            );
        }
        assert_dependency_present(&result.dependencies, "pkg:cargo/same_name", "Cargo.toml");
    }

    #[test]
    fn cargo_workspace_inheritance_resolves_renamed_dependencies() {
        let (files, result) = scan_and_assemble(Path::new("testdata/cargo/workspace-renamed-deps"));
        let member = "crates/app/Cargo.toml";

        for (alias, purl, requirement) in [
            ("old_regex", "pkg:cargo/regex", Some("0.2.0")),
            ("my_git", "pkg:cargo/realgit", None),
            ("my_serde", "pkg:cargo/serde", Some("1.0.1")),
        ] {
            let dep = dependency_by_alias(&result.dependencies, member, alias);
            assert_eq!(dep.purl.as_deref(), Some(purl), "alias `{alias}`");
            assert_eq!(
                dep.extracted_requirement.as_deref(),
                requirement,
                "alias `{alias}`"
            );
        }

        // The member's `[package]` carries only name and version.
        for (purl, requirement) in [("pkg:cargo/regex", "1.5.0"), ("pkg:cargo/log", "0.4.0")] {
            assert!(
                result.dependencies.iter().any(|dep| {
                    dep.datafile_path.ends_with(member)
                        && dep.purl.as_deref() == Some(purl)
                        && dep.extracted_requirement.as_deref() == Some(requirement)
                }),
                "missing {purl} {requirement}"
            );
        }

        let root_dep = result
            .dependencies
            .iter()
            .find(|dep| {
                dep.datafile_path
                    .ends_with("workspace-renamed-deps/Cargo.toml")
            })
            .expect("root manifest dependency");
        assert_eq!(root_dep.purl.as_deref(), Some("pkg:cargo/serde"));
        assert_eq!(root_dep.extracted_requirement.as_deref(), Some("1.0.1"));

        assert_dependency_present(&result.dependencies, "pkg:cargo/serde@1.0.1", "Cargo.lock");

        let member_manifest = files
            .iter()
            .find(|file| file.path.ends_with(member))
            .expect("member manifest should be scanned");
        let file_level: Vec<_> = member_manifest.package_data[0]
            .dependencies
            .iter()
            .map(|dep| (dep.purl.as_deref(), dep.extracted_requirement.as_deref()))
            .collect();
        for expected in [
            (Some("pkg:cargo/regex"), Some("0.2.0")),
            (Some("pkg:cargo/regex"), Some("1.5.0")),
            (Some("pkg:cargo/realgit"), None),
            (Some("pkg:cargo/serde"), Some("1.0.1")),
            (Some("pkg:cargo/log"), Some("0.4.0")),
        ] {
            assert!(file_level.contains(&expected), "missing {expected:?}");
        }
        assert_eq!(file_level.len(), 5);
    }

    #[test]
    fn cargo_single_package_workspace_resolves_its_own_inheritance() {
        let (files, result) =
            scan_and_assemble(Path::new("testdata/cargo/workspace-single-package"));

        assert_eq!(result.packages.len(), 1);
        let package = &result.packages[0];
        assert_eq!(package.purl.as_deref(), Some("pkg:cargo/solo@2.0.0"));
        assert_eq!(package.declared_license_expression.as_deref(), Some("mit"));
        assert_file_links_to_package(
            &files,
            "/Cargo.toml",
            &package.package_uid,
            DatasourceId::CargoToml,
        );

        for (purl, requirement, pinned) in [
            ("pkg:cargo/regex", "=1.0.1", true),
            ("pkg:cargo/log", "0.4.20", false),
        ] {
            let dep = result
                .dependencies
                .iter()
                .find(|dep| dep.purl.as_deref() == Some(purl))
                .unwrap_or_else(|| panic!("missing {purl}"));
            assert_eq!(dep.extracted_requirement.as_deref(), Some(requirement));
            assert_eq!(dep.is_pinned, Some(pinned), "{purl}");
            assert_eq!(dep.for_package_uid.as_ref(), Some(&package.package_uid));
        }
    }

    #[test]
    fn cargo_workspace_inherited_dependencies_follow_cargo_merge_rules() {
        let (_, result) =
            scan_and_assemble(Path::new("testdata/cargo/workspace-inherited-sources"));

        for (name, requirement, pinned, extra) in [
            ("exact", Some("=1.0.1"), true, json!({"workspace": true})),
            ("caret", Some("1.0.1"), false, json!({"workspace": true})),
            (
                "remote",
                None,
                false,
                json!({
                    "workspace": true,
                    "git": "https://example.com/remote.git",
                    "rev": "abc123",
                }),
            ),
            (
                "util",
                Some("0.1.0"),
                false,
                json!({
                    "workspace": true,
                    "path": "../util",
                    "default-features": false,
                    "features": ["a", "b"],
                }),
            ),
            (
                "lean",
                Some("2"),
                false,
                json!({"workspace": true, "default-features": true}),
            ),
            ("full", Some("3"), false, json!({"workspace": true})),
        ] {
            let purl = format!("pkg:cargo/{name}");
            let dep = result
                .dependencies
                .iter()
                .find(|dep| dep.purl.as_deref() == Some(purl.as_str()))
                .unwrap_or_else(|| panic!("missing {purl}"));
            assert!(dep.datafile_path.ends_with("crates/app/Cargo.toml"));
            assert_eq!(dep.extracted_requirement.as_deref(), requirement, "{purl}");
            assert_eq!(dep.is_pinned, Some(pinned), "{purl}");
            assert_eq!(dep.is_optional, Some(name == "util"), "{purl}");
            assert_eq!(
                serde_json::to_value(&dep.extra_data).unwrap(),
                extra,
                "{purl}"
            );
        }
        assert_eq!(result.dependencies.len(), 6);
    }

    #[test]
    fn test_cargo_basic_scan_assembles_manifest_and_lockfile() {
        let (files, result) = scan_and_assemble(Path::new("testdata/assembly-golden/cargo-basic"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("test-crate"))
            .expect("cargo package should be assembled");

        assert_eq!(package.package_type, Some(PackageType::Cargo));
        assert_eq!(package.version.as_deref(), Some("0.1.0"));
        assert_eq!(package.purl.as_deref(), Some("pkg:cargo/test-crate@0.1.0"));
        assert_dependency_present(&result.dependencies, "pkg:cargo/serde", "Cargo.toml");
        assert_dependency_present(
            &result.dependencies,
            "pkg:cargo/serde@1.0.195",
            "Cargo.lock",
        );
        assert_file_links_to_package(
            &files,
            "/Cargo.toml",
            &package.package_uid,
            DatasourceId::CargoToml,
        );
        assert_file_links_to_package(
            &files,
            "/Cargo.lock",
            &package.package_uid,
            DatasourceId::CargoLock,
        );
    }

    #[test]
    fn test_cargo_scan_assigns_workspace_resources_to_package() {
        let (files, result) = scan_and_assemble(Path::new("testdata/assembly-golden/cargo-basic"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("test-crate"))
            .expect("cargo package should be assembled");

        let readme = files
            .iter()
            .find(|file| file.path.ends_with("/README.md"))
            .expect("README should be scanned");
        let lib_rs = files
            .iter()
            .find(|file| file.path.ends_with("/src/lib.rs"))
            .expect("src/lib.rs should be scanned");

        assert!(readme.for_packages.contains(&package.package_uid));
        assert!(lib_rs.for_packages.contains(&package.package_uid));
    }
}
