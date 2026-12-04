// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use crate::models::{DatasourceId, DiagnosticSeverity, PackageType};
    use crate::parsers::{CargoParser, PackageParser, capture_parser_diagnostics};
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    // Helper function to create a temporary Cargo.toml file with the given content
    fn create_temp_cargo_toml(content: &str) -> (TempDir, PathBuf) {
        let temp_dir = TempDir::new().expect("Failed to create temp dir");
        let cargo_path = temp_dir.path().join("Cargo.toml");
        fs::write(&cargo_path, content).expect("Failed to write Cargo.toml");

        (temp_dir, cargo_path)
    }

    #[test]
    fn target_selector_budget_counts_each_copy_across_targets() {
        let selector_len = crate::parsers::utils::MAX_FIELD_LENGTH / 16;
        let first = "a".repeat(selector_len);
        let second = "b".repeat(selector_len);
        let mut manifest =
            format!("[package]\nname='demo'\nversion='1.0.0'\n[target.'{first}'.dependencies]\n");
        for n in 0..15 {
            manifest.push_str(&format!("dep{n}='1'\n"));
        }
        manifest.push_str(&format!("[target.'{second}'.dependencies]\nlast='1'\n"));
        for overflow in [false, true] {
            if overflow {
                manifest.push_str("overflow='1'\n");
            }
            let (_dir, path) = create_temp_cargo_toml(&manifest);
            let result = capture_parser_diagnostics(
                || CargoParser::extract_packages(&path),
                "CargoParser",
                &path,
                None,
            );
            let deps = &result.packages[0].dependencies;
            assert_eq!(deps.len(), 16);
            assert!(
                deps.iter()
                    .any(|d| d.purl.as_deref() == Some("pkg:cargo/last"))
            );
            assert_eq!(
                result
                    .scan_diagnostics
                    .iter()
                    .any(|d| d.severity == DiagnosticSeverity::Warning
                        && d.message.contains("target selector byte limit")),
                overflow
            );
        }
    }

    #[test]
    fn test_is_match() {
        let valid_path = PathBuf::from("/some/path/Cargo.toml");
        let lowercase_path = PathBuf::from("/some/path/cargo.toml");
        let invalid_path = PathBuf::from("/some/path/not_cargo.toml");

        assert!(CargoParser::is_match(&valid_path));
        assert!(CargoParser::is_match(&lowercase_path));
        assert!(!CargoParser::is_match(&invalid_path));
    }

    #[test]
    fn test_extract_from_testdata() {
        let cargo_path = PathBuf::from("testdata/cargo/Cargo.toml");
        let package_data = CargoParser::extract_first_package(&cargo_path);

        assert_eq!(package_data.package_type, Some(PackageType::Cargo));
        assert_eq!(package_data.name, Some("test-cargo".to_string()));
        assert_eq!(package_data.version, Some("1.2.3".to_string()));
        assert_eq!(
            package_data.homepage_url,
            Some("https://example.com".to_string())
        );
        assert_eq!(package_data.download_url, None);

        assert_eq!(
            package_data.declared_license_expression.as_deref(),
            Some("apache-2.0 OR mit")
        );
        assert_eq!(
            package_data.declared_license_expression_spdx.as_deref(),
            Some("Apache-2.0 OR MIT")
        );
        assert_eq!(package_data.license_detections.len(), 1);
        assert_eq!(
            package_data.extracted_license_statement,
            Some("MIT OR Apache-2.0".to_string())
        );

        // Check purl
        assert_eq!(
            package_data.purl,
            Some("pkg:cargo/test-cargo@1.2.3".to_string())
        );

        // Check authors extraction
        assert_eq!(package_data.parties.len(), 1);
        assert_eq!(
            package_data.parties[0].email,
            Some("test@example.com".to_string())
        );

        // Check dependencies via PURLs
        assert_eq!(package_data.dependencies.len(), 3);
        let purls: Vec<&str> = package_data
            .dependencies
            .iter()
            .filter_map(|d| d.purl.as_deref())
            .collect();
        assert!(purls.iter().any(|p| p.contains("serde")));
        assert!(purls.iter().any(|p| p.contains("tokio")));
        assert!(purls.iter().any(|p| p.contains("mockito")));
    }

    #[test]
    fn test_extract_basic_package_info() {
        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"
repository = "https://github.com/user/test-package"
homepage = "https://example.com"
authors = ["Test User <test@example.com>"]
        "#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        assert_eq!(package_data.package_type, Some(PackageType::Cargo));
        assert_eq!(package_data.name, Some("test-package".to_string()));
        assert_eq!(package_data.version, Some("0.1.0".to_string()));
        assert_eq!(
            package_data.homepage_url,
            Some("https://example.com".to_string())
        );
        assert_eq!(package_data.download_url, None);

        assert_eq!(
            package_data.declared_license_expression.as_deref(),
            Some("mit")
        );
        assert_eq!(
            package_data.declared_license_expression_spdx.as_deref(),
            Some("MIT")
        );
        assert_eq!(package_data.license_detections.len(), 1);
        assert_eq!(
            package_data.extracted_license_statement,
            Some("MIT".to_string())
        );

        // Check purl
        assert_eq!(
            package_data.purl,
            Some("pkg:cargo/test-package@0.1.0".to_string())
        );

        // Check authors extraction
        assert_eq!(package_data.parties.len(), 1);
        assert_eq!(
            package_data.parties[0].email,
            Some("test@example.com".to_string())
        );
    }

    #[test]
    fn test_extract_dependencies() {
        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"

[dependencies]
serde = "1.0"
log = { version = "0.4", features = ["std"] }

[dev-dependencies]
tokio = { version = "1.0", features = ["full"] }
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // We should have 3 dependencies in total (2 regular, 1 dev)
        assert_eq!(package_data.dependencies.len(), 3);

        let serde_dep = package_data
            .dependencies
            .iter()
            .find(|dep| dep.purl.as_ref().unwrap().contains("serde"))
            .expect("Should find serde dependency");

        assert_eq!(serde_dep.purl, Some("pkg:cargo/serde".to_string()));
        assert_eq!(serde_dep.extracted_requirement, Some("1.0".to_string()));
        assert_eq!(serde_dep.scope, Some("dependencies".to_string()));
        assert_eq!(serde_dep.is_runtime, Some(true));
        assert_eq!(serde_dep.is_optional, Some(false));

        let tokio_dep = package_data
            .dependencies
            .iter()
            .find(|dep| dep.purl.as_ref().unwrap().contains("tokio"))
            .expect("Should find tokio dependency");

        assert_eq!(tokio_dep.purl, Some("pkg:cargo/tokio".to_string()));
        assert_eq!(tokio_dep.extracted_requirement, Some("1.0".to_string()));
        assert_eq!(tokio_dep.scope, Some("dev-dependencies".to_string()));
        assert_eq!(tokio_dep.is_runtime, Some(false));
        assert_eq!(tokio_dep.is_optional, Some(false));
    }

    #[test]
    fn test_extract_legacy_underscore_dependency_sections() {
        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"

[dev_dependencies]
my-package = "99999.0.0"

[build_dependencies]
my-package = "99999.0.0"
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        let dependency_purls: Vec<_> = package_data
            .dependencies
            .iter()
            .filter_map(|dep| dep.purl.as_deref())
            .collect();

        assert_eq!(dependency_purls.len(), 2);
        assert!(
            dependency_purls
                .iter()
                .all(|purl| *purl == "pkg:cargo/my-package")
        );
    }

    #[test]
    fn test_legacy_slash_dual_license_normalizes_to_or() {
        // Cargo's deprecated `/` dual-license separator (still present in older
        // crates) must normalize to SPDX `OR`, while the extracted statement
        // stays source-faithful.
        let content = r#"
[package]
name = "atomic"
version = "0.6.1"
license = "Apache-2.0/MIT"
        "#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        assert_eq!(
            package_data.declared_license_expression.as_deref(),
            Some("apache-2.0 OR mit")
        );
        assert_eq!(
            package_data.declared_license_expression_spdx.as_deref(),
            Some("Apache-2.0 OR MIT")
        );
        assert_eq!(
            package_data.extracted_license_statement.as_deref(),
            Some("Apache-2.0/MIT")
        );
    }

    #[test]
    fn test_legacy_slash_dual_license_handles_spacing_and_chains() {
        // Space-padded slashes and three-license chains both seen in the wild.
        for (license, expected, expected_spdx) in [
            ("Apache-2.0 / MIT", "apache-2.0 OR mit", "Apache-2.0 OR MIT"),
            (
                "MIT/Apache-2.0/BSD-3-Clause",
                "apache-2.0 OR bsd-new OR mit",
                "Apache-2.0 OR BSD-3-Clause OR MIT",
            ),
        ] {
            let content = format!(
                "[package]\nname = \"slashed\"\nversion = \"1.0.0\"\nlicense = \"{license}\"\n"
            );
            let (_temp_file, cargo_path) = create_temp_cargo_toml(&content);
            let package_data = CargoParser::extract_first_package(&cargo_path);

            assert_eq!(
                package_data.declared_license_expression.as_deref(),
                Some(expected),
                "declared for {license:?}"
            );
            assert_eq!(
                package_data.declared_license_expression_spdx.as_deref(),
                Some(expected_spdx),
                "declared spdx for {license:?}"
            );
            assert_eq!(
                package_data.extracted_license_statement.as_deref(),
                Some(license),
                "extracted statement stays source-faithful for {license:?}"
            );
        }
    }

    #[test]
    fn test_extract_short_composite_declared_license_preserves_mit_zero_and_or() {
        let content = r#"
[package]
name = "constant_time_eq"
version = "0.3.1"
license = "CC0-1.0 OR MIT-0 OR Apache-2.0"
        "#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        assert_eq!(
            package_data.declared_license_expression.as_deref(),
            Some("apache-2.0 OR cc0-1.0 OR mit-0")
        );
        assert_eq!(
            package_data.declared_license_expression_spdx.as_deref(),
            Some("Apache-2.0 OR CC0-1.0 OR MIT-0")
        );
        assert_eq!(package_data.license_detections.len(), 1);
        assert_eq!(
            package_data.license_detections[0].license_expression,
            "apache-2.0 OR cc0-1.0 OR mit-0"
        );
        assert_eq!(
            package_data.license_detections[0].license_expression_spdx,
            "Apache-2.0 OR CC0-1.0 OR MIT-0"
        );
        assert_eq!(
            package_data.extracted_license_statement.as_deref(),
            Some("CC0-1.0 OR MIT-0 OR Apache-2.0")
        );
    }

    #[test]
    fn test_extract_with_complex_dependencies() {
        let content = r#"
[package]
name = "complex-package"
version = "0.2.0"
license = "Apache-2.0"

[dependencies]
regex = "1.5.4"
serde = { version = "1.0.136", features = ["derive"] }
reqwest = { version = "0.11", optional = true }

[dev-dependencies]
mockito = "0.31.0"
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // Check we have all dependencies extracted (3 regular + 1 dev)
        assert_eq!(package_data.dependencies.len(), 4);

        let regex_dep = package_data
            .dependencies
            .iter()
            .find(|dep| dep.purl.as_ref().unwrap().contains("regex"))
            .expect("Should find regex dependency");

        assert_eq!(regex_dep.purl, Some("pkg:cargo/regex".to_string()));
        assert_eq!(regex_dep.extracted_requirement, Some("1.5.4".to_string()));

        let serde_dep = package_data
            .dependencies
            .iter()
            .find(|dep| dep.purl.as_ref().unwrap().contains("serde"))
            .expect("Should find serde dependency");

        assert_eq!(serde_dep.purl, Some("pkg:cargo/serde".to_string()));
        assert_eq!(serde_dep.extracted_requirement, Some("1.0.136".to_string()));
    }

    #[test]
    fn test_empty_or_invalid_cargo_toml() {
        // Test with empty content
        let content = "";
        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // Should return default/empty package data
        assert_eq!(package_data.name, None);
        assert_eq!(package_data.version, None);
        assert!(package_data.dependencies.is_empty());

        // Test with invalid TOML
        let content = "this is not valid TOML";
        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // Should return default/empty package data
        assert_eq!(package_data.name, None);
        assert_eq!(package_data.version, None);
        assert!(package_data.dependencies.is_empty());
    }

    #[test]
    fn test_malformed_cargo_toml_yields_datasource_preserving_fallback() {
        let content = r#"
[package]
name = "manifest-invalid-test-fixture"
version = "0.1.0"

[invalid-section]
key = invalid-value
        "#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let packages = CargoParser::extract_packages(&cargo_path);

        // A malformed manifest must remain distinguishable from "no manifest":
        // it yields a single datasource-preserving fallback identity row.
        assert_eq!(packages.len(), 1);
        let package = &packages[0];
        assert_eq!(package.package_type, Some(PackageType::Cargo));
        assert_eq!(package.datasource_id, Some(DatasourceId::CargoToml));
        assert_eq!(package.name, None);
        assert_eq!(package.version, None);
        assert!(package.dependencies.is_empty());
    }

    #[test]
    fn test_malformed_cargo_toml_records_warning_diagnostic() {
        let content = "this is not valid TOML";
        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);

        let result = capture_parser_diagnostics(
            || CargoParser::extract_packages(&cargo_path),
            "CargoParser",
            &cargo_path,
            None,
        );

        assert_eq!(result.packages.len(), 1);
        assert_eq!(
            result.packages[0].datasource_id,
            Some(DatasourceId::CargoToml)
        );
        assert!(
            result
                .scan_diagnostics
                .iter()
                .any(
                    |diagnostic| diagnostic.severity == DiagnosticSeverity::Warning
                        && diagnostic
                            .message
                            .contains("Failed to read or parse Cargo.toml")
                ),
            "expected a warning diagnostic for the malformed manifest, got: {:?}",
            result.scan_diagnostics
        );
    }

    #[test]
    fn test_extract_api_url_basic() {
        // Given: A package.toml with name and version
        let cargo_path = PathBuf::from("testdata/cargo/Cargo-api-url-basic.toml");
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // Then: API data URL should be generated
        assert_eq!(
            package_data.api_data_url,
            Some("https://crates.io/api/v1/crates/serde".to_string())
        );

        // Then: Homepage URL should fall back to crates.io
        assert_eq!(
            package_data.homepage_url,
            Some("https://crates.io/crates/serde".to_string())
        );

        // Then: Download URL should be None (download URL goes in repository_download_url)
        assert_eq!(package_data.download_url, None);

        // Then: Repository download URL should point to crates.io download API
        assert_eq!(
            package_data.repository_download_url,
            Some("https://crates.io/api/v1/crates/serde/1.0.228/download".to_string())
        );
    }

    #[test]
    fn test_extract_api_url_no_version() {
        // Given: A package.toml with name but no version
        let cargo_path = PathBuf::from("testdata/cargo/Cargo-api-url-no-version.toml");
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // Then: API data URL should still be generated (without version)
        assert_eq!(
            package_data.api_data_url,
            Some("https://crates.io/api/v1/crates/tokio".to_string())
        );

        // Then: Homepage URL should fall back to crates.io
        assert_eq!(
            package_data.homepage_url,
            Some("https://crates.io/crates/tokio".to_string())
        );

        // Then: Download URL should not be generated (no version)
        assert_eq!(package_data.download_url, None);
    }

    #[test]
    fn test_extract_vcs_url_no_repository() {
        // Given: A minimal Cargo.toml without a repository field
        let cargo_path = PathBuf::from("testdata/cargo/Cargo-minimal.toml");
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // Then: vcs_url should be None
        assert_eq!(package_data.vcs_url, None);
    }

    #[test]
    fn test_extract_license_file() {
        use serde_json::json;

        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"
license-file = "LICENSE.txt"
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // Then: license-file should be extracted to extra_data
        assert!(package_data.extra_data.is_some());
        let extra_data = package_data.extra_data.unwrap();
        assert_eq!(extra_data.get("license_file"), Some(&json!("LICENSE.txt")));
    }

    #[test]
    fn test_extract_readme_and_publish() {
        use serde_json::json;

        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"
readme = "README.md"
publish = false
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        let extra_data = package_data.extra_data.unwrap();
        assert_eq!(extra_data.get("readme_file"), Some(&json!("README.md")));
        assert_eq!(extra_data.get("publish"), Some(&json!(false)));
        assert!(package_data.is_private);
    }

    #[test]
    fn test_workspace_inheritance_markers_recorded_for_all_inheritable_fields() {
        use serde_json::json;

        // Every inheritable `[workspace.package]` field, written as both the
        // inline-table and dotted form, must be recorded as a `"workspace"`
        // marker so assembly can resolve it. None may surface the literal token
        // as a real field value at the parser stage.
        let content = r#"
[package]
name = "member"
version = { workspace = true }
license.workspace = true
authors = { workspace = true }
description.workspace = true
keywords.workspace = true
categories = { workspace = true }
homepage.workspace = true
repository = { workspace = true }
documentation.workspace = true
license-file = { workspace = true }
readme.workspace = true
edition = { workspace = true }
rust-version.workspace = true
publish = { workspace = true }
include.workspace = true
exclude = { workspace = true }
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);
        let extra_data = package_data.extra_data.expect("extra_data should be set");

        for field in [
            "version",
            "license",
            "authors",
            "description",
            "keywords",
            "categories",
            "homepage",
            "repository",
            "documentation",
            "license-file",
            "readme",
            "edition",
            "rust-version",
            "publish",
            "include",
            "exclude",
        ] {
            assert_eq!(
                extra_data.get(field),
                Some(&json!("workspace")),
                "field `{field}` should be recorded as a workspace inheritance marker"
            );
        }

        // The inherited marker must not be misread as a real value.
        assert!(package_data.parties.is_empty());
        assert!(package_data.keywords.is_empty());
        assert_eq!(package_data.description, None);
        // `publish = { workspace = true }` is a marker, not a literal `false`.
        assert!(!package_data.is_private);
    }

    #[test]
    fn test_only_exact_requirements_are_pinned() {
        for (requirement, pinned) in [
            ("=1.2.3", true),
            ("= 1.2.3", true),
            ("=1.2.3-alpha.1+build.5", true),
            ("1.2.3", false),
            ("^1.2.3", false),
            ("~1.2.3", false),
            ("=1.2", false),
            ("=1.2.*", false),
            ("=1.2.3, <2", false),
            ("=1.2.3-rc.1, <2", false),
            (">=1.2.3", false),
            ("*", false),
            ("", false),
        ] {
            let (_dir, path) =
                create_temp_cargo_toml(&format!("[dependencies]\ndemo = \"{requirement}\"\n"));
            let package_data = CargoParser::extract_first_package(&path);
            assert_eq!(
                package_data.dependencies[0].is_pinned,
                Some(pinned),
                "{requirement}"
            );
        }
    }

    #[test]
    fn test_renamed_dependencies_use_the_package_name_in_the_purl() {
        let package_data = CargoParser::extract_first_package(&PathBuf::from(
            "testdata/cargo/renamed-deps/Cargo.toml",
        ));

        for (purl, alias) in [
            ("pkg:cargo/regex", Some("my_regex")),
            ("pkg:cargo/realgit", Some("my_git")),
            ("pkg:cargo/anyhow", Some("table_alias")),
            ("pkg:cargo/serde", Some("dev_alias")),
            ("pkg:cargo/cc", Some("build_alias")),
            ("pkg:cargo/libc", Some("unix_alias")),
            ("pkg:cargo/same_name", None),
        ] {
            let dep = package_data
                .dependencies
                .iter()
                .find(|dep| dep.purl.as_deref() == Some(purl))
                .unwrap_or_else(|| panic!("missing {purl}"));
            let extra_data = dep.extra_data.as_ref().expect("extra_data");
            assert_eq!(
                extra_data.get("alias").and_then(|value| value.as_str()),
                alias,
                "{purl}"
            );
        }
        assert_eq!(package_data.dependencies.len(), 7);
    }

    #[test]
    fn test_workspace_inherited_dependency_ignores_member_level_rename() {
        let content = r#"
[package]
name = "member"
version = "0.1.0"

[dependencies]
blank = { version = "1", package = "" }
shared = { workspace = true, package = "ignored", alias = "ignored" }
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        let purls: Vec<_> = package_data
            .dependencies
            .iter()
            .filter_map(|dep| dep.purl.as_deref())
            .collect();
        assert_eq!(purls, vec!["pkg:cargo/blank", "pkg:cargo/shared"]);
        assert!(package_data.dependencies.iter().all(|dep| {
            dep.extra_data
                .as_ref()
                .is_none_or(|data| !data.contains_key("alias"))
        }));
    }

    #[test]
    fn test_extract_manifest_file_references() {
        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"
license-file = "LICENSE.txt"
readme = "README.md"
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        let file_reference_paths: Vec<_> = package_data
            .file_references
            .iter()
            .map(|reference| reference.path.as_str())
            .collect();

        assert_eq!(file_reference_paths, vec!["LICENSE.txt", "README.md"]);
    }

    #[test]
    fn test_extract_manifest_file_references_dedupes_same_path() {
        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"
license-file = "README.md"
readme = "README.md"
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        let file_reference_paths: Vec<_> = package_data
            .file_references
            .iter()
            .map(|reference| reference.path.as_str())
            .collect();

        assert_eq!(file_reference_paths, vec!["README.md"]);
    }

    #[test]
    fn test_declared_license_detection_preserves_license_file_reference() {
        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"
license-file = "LICENSE.txt"
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        assert_eq!(package_data.license_detections.len(), 1);
        let referenced_filenames = package_data.license_detections[0].matches[0]
            .referenced_filenames
            .as_ref()
            .expect("referenced filenames should be present");
        assert_eq!(referenced_filenames, &vec!["LICENSE.txt".to_string()]);
    }

    #[test]
    fn test_extract_build_dependencies() {
        let content = r#"
[package]
name = "test-package"
version = "0.1.0"
license = "MIT"

[dependencies]
serde = "1.0"

[dev-dependencies]
tokio = "1.0"

[build-dependencies]
cc = "1.0"
"#;

        let (_temp_file, cargo_path) = create_temp_cargo_toml(content);
        let package_data = CargoParser::extract_first_package(&cargo_path);

        // We should have 3 dependencies in total (1 regular, 1 dev, 1 build)
        assert_eq!(package_data.dependencies.len(), 3);

        let cc_dep = package_data
            .dependencies
            .iter()
            .find(|dep| dep.purl.as_ref().unwrap().contains("cc"))
            .expect("Should find cc build dependency");

        assert_eq!(cc_dep.purl, Some("pkg:cargo/cc".to_string()));
        assert_eq!(cc_dep.extracted_requirement, Some("1.0".to_string()));
        assert_eq!(cc_dep.scope, Some("build-dependencies".to_string()));
        assert_eq!(cc_dep.is_runtime, Some(false));
        assert_eq!(cc_dep.is_optional, Some(false));
    }

    #[test]
    fn test_cargo_git_path_dependencies() {
        let path = PathBuf::from("testdata/cargo/git-path-deps/Cargo.toml");
        let result = CargoParser::extract_first_package(&path);

        assert_eq!(result.dependencies.len(), 3);

        // Verify git dependency
        let git_dep = result
            .dependencies
            .iter()
            .find(|d| {
                d.purl
                    .as_ref()
                    .map(|p| p.contains("remote-crate"))
                    .unwrap_or(false)
            })
            .expect("Should find git dependency");
        assert_eq!(git_dep.extracted_requirement, None); // No version for git deps

        // Verify path dependency
        let path_dep = result
            .dependencies
            .iter()
            .find(|d| {
                d.purl
                    .as_ref()
                    .map(|p| p.contains("local-crate"))
                    .unwrap_or(false)
            })
            .expect("Should find path dependency");
        assert_eq!(path_dep.extracted_requirement, None); // No version for path deps

        // Verify registry dependency has version
        let registry_dep = result
            .dependencies
            .iter()
            .find(|d| {
                d.purl
                    .as_ref()
                    .map(|p| p.contains("registry-crate"))
                    .unwrap_or(false)
            })
            .expect("Should find registry dependency");
        assert_eq!(
            registry_dep.extracted_requirement,
            Some("1.0.0".to_string())
        );
    }
}
