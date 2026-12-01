// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use crate::models::DatasourceId;
    use crate::models::PackageType;
    use crate::parsers::{HaxeParser, PackageParser};
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    // Helper function to create a temporary haxelib.json file with the given content
    fn create_temp_haxelib_json(content: &str) -> (TempDir, PathBuf) {
        let temp_dir = TempDir::new().expect("Failed to create temp dir");
        let haxelib_path = temp_dir.path().join("haxelib.json");
        fs::write(&haxelib_path, content).expect("Failed to write haxelib.json");

        (temp_dir, haxelib_path)
    }

    #[test]
    fn test_is_match() {
        let valid_path = PathBuf::from("/some/path/haxelib.json");
        let invalid_path = PathBuf::from("/some/path/not_haxelib.json");

        assert!(HaxeParser::is_match(&valid_path));
        assert!(!HaxeParser::is_match(&invalid_path));
    }

    #[test]
    fn test_extract_from_testdata() {
        let haxelib_path = PathBuf::from("testdata/haxe/basic/haxelib.json");
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        assert_eq!(package_data.package_type, Some(PackageType::Haxe));
        assert_eq!(package_data.name, Some("haxelib".to_string()));
        assert_eq!(package_data.version, Some("3.4.0".to_string()));
        assert_eq!(
            package_data.homepage_url,
            Some("https://lib.haxe.org/documentation/".to_string())
        );
        assert_eq!(
            package_data.download_url,
            Some("https://lib.haxe.org/p/haxelib/3.4.0/download/".to_string())
        );

        assert_eq!(
            package_data.extracted_license_statement,
            Some("GPL".to_string())
        );
        // The central post-extraction step derives the declared expression from
        // the bare "GPL" statement (mirroring ScanCode, which maps "GPL" to
        // gpl-1.0-plus / GPL-1.0-or-later).
        assert_eq!(
            package_data.declared_license_expression.as_deref(),
            Some("gpl-1.0-plus")
        );
        assert_eq!(
            package_data.declared_license_expression_spdx.as_deref(),
            Some("GPL-1.0-or-later")
        );
        assert_eq!(package_data.license_detections.len(), 1);

        // Check purl
        assert_eq!(
            package_data.purl,
            Some("pkg:haxe/haxelib@3.4.0".to_string())
        );

        // Check contributor extraction
        assert_eq!(package_data.parties.len(), 6);
        let names: Vec<&str> = package_data
            .parties
            .iter()
            .filter_map(|p| p.name.as_deref())
            .collect();
        assert!(names.contains(&"back2dos"));
        assert!(names.contains(&"ncannasse"));

        // Verify all contributors have proper URLs
        for party in &package_data.parties {
            assert!(
                party
                    .url
                    .as_ref()
                    .unwrap()
                    .contains("https://lib.haxe.org/u/")
            );
            assert_eq!(party.role, Some("contributor".to_string()));
        }
    }

    #[test]
    fn test_dependencies() {
        let haxelib_path = PathBuf::from("testdata/haxe/deps/haxelib.json");
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        assert_eq!(package_data.dependencies.len(), 2);

        // Check for unpinned dependency (empty version string)
        let unpinned = package_data
            .dependencies
            .iter()
            .find(|d| d.is_pinned == Some(false))
            .expect("Should have unpinned dependency");
        assert_eq!(unpinned.extracted_requirement, None);
        assert_eq!(unpinned.scope.as_deref(), Some("dependencies"));
        assert!(unpinned.purl.as_ref().unwrap().contains("tink_core"));

        // Check for pinned dependency
        let pinned = package_data
            .dependencies
            .iter()
            .find(|d| d.is_pinned == Some(true))
            .expect("Should have pinned dependency");
        assert_eq!(pinned.extracted_requirement.as_deref(), Some("3.23"));
        assert_eq!(pinned.scope.as_deref(), Some("dependencies"));
        assert!(pinned.purl.as_ref().unwrap().contains("tink_macro@3.23"));
    }

    #[test]
    fn test_validation_empty_json() {
        let (_temp_dir, haxelib_path) = create_temp_haxelib_json("{}");
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        // Should have proper type and datasource even for empty/invalid data
        assert_eq!(package_data.package_type, Some(PackageType::Haxe));
        assert_eq!(package_data.datasource_id, Some(DatasourceId::HaxelibJson));
        assert!(package_data.name.is_none());
    }

    #[test]
    fn test_minimal_valid_json() {
        let minimal_json = r#"
        {
            "name": "minimal",
            "version": "1.0.0",
            "license": "MIT",
            "contributors": []
        }
        "#;

        let (_temp_dir, haxelib_path) = create_temp_haxelib_json(minimal_json);
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        assert_eq!(package_data.name, Some("minimal".to_string()));
        assert_eq!(package_data.version, Some("1.0.0".to_string()));
        assert_eq!(
            package_data.extracted_license_statement,
            Some("MIT".to_string())
        );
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
            package_data.purl,
            Some("pkg:haxe/minimal@1.0.0".to_string())
        );
    }

    #[test]
    fn test_url_generation() {
        let haxelib_path = PathBuf::from("testdata/haxe/basic/haxelib.json");
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        // Repository homepage URL should be generated
        assert_eq!(
            package_data.repository_homepage_url,
            Some("https://lib.haxe.org/p/haxelib".to_string())
        );

        // Download URL should be generated from version
        assert_eq!(
            package_data.download_url,
            Some("https://lib.haxe.org/p/haxelib/3.4.0/download/".to_string())
        );

        // Repository download URL should match download URL
        assert_eq!(
            package_data.repository_download_url,
            Some("https://lib.haxe.org/p/haxelib/3.4.0/download/".to_string())
        );
    }

    #[test]
    fn test_with_tags() {
        let haxelib_path = PathBuf::from("testdata/haxe/tags/haxelib.json");
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        assert_eq!(package_data.name, Some("tink_core".to_string()));

        // Keywords should be extracted from tags
        assert_eq!(
            package_data.keywords,
            vec![
                "tink".to_string(),
                "cross".to_string(),
                "utility".to_string(),
                "reactive".to_string(),
                "functional".to_string(),
                "async".to_string(),
                "lazy".to_string(),
                "signal".to_string(),
                "event".to_string(),
            ]
        );
    }

    #[test]
    fn test_invalid_json_format() {
        let invalid_json = "{ invalid json }";

        let (_temp_dir, haxelib_path) = create_temp_haxelib_json(invalid_json);
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        // Should gracefully handle invalid JSON
        assert_eq!(package_data.package_type, Some(PackageType::Haxe));
        assert!(package_data.name.is_none());
    }

    #[test]
    fn test_dependencies_emitted_in_deterministic_sorted_order() {
        // `dependencies` is a std HashMap upstream, so iteration order is
        // nondeterministic. The parser sorts by name before capping/emitting so
        // output order (and which entries survive truncation) is reproducible.
        let content = r#"{
            "name": "ordered",
            "version": "1.0.0",
            "dependencies": {
                "zeta": "",
                "alpha": "1.0.0",
                "mu": "",
                "beta": "2.0.0"
            }
        }"#;

        let (_temp_dir, haxelib_path) = create_temp_haxelib_json(content);

        let purls_for_run = || {
            HaxeParser::extract_first_package(&haxelib_path)
                .dependencies
                .into_iter()
                .map(|dep| dep.purl)
                .collect::<Vec<_>>()
        };

        let first = purls_for_run();
        let second = purls_for_run();

        // Reproducible across runs.
        assert_eq!(first, second);
        // And sorted by dependency name (alpha, beta, mu, zeta).
        let names: Vec<String> = first
            .iter()
            .filter_map(|purl| purl.as_ref())
            .map(|purl| {
                purl.trim_start_matches("pkg:haxe/")
                    .split(['@', '?'])
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        assert_eq!(names, vec!["alpha", "beta", "mu", "zeta"]);
    }

    #[test]
    fn test_null_collections_keep_manifest_metadata() {
        let content = r#"{
            "name": "nulls",
            "version": "1.0.0",
            "tags": null,
            "contributors": null,
            "dependencies": null
        }"#;

        let (_temp_dir, haxelib_path) = create_temp_haxelib_json(content);
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        assert_eq!(package_data.purl.as_deref(), Some("pkg:haxe/nulls@1.0.0"));
        assert!(package_data.keywords.is_empty());
        assert!(package_data.parties.is_empty());
        assert!(package_data.dependencies.is_empty());
    }

    #[test]
    fn test_single_string_contributors_and_tags() {
        let content = r#"{
            "name": "strings",
            "contributors": "ncannasse",
            "tags": "cross, utility,,macro "
        }"#;

        let (_temp_dir, haxelib_path) = create_temp_haxelib_json(content);
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        assert_eq!(package_data.parties.len(), 1);
        assert_eq!(package_data.parties[0].name.as_deref(), Some("ncannasse"));
        assert_eq!(
            package_data.parties[0].url.as_deref(),
            Some("https://lib.haxe.org/u/ncannasse")
        );
        assert_eq!(package_data.keywords, vec!["cross", "utility", "macro"]);
    }

    #[test]
    fn test_off_spec_entries_are_skipped() {
        let content = r#"{
            "name": "offspec",
            "contributors": ["simn", null, 7, ""],
            "tags": 42,
            "dependencies": ["tink_macro", null, " ", "tink_core"]
        }"#;

        let (_temp_dir, haxelib_path) = create_temp_haxelib_json(content);
        let package_data = HaxeParser::extract_first_package(&haxelib_path);

        assert_eq!(package_data.name.as_deref(), Some("offspec"));
        assert_eq!(package_data.parties.len(), 1);
        assert!(package_data.keywords.is_empty());

        let purls: Vec<_> = package_data
            .dependencies
            .iter()
            .map(|dep| dep.purl.as_deref())
            .collect();
        assert_eq!(
            purls,
            vec![Some("pkg:haxe/tink_core"), Some("pkg:haxe/tink_macro")]
        );
        for dep in &package_data.dependencies {
            assert_eq!(dep.extracted_requirement, None);
            assert_eq!(dep.is_pinned, Some(false));
            assert_eq!(dep.scope.as_deref(), Some("dependencies"));
        }
    }

    #[test]
    fn test_only_exact_versions_pin_dependencies() {
        let content = r#"{
            "name": "versions",
            "dependencies": {
                "a_exact": "1.0.0-beta.2",
                "b_range": ">= 2.0.0",
                "c_git": "git:https://github.com/haxetink/tink_core.git#master",
                "d_wildcard": "1.x",
                "e_null": null
            }
        }"#;

        let (_temp_dir, haxelib_path) = create_temp_haxelib_json(content);
        let dependencies = HaxeParser::extract_first_package(&haxelib_path).dependencies;

        let actual: Vec<_> = dependencies
            .iter()
            .map(|dep| {
                (
                    dep.purl.as_deref().unwrap_or_default(),
                    dep.extracted_requirement.as_deref(),
                    dep.is_pinned,
                )
            })
            .collect();
        assert_eq!(
            actual,
            vec![
                (
                    "pkg:haxe/a_exact@1.0.0-beta.2",
                    Some("1.0.0-beta.2"),
                    Some(true)
                ),
                ("pkg:haxe/b_range", Some(">= 2.0.0"), Some(false)),
                (
                    "pkg:haxe/c_git",
                    Some("git:https://github.com/haxetink/tink_core.git#master"),
                    Some(false)
                ),
                ("pkg:haxe/d_wildcard", Some("1.x"), Some(false)),
                ("pkg:haxe/e_null", None, Some(false)),
            ]
        );
    }
}
