// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

use super::pnpm_lock::*;
use crate::models::{DatasourceId, Dependency, DiagnosticSeverity, PackageData, PackageType};
use crate::parsers::{PackageParser, capture_parser_diagnostics};
use std::io::Write;
use std::path::PathBuf;

#[test]
fn test_is_match_pnpm_lock() {
    assert!(PnpmLockParser::is_match(&PathBuf::from("pnpm-lock.yaml")));
    assert!(PnpmLockParser::is_match(&PathBuf::from(
        "some/path/to/pnpm-lock.yaml"
    )));
    assert!(!PnpmLockParser::is_match(&PathBuf::from("package.json")));
    assert!(!PnpmLockParser::is_match(&PathBuf::from("yarn.lock")));
}

#[test]
fn test_is_match_shrinkwrap_yaml() {
    assert!(PnpmLockParser::is_match(&PathBuf::from("shrinkwrap.yaml")));
    assert!(PnpmLockParser::is_match(&PathBuf::from(
        "some/path/to/shrinkwrap.yaml"
    )));
    assert!(!PnpmLockParser::is_match(&PathBuf::from("README.md")));
}

#[test]
fn test_extract_from_testdata_v5() {
    let test_data_path = PathBuf::from("testdata/pnpm/pnpm-v5.yaml");
    assert!(
        test_data_path.exists(),
        "missing fixture: {}",
        test_data_path.display()
    );

    let data = PnpmLockParser::extract_first_package(&test_data_path);

    assert_eq!(data.package_type, Some(PackageType::PnpmLock));
    assert!(
        !data.dependencies.is_empty(),
        "Should extract packages from v5 lockfile"
    );
}

#[test]
fn test_extract_from_testdata_v6() {
    let test_data_path = PathBuf::from("testdata/pnpm/pnpm-v6.yaml");
    assert!(
        test_data_path.exists(),
        "missing fixture: {}",
        test_data_path.display()
    );

    let data = PnpmLockParser::extract_first_package(&test_data_path);

    assert_eq!(data.package_type, Some(PackageType::PnpmLock));
    assert!(
        !data.dependencies.is_empty(),
        "Should extract packages from v6 lockfile"
    );
}

#[test]
fn test_extract_from_testdata_v9() {
    let test_data_path = PathBuf::from("testdata/pnpm/pnpm-v9.yaml");
    assert!(
        test_data_path.exists(),
        "missing fixture: {}",
        test_data_path.display()
    );

    let data = PnpmLockParser::extract_first_package(&test_data_path);

    assert_eq!(data.package_type, Some(PackageType::PnpmLock));
    assert!(
        !data.dependencies.is_empty(),
        "Should extract packages from v9 lockfile"
    );
}

#[test]
fn test_parse_purl_fields_v6_complex() {
    let (namespace, name, version) = parse_purl_fields("@headlessui/react@1.6.6", "6.0").unwrap();
    assert_eq!(namespace, Some("@headlessui".to_string()));
    assert_eq!(name, "react".to_string());
    assert_eq!(version, "1.6.6".to_string());
}

#[test]
fn test_parse_purl_fields_v5_complex() {
    let (namespace, name, version) =
        parse_purl_fields("@napi-rs/simple-git-android-arm-eabi/0.1.8", "5.0").unwrap();
    assert_eq!(namespace, Some("@napi-rs".to_string()));
    assert_eq!(name, "simple-git-android-arm-eabi".to_string());
    assert_eq!(version, "0.1.8".to_string());
}

#[test]
fn test_parse_purl_fields_v5_non_scoped() {
    let (namespace, name, version) =
        parse_purl_fields("regenerator-runtime/0.13.9", "5.0").unwrap();
    assert_eq!(namespace, None);
    assert_eq!(name, "regenerator-runtime".to_string());
    assert_eq!(version, "0.13.9".to_string());
}

fn runtime_facts() -> GraphFacts {
    GraphFacts {
        is_dev: Some(false),
        is_optional: Some(false),
        ..GraphFacts::default()
    }
}

#[test]
fn test_extract_dependency_with_resolution() {
    let yaml = r#"
resolution:
  integrity: sha512-lkqXDcvlFT5rvEjiu6+QYO+1GXrEHRo2LOtS7E4GtX5ESIZOgepqsZBVIj6Pv+a6zqsya9VCgiK1KAK4BvJDAw==
"#;

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();

    let dep = extract_dependency("regenerator-runtime@0.13.9", &data, "9.0", runtime_facts());
    assert!(dep.is_some());

    let dep = dep.unwrap();
    assert_eq!(dep.extracted_requirement, Some("0.13.9".to_string()));
    assert!(dep.resolved_package.is_some());

    let resolved = dep.resolved_package.unwrap();
    assert_eq!(resolved.name, "regenerator-runtime".to_string());
    assert_eq!(resolved.version, "0.13.9".to_string());
}

#[test]
fn test_extract_dependency_with_flags() {
    let yaml = r#"
resolution:
  integrity: sha512-example
hasBin: true
requiresBuild: true
dev: false
"#;

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();

    let dep = extract_dependency("babel-cli@7.0.0", &data, "9.0", runtime_facts());
    assert!(dep.is_some());

    let dep = dep.unwrap();
    assert!(dep.resolved_package.is_some());

    // Note: Extra data is not directly testable via Dependency struct
    // but should be present in the resolved_package
}

#[test]
fn test_extract_dependency_invalid_input() {
    let yaml = r#"
resolution:
  integrity: sha512-example
"#;

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();

    // Invalid purl_fields should return None
    let dep = extract_dependency("", &data, "9.0", runtime_facts());
    assert!(dep.is_none());

    let dep = extract_dependency("invalid-format", &data, "9.0", runtime_facts());
    assert!(dep.is_none());
}

#[test]
fn test_detect_pnpm_version_shrinkwrap() {
    let yaml = r#"
shrinkwrapVersion: 4
shrinkwrapMinorVersion: 0
"#;

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();
    assert_eq!(detect_pnpm_version(&data), "4.0");
}

#[test]
fn test_detect_pnpm_version_default() {
    let yaml = "settings:\n  autoInstallPeers: true\n";

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();
    assert_eq!(detect_pnpm_version(&data), "5.0");
}

#[test]
fn test_clean_purl_fields_v9() {
    let purl_fields = "@babel/runtime@7.18.9";
    assert_eq!(
        clean_purl_fields(purl_fields, "9.0"),
        "@babel/runtime@7.18.9"
    );

    let purl_fields = "anve-upload-upyun@1.0.8";
    assert_eq!(
        clean_purl_fields(purl_fields, "9.0"),
        "anve-upload-upyun@1.0.8"
    );
}

#[test]
fn test_parse_purl_fields_v9_multiple_at_symbols() {
    let (namespace, name, version) =
        parse_purl_fields("@babel/helper-validator-identifier@7.24.7", "9.0").unwrap();
    assert_eq!(namespace, Some("@babel".to_string()));
    assert_eq!(name, "helper-validator-identifier".to_string());
    assert_eq!(version, "7.24.7".to_string());
}

#[test]
fn test_create_purl_scoped() {
    let purl = create_purl(&Some("@babel".to_string()), "runtime", Some("7.18.9"))
        .expect("a scoped package should yield a purl");
    assert!(purl.contains("pkg:npm"));
    assert!(purl.contains("%40babel"));
    assert!(purl.contains("runtime"));
    assert!(purl.contains("7.18.9"));
}

#[test]
fn test_create_purl_non_scoped() {
    let purl =
        create_purl(&None, "express", Some("4.18.2")).expect("a plain package should yield a purl");
    assert!(purl.contains("pkg:npm"));
    assert!(purl.contains("express"));
    assert!(purl.contains("4.18.2"));
}

#[test]
fn test_pnpm_dev_dependencies_v6() {
    let test_data_path = std::path::PathBuf::from("testdata/pnpm/pnpm-v6.yaml");
    assert!(
        test_data_path.exists(),
        "missing fixture: {}",
        test_data_path.display()
    );

    let data = PnpmLockParser::extract_first_package(&test_data_path);

    assert_eq!(data.package_type, Some(PackageType::PnpmLock));
    assert!(!data.dependencies.is_empty());

    let dev_deps: Vec<_> = data
        .dependencies
        .iter()
        .filter(|d| d.scope.as_deref() == Some("dev"))
        .collect();

    let runtime_deps: Vec<_> = data
        .dependencies
        .iter()
        .filter(|d| d.scope.is_none() && d.is_runtime == Some(true))
        .collect();

    assert!(
        !dev_deps.is_empty(),
        "Should have dev dependencies from pnpm-v6.yaml"
    );

    assert_eq!(
        dev_deps.len(),
        19,
        "pnpm-v6.yaml contains 19 dev dependencies"
    );

    assert_eq!(
        runtime_deps.len(),
        0,
        "pnpm-v6.yaml contains only dev dependencies (no runtime deps)"
    );

    for dep in &dev_deps {
        assert_eq!(
            dep.is_runtime,
            Some(false),
            "Dev dependencies should have is_runtime=false"
        );
        assert_eq!(
            dep.scope,
            Some("dev".to_string()),
            "Dev dependencies should have scope='dev'"
        );
    }
}

#[test]
fn test_extract_dependency_with_dev_flag() {
    let yaml = r#"
resolution:
  integrity: sha512-example
dev: true
"#;

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();

    let dep = extract_dependency("@babel/core@7.24.5", &data, "6.0", GraphFacts::default());
    assert!(dep.is_some());

    let dep = dep.unwrap();
    assert_eq!(dep.scope, Some("dev".to_string()));
    assert_eq!(dep.is_runtime, Some(false));
    assert_eq!(dep.is_optional, Some(false));
}

#[test]
fn test_extract_dependency_with_optional_flag() {
    let yaml = r#"
resolution:
  integrity: sha512-example
optional: true
"#;

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();

    let dep = extract_dependency("prettier@2.8.8", &data, "6.0", GraphFacts::default());
    assert!(dep.is_some());

    let dep = dep.unwrap();
    assert_eq!(dep.scope, Some("optional".to_string()));
    assert_eq!(dep.is_runtime, Some(true));
    assert_eq!(dep.is_optional, Some(true));
}

#[test]
fn test_extract_dependency_runtime_default() {
    let yaml = r#"
resolution:
  integrity: sha512-example
"#;

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();

    let dep = extract_dependency("express@4.18.2", &data, "9.0", runtime_facts());
    assert!(dep.is_some());

    let dep = dep.unwrap();
    assert_eq!(dep.scope, None);
    assert_eq!(dep.is_runtime, Some(true));
    assert_eq!(dep.is_optional, Some(false));
}

#[test]
fn test_extract_dependency_dev_v9_from_graph() {
    let yaml = r#"
resolution:
  integrity: sha512-example
"#;

    let data: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();

    let dep = extract_dependency(
        "@types/node@20.2.1",
        &data,
        "9.0",
        GraphFacts {
            is_dev: Some(true),
            ..runtime_facts()
        },
    );
    assert!(dep.is_some());

    let dep = dep.unwrap();
    assert_eq!(dep.scope, Some("dev".to_string()));
    assert_eq!(dep.is_runtime, Some(false));
    assert_eq!(dep.is_optional, Some(false));
}

#[test]
fn test_clean_purl_fields_v5_package_with_underscore() {
    let purl_fields = "/string_decoder/1.3.0";
    let result = clean_purl_fields(purl_fields, "5.0");
    assert_eq!(result, "string_decoder/1.3.0");
}

#[test]
fn test_clean_purl_fields_v5_safe_buffer_with_underscore() {
    let purl_fields = "/safe_buffer/5.2.1_xyz789abc";
    let result = clean_purl_fields(purl_fields, "5.0");
    assert_eq!(result, "safe_buffer/5.2.1");
}

#[test]
fn test_clean_purl_fields_v5_scoped_package_with_underscore() {
    let purl_fields = "/@babel/helper_string_parser/7.24.8_abc123";
    let result = clean_purl_fields(purl_fields, "5.0");
    assert_eq!(result, "@babel/helper_string_parser/7.24.8");
}

#[test]
fn test_parse_purl_fields_v5_string_decoder_with_underscore() {
    let (namespace, name, version) = parse_purl_fields("string_decoder/1.3.0", "5.0").unwrap();
    assert_eq!(namespace, None);
    assert_eq!(name, "string_decoder".to_string());
    assert_eq!(version, "1.3.0".to_string());
}

#[test]
fn test_parse_purl_fields_v5_scoped_with_underscore() {
    let (namespace, name, version) =
        parse_purl_fields("@babel/helper_string_parser/7.24.8", "5.0").unwrap();
    assert_eq!(namespace, Some("@babel".to_string()));
    assert_eq!(name, "helper_string_parser".to_string());
    assert_eq!(version, "7.24.8".to_string());
}

#[test]
fn test_parse_purl_fields_v6_package_with_underscore() {
    let (namespace, name, version) = parse_purl_fields("string_decoder@1.3.0", "6.0").unwrap();
    assert_eq!(namespace, None);
    assert_eq!(name, "string_decoder".to_string());
    assert_eq!(version, "1.3.0".to_string());
}

#[test]
fn test_parse_purl_fields_v6_scoped_with_underscore() {
    let (namespace, name, version) =
        parse_purl_fields("@babel/helper_string_parser@7.24.8", "6.0").unwrap();
    assert_eq!(namespace, Some("@babel".to_string()));
    assert_eq!(name, "helper_string_parser".to_string());
    assert_eq!(version, "7.24.8".to_string());
}

#[test]
fn test_malformed_pnpm_entry_records_warning_and_keeps_valid_entries() {
    // A v9 lockfile with one valid entry and one malformed key (a scoped name
    // with an extra path segment) that parse_purl_fields cannot decode. The
    // malformed entry must be skipped, but with a diagnostic naming the key,
    // while the valid entry still parses.
    let content = r#"lockfileVersion: '9.0'

packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvKw==}
  '@scope/extra/name@1.0.0':
    resolution: {integrity: sha512-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa==}
"#;

    let dir = tempfile::tempdir().unwrap();
    let lock_path = dir.path().join("pnpm-lock.yaml");
    let mut file = std::fs::File::create(&lock_path).unwrap();
    file.write_all(content.as_bytes()).unwrap();

    let result = capture_parser_diagnostics(
        || PnpmLockParser::extract_packages(&lock_path),
        "PnpmLockParser",
        &lock_path,
        None,
    );

    assert_eq!(result.packages.len(), 1);
    assert_eq!(
        result.packages[0].datasource_id,
        Some(DatasourceId::PnpmLockYaml)
    );

    // The valid entry still parses.
    assert!(
        result.packages[0]
            .dependencies
            .iter()
            .any(|dep| dep.purl.as_deref() == Some("pkg:npm/lodash@4.17.21")),
        "expected the valid lodash entry to survive, got: {:?}",
        result.packages[0].dependencies
    );

    // The malformed entry is skipped, with a diagnostic naming the offending key.
    assert!(
        result.scan_diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == DiagnosticSeverity::Warning
                && diagnostic.message.contains("unparseable key")
                && diagnostic.message.contains("@scope/extra/name@1.0.0")
        }),
        "expected a warning naming the unparseable key, got: {:?}",
        result.scan_diagnostics
    );
}

#[test]
fn test_unsupported_lockfile_version_warns_once_not_per_entry() {
    // An unsupported lockfileVersion makes every key unparseable. The parser
    // must emit a single "unsupported lockfileVersion" warning naming the entry
    // count, NOT one misleading per-entry "unparseable key" warning.
    let content = r#"lockfileVersion: '4.0'

packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvKw==}
  react@18.0.0:
    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvKw==}
"#;

    let dir = tempfile::tempdir().unwrap();
    let lock_path = dir.path().join("pnpm-lock.yaml");
    let mut file = std::fs::File::create(&lock_path).unwrap();
    file.write_all(content.as_bytes()).unwrap();

    let result = capture_parser_diagnostics(
        || PnpmLockParser::extract_packages(&lock_path),
        "PnpmLockParser",
        &lock_path,
        None,
    );

    // No entries are extractable, but datasource identity is preserved.
    assert_eq!(result.packages.len(), 1);
    assert!(result.packages[0].dependencies.is_empty());

    // Exactly one warning, naming the version and the entry count; never the
    // per-entry "unparseable key" message.
    let warnings: Vec<&str> = result
        .scan_diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Warning)
        .map(|d| d.message.as_str())
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "expected exactly one warning, got: {warnings:?}"
    );
    assert!(
        warnings[0].contains("unsupported lockfileVersion") && warnings[0].contains("4.0"),
        "expected a single unsupported-version warning, got: {warnings:?}"
    );
    assert!(
        !warnings[0].contains("unparseable key"),
        "must not emit the per-entry unparseable-key message for unsupported versions"
    );
}

fn parse_without_diagnostics(content: &str) -> PackageData {
    let dir = tempfile::tempdir().unwrap();
    let lock_path = dir.path().join("pnpm-lock.yaml");
    std::fs::write(&lock_path, content).unwrap();

    let mut result = capture_parser_diagnostics(
        || PnpmLockParser::extract_packages(&lock_path),
        "PnpmLockParser",
        &lock_path,
        None,
    );

    assert!(
        result.scan_diagnostics.is_empty(),
        "unexpected diagnostics: {:?}",
        result.scan_diagnostics
    );
    assert_eq!(result.packages.len(), 1);
    result.packages.remove(0)
}

fn dependency<'a>(dependencies: &'a [Dependency], purl: &str) -> &'a Dependency {
    dependencies
        .iter()
        .find(|dep| dep.purl.as_deref() == Some(purl))
        .unwrap_or_else(|| {
            let purls: Vec<_> = dependencies.iter().map(|dep| &dep.purl).collect();
            panic!("missing {purl} in {purls:?}")
        })
}

#[test]
fn test_v9_peer_and_patch_suffixed_snapshots_keep_dev_runtime_classification() {
    let data = parse_without_diagnostics(
        r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      react-dom:
        specifier: 18.2.0
        version: 18.2.0(react@18.2.0)
      width-alias:
        specifier: npm:string-width@4.2.3
        version: string-width@4.2.3
    optionalDependencies:
      fsevents:
        specifier: 2.3.3
        version: 2.3.3
    devDependencies:
      build-tool:
        specifier: 1.0.0
        version: 1.0.0(react@18.2.0)
      '@types/node':
        specifier: 20.17.7
        version: 20.17.7(patch_hash=fe69)
packages:
  react-dom@18.2.0: {}
  react@18.2.0: {}
  scheduler@0.23.0: {}
  string-width@4.2.3: {}
  fsevents@2.3.3: {}
  build-tool@1.0.0: {}
  tool-child@2.0.0: {}
  '@types/node@20.17.7': {}
  undici-types@6.19.8: {}
  unreferenced@1.0.0: {}
snapshots:
  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
      scheduler: 0.23.0
  react@18.2.0: {}
  scheduler@0.23.0: {}
  string-width@4.2.3: {}
  fsevents@2.3.3:
    optional: true
  build-tool@1.0.0(react@18.2.0):
    dependencies:
      react: 18.2.0
      tool-child: 2.0.0
  tool-child@2.0.0: {}
  '@types/node@20.17.7(patch_hash=fe69)':
    dependencies:
      undici-types: 6.19.8
  undici-types@6.19.8: {}
  unreferenced@1.0.0: {}
"#,
    );

    for purl in [
        "pkg:npm/react-dom@18.2.0",
        "pkg:npm/react@18.2.0",
        "pkg:npm/scheduler@0.23.0",
        "pkg:npm/string-width@4.2.3",
    ] {
        let dep = dependency(&data.dependencies, purl);
        assert_eq!(dep.is_runtime, Some(true), "{purl}");
        assert_eq!(dep.scope, None, "{purl}");
    }

    let fsevents = dependency(&data.dependencies, "pkg:npm/fsevents@2.3.3");
    assert_eq!(fsevents.is_runtime, Some(true));
    assert_eq!(fsevents.is_optional, Some(true));
    assert_eq!(fsevents.scope.as_deref(), Some("optional"));

    for purl in [
        "pkg:npm/build-tool@1.0.0",
        "pkg:npm/tool-child@2.0.0",
        "pkg:npm/%40types/node@20.17.7",
        "pkg:npm/undici-types@6.19.8",
    ] {
        let dep = dependency(&data.dependencies, purl);
        assert_eq!(dep.is_runtime, Some(false), "{purl}");
        assert_eq!(dep.scope.as_deref(), Some("dev"), "{purl}");
    }

    let unreferenced = dependency(&data.dependencies, "pkg:npm/unreferenced@1.0.0");
    assert_eq!(unreferenced.is_runtime, None);
    assert_eq!(unreferenced.scope, None);
}

#[test]
fn test_v9_package_manager_document_is_skipped() {
    let data = parse_without_diagnostics(
        r#"---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 10.0.0
        version: 10.0.0
packages:
  pnpm@10.0.0: {}
snapshots:
  pnpm@10.0.0: {}
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash:
        specifier: 4.17.21
        version: 4.17.21
packages:
  lodash@4.17.21: {}
snapshots:
  lodash@4.17.21: {}
"#,
    );

    let purls: Vec<_> = data
        .dependencies
        .iter()
        .map(|dep| dep.purl.as_deref())
        .collect();
    assert_eq!(purls, [Some("pkg:npm/lodash@4.17.21")]);
    assert_eq!(data.dependencies[0].is_runtime, Some(true));
    assert_eq!(data.datasource_id, Some(DatasourceId::PnpmLockYaml));
}

#[test]
fn test_v9_lone_package_manager_document_reports_no_project_dependencies() {
    let data = parse_without_diagnostics(
        r#"---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 10.0.0
        version: 10.0.0
packages:
  pnpm@10.0.0: {}
"#,
    );

    assert!(data.dependencies.is_empty());
    assert_eq!(data.datasource_id, Some(DatasourceId::PnpmLockYaml));
}

#[test]
fn test_broken_second_document_records_warning() {
    let dir = tempfile::tempdir().unwrap();
    let lock_path = dir.path().join("pnpm-lock.yaml");
    std::fs::write(
        &lock_path,
        "---\nlockfileVersion: '9.0'\n---\npackages: [unterminated\n",
    )
    .unwrap();

    let result = capture_parser_diagnostics(
        || PnpmLockParser::extract_packages(&lock_path),
        "PnpmLockParser",
        &lock_path,
        None,
    );

    assert!(result.packages[0].dependencies.is_empty());
    assert_eq!(
        result.packages[0].datasource_id,
        Some(DatasourceId::PnpmLockYaml)
    );
    assert!(
        result
            .scan_diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("Failed to parse pnpm lockfile")),
        "got: {:?}",
        result.scan_diagnostics
    );
}

#[test]
fn test_v9_non_registry_entries_keep_references_out_of_purls() {
    let data = parse_without_diagnostics(
        r#"lockfileVersion: '9.0'
packages:
  '@scope/x@file:packages/x':
    resolution: {directory: packages/x, type: directory}
  ci-info@https://codeload.github.com/watson/ci-info/tar.gz/f43f6a1:
    resolution: {tarball: https://codeload.github.com/watson/ci-info/tar.gz/f43f6a1}
    version: 2.0.0
  local-tgz@file:vendor/x.tgz:
    resolution: {tarball: file:vendor/x.tgz}
    version: 1.0.0
  plain@file:packages/@scope/plain:
    resolution: {directory: packages/@scope/plain, type: directory}
  gitdep@git+ssh://git@github.com/o/r#abc123:
    resolution: {commit: abc123, repo: git@github.com:o/r, type: git}
    version: 3.0.0
  '@scope/inpath@file:packages/@scope/inpath':
    resolution: {directory: packages/@scope/inpath, type: directory}
"#,
    );

    let cases = [
        ("pkg:npm/%40scope/x", "file:packages/x", "", None),
        (
            "pkg:npm/ci-info@2.0.0",
            "https://codeload.github.com/watson/ci-info/tar.gz/f43f6a1",
            "2.0.0",
            Some("https://codeload.github.com/watson/ci-info/tar.gz/f43f6a1"),
        ),
        (
            "pkg:npm/local-tgz@1.0.0",
            "file:vendor/x.tgz",
            "1.0.0",
            None,
        ),
        ("pkg:npm/plain", "file:packages/@scope/plain", "", None),
        (
            "pkg:npm/gitdep@3.0.0",
            "git+ssh://git@github.com/o/r#abc123",
            "3.0.0",
            None,
        ),
        (
            "pkg:npm/%40scope/inpath",
            "file:packages/@scope/inpath",
            "",
            None,
        ),
    ];
    assert_eq!(data.dependencies.len(), cases.len());
    for (purl, requirement, version, download_url) in cases {
        let dep = dependency(&data.dependencies, purl);
        assert_eq!(dep.extracted_requirement.as_deref(), Some(requirement));
        assert_eq!(dep.is_pinned, Some(!version.is_empty()), "{purl}");
        let resolved = dep.resolved_package.as_ref().unwrap();
        assert_eq!(resolved.version, version, "{purl}");
        assert_eq!(resolved.download_url.as_deref(), download_url, "{purl}");
    }
}

#[test]
fn test_v5_and_v6_non_registry_entries_use_recorded_name_and_version() {
    for lockfile_version in ["5.4", "'6.0'"] {
        let data = parse_without_diagnostics(&format!(
            r#"lockfileVersion: {lockfile_version}
packages:
  file:packages/local:
    resolution: {{directory: packages/local, type: directory}}
    name: '@scope/local'
    dev: false
  github.com/watson/ci-info/f43f6a1:
    resolution: {{tarball: https://codeload.github.com/watson/ci-info/tar.gz/f43f6a1}}
    name: ci-info
    version: 2.0.0
    dev: true
"#
        ));

        let local = dependency(&data.dependencies, "pkg:npm/%40scope/local");
        assert_eq!(
            local.extracted_requirement.as_deref(),
            Some("file:packages/local")
        );
        assert_eq!(local.is_runtime, Some(true));

        let ci_info = dependency(&data.dependencies, "pkg:npm/ci-info@2.0.0");
        assert_eq!(
            ci_info.extracted_requirement.as_deref(),
            Some("github.com/watson/ci-info/f43f6a1")
        );
        assert_eq!(ci_info.is_runtime, Some(false));
        let resolved = ci_info.resolved_package.as_ref().unwrap();
        assert_eq!(
            resolved.download_url.as_deref(),
            Some("https://codeload.github.com/watson/ci-info/tar.gz/f43f6a1")
        );
    }
}

fn assert_nested_dependencies(content: &str, cases: &[(&str, &str, bool)]) {
    let data = parse_without_diagnostics(content);
    let nested = &data.dependencies[0]
        .resolved_package
        .as_ref()
        .unwrap()
        .dependencies;

    assert_eq!(nested.len(), cases.len());
    for &(purl, requirement, is_pinned) in cases {
        let dep = nested
            .iter()
            .find(|dep| dep.extracted_requirement.as_deref() == Some(requirement))
            .unwrap_or_else(|| panic!("missing {requirement}"));
        assert_eq!(dep.purl.as_deref(), Some(purl), "{requirement}");
        assert_eq!(dep.is_pinned, Some(is_pinned), "{requirement}");
    }
}

#[test]
fn test_v5_nested_values_drop_peer_suffix_from_purl_only() {
    assert_nested_dependencies(
        r#"lockfileVersion: 5.4
packages:
  /host/1.0.0:
    dependencies:
      '@react-spring/animated': 9.5.5_react@18.2.0
      workbox-build: 7.3.0_@types+babel__core@7.20.5
      next: 12.2.4_biqbaboplfbrettd7655fr4n2y
      width-alias: /string-width/4.2.3
      local: file:packages/my_local
"#,
        &[
            (
                "pkg:npm/%40react-spring/animated@9.5.5",
                "9.5.5_react@18.2.0",
                true,
            ),
            (
                "pkg:npm/workbox-build@7.3.0",
                "7.3.0_@types+babel__core@7.20.5",
                true,
            ),
            (
                "pkg:npm/next@12.2.4",
                "12.2.4_biqbaboplfbrettd7655fr4n2y",
                true,
            ),
            ("pkg:npm/string-width@4.2.3", "/string-width/4.2.3", true),
            ("pkg:npm/local", "file:packages/my_local", false),
        ],
    );
}

#[test]
fn test_v5_and_v6_file_edges_name_the_package_their_lock_entry_records() {
    for (lockfile_version, host) in [("5.4", "/host/1.0.0"), ("'6.0'", "/host@1.0.0")] {
        let data = parse_without_diagnostics(&format!(
            r#"lockfileVersion: {lockfile_version}
packages:
  {host}:
    dependencies:
      dep-a: file:playground/preload/dep-a
      dep-b: file:playground/preload/dep-b
      dep-c: file:playground/preload/dep-c
  file:playground/preload/dep-a:
    resolution: {{directory: playground/preload/dep-a, type: directory}}
    name: '@vitejs/test-dep-a'
    version: 0.0.0
  file:playground/preload/dep-b:
    resolution: {{directory: playground/preload/dep-b, type: directory}}
    name: test-dep-b
"#
        ));
        let edges = nested(&data.dependencies, "pkg:npm/host@1.0.0");
        let purls: Vec<_> = edges.iter().map(|edge| edge.purl.as_deref()).collect();
        assert_eq!(
            purls,
            [
                Some("pkg:npm/%40vitejs/test-dep-a@0.0.0"),
                Some("pkg:npm/test-dep-b"),
                Some("pkg:npm/dep-c"),
            ],
            "{lockfile_version}"
        );
        assert_eq!(edges[0].is_pinned, Some(true));
        assert_eq!(edges[1].is_pinned, Some(false));
        assert_eq!(
            edges[0].extracted_requirement.as_deref(),
            Some("file:playground/preload/dep-a")
        );
    }
}

fn direct_flags(content: &str) -> Vec<(String, Option<bool>)> {
    let data = parse_without_diagnostics(content);
    data.dependencies
        .iter()
        .map(|dep| (dep.purl.clone().unwrap_or_default(), dep.is_direct))
        .collect()
}

#[test]
fn test_is_direct_follows_importer_declarations() {
    let expected = vec![
        ("pkg:npm/direct@1.0.0".to_string(), Some(true)),
        ("pkg:npm/dev-direct@2.0.0".to_string(), Some(true)),
        ("pkg:npm/transitive@3.0.0".to_string(), Some(false)),
    ];

    let v5 = direct_flags(
        r#"lockfileVersion: 5.4
importers:
  .:
    specifiers: {direct: ^1.0.0, dev-direct: ^2.0.0}
    dependencies:
      direct: 1.0.0_peer@1.0.0
    devDependencies:
      dev-direct: 2.0.0
packages:
  /direct/1.0.0_peer@1.0.0: {}
  /dev-direct/2.0.0: {}
  /transitive/3.0.0: {}
"#,
    );
    assert_eq!(v5, expected);

    let v5_root = direct_flags(
        r#"lockfileVersion: 5.3
dependencies:
  direct: 1.0.0
devDependencies:
  dev-direct: 2.0.0
packages:
  /direct/1.0.0: {}
  /dev-direct/2.0.0: {}
  /transitive/3.0.0: {}
"#,
    );
    assert_eq!(v5_root, expected);

    let v6 = direct_flags(
        r#"lockfileVersion: '6.0'
dependencies:
  direct:
    specifier: ^1.0.0
    version: 1.0.0(peer@1.0.0)
devDependencies:
  dev-direct:
    specifier: ^2.0.0
    version: 2.0.0
packages:
  /direct@1.0.0(peer@1.0.0): {}
  /dev-direct@2.0.0: {}
  /transitive@3.0.0: {}
"#,
    );
    assert_eq!(v6, expected);

    let v9 = direct_flags(
        r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      direct:
        specifier: ^1.0.0
        version: 1.0.0(peer@1.0.0)
  packages/app:
    devDependencies:
      dev-direct:
        specifier: ^2.0.0
        version: 2.0.0
packages:
  direct@1.0.0: {}
  dev-direct@2.0.0: {}
  transitive@3.0.0: {}
snapshots:
  direct@1.0.0(peer@1.0.0): {}
  dev-direct@2.0.0: {}
  transitive@3.0.0: {}
"#,
    );
    assert_eq!(v9, expected);
}

#[test]
fn test_is_direct_is_unset_without_importer_declarations() {
    let flags = direct_flags(
        r#"lockfileVersion: 5.4
packages:
  /left-pad/1.3.0: {}
"#,
    );
    assert_eq!(flags, [("pkg:npm/left-pad@1.3.0".to_string(), None)]);
}

#[test]
fn test_v6_nested_values_drop_peer_and_patch_suffixes_from_purl_only() {
    assert_nested_dependencies(
        r#"lockfileVersion: '6.0'
packages:
  /host@1.0.0:
    dependencies:
      '@types/node': 20.17.7(patch_hash=fe69)
      '@rollup/plugin-babel': 5.3.1(@babel/core@7.24.5)(rollup@2.79.1)
      width-alias: /string-width@4.2.3
      local: link:../local
"#,
        &[
            (
                "pkg:npm/%40types/node@20.17.7",
                "20.17.7(patch_hash=fe69)",
                true,
            ),
            (
                "pkg:npm/%40rollup/plugin-babel@5.3.1",
                "5.3.1(@babel/core@7.24.5)(rollup@2.79.1)",
                true,
            ),
            ("pkg:npm/string-width@4.2.3", "/string-width@4.2.3", true),
            ("pkg:npm/local", "link:../local", false),
        ],
    );
}

#[test]
fn test_v9_aliased_non_registry_edges_name_the_target_package() {
    assert_nested_dependencies(
        r#"lockfileVersion: '9.0'
packages:
  host@1.0.0: {}
snapshots:
  host@1.0.0:
    dependencies:
      dir-alias: '@scope/real@file:packages/real'
      peer-alias: 'real-peer@file:packages/peer(react@18.2.0)'
      git-alias: real-git@https://codeload.github.com/o/r/tar.gz/abc123
      plain: file:packages/@scope/plain
      ssh: git+ssh://git@github.com/o/r#abc123
"#,
        &[
            (
                "pkg:npm/%40scope/real",
                "@scope/real@file:packages/real",
                false,
            ),
            (
                "pkg:npm/real-peer",
                "real-peer@file:packages/peer(react@18.2.0)",
                false,
            ),
            (
                "pkg:npm/real-git",
                "real-git@https://codeload.github.com/o/r/tar.gz/abc123",
                false,
            ),
            ("pkg:npm/plain", "file:packages/@scope/plain", false),
            ("pkg:npm/ssh", "git+ssh://git@github.com/o/r#abc123", false),
        ],
    );
}

fn nested<'a>(dependencies: &'a [Dependency], purl: &str) -> &'a [Dependency] {
    &dependency(dependencies, purl)
        .resolved_package
        .as_ref()
        .unwrap()
        .dependencies
}

fn peer_variant_specific(dep: &Dependency) -> bool {
    dep.extra_data
        .as_ref()
        .is_some_and(|extra| extra.contains_key("peer_variant_specific"))
}

#[test]
fn test_peer_ranges_stay_out_of_purls_and_unpinned() {
    for (lockfile_version, key) in [
        ("5.4", "/host/1.0.0"),
        ("'6.0'", "/host@1.0.0"),
        ("'9.0'", "host@1.0.0"),
    ] {
        assert_nested_dependencies(
            &format!(
                r#"lockfileVersion: {lockfile_version}
packages:
  {key}:
    peerDependencies:
      react: ^17.0.0 || ^18.2.0
      '@types/node': '*'
      major-only: '18'
      x-range: 18.x
      minor-only: '1.2'
      hyphen: 1.2.3 - 2.0.0
      either: 1.2.3-0 || 2.0.0
      alias-peer: npm:other@^1.0.0
      exact: 1.2.3
      prerelease: 2.0.0-beta.1+build.5
"#
            ),
            &[
                ("pkg:npm/react", "^17.0.0 || ^18.2.0", false),
                ("pkg:npm/%40types/node", "*", false),
                ("pkg:npm/major-only", "18", false),
                ("pkg:npm/x-range", "18.x", false),
                ("pkg:npm/minor-only", "1.2", false),
                ("pkg:npm/hyphen", "1.2.3 - 2.0.0", false),
                ("pkg:npm/either", "1.2.3-0 || 2.0.0", false),
                ("pkg:npm/alias-peer", "npm:other@^1.0.0", false),
                ("pkg:npm/exact@1.2.3", "1.2.3", true),
                (
                    "pkg:npm/prerelease@2.0.0-beta.1%2Bbuild.5",
                    "2.0.0-beta.1+build.5",
                    true,
                ),
            ],
        );
    }
}

#[test]
fn test_peer_dependencies_meta_marks_optional_peers() {
    let data = parse_without_diagnostics(
        r#"lockfileVersion: '9.0'
packages:
  host@1.0.0:
    peerDependencies:
      required-peer: ^1.0.0
      optional-peer: ^2.0.0
    peerDependenciesMeta:
      optional-peer:
        optional: true
"#,
    );

    let peers = nested(&data.dependencies, "pkg:npm/host@1.0.0");
    assert_eq!(
        dependency(peers, "pkg:npm/required-peer").is_optional,
        Some(false)
    );
    assert_eq!(
        dependency(peers, "pkg:npm/optional-peer").is_optional,
        Some(true)
    );
}

#[test]
fn test_v9_nested_dependencies_merge_snapshot_edges_across_peer_variants() {
    let data = parse_without_diagnostics(
        r#"lockfileVersion: '9.0'
packages:
  '@scope/widget@1.0.0':
    peerDependencies:
      react: ^17.0.0 || ^18.2.0
snapshots:
  '@scope/widget@1.0.0(react@17.0.2)':
    dependencies:
      react: 17.0.2
      shared: 1.0.0
      themed: 1.0.0(react@17.0.2)
      legacy-only: 1.4.0
  '@scope/widget@1.0.0(react@18.2.0)':
    dependencies:
      react: 18.2.0
      shared: 1.0.0
      themed: 1.0.0(react@18.2.0)
      width-alias: string-width@4.2.3
      local: file:packages/local(react@18.2.0)
    optionalDependencies:
      fsevents: 2.3.3
"#,
    );

    assert_eq!(data.dependencies.len(), 1);
    let edges: Vec<_> = nested(&data.dependencies, "pkg:npm/%40scope/widget@1.0.0")
        .iter()
        .map(|dep| {
            (
                dep.purl.as_deref().unwrap(),
                dep.extracted_requirement.as_deref().unwrap(),
                dep.scope.as_deref(),
                dep.is_pinned.unwrap(),
                peer_variant_specific(dep),
            )
        })
        .collect();
    assert_eq!(
        edges,
        [
            (
                "pkg:npm/react",
                "^17.0.0 || ^18.2.0",
                Some("peer"),
                false,
                false
            ),
            ("pkg:npm/react@17.0.2", "17.0.2", None, true, true),
            ("pkg:npm/shared@1.0.0", "1.0.0", None, true, false),
            ("pkg:npm/themed@1.0.0", "1.0.0", None, true, false),
            ("pkg:npm/legacy-only@1.4.0", "1.4.0", None, true, true),
            ("pkg:npm/react@18.2.0", "18.2.0", None, true, true),
            (
                "pkg:npm/string-width@4.2.3",
                "string-width@4.2.3",
                None,
                true,
                true
            ),
            (
                "pkg:npm/local",
                "file:packages/local(react@18.2.0)",
                None,
                false,
                true
            ),
            (
                "pkg:npm/fsevents@2.3.3",
                "2.3.3",
                Some("optional"),
                true,
                true
            ),
        ]
    );
}

#[test]
fn test_v9_optional_comes_from_snapshots() {
    let data = parse_without_diagnostics(
        r#"lockfileVersion: '9.0'
packages:
  always@1.0.0: {}
  mixed@1.0.0: {}
  required@1.0.0: {}
  unlisted@1.0.0: {}
snapshots:
  always@1.0.0(react@17.0.2):
    optional: true
  always@1.0.0(react@18.2.0):
    optional: true
  mixed@1.0.0(react@17.0.2):
    optional: true
  mixed@1.0.0(react@18.2.0): {}
  required@1.0.0: {}
"#,
    );

    for (purl, is_optional, scope) in [
        ("pkg:npm/always@1.0.0", Some(true), Some("optional")),
        ("pkg:npm/mixed@1.0.0", Some(false), None),
        ("pkg:npm/required@1.0.0", Some(false), None),
        ("pkg:npm/unlisted@1.0.0", None, None),
    ] {
        let dep = dependency(&data.dependencies, purl);
        assert_eq!(dep.is_optional, is_optional, "{purl}");
        assert_eq!(dep.scope.as_deref(), scope, "{purl}");
    }
}

#[test]
fn test_scoped_resolved_package_namespace_keeps_at_sign_in_every_version() {
    for (lockfile_version, key) in [
        ("5.4", "/@scope/name/1.0.0"),
        ("'6.0'", "/@scope/name@1.0.0"),
        ("'9.0'", "'@scope/name@1.0.0'"),
    ] {
        let data = parse_without_diagnostics(&format!(
            "lockfileVersion: {lockfile_version}\npackages:\n  {key}: {{}}\n"
        ));
        let dep = dependency(&data.dependencies, "pkg:npm/%40scope/name@1.0.0");
        let resolved = dep.resolved_package.as_ref().unwrap();
        assert_eq!(resolved.namespace, "@scope", "{lockfile_version}");
    }
}
