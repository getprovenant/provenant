// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::scan_test_utils::scan_and_assemble;
    use crate::models::{DatasourceId, PackageType};

    #[test]
    fn test_bower_scan_keeps_string_repository_and_author_on_package() {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        std::fs::write(
            temp_dir.path().join("bower.json"),
            r#"{"name":"demo","version":"1.0.0","repository":"git://example.com/demo.git","authors":"Betty Beta"}"#,
        )
        .expect("write bower.json");

        let (_files, result) = scan_and_assemble(temp_dir.path());

        let package = &result.packages[0];
        assert_eq!(
            package.vcs_url.as_deref(),
            Some("git://example.com/demo.git")
        );
        assert_eq!(package.parties.len(), 1);
        assert_eq!(package.parties[0].name.as_deref(), Some("Betty Beta"));
    }

    #[test]
    fn test_bower_scan_assembles_package_and_hoists_dependencies() {
        let (files, result) = scan_and_assemble(Path::new("testdata/bower/basic"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("blue-leaf"))
            .expect("bower package should be assembled");

        assert_eq!(package.package_type, Some(PackageType::Bower));
        assert!(result.dependencies.iter().any(|dep| {
            dep.purl.as_deref() == Some("pkg:bower/get-size")
                && dep.for_package_uid.as_deref() == Some(package.package_uid.as_str())
        }));
        assert!(result.dependencies.iter().any(|dep| {
            dep.purl.as_deref() == Some("pkg:bower/qunit")
                && dep.for_package_uid.as_deref() == Some(package.package_uid.as_str())
        }));
        let bower_json = files
            .iter()
            .find(|file| file.path.ends_with("/bower.json"))
            .expect("bower.json should be scanned");
        assert!(bower_json.for_packages.contains(&package.package_uid));
        assert!(
            bower_json
                .package_data
                .iter()
                .any(|pkg_data| pkg_data.datasource_id == Some(DatasourceId::BowerJson))
        );
    }
}
