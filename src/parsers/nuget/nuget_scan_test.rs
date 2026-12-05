// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::super::super::scan_test_utils::{
        assert_dependency_present, assert_file_links_to_package, scan_and_assemble,
    };
    use crate::models::{DatasourceId, PackageType};

    #[test]
    fn test_nuget_distinct_nuspecs_in_one_dir_stay_separate_packages() {
        // A directory holding several distinct `.nuspec` packaging outputs must
        // yield one package per identity, not collapse them into a single one.
        let temp_dir = tempfile::TempDir::new().expect("create temp dir");
        for (id, version) in [("Foo", "1.0.0"), ("Bar", "2.3.4")] {
            fs::write(
                temp_dir.path().join(format!("{id}.nuspec")),
                format!(
                    r#"<?xml version="1.0"?>
<package><metadata><id>{id}</id><version>{version}</version></metadata></package>
"#
                ),
            )
            .expect("write nuspec");
        }

        let (_files, result) = scan_and_assemble(temp_dir.path());

        let purls: Vec<&str> = result
            .packages
            .iter()
            .filter_map(|p| p.purl.as_deref())
            .collect();
        assert!(
            purls.contains(&"pkg:nuget/Foo@1.0.0"),
            "expected Foo package: {purls:?}"
        );
        assert!(
            purls.contains(&"pkg:nuget/Bar@2.3.4"),
            "expected Bar package: {purls:?}"
        );
    }

    #[test]
    fn test_nuget_basic_scan_assembles_csproj_and_packages_config() {
        let (files, result) = scan_and_assemble(Path::new("testdata/assembly-golden/nuget-basic"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("Contoso.Utility"))
            .expect("nuget package should be assembled");

        assert_eq!(package.package_type, Some(PackageType::Nuget));
        assert_eq!(package.version.as_deref(), Some("1.0.0"));
        assert_eq!(
            package.purl.as_deref(),
            Some("pkg:nuget/Contoso.Utility@1.0.0")
        );
        assert_dependency_present(&result.dependencies, "pkg:nuget/NUnit", "packages.config");
        assert_file_links_to_package(
            &files,
            "/Contoso.Utility.csproj",
            &package.package_uid,
            DatasourceId::NugetCsproj,
        );
        assert_file_links_to_package(
            &files,
            "/packages.config",
            &package.package_uid,
            DatasourceId::NugetPackagesConfig,
        );
    }

    #[test]
    fn test_nuget_named_packages_lock_scan_assembles_with_project() {
        let temp_dir = tempfile::TempDir::new().expect("create temp dir");
        fs::write(
            temp_dir.path().join("Contoso.Utility.csproj"),
            include_str!("../../../testdata/assembly-golden/nuget-basic/Contoso.Utility.csproj"),
        )
        .expect("write csproj");
        fs::write(
            temp_dir.path().join("Contoso.Utility.packages.lock.json"),
            r#"{
  "version": 1,
  "dependencies": {
    ".NETFramework,Version=v4.7.2": {
      "NUnit": {
        "type": "Direct",
        "requested": "[3.13.2, )",
        "resolved": "3.13.2",
        "contentHash": "sha512-example"
      }
    }
  }
}
"#,
        )
        .expect("write named packages.lock.json");

        let (files, result) = scan_and_assemble(temp_dir.path());

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("Contoso.Utility"))
            .expect("nuget package should be assembled with named packages lock");

        assert_eq!(package.package_type, Some(PackageType::Nuget));
        assert_eq!(package.version.as_deref(), Some("1.0.0"));
        assert_dependency_present(
            &result.dependencies,
            "pkg:nuget/NUnit@3.13.2",
            "Contoso.Utility.packages.lock.json",
        );
        assert_file_links_to_package(
            &files,
            "/Contoso.Utility.packages.lock.json",
            &package.package_uid,
            DatasourceId::NugetPackagesLock,
        );
    }

    #[test]
    fn test_nuget_scan_reports_project_references_and_paired_nuspec_dependencies() {
        let temp_dir = tempfile::TempDir::new().expect("create temp dir");
        fs::write(
            temp_dir.path().join("Demo.nuspec"),
            r#"<package><metadata><id>Demo</id><version>1.0.0</version>
<dependencies><dependency id="Paired" version="1.0"></dependency></dependencies>
</metadata></package>"#,
        )
        .expect("write nuspec");
        fs::write(
            temp_dir.path().join("packages.lock.json"),
            r#"{"version":2,"dependencies":{"net8.0":{"demo.core":{"type":"Project"}}}}"#,
        )
        .expect("write packages.lock.json");

        let (_files, result) = scan_and_assemble(temp_dir.path());

        assert_dependency_present(&result.dependencies, "pkg:nuget/Paired", "Demo.nuspec");
        assert_dependency_present(
            &result.dependencies,
            "pkg:nuget/demo.core",
            "packages.lock.json",
        );
    }

    #[test]
    fn test_nuget_scan_derives_holder_from_copyright() {
        // The nuspec parser sets `copyright` but never `holder`. The central
        // post-extraction hook must derive the holder via the copyright detector
        // end-to-end through scanner dispatch.
        let (files, _result) = scan_and_assemble(Path::new("testdata/nuget-golden/castle-core"));

        let nuspec = files
            .iter()
            .find(|file| file.path.ends_with("/Castle.Core.nuspec"))
            .expect("Castle.Core.nuspec should be scanned");
        let package = nuspec
            .package_data
            .iter()
            .find(|pkg_data| pkg_data.datasource_id == Some(DatasourceId::NugetNuspec))
            .expect("nuspec package data should be present");

        assert_eq!(
            package.copyright.as_deref(),
            Some("Copyright (c) 2004-2017 Castle Project - http://www.castleproject.org/")
        );
        assert_eq!(package.holder.as_deref(), Some("Castle Project"));
    }
}
