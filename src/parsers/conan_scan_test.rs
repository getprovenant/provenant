// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::scan_test_utils::{assert_file_links_to_package, scan_and_assemble};
    use crate::models::{DatasourceId, PackageType};

    #[test]
    fn test_conan_qualified_base_recipe_scan_hoists_dependencies() {
        let temp = tempfile::tempdir().expect("create temp dir");
        std::fs::write(
            temp.path().join("conanfile.py"),
            "import conan\n\nclass Pkg(conan.ConanFile):\n    name = \"demo\"\n    version = \"1.0\"\n    tool_requires = \"cmake/3.27.0\"\n",
        )
        .expect("write conanfile.py");

        let (files, result) = scan_and_assemble(temp.path());

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("demo"))
            .expect("conan package should be assembled");
        assert_file_links_to_package(
            &files,
            "/conanfile.py",
            &package.package_uid,
            DatasourceId::ConanConanFilePy,
        );
        assert!(result.dependencies.iter().any(|dep| {
            dep.purl.as_deref() == Some("pkg:conan/cmake@3.27.0")
                && dep.scope.as_deref() == Some("build")
                && dep.for_package_uid.as_ref() == Some(&package.package_uid)
        }));
    }

    #[test]
    fn test_conan_manifest_scan_assembles_recipe_and_conandata() {
        let (files, result) =
            scan_and_assemble(Path::new("testdata/conan/recipes/libzip/manifest"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("libzip"))
            .expect("libzip conan package should be assembled");

        assert_eq!(package.package_type, Some(PackageType::Conan));
        assert_eq!(
            package.declared_license_expression_spdx.as_deref(),
            Some("BSD-3-Clause")
        );
        assert!(
            package
                .purl
                .as_deref()
                .is_some_and(|purl| purl.starts_with("pkg:conan/libzip@"))
        );
        assert_file_links_to_package(
            &files,
            "/conanfile.py",
            &package.package_uid,
            DatasourceId::ConanConanFilePy,
        );
        assert_file_links_to_package(
            &files,
            "/conandata.yml",
            &package.package_uid,
            DatasourceId::ConanConanDataYml,
        );
    }
}
