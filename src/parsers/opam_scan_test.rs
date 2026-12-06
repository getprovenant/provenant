// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::scan_test_utils::scan_and_assemble;
    use crate::models::{DatasourceId, PackageType};

    #[test]
    fn test_opam_scan_assembles_named_package_and_hoists_dependencies() {
        let (files, result) = scan_and_assemble(Path::new("testdata/opam/sample5"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("bap-elf"))
            .expect("bap-elf package should be assembled");

        assert_eq!(package.package_type, Some(PackageType::Opam));
        assert_eq!(package.version.as_deref(), Some("1.0.0"));
        assert_eq!(package.purl.as_deref(), Some("pkg:opam/bap-elf@1.0.0"));
        assert_eq!(package.declared_license_expression.as_deref(), Some("mit"));
        assert!(result.dependencies.iter().any(|dep| {
            dep.purl.as_deref() == Some("pkg:opam/bap-std")
                && dep.extracted_requirement.as_deref() == Some("= 1.0.0")
                && dep.for_package_uid.as_deref() == Some(package.package_uid.as_str())
        }));

        let opam_file = files
            .iter()
            .find(|file| file.path.ends_with("/opam"))
            .expect("opam manifest should be scanned");
        assert!(opam_file.for_packages.contains(&package.package_uid));
        assert!(
            opam_file
                .package_data
                .iter()
                .any(|pkg_data| pkg_data.datasource_id == Some(DatasourceId::OpamFile))
        );
    }

    #[test]
    fn test_opam_scan_hoists_only_declared_dependencies_from_inline_lists() {
        let (_files, result) = scan_and_assemble(Path::new("testdata/opam/inline-lists"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("inline-lists"))
            .expect("inline-lists package should be assembled");
        assert_eq!(package.homepage_url.as_deref(), Some("https://example.org"));
        assert_eq!(package.declared_license_expression.as_deref(), Some("mit"));
        assert!(package.md5.is_some());

        let dependencies: Vec<_> = result
            .dependencies
            .iter()
            .map(|dep| {
                (
                    dep.purl.as_deref(),
                    dep.extracted_requirement.as_deref(),
                    dep.for_package_uid.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            dependencies,
            [(
                Some("pkg:opam/dune"),
                Some(">= 2.0.0"),
                Some(package.package_uid.as_str())
            )]
        );
    }

    #[test]
    fn test_opam_scan_carries_filter_flags_and_party_contacts_into_the_package() {
        let (_files, result) = scan_and_assemble(Path::new("testdata/opam/filtered-dependencies"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("filtered-dependencies"))
            .expect("filtered-dependencies package should be assembled");
        assert_eq!(
            package.purl.as_deref(),
            Some("pkg:opam/filtered-dependencies@1.0.0")
        );
        assert_eq!(package.homepage_url, None);
        assert_eq!(
            package.download_url.as_deref(),
            Some("https://example.org/filtered.tar.gz")
        );
        let parties: Vec<_> = package
            .parties
            .iter()
            .map(|party| (party.name.as_deref(), party.email.as_deref()))
            .collect();
        assert_eq!(
            parties,
            [
                (Some("Jane Doe"), Some("jane@example.org")),
                (None, Some("team@example.org")),
            ]
        );

        let flags: Vec<_> = result
            .dependencies
            .iter()
            .map(|dep| (dep.purl.as_deref(), dep.is_runtime, dep.is_optional))
            .collect();
        assert_eq!(
            flags,
            [
                (Some("pkg:opam/alcotest"), Some(false), Some(true)),
                (Some("pkg:opam/autoconf"), None, None),
                (Some("pkg:opam/dune"), Some(true), Some(false)),
                (Some("pkg:opam/ocamlfind"), Some(false), Some(false)),
            ]
        );
    }

    #[test]
    fn test_opam_scan_assembles_named_dot_opam_manifest() {
        let temp_dir = tempfile::TempDir::new().expect("create temp dir");
        let manifest_path = temp_dir.path().join("samplepkg.opam");
        std::fs::write(
            &manifest_path,
            r#"opam-version: "2.0"
name: "samplepkg"
version: "1.2.3"
depends: [
  "ocaml" {>= "4.14.0"}
]
"#,
        )
        .expect("write opam manifest");

        let (files, result) = scan_and_assemble(temp_dir.path());

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("samplepkg"))
            .expect("named .opam manifest should assemble into a package");

        assert_eq!(package.package_type, Some(PackageType::Opam));
        assert_eq!(package.version.as_deref(), Some("1.2.3"));
        assert_eq!(package.purl.as_deref(), Some("pkg:opam/samplepkg@1.2.3"));
        assert!(result.dependencies.iter().any(|dep| {
            dep.purl.as_deref() == Some("pkg:opam/ocaml")
                && dep.for_package_uid.as_deref() == Some(package.package_uid.as_str())
        }));

        let opam_file = files
            .iter()
            .find(|file| file.path.ends_with("/samplepkg.opam"))
            .expect("named opam manifest should be scanned");
        assert!(opam_file.for_packages.contains(&package.package_uid));
        assert!(
            opam_file
                .package_data
                .iter()
                .any(|pkg_data| pkg_data.datasource_id == Some(DatasourceId::OpamFile))
        );
    }

    #[test]
    fn test_opam_scan_names_repository_layout_package_after_its_directory() {
        let (files, result) = scan_and_assemble(Path::new("testdata/opam/repository-layout"));

        let package = result
            .packages
            .iter()
            .find(|package| package.name.as_deref() == Some("foo"))
            .expect("repository-layout package should be assembled");
        assert_eq!(package.purl.as_deref(), Some("pkg:opam/foo@1.2.3"));
        assert_eq!(
            package.download_url.as_deref(),
            Some("https://example.org/foo-1.2.3.tbz")
        );
        let parties: Vec<_> = package
            .parties
            .iter()
            .map(|party| {
                (
                    party.role.as_deref(),
                    party.name.as_deref(),
                    party.email.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            parties,
            [
                (Some("author"), Some("Old Author <then at Inria>"), None),
                (
                    Some("maintainer"),
                    Some("Jane Doe"),
                    Some("jane@example.org")
                ),
            ]
        );

        let opam_file = files
            .iter()
            .find(|file| file.path.ends_with("/foo.1.2.3/opam"))
            .expect("opam manifest should be scanned");
        assert!(opam_file.for_packages.contains(&package.package_uid));
    }

    #[test]
    fn test_opam_multi_package_root_promotes_each_named_after_its_filename() {
        // A multi-package opam project ships several `<name>.opam` files that omit
        // the `name:` field; each must promote to its own `pkg:opam/<name>`
        // package named after the filename, not collapse into one.
        let temp_dir = tempfile::TempDir::new().expect("create temp dir");
        for name in ["dune", "dune-rpc"] {
            std::fs::write(
                temp_dir.path().join(format!("{name}.opam")),
                "opam-version: \"2.0\"\nsynopsis: \"part of dune\"\n",
            )
            .expect("write opam file");
        }

        let (_files, result) = scan_and_assemble(temp_dir.path());

        let purls: Vec<&str> = result
            .packages
            .iter()
            .filter_map(|p| p.purl.as_deref())
            .collect();
        assert!(
            purls.contains(&"pkg:opam/dune"),
            "expected dune package: {purls:?}"
        );
        assert!(
            purls.contains(&"pkg:opam/dune-rpc"),
            "expected dune-rpc package: {purls:?}"
        );
    }
}
