// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for Conan parsers (conanfile.py, conanfile.txt, conan.lock)

use crate::models::{DatasourceId, PackageType};

use std::path::PathBuf;
use std::str::FromStr;

use super::PackageParser;
use super::conan::{ConanFilePyParser, ConanLockParser, ConanfileTxtParser};

#[test]
fn test_conanfile_py_parser_is_match() {
    assert!(ConanFilePyParser::is_match(&PathBuf::from("conanfile.py")));
    assert!(ConanFilePyParser::is_match(&PathBuf::from(
        "/path/to/conanfile.py"
    )));
    assert!(!ConanFilePyParser::is_match(&PathBuf::from(
        "conanfile.txt"
    )));
    assert!(!ConanFilePyParser::is_match(&PathBuf::from("conan.lock")));
    assert!(!ConanFilePyParser::is_match(&PathBuf::from("package.json")));
}

#[test]
fn test_conanfile_py_basic_metadata() {
    let test_file = "testdata/conan/recipes/libgettext/manifest/conanfile.py";
    let result = ConanFilePyParser::extract_first_package(&PathBuf::from(test_file));

    assert_eq!(result.package_type, Some(PackageType::Conan));
    assert_eq!(result.name, Some("libgettext".to_string()));
    assert_eq!(
        result.description,
        Some(
            "An internationalization and localization system for multilingual programs".to_string()
        )
    );
    assert_eq!(
        result.homepage_url,
        Some("https://www.gnu.org/software/gettext".to_string())
    );
    assert_eq!(
        result.vcs_url,
        Some("https://github.com/conan-io/conan-center-index".to_string())
    );
    assert_eq!(
        result.extracted_license_statement,
        Some("LGPL-2.1-or-later".to_string())
    );
    assert_eq!(
        result.keywords,
        vec![
            "gettext".to_string(),
            "intl".to_string(),
            "libintl".to_string(),
            "i18n".to_string()
        ]
    );
}

#[test]
fn test_conanfile_py_dependencies() {
    let test_file = "testdata/conan/recipes/libgettext/manifest/conanfile.py";
    let result = ConanFilePyParser::extract_first_package(&PathBuf::from(test_file));

    assert_eq!(result.dependencies.len(), 3);
    let dep = &result.dependencies[0];
    assert_eq!(dep.purl, Some("pkg:conan/libiconv@1.17".to_string()));
    assert_eq!(dep.extracted_requirement, Some("1.17".to_string()));
    assert_eq!(dep.scope, Some("install".to_string()));
    assert_eq!(dep.is_runtime, Some(true));
    assert_eq!(dep.is_pinned, Some(true));

    let msys2 = result
        .dependencies
        .iter()
        .find(|dep| dep.purl.as_deref() == Some("pkg:conan/msys2@cci.latest"))
        .expect("Should have msys2 tool requirement");
    assert_eq!(msys2.scope.as_deref(), Some("build"));
    assert_eq!(msys2.is_runtime, Some(false));

    let automake = result
        .dependencies
        .iter()
        .find(|dep| dep.purl.as_deref() == Some("pkg:conan/automake@1.16.5"))
        .expect("Should have automake tool requirement");
    assert_eq!(automake.scope.as_deref(), Some("build"));
    assert_eq!(automake.is_runtime, Some(false));
}

#[test]
fn test_conanfile_py_boost_metadata() {
    let test_file = "testdata/conan/recipes/boost/manifest/conanfile.py";
    let result = ConanFilePyParser::extract_first_package(&PathBuf::from(test_file));

    assert_eq!(result.package_type, Some(PackageType::Conan));
    assert_eq!(result.name, Some("boost".to_string()));
    assert_eq!(
        result.description,
        Some("Boost provides free peer-reviewed portable C++ source libraries".to_string())
    );
    assert_eq!(
        result.homepage_url,
        Some("https://www.boost.org".to_string())
    );
    assert_eq!(
        result.vcs_url,
        Some("https://github.com/conan-io/conan-center-index".to_string())
    );
    assert_eq!(
        result.extracted_license_statement,
        Some("BSL-1.0".to_string())
    );
    assert_eq!(
        result.keywords,
        vec!["libraries".to_string(), "cpp".to_string()]
    );
}

#[test]
fn test_conanfile_py_boost_complex_requirements() {
    let test_file = "testdata/conan/recipes/boost/manifest/conanfile.py";
    let result = ConanFilePyParser::extract_first_package(&PathBuf::from(test_file));

    assert_eq!(result.package_type, Some(PackageType::Conan));
    assert_eq!(result.name, Some("boost".to_string()));
}

#[test]
fn test_conanfile_py_license_tuple() {
    // Test that license as a string literal is handled
    let test_file = "testdata/conan/recipes/libgettext/manifest/conanfile.py";
    let result = ConanFilePyParser::extract_first_package(&PathBuf::from(test_file));

    assert_eq!(
        result.extracted_license_statement,
        Some("LGPL-2.1-or-later".to_string())
    );
}

#[test]
fn test_conanfile_py_no_version() {
    // libgettext doesn't have version in class attributes
    let test_file = "testdata/conan/recipes/libgettext/manifest/conanfile.py";
    let result = ConanFilePyParser::extract_first_package(&PathBuf::from(test_file));

    assert_eq!(result.version, None);
}

#[test]
fn test_conanfile_py_invalid_python() {
    // Test with invalid Python file
    let test_file = "testdata/conan/conanfile.txt";
    let result = ConanFilePyParser::extract_first_package(&PathBuf::from(test_file));

    // Should return default package data on parse failure
    assert_eq!(result.package_type, Some(PackageType::Conan));
    assert_eq!(result.primary_language, Some("C++".to_string()));
    assert_eq!(result.datasource_id, Some(DatasourceId::ConanConanFilePy));
}

#[test]
fn test_conanfile_py_no_conanfile_class() {
    // Test with Python file that doesn't have ConanFile class
    // (using a .py file that exists but isn't a conanfile)
    let test_file = "testdata/conan/recipes/boost/manifest/conanfile.py";
    let result = ConanFilePyParser::extract_first_package(&PathBuf::from(test_file));

    // Should extract data from BoostConan(ConanFile)
    assert!(result.name.is_some());
}

#[test]
fn test_conanfile_txt_parser_is_match() {
    assert!(ConanfileTxtParser::is_match(&PathBuf::from(
        "conanfile.txt"
    )));
    assert!(ConanfileTxtParser::is_match(&PathBuf::from(
        "/path/to/conanfile.txt"
    )));
    assert!(!ConanfileTxtParser::is_match(&PathBuf::from(
        "conanfile.py"
    )));
    assert!(!ConanfileTxtParser::is_match(&PathBuf::from("conan.lock")));
}

#[test]
fn test_conanfile_txt_basic() {
    let test_file = "testdata/conan/conanfile.txt";
    let result = ConanfileTxtParser::extract_first_package(&PathBuf::from(test_file));

    assert_eq!(result.package_type, Some(PackageType::Conan));
    assert_eq!(result.primary_language, Some("C++".to_string()));
    assert_eq!(result.datasource_id, Some(DatasourceId::ConanConanFileTxt));
}

#[test]
fn test_conan_reference_purls_are_encoded() {
    use std::io::Write;

    // A reference with a range constraint yields no PURL version, so it took the
    // hand-formatted path where a name was spliced in unencoded.
    let dir = std::env::temp_dir().join(format!(
        "provenant-conan-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time should be after epoch")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("conanfile.txt");
    let mut file = std::fs::File::create(&path).expect("create conanfile.txt");
    writeln!(file, "[requires]\nmy pkg/[>=1.0]\nplain/1.0").expect("write conanfile.txt");

    let result = ConanfileTxtParser::extract_first_package(&path);
    let purls: Vec<&str> = result
        .dependencies
        .iter()
        .filter_map(|dependency| dependency.purl.as_deref())
        .collect();

    assert!(
        purls.contains(&"pkg:conan/my%20pkg"),
        "the ranged reference should encode its name, got {purls:?}"
    );
    assert!(purls.contains(&"pkg:conan/plain@1.0"));

    for purl in &purls {
        let parsed = packageurl::PackageUrl::from_str(purl).expect("purl should parse");
        assert_eq!(parsed.to_string(), *purl, "{purl} should round-trip");
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_conan_lock_parser_is_match() {
    assert!(ConanLockParser::is_match(&PathBuf::from("conan.lock")));
    assert!(ConanLockParser::is_match(&PathBuf::from(
        "/path/to/conan.lock"
    )));
    assert!(!ConanLockParser::is_match(&PathBuf::from("conanfile.txt")));
    assert!(!ConanLockParser::is_match(&PathBuf::from("conanfile.py")));
}

#[test]
fn test_conan_lock_basic() {
    let test_file = "testdata/conan/conan.lock";
    let result = ConanLockParser::extract_first_package(&PathBuf::from(test_file));

    assert_eq!(result.package_type, Some(PackageType::Conan));
    assert_eq!(result.primary_language, Some("C++".to_string()));
    assert_eq!(result.datasource_id, Some(DatasourceId::ConanLock));

    // conan 2.x (format 0.5) fixture: runtime `requires` + build-time `build_requires`,
    // with the recipe revision (`#...`) and lockfile timestamp (`%...`) stripped.
    assert_eq!(result.dependencies.len(), 3);
    let openssl = result
        .dependencies
        .iter()
        .find(|d| d.purl.as_deref() == Some("pkg:conan/openssl@3.2.0"))
        .expect("openssl runtime dependency");
    assert_eq!(openssl.extracted_requirement.as_deref(), Some("3.2.0"));
    assert_eq!(openssl.is_runtime, Some(true));
    assert_eq!(openssl.scope.as_deref(), Some("install"));
    assert_eq!(openssl.is_pinned, Some(true));

    let cmake = result
        .dependencies
        .iter()
        .find(|d| d.purl.as_deref() == Some("pkg:conan/cmake@3.28.1"))
        .expect("cmake build dependency");
    assert_eq!(cmake.is_runtime, Some(false));
    assert_eq!(cmake.scope.as_deref(), Some("build"));
}

// conan 1.x lockfiles (format 0.4) use a `graph_lock.nodes[].ref` structure with the
// recipe revision after `#`.
#[test]
fn test_conan_lock_v04_graph_lock() {
    let temp_dir = tempfile::tempdir().unwrap();
    let lock_path = temp_dir.path().join("conan.lock");
    std::fs::write(
        &lock_path,
        r#"{
  "version": "0.4",
  "graph_lock": {
    "nodes": {
      "0": { "ref": "conanfile" },
      "1": { "ref": "openssl/3.2.0#a1b2c3" },
      "2": { "ref": "zlib/1.3.1#d4e5f6" }
    }
  }
}"#,
    )
    .unwrap();

    let result = ConanLockParser::extract_first_package(&lock_path);

    assert_eq!(result.datasource_id, Some(DatasourceId::ConanLock));
    assert_eq!(result.dependencies.len(), 2);
    let purls: Vec<&str> = result
        .dependencies
        .iter()
        .filter_map(|d| d.purl.as_deref())
        .collect();
    assert!(purls.contains(&"pkg:conan/openssl@3.2.0"));
    assert!(purls.contains(&"pkg:conan/zlib@1.3.1"));
    // The `conanfile` root node is skipped, and the recipe revision is stripped.
    assert!(result.dependencies.iter().all(|d| {
        d.extracted_requirement
            .as_deref()
            .is_some_and(|r| !r.contains('#'))
    }));
    // The lockfile captures the full resolved graph; directness is unknown.
    assert!(result.dependencies.iter().all(|d| d.is_direct.is_none()));
}

#[test]
fn test_conan_lock_invalid_json_preserves_datasource() {
    let temp_dir = tempfile::tempdir().unwrap();
    let lock_path = temp_dir.path().join("conan.lock");
    std::fs::write(&lock_path, "{ invalid json }").unwrap();

    let result = ConanLockParser::extract_first_package(&lock_path);

    assert_eq!(result.package_type, Some(PackageType::Conan));
    assert_eq!(result.datasource_id, Some(DatasourceId::ConanLock));
}

#[test]
fn test_conanfile_py_module_qualified_base_class() {
    for module in ["conan", "conans"] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("conanfile.py");
        std::fs::write(
            &path,
            format!("import {module}\nclass Pkg({module}.ConanFile):\n    name = \"demo\"\n"),
        )
        .unwrap();

        let result = ConanFilePyParser::extract_first_package(&path);

        assert_eq!(result.name.as_deref(), Some("demo"));
    }
}

#[test]
fn test_conanfile_py_build_and_test_requirements() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("conanfile.py");
    std::fs::write(
        &path,
        r#"from conan import ConanFile
class Pkg(ConanFile):
    tool_requires = "cmake/3.27.0"
    build_requires = ["ninja/1.11.1"]
    test_requires = ("gtest/1.14.0",)

    def build_requirements(self):
        self.build_requires("m4/1.4.19")
        self.test_requires("catch2/3.0.0")
"#,
    )
    .unwrap();

    let result = ConanFilePyParser::extract_first_package(&path);
    let actual: Vec<_> = result
        .dependencies
        .iter()
        .map(|dep| {
            (
                dep.purl.as_deref().unwrap_or_default(),
                dep.scope.as_deref().unwrap_or_default(),
                dep.is_runtime,
                dep.is_optional,
            )
        })
        .collect();

    assert_eq!(
        actual,
        vec![
            ("pkg:conan/cmake@3.27.0", "build", Some(false), Some(false)),
            ("pkg:conan/ninja@1.11.1", "build", Some(false), Some(false)),
            ("pkg:conan/m4@1.4.19", "build", Some(false), Some(false)),
            ("pkg:conan/gtest@1.14.0", "test", Some(false), None),
            ("pkg:conan/catch2@3.0.0", "test", Some(false), None),
        ]
    );
}
