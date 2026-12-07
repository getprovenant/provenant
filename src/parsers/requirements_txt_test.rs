// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::parsers::pep508::parse_pep508_requirement;
    use crate::parsers::{PackageParser, RequirementsTxtParser};

    fn unique_temp_path(filename: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("provenant-requirements-{unique}"));
        fs::create_dir_all(&dir).expect("Failed to create temp dir");
        dir.join(filename)
    }

    #[test]
    fn test_pep508_rejects_names_outside_the_identifier_grammar() {
        // PEP 508 names start and end alphanumeric with only `-_.` between. Text
        // that is not a requirement at all must not be accepted as a name, or it
        // ends up spliced into a PURL: a reStructuredText literal-block marker
        // once produced `pkg:pypi/::`.
        // Rejected outright — asserting `is_none()` rather than merely that the
        // name differs from the input, which a prose line would satisfy while
        // still yielding a dependency named after its first word.
        for input in [
            "::",
            ".. note::",
            "-",
            "_leading",
            "trailing.",
            "a b",
            "import os",
            "from setuptools import setup",
            "Permission is hereby granted, free of charge",
            "CHANGELOG.rst is the changelog",
            // Valid name and operator, but the operand is not a version.
            "hello==world",
            "foo>=bar",
            "baz~=qux",
        ] {
            assert!(
                parse_pep508_requirement(input).is_none(),
                "{input:?} must not parse as a requirement"
            );
        }

        // Names that are legal must keep parsing, including single characters and
        // every separator the grammar allows.
        for (input, expected) in [
            ("x", "x"),
            ("zope.interface", "zope.interface"),
            ("typing_extensions>=4", "typing_extensions"),
            ("ruamel.yaml.clib==0.2.8", "ruamel.yaml.clib"),
            ("Django", "Django"),
            ("2to3", "2to3"),
            // Every specifier form, including the parenthesised set PEP 508
            // allows and `pyproject.toml` dependency strings use.
            ("urllib3>=1.21.1,<3", "urllib3"),
            ("requests (>=2.0)", "requests"),
            ("black~=24.1", "black"),
            ("pip!=21.0", "pip"),
            ("setuptools===69.0.0", "setuptools"),
            // Version forms PEP 440 produces, all of which must survive.
            ("jsonschema==4.*", "jsonschema"),
            ("numpy>=1.26.0rc1", "numpy"),
            ("torch==2.1.0.dev0", "torch"),
            ("tzdata>=2020.1", "tzdata"),
            ("legacy==1!2.0", "legacy"),
            ("local==1.0+cu118", "local"),
            ("prefixed>=v1.2", "prefixed"),
            // `===` takes an arbitrary string by design.
            ("weird===not-a-version", "weird"),
        ] {
            let parsed = parse_pep508_requirement(input).expect("valid name should parse");
            assert_eq!(parsed.name, expected);
        }
    }

    #[test]
    fn test_requirements_junk_lines_do_not_produce_invalid_purls() {
        // A `.txt` file that is not really a requirements file (here, prose with
        // an RST literal-block marker) must not yield PURLs that no PURL parser
        // accepts.
        let path = unique_temp_path("requirements.txt");
        fs::write(&path, "::\n=====\n.. note::\nrequests==2.0\n").expect("write requirements");

        let packages = RequirementsTxtParser::extract_packages(&path);
        let dependencies = &packages[0].dependencies;

        for dependency in dependencies {
            if let Some(purl) = dependency.purl.as_deref() {
                assert!(
                    purl.starts_with("pkg:pypi/"),
                    "unexpected purl shape: {purl}"
                );
                let name = purl
                    .trim_start_matches("pkg:pypi/")
                    .split('@')
                    .next()
                    .unwrap_or_default();
                assert!(
                    crate::parsers::pep508::is_valid_distribution_name(name),
                    "emitted an invalid pypi name in {purl}"
                );
            }
        }

        // The genuine requirement in the same file still resolves.
        assert!(
            dependencies
                .iter()
                .any(|dependency| dependency.purl.as_deref() == Some("pkg:pypi/requests@2.0")),
            "the real requirement must survive"
        );
    }

    #[test]
    fn test_egg_info_requires_sections_group_dependencies_instead_of_becoming_them() {
        // The shape setuptools writes into an egg-info `requires.txt`: bare
        // requirements first, then `[extra]`, `[:marker]` and `[extra:marker]`
        // groups. Header lines are not requirements — they used to be emitted as
        // dependencies with `extracted_requirement: "[dev]"` and a null purl.
        let path = unique_temp_path("requires.txt");
        fs::write(
            &path,
            "requests>=2.0\n\
             [dev]\n\
             pytest>=7.0\n\
             [:python_version < \"3.12\"]\n\
             importlib-metadata\n\
             [docs:python_version >= \"3.9\"]\n\
             sphinx\n",
        )
        .expect("write requires.txt");

        let package_data = RequirementsTxtParser::extract_first_package(&path);
        let dependencies = &package_data.dependencies;

        assert!(
            dependencies.iter().all(|dependency| {
                dependency
                    .extracted_requirement
                    .as_deref()
                    .is_none_or(|requirement| !requirement.starts_with('['))
            }),
            "a section header must not become a dependency: {:?}",
            dependencies
                .iter()
                .map(|dependency| dependency.extracted_requirement.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(dependencies.len(), 4);

        let find = |purl: &str| {
            dependencies
                .iter()
                .find(|dependency| dependency.purl.as_deref() == Some(purl))
                .unwrap_or_else(|| panic!("expected {purl}"))
        };
        let marker = |dependency: &crate::models::Dependency| {
            dependency
                .extra_data
                .as_ref()
                .and_then(|extra| extra.get("markers"))
                .and_then(|value| value.as_str())
                .map(str::to_string)
        };

        // Outside any section: the file's own scope, not optional, no marker.
        let requests = find("pkg:pypi/requests");
        assert_eq!(requests.scope.as_deref(), Some("install"));
        assert_eq!(requests.is_optional, Some(false));
        assert_eq!(marker(requests), None);

        // An extra names the scope and makes its members optional.
        let pytest = find("pkg:pypi/pytest");
        assert_eq!(pytest.scope.as_deref(), Some("dev"));
        assert_eq!(pytest.is_optional, Some(true));
        assert_eq!(marker(pytest), None);

        // A bare `[:marker]` section carries a condition but no extra.
        let importlib = find("pkg:pypi/importlib-metadata");
        assert_eq!(importlib.scope.as_deref(), Some("install"));
        assert_eq!(importlib.is_optional, Some(false));
        assert_eq!(
            marker(importlib).as_deref(),
            Some("python_version < \"3.12\"")
        );

        // `[extra:marker]` carries both.
        let sphinx = find("pkg:pypi/sphinx");
        assert_eq!(sphinx.scope.as_deref(), Some("docs"));
        assert_eq!(sphinx.is_optional, Some(true));
        assert_eq!(marker(sphinx).as_deref(), Some("python_version >= \"3.9\""));
    }

    #[test]
    fn test_section_marker_combines_with_an_inline_marker() {
        let path = unique_temp_path("requires.txt");
        fs::write(
            &path,
            "[docs:python_version >= \"3.9\"]\nsphinx; os_name == \"posix\"\n",
        )
        .expect("write requires.txt");

        let package_data = RequirementsTxtParser::extract_first_package(&path);
        let sphinx = package_data
            .dependencies
            .iter()
            .find(|dependency| dependency.purl.as_deref() == Some("pkg:pypi/sphinx"))
            .expect("expected sphinx");

        assert_eq!(
            sphinx
                .extra_data
                .as_ref()
                .and_then(|extra| extra.get("markers"))
                .and_then(|value| value.as_str()),
            Some("(os_name == \"posix\") and (python_version >= \"3.9\")")
        );
    }

    #[test]
    fn test_pep508_parsing_variants() {
        let requirement = "package[extra1,extra2]>=1.0,<2.0; python_version >= '3.8'";
        let parsed = parse_pep508_requirement(requirement).expect("parse pep508");
        assert_eq!(parsed.name, "package");
        assert_eq!(
            parsed.extras,
            vec!["extra1".to_string(), "extra2".to_string()]
        );
        assert_eq!(parsed.specifiers.as_deref(), Some(">=1.0,<2.0"));
        assert_eq!(parsed.marker.as_deref(), Some("python_version >= '3.8'"));

        let requirement = "lib @ https://example.com/lib-1.0.tar.gz; os_name == 'posix'";
        let parsed = parse_pep508_requirement(requirement).expect("parse pep508");
        assert_eq!(parsed.name, "lib");
        assert!(parsed.is_name_at_url);
        assert_eq!(
            parsed.url.as_deref(),
            Some("https://example.com/lib-1.0.tar.gz")
        );
        assert_eq!(parsed.marker.as_deref(), Some("os_name == 'posix'"));
    }

    #[test]
    fn test_requirements_single_level_include() {
        let test_file = PathBuf::from("testdata/python/requirements-includes/requirements.txt");
        let package_data = RequirementsTxtParser::extract_first_package(&test_file);

        assert_eq!(package_data.dependencies.len(), 3);

        let purls: Vec<&str> = package_data
            .dependencies
            .iter()
            .filter_map(|d| d.purl.as_deref())
            .collect();

        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/requests")),
            "Should contain requests from main file"
        );
        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/pytest")),
            "Should contain pytest from included file"
        );
        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/black")),
            "Should contain black from included file"
        );

        assert!(package_data.extra_data.is_some());
        let extra_data = package_data.extra_data.unwrap();
        assert!(extra_data.contains_key("requirements_includes"));
    }

    #[test]
    fn test_requirements_nested_includes() {
        let test_file = PathBuf::from("testdata/python/requirements-nested/requirements.txt");
        let package_data = RequirementsTxtParser::extract_first_package(&test_file);

        assert_eq!(package_data.dependencies.len(), 4);

        let purls: Vec<&str> = package_data
            .dependencies
            .iter()
            .filter_map(|d| d.purl.as_deref())
            .collect();

        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/requests")),
            "Should contain requests from main file"
        );
        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/pytest")),
            "Should contain pytest from first include"
        );
        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/coverage")),
            "Should contain coverage from nested include"
        );
        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/black")),
            "Should contain black from nested include"
        );
    }

    #[test]
    fn test_requirements_circular_include_detection() {
        let test_file = PathBuf::from("testdata/python/requirements-circular/requirements-a.txt");
        let package_data = RequirementsTxtParser::extract_first_package(&test_file);

        assert_eq!(package_data.dependencies.len(), 2);

        let purls: Vec<&str> = package_data
            .dependencies
            .iter()
            .filter_map(|d| d.purl.as_deref())
            .collect();

        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/requests")),
            "Should contain requests from A"
        );
        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/pytest")),
            "Should contain pytest from B"
        );
    }

    #[test]
    fn test_requirements_constraints_file() {
        let test_file = PathBuf::from("testdata/python/requirements-constraints/requirements.txt");
        let package_data = RequirementsTxtParser::extract_first_package(&test_file);

        assert_eq!(package_data.dependencies.len(), 3);

        let purls: Vec<&str> = package_data
            .dependencies
            .iter()
            .filter_map(|d| d.purl.as_deref())
            .collect();

        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/requests")),
            "Should contain requests from main file"
        );
        assert!(
            purls.iter().any(|p| p.contains("pkg:pypi/urllib3")),
            "Should contain urllib3 from constraints file"
        );

        assert!(package_data.extra_data.is_some());
        let extra_data = package_data.extra_data.unwrap();
        assert!(extra_data.contains_key("constraints"));
    }

    #[test]
    fn test_requirements_only_exact_releases_are_pinned() {
        let requirements_path = unique_temp_path("requirements.txt");
        fs::write(
            &requirements_path,
            "jsonschema==4.*\nPyYAML==6.0.*\nexact==1.2.3\narbitrary===1.0\nlocal==1.0+cpu\nexcluding==1.0,!=1.0.1\ncompatible~=1.0\n",
        )
        .expect("Failed to write requirements file");

        let package_data = RequirementsTxtParser::extract_first_package(&requirements_path);
        let observed: Vec<(&str, bool)> = package_data
            .dependencies
            .iter()
            .map(|dependency| {
                (
                    dependency.purl.as_deref().expect("purl"),
                    dependency.is_pinned.expect("is_pinned"),
                )
            })
            .collect();

        assert_eq!(
            observed,
            vec![
                ("pkg:pypi/jsonschema", false),
                ("pkg:pypi/pyyaml", false),
                ("pkg:pypi/exact@1.2.3", true),
                ("pkg:pypi/arbitrary@1.0", true),
                ("pkg:pypi/local@1.0%2Bcpu", true),
                ("pkg:pypi/excluding", false),
                ("pkg:pypi/compatible", false),
            ]
        );
        assert_eq!(
            package_data.dependencies[0]
                .extracted_requirement
                .as_deref(),
            Some("jsonschema==4.*")
        );

        fs::remove_file(&requirements_path).expect("Failed to remove requirements file");
        fs::remove_dir_all(
            requirements_path
                .parent()
                .expect("requirements file should have a parent"),
        )
        .expect("Failed to remove requirements temp dir");
    }

    #[test]
    fn test_is_match_rejects_directories_of_projects_named_requirements() {
        // A project *named* `requirements*` has an sdist root, a `.dist-info` /
        // `.egg-info` and a module directory that all start with the word, so a
        // bare prefix test claimed their generated metadata and parsed it line by
        // line: `SOURCES.txt` became one dependency per shipped file path,
        // `LICENSE.txt` one per line of licence prose.
        for path in [
            "/tmp/requirements_wayback_machine-0.1.1.dist-info/LICENSE.txt",
            "/tmp/requirementslib-3.0.0/src/requirementslib.egg-info/SOURCES.txt",
            "/tmp/requirements-builder-0.4.4/tests/fixtures/setup.txt",
            "/tmp/requirements-score-1.2.0/top_level.txt",
            "/tmp/site-packages/requirements_parser-0.9.0.dist-info/entry_points.txt",
        ] {
            assert!(
                !RequirementsTxtParser::is_match(&PathBuf::from(path)),
                "{path} must not be parsed as a requirements file"
            );
        }

        // `requires.txt` in distribution metadata is genuine and matches on its
        // filename, which the directory rules must not take away.
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/requirementslib-3.0.0/src/requirementslib.egg-info/requires.txt"
        )));

        // Real requirements directories keep matching, at any depth — including
        // an organiser carrying a version-like suffix, which the
        // versioned-distribution-root rule must not mistake for a package root.
        for path in [
            "/tmp/project/requirements/base.txt",
            "/tmp/project/requirements-dev/extra.in",
            "/tmp/project/dev-requirements/extra.txt",
            "/tmp/salt/requirements/static/ci/py3.10/linux.txt",
            "/tmp/project/requirements-3.11/base.txt",
            "/tmp/project/requirements-2.7/base.in",
        ] {
            assert!(
                RequirementsTxtParser::is_match(&PathBuf::from(path)),
                "{path} must still be parsed as a requirements file"
            );
        }
    }

    #[test]
    fn test_is_match_ignores_directories_above_the_scan_root() {
        // Parsers receive an absolute path, so an unbounded ancestor walk read
        // directory names above the scanned tree: unpacking a wheel under a
        // directory called `requirements/` made every `.txt` in it parse as
        // requirements, and the same tree scanned from elsewhere did not. A scan
        // must not depend on where the tree happens to live.
        let root = unique_temp_path("scan-root");
        let nested = root.join("mywheel").join("pkg-1.0.dist-info");
        fs::create_dir_all(&nested).expect("create nested dirs");
        let readme = nested.join("README.txt");
        fs::write(&readme, "::\n").expect("write readme");

        // The scan root here is a directory whose *parent* chain contains no
        // requirements-like name; rename the root itself to the dangerous name.
        let requirements_root = root
            .parent()
            .expect("temp dir should have a parent")
            .join("requirements");
        fs::rename(&root, &requirements_root).expect("rename root");
        let readme = requirements_root
            .join("mywheel")
            .join("pkg-1.0.dist-info")
            .join("README.txt");

        // Scanned with the requirements-named directory as the root, nothing
        // above or at the root may make this a requirements file.
        let matched_within_scan =
            crate::parsers::with_parser_scan_root(Some(&requirements_root), || {
                RequirementsTxtParser::is_match(&readme)
            });
        assert!(
            !matched_within_scan,
            "a directory at/above the scan root must not claim this file"
        );

        fs::remove_dir_all(&requirements_root).ok();
    }

    #[test]
    fn test_is_match_supports_underscore_lockfile_and_nested_directory_names() {
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/requirements_lock_3_11.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/reqs.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/minreqs.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/requirements.in"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/requirements_build.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/poetry_requirements.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/poetry_requirements.in"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/requirements.bazel.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/readthedocs-requirements.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/mkdocs-reqs.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/demo.egg-info/requires.txt"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/test/requirements/backtracking/apache-beam-dill.in"
        )));
        assert!(RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/crates/uv-requirements-txt/test-data/requirements-txt/basic.txt"
        )));
        assert!(!RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/reqs.in"
        )));
        assert!(!RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/prereqs.txt"
        )));
        assert!(!RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/key-requirements-expected.txt"
        )));
        assert!(!RequirementsTxtParser::is_match(&PathBuf::from(
            "/tmp/docs/backtracking/apache-beam-dill.in"
        )));
    }

    #[test]
    fn test_extract_supports_poetry_and_egg_info_requirement_filenames() {
        let poetry_requirements = unique_temp_path("poetry_requirements.txt");
        fs::write(&poetry_requirements, "requests>=2\n").expect("Failed to write poetry file");

        let mkdocs_requirements = unique_temp_path("mkdocs-reqs.txt");
        fs::write(&mkdocs_requirements, "mkdocs>=1\n").expect("Failed to write reqs file");

        let min_requirements = unique_temp_path("minreqs.txt");
        fs::write(&min_requirements, "pytest>=8\n").expect("Failed to write minreqs file");

        let egg_info_dir = unique_temp_path("demo.egg-info");
        fs::create_dir_all(&egg_info_dir).expect("Failed to create egg-info dir");
        let requires_txt = egg_info_dir.join("requires.txt");
        fs::write(&requires_txt, "pytest>=8\n").expect("Failed to write requires.txt");

        let poetry_package = RequirementsTxtParser::extract_first_package(&poetry_requirements);
        let mkdocs_package = RequirementsTxtParser::extract_first_package(&mkdocs_requirements);
        let min_requirements_package =
            RequirementsTxtParser::extract_first_package(&min_requirements);
        let egg_info_package = RequirementsTxtParser::extract_first_package(&requires_txt);

        assert!(
            poetry_package
                .dependencies
                .iter()
                .any(|dependency| dependency.purl.as_deref() == Some("pkg:pypi/requests"))
        );
        assert!(
            mkdocs_package
                .dependencies
                .iter()
                .any(|dependency| dependency.purl.as_deref() == Some("pkg:pypi/mkdocs"))
        );
        assert!(
            min_requirements_package
                .dependencies
                .iter()
                .any(|dependency| dependency.purl.as_deref() == Some("pkg:pypi/pytest"))
        );
        assert!(
            egg_info_package
                .dependencies
                .iter()
                .any(|dependency| dependency.purl.as_deref() == Some("pkg:pypi/pytest"))
        );

        fs::remove_file(&poetry_requirements).expect("Failed to remove poetry file");
        fs::remove_file(&mkdocs_requirements).expect("Failed to remove reqs file");
        fs::remove_file(&min_requirements).expect("Failed to remove minreqs file");
        fs::remove_file(&requires_txt).expect("Failed to remove requires.txt");
        fs::remove_dir_all(
            poetry_requirements
                .parent()
                .expect("poetry requirements should have a parent"),
        )
        .expect("Failed to remove poetry temp dir");
        fs::remove_dir_all(
            egg_info_dir
                .parent()
                .expect("egg-info dir should have a parent"),
        )
        .expect("Failed to remove egg-info temp dir");
    }

    #[test]
    fn test_extract_ignores_hash_only_generated_requirement_line() {
        let generated_requirements =
            unique_temp_path("output_sbom_generate-providers-requirements.txt");
        fs::write(
            &generated_requirements,
            "cb4611abc6764a8d7c1aacad63da03e3\n",
        )
        .expect("Failed to write generated requirements file");

        let package_data = RequirementsTxtParser::extract_first_package(&generated_requirements);

        assert!(
            package_data.dependencies.is_empty(),
            "dependencies: {:?}",
            package_data.dependencies
        );

        fs::remove_file(&generated_requirements)
            .expect("Failed to remove generated requirements file");
        fs::remove_dir_all(
            generated_requirements
                .parent()
                .expect("generated requirements file should have a parent"),
        )
        .expect("Failed to remove generated requirements temp dir");
    }
}
