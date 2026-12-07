// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use crate::models::Package;

/// Manifests that declare a Python project; a lockfile or requirements file
/// alone does not say which directory the project's source tree lives in.
const PYPI_MANIFEST_FILENAMES: &[&str] = &["pyproject.toml", "setup.py", "setup.cfg"];

/// The directory of a Python project's `pyproject.toml`, `setup.py` or
/// `setup.cfg`, whose subtree the package owns. Registered as a containment
/// assigner in [`super::resource_assign`].
pub(super) fn pypi_package_root(package: &Package) -> Option<PathBuf> {
    package
        .datafile_paths
        .iter()
        .find(|path| {
            Path::new(path)
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| PYPI_MANIFEST_FILENAMES.contains(&name))
        })
        .and_then(|path| Path::new(path).parent())
        .map(Path::to_path_buf)
}
