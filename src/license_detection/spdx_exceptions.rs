// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

//! Which SPDX identifiers name license exceptions, according to license metadata.

use std::collections::HashSet;
use std::sync::LazyLock;

use crate::license_detection::embedded::index::{
    SerializationError, load_loader_snapshot_from_bytes,
};
use crate::license_detection::models::LoadedLicense;

static EMBEDDED_EXCEPTION_IDS: LazyLock<Result<HashSet<String>, SerializationError>> =
    LazyLock::new(|| {
        let artifact_bytes = include_bytes!("../../resources/license_detection/license_index.zst");
        load_loader_snapshot_from_bytes(artifact_bytes)
            .map(|snapshot| exception_ids(&snapshot.licenses))
    });

/// Lowercased SPDX ids (SPDX ids compare case-insensitively) of the embedded exceptions.
pub(crate) fn embedded_spdx_exception_ids()
-> Result<&'static HashSet<String>, &'static SerializationError> {
    EMBEDDED_EXCEPTION_IDS.as_ref()
}

fn exception_ids(licenses: &[LoadedLicense]) -> HashSet<String> {
    licenses
        .iter()
        // Deprecated entries include whole licenses under retired SPDX license ids such as eCos-2.0.
        .filter(|license| license.is_exception && !license.is_deprecated)
        .flat_map(|license| {
            let primary = license
                .spdx_license_key
                .clone()
                .unwrap_or_else(|| format!("LicenseRef-scancode-{}", license.key));
            std::iter::once(primary).chain(license.other_spdx_license_keys.iter().cloned())
        })
        .map(|id| id.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_exceptions_are_classified_from_metadata_not_names() {
        let ids = embedded_spdx_exception_ids().expect("embedded artifact should load");
        for exception in [
            "Classpath-exception-2.0",
            "LLVM-exception",
            "eCos-exception-2.0",
            "Linux-syscall-note",
            "LicenseRef-scancode-commons-clause",
            "LicenseRef-scancode-gpl-generic-additional-terms",
        ] {
            assert!(ids.contains(&exception.to_ascii_lowercase()), "{exception}");
        }
        for license in [
            "MIT",
            "MPL-2.0-no-copyleft-exception",
            "CAL-1.0-Combined-Work-Exception",
            "LicenseRef-scancode-librato-exception",
            "eCos-2.0",
            "GPL-2.0-with-classpath-exception",
        ] {
            assert!(!ids.contains(&license.to_ascii_lowercase()), "{license}");
        }
    }
}
