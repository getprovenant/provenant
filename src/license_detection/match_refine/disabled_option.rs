// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

//! Recognizes matches on build options that the line itself declares disabled.

use crate::license_detection::models::LicenseMatch;
use crate::license_detection::query::Query;
use regex::Regex;
use std::sync::LazyLock;

const MAX_OPTION_LINE_BYTES: usize = 500;

// Option names need an underscore, which license identifiers such as `GPL-3` never contain.
static DISABLED_OPTION_LINE: LazyLock<Regex> = LazyLock::new(|| {
    let name = r"[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+";
    let off = r"(?i:0|n|no|off|false)";
    let forms = [
        // C, C++ and assembler headers
        format!(r"[#%]\s*define\s+{name}\s+(?:0|(?i:false))"),
        format!(r"(?:/\*\s*)?#\s*undef\s+{name}(?:\s*\*/)?"),
        // Make, shell, INI, TOML, YAML, JSON and CMake cache assignments
        format!(
            r#"(?:export\s+)?["']?{name}["']?(?::BOOL)?\s*(?::=|=|:)\s*["']?{off}["']?\s*[,;]?"#
        ),
        format!(r"!{name}=(?i:yes|y|true|on|1)"),
        // CMake `set` and Texinfo flags; `option()` carries free text, so it is left alone
        format!(r"(?i:set)\s*\(\s*{name}\s+(?i:off|false|no|0)\s*\)"),
        format!(r"(?:@c\s+)?@set\s+[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)+\s+{off}"),
    ];
    Regex::new(&format!(r"^\s*(?:{})\s*$", forms.join("|"))).expect("valid disabled option regex")
});

/// True if every line of the match only switches a build option off.
pub(super) fn is_disabled_build_option(m: &LicenseMatch, query: &Query) -> bool {
    let (start, end) = (m.start_line.get(), m.end_line.get());
    // `split` rather than `lines`, so empty text cannot pass the `all` vacuously.
    !query.line_range_has_oversized_line(start, end, MAX_OPTION_LINE_BYTES)
        && query
            .matched_text(start, end)
            .split('\n')
            .all(|line| DISABLED_OPTION_LINE.is_match(line))
}

#[cfg(test)]
mod tests {
    use super::DISABLED_OPTION_LINE;

    #[test]
    fn matches_disabled_options_only() {
        for line in [
            "#define CONFIG_GPLV3 0",
            "%define CONFIG_AGPLV3 0",
            "/* #undef HAVE_GPLV3 */",
            "!CONFIG_GPLV3=yes",
            "ENABLE_GPL:BOOL=OFF",
            "export WITH_AGPL=no",
            "  \"enable_gpl\": false,",
            "use_lgpl = false",
            "set(WITH_GPL OFF)",
            "@c @set config-gplv3 no",
        ] {
            assert!(DISABLED_OPTION_LINE.is_match(line), "{line}");
        }
        for line in [
            "#define CONFIG_GPLV3 1",
            "ENABLE_GPL=ON",
            "set(WITH_GPL ON)",
            "option(BUILD_TOOLS \"License: LGPLv3.0\" OFF)",
            "#define CONFIG_GPLV3 0 /* GPLv3 applies */",
            "GPL: no",
            "GPL-3: no",
            "BSD-3-Clause: false",
            "License: GPL-3.0",
            "license_type: GPL-3.0",
        ] {
            assert!(!DISABLED_OPTION_LINE.is_match(line), "{line}");
        }
    }
}
