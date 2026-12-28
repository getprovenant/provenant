// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

//! Recognizes license tags made of a heading and the start of a project name.

use crate::license_detection::models::LicenseMatch;
use crate::license_detection::query::Query;
use crate::license_detection::tokenize::tokenize_without_stopwords;
use regex::Regex;
use std::sync::LazyLock;

const MAX_SUBJECT_LINE_BYTES: usize = 2000;

// The verb proves the name is a sentence subject, unlike a value such as `BSD-style`.
// A letter must follow the first separator, so `GPL-3` and `MIT-0` are not names.
static IDENTIFIER_SUBJECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"^(?:[\s*_`\["'>]|<[^<>]*>)*"#,
        r"([A-Za-z0-9]+[-_][A-Za-z][A-Za-z0-9]*(?:[-_.][A-Za-z0-9]+)*)",
        r#"(?:[*_`\]"']|<[^<>]*>|\([^()]*\)|\[[^\[\]]*\])*"#,
        r"\s+(?:is|was|has|uses|may|can)\b",
    ))
    .expect("valid identifier subject regex")
});

fn subject_identifier(line: &str) -> Option<&str> {
    Some(IDENTIFIER_SUBJECT.captures(line)?.get(1)?.as_str())
}

/// True if a tag spans lines and ends partway through a name that opens a sentence,
/// as in `## License`, then `unicode-foo is available under the MIT license`.
pub(super) fn is_heading_with_identifier_prefix(m: &LicenseMatch, query: &Query) -> bool {
    let (start, end) = (m.start_line.get(), m.end_line.get());
    if !m.is_license_tag()
        || start == end
        || query.line_range_has_oversized_line(end, end, MAX_SUBJECT_LINE_BYTES)
    {
        return false;
    }
    let line = query.matched_text(end, end);
    let Some(identifier) = subject_identifier(&line) else {
        return false;
    };
    let matched_on_line = m
        .query_span()
        .iter()
        .filter(|&pos| query.line_for_pos(pos) == Some(end))
        .count();
    matched_on_line < tokenize_without_stopwords(identifier).len()
}

#[cfg(test)]
mod tests {
    use super::subject_identifier;

    #[test]
    fn recognizes_identifiers_used_as_subjects_only() {
        for (line, identifier) in [
            ("_unicode-foo-bar_ is available", "unicode-foo-bar"),
            ("[python-foo](https://example.com) is", "python-foo"),
            ("[curl-foo](https://example.com \"title\") is", "curl-foo"),
            ("[zlib-foo][home] is", "zlib-foo"),
            ("<code>json_schema</code> uses MIT", "json_schema"),
            ("**`ruby-foo.rb`** is", "ruby-foo.rb"),
        ] {
            assert_eq!(subject_identifier(line), Some(identifier), "{line}");
        }
        for line in [
            "Unicode",
            "Ruby is copyrighted free software",
            "BSD-style",
            "MIT-licensed, see LICENSE",
            "GPL-compatible license is used",
            "GPL-3.0 is the license",
            "BSD-3-Clause is the license",
            "MIT-0 is the license",
            "Code is python-foo is",
        ] {
            assert_eq!(subject_identifier(line), None, "{line}");
        }
    }
}
