// SPDX-FileCopyrightText: nexB Inc. and others
// ScanCode is a trademark of nexB Inc.
// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0
// Derived from ScanCode Toolkit (Apache-2.0); modified. See NOTICE.

//! Parser for OCaml OPAM package manager manifests.
//!
//! Extracts package metadata and dependencies from OPAM files used by the
//! OCaml ecosystem.
//!
//! # Supported Formats
//! - *.opam files (OPAM package manifests)
//! - opam files without extension
//!
//! # Key Features
//! - Field-based parsing of OPAM's custom format (key: value)
//! - Author and maintainer extraction with email parsing
//! - Dependency flags derived from `build`, `with-test` and related filters
//! - URL extraction for source archives, homepage, repository
//! - License statement extraction
//! - Checksum extraction (sha1, md5, sha256, sha512)
//!
//! # Implementation Notes
//! - OPAM format uses custom syntax, not JSON/YAML/TOML
//! - Strings can be quoted or unquoted
//! - Lists use bracket notation: [item1 item2], on one line or several
//! - Multi-line strings use three-quote notation: """..."""

use std::borrow::Cow;
use std::path::Path;
use std::sync::LazyLock;

use crate::parser_warn as warn;
use regex::Regex;

use super::metadata::ParserMetadata;
use crate::models::{
    DatasourceId, Dependency, Md5Digest, PackageData, PackageType, Party, PartyType, Sha1Digest,
    Sha256Digest, Sha512Digest,
};
use crate::parsers::PackageParser;
use crate::parsers::utils::{
    MAX_ITERATION_COUNT, read_file_to_string, split_name_email, truncate_field,
};

use super::license_normalization::{
    DeclaredLicenseMatchMetadata, build_declared_license_data,
    build_declared_license_data_from_pair, combine_normalized_licenses,
    normalize_declared_name_and_url, normalize_spdx_declared_license, normalize_spdx_expression,
};
use super::opam_filter::dependency_flags;

/// Parser for OCaml OPAM package manifest files.
///
/// Handles the OPAM file format used by the OCaml package manager.
/// Reference: <https://opam.ocaml.org/doc/Manual.html#Common-file-format>
pub struct OpamParser;

impl PackageParser for OpamParser {
    const PACKAGE_TYPE: PackageType = PackageType::Opam;

    fn metadata() -> Vec<ParserMetadata> {
        vec![ParserMetadata {
            description: "OCaml OPAM package manifest",
            file_patterns: &["**/*.opam", "**/opam"],
            package_type: "opam",
            primary_language: "OCaml",
            documentation_url: Some("https://opam.ocaml.org/doc/Manual.html"),
        }]
    }

    fn is_match(path: &Path) -> bool {
        path.file_name().is_some_and(|name| {
            name.to_string_lossy().ends_with(".opam") || name.to_string_lossy() == "opam"
        })
    }

    fn extract_packages(path: &Path) -> Vec<PackageData> {
        let identity = PathIdentity::from_path(path);
        vec![match read_file_to_string(path, None) {
            Ok(text) => parse_opam(&text, identity),
            Err(e) => {
                warn!("Failed to read OPAM file {:?}: {}", path, e);
                default_package_data()
            }
        }]
    }
}

/// The package a manifest's location names, for manifests that omit `name:` and `version:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathIdentity<'a> {
    name: &'a str,
    version: Option<&'a str>,
}

impl<'a> PathIdentity<'a> {
    /// Read `<name>.opam`, or `<name>/<name>.<version>/opam` as laid out by opam repositories.
    fn from_path(path: &'a Path) -> Option<Self> {
        let file_name = path.file_name()?.to_str()?;
        if let Some(stem) = file_name.strip_suffix(".opam") {
            return (!stem.is_empty()).then_some(Self {
                name: stem,
                version: None,
            });
        }
        if file_name != "opam" {
            return None;
        }
        let mut ancestors = path.parent()?.ancestors();
        let package_dir = ancestors.next()?.file_name()?.to_str()?;
        let name_dir = ancestors.next()?.file_name()?.to_str()?;
        // Package names hold no dot, so the first one starts the version.
        let (name, version) = package_dir.split_once('.')?;
        (name == name_dir && !version.is_empty() && is_package_name(name)).then_some(Self {
            name,
            version: Some(version),
        })
    }
}

/// Opam package names: letters, digits, `-`, `_` and `+`, with at least one letter.
fn is_package_name(name: &str) -> bool {
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+'))
        && name.chars().any(|c| c.is_ascii_alphabetic())
}

/// Parsed OPAM file data
#[derive(Debug, Default)]
struct OpamData {
    name: Option<String>,
    version: Option<String>,
    synopsis: Option<String>,
    description: Option<String>,
    homepage: Option<String>,
    dev_repo: Option<String>,
    bug_reports: Option<String>,
    src: Option<String>,
    authors: Vec<String>,
    maintainers: Vec<String>,
    licenses: Vec<String>,
    sha1: Option<Sha1Digest>,
    md5: Option<Md5Digest>,
    sha256: Option<Sha256Digest>,
    sha512: Option<Sha512Digest>,
    dependencies: Vec<ValueString>, // package names and their `{...}` filters
}

fn default_package_data() -> PackageData {
    PackageData {
        package_type: Some(OpamParser::PACKAGE_TYPE),
        primary_language: Some("Ocaml".to_string()),
        datasource_id: Some(DatasourceId::OpamFile),
        ..Default::default()
    }
}

/// Parse an OPAM file from text content
fn parse_opam(text: &str, identity: Option<PathIdentity>) -> PackageData {
    let mut opam_data = parse_opam_data(text);

    // Most opam manifests omit `name:` and `version:`; their location names the package.
    let name = opam_data
        .name
        .clone()
        .or_else(|| identity.map(|identity| identity.name.to_string()));
    if opam_data.version.is_none() && name.as_deref() == identity.map(|identity| identity.name) {
        opam_data.version = identity
            .and_then(|identity| identity.version)
            .map(str::to_string);
    }

    let description = build_description(&opam_data.synopsis, &opam_data.description);
    let parties = extract_parties(&opam_data.authors, &opam_data.maintainers);
    let dependencies = extract_dependencies(&opam_data.dependencies);

    let (repository_homepage_url, api_data_url, purl) = build_opam_urls(&name, &opam_data.version);
    let license_statement = join_licenses(&opam_data.licenses);
    let (declared_license_expression, declared_license_expression_spdx, license_detections) =
        match license_statement.as_deref() {
            Some(statement) if opam_data.licenses.len() > 1 => {
                normalize_opam_license_list(&opam_data.licenses, statement)
            }
            statement => normalize_opam_declared_license(statement),
        };

    PackageData {
        package_type: Some(OpamParser::PACKAGE_TYPE),
        namespace: None,
        name,
        version: opam_data.version,
        qualifiers: None,
        subpath: None,
        primary_language: Some("Ocaml".to_string()),
        description,
        release_date: None,
        parties,
        keywords: Vec::new(),
        homepage_url: opam_data.homepage,
        download_url: opam_data.src,
        size: None,
        sha1: opam_data.sha1,
        md5: opam_data.md5,
        sha256: opam_data.sha256,
        sha512: opam_data.sha512,
        bug_tracking_url: opam_data.bug_reports,
        code_view_url: None,
        vcs_url: opam_data.dev_repo,
        copyright: None,
        holder: None,
        declared_license_expression,
        declared_license_expression_spdx,
        license_detections,
        other_license_expression: None,
        other_license_expression_spdx: None,
        other_license_detections: Vec::new(),
        extracted_license_statement: license_statement,
        notice_text: None,
        source_packages: Vec::new(),
        file_references: Vec::new(),
        is_private: false,
        is_virtual: false,
        extra_data: None,
        dependencies,
        repository_homepage_url,
        repository_download_url: None,
        api_data_url,
        datasource_id: Some(DatasourceId::OpamFile),
        purl,
    }
}

fn normalize_opam_declared_license(
    statement: Option<&str>,
) -> (
    Option<String>,
    Option<String>,
    Vec<crate::models::LicenseDetection>,
) {
    let Some(statement) = statement.map(str::trim).filter(|value| !value.is_empty()) else {
        return super::license_normalization::empty_declared_license_data();
    };

    match statement {
        "GPL-2.0-only" => build_declared_license_data_from_pair(
            "gpl-2.0",
            "GPL-2.0-only",
            DeclaredLicenseMatchMetadata::single_line(statement),
        ),
        "GPL-3.0-only" => build_declared_license_data_from_pair(
            "gpl-3.0",
            "GPL-3.0-only",
            DeclaredLicenseMatchMetadata::single_line(statement),
        ),
        "LGPL-3.0-only with OCaml-LGPL-linking-exception" => build_declared_license_data_from_pair(
            "lgpl-3.0 WITH ocaml-lgpl-linking-exception",
            "LGPL-3.0-only WITH OCaml-LGPL-linking-exception",
            DeclaredLicenseMatchMetadata::single_line(statement),
        ),
        _ => normalize_spdx_declared_license(Some(statement)),
    }
}

/// Normalize entries one by one, so an unrecognized one cannot hide the others.
fn normalize_opam_license_list(
    licenses: &[String],
    statement: &str,
) -> (
    Option<String>,
    Option<String>,
    Vec<crate::models::LicenseDetection>,
) {
    let operands = licenses
        .iter()
        .map(|license| {
            normalize_spdx_expression(license)
                .unwrap_or_else(|| normalize_declared_name_and_url(Some(license), None))
        })
        .collect();

    match combine_normalized_licenses(operands, " AND ") {
        Some(normalized) => build_declared_license_data(
            normalized,
            DeclaredLicenseMatchMetadata::single_line(statement),
        ),
        None => super::license_normalization::empty_declared_license_data(),
    }
}

fn build_opam_urls(
    name: &Option<String>,
    version: &Option<String>,
) -> (Option<String>, Option<String>, Option<String>) {
    let repository_homepage_url = name
        .as_ref()
        .map(|n| format!("https://opam.ocaml.org/packages/{}", n));

    let api_data_url = match (name, version) {
        (Some(n), Some(v)) => Some(format!(
            "https://github.com/ocaml/opam-repository/blob/master/packages/{}/{}.{}/opam",
            n, n, v
        )),
        _ => None,
    };

    let purl = name
        .as_deref()
        .and_then(|n| crate::parsers::utils::simple_purl("opam", n, version.as_deref()));

    (repository_homepage_url, api_data_url, purl)
}

/// One manifest line, flagged when it continues a string opened on an earlier line.
#[derive(Debug, Clone, Copy)]
struct Line<'a> {
    text: &'a str,
    in_string: bool,
}

/// Parse OPAM file text into structured data
fn parse_opam_data(text: &str) -> OpamData {
    let mut data = OpamData::default();
    let (text, in_string) = strip_comments(text);
    let lines: Vec<Line> = text
        .lines()
        .enumerate()
        .map(|(number, text)| Line {
            text,
            in_string: in_string.get(number) == Some(&true),
        })
        .collect();
    let mut i = 0;
    let mut iteration_count: usize = 0;

    while i < lines.len() {
        iteration_count += 1;
        if iteration_count > MAX_ITERATION_COUNT {
            warn!("parse_opam_data: exceeded MAX_ITERATION_COUNT, breaking");
            break;
        }
        let Line {
            text: line,
            in_string,
        } = lines[i];
        // Text inside a string, even of a field that is not read, never starts a field.
        if in_string {
            i += 1;
            continue;
        }

        // `extra-source` sections describe patches and side files, not the package archive.
        if let Some(section) = strip_section_keyword(line, "extra-source") {
            scan_value(&lines, &mut i, section, starts_section);
        } else {
            let mut fields = split_url_fields(line);
            let last = fields.pop().unwrap_or(line);
            // Only the last field on a line can continue onto the following ones.
            for field in fields {
                read_field(field, &lines[..=i], &mut { i }, &mut data);
            }
            read_field(last, &lines, &mut i, &mut data);
        }

        i += 1;
    }

    data
}

/// Read the field starting with `line`, advancing `i` past any lines its value continues onto.
fn read_field(line: &str, lines: &[Line], i: &mut usize, data: &mut OpamData) {
    let Some((key, value)) = parse_key_value(line) else {
        return;
    };
    match key.as_str() {
        "name" => data.name = parse_string(lines, i, &value),
        "version" => data.version = parse_string(lines, i, &value),
        "synopsis" => data.synopsis = parse_string(lines, i, &value),
        "description" => data.description = parse_string(lines, i, &value),
        "homepage" => data.homepage = parse_string(lines, i, &value),
        "dev-repo" => data.dev_repo = parse_string(lines, i, &value),
        "bug-reports" => data.bug_reports = parse_string(lines, i, &value),
        // `archive` and `http` are spellings of `src` that opam still reads.
        "src" | "archive" | "http" => data.src = parse_string(lines, i, &value),
        "license" => data.licenses = parse_string_list(lines, i, &value),
        // opam reads `author` as an alias of `authors`.
        "authors" | "author" => data.authors = parse_string_list(lines, i, &value),
        "maintainer" => data.maintainers = parse_string_list(lines, i, &value),
        "depends" => data.dependencies = parse_dependencies(lines, i, &value),
        "checksum" => parse_checksums(lines, i, &value, data),
        _ => {}
    }
}

/// Blank comments and flag the lines that start inside a string; malformed text stays unchanged.
fn strip_comments(text: &str) -> (Cow<'_, str>, Vec<bool>) {
    let mut stripped = String::with_capacity(text.len());
    let mut rest = text;
    let mut delimiter: Option<&str> = None;
    let mut depth: usize = 0;
    let mut in_string = vec![false];

    while let Some(ch) = rest.chars().next() {
        let mut width = ch.len_utf8();
        if depth > 0 {
            if rest.starts_with("*)") {
                depth -= 1;
                width = 2;
            } else if rest.starts_with("(*") {
                depth += 1;
                width = 2;
            } else if ch == '\n' {
                stripped.push(ch);
            }
        } else if let Some(open) = delimiter {
            if rest.starts_with(open) {
                width = open.len();
                delimiter = None;
            } else if ch == '\\' {
                width += rest[width..].chars().next().map_or(0, char::len_utf8);
            }
            stripped.push_str(&rest[..width]);
        } else if ch == '#' {
            width = rest.find('\n').unwrap_or(rest.len());
        } else if rest.starts_with("(*") {
            depth = 1;
            width = 2;
            stripped.push(' ');
        } else {
            if ch == '"' {
                let open = if rest.starts_with(TRIPLE_QUOTE) {
                    TRIPLE_QUOTE
                } else {
                    "\""
                };
                width = open.len();
                delimiter = Some(open);
            }
            stripped.push_str(&rest[..width]);
        }
        // A comment keeps its newlines, and an escape may consume one.
        if rest[..width].ends_with('\n') {
            in_string.push(delimiter.is_some());
        }
        rest = &rest[width..];
    }

    if depth > 0 || delimiter.is_some() {
        (Cow::Borrowed(text), Vec::new())
    } else {
        (Cow::Owned(stripped), in_string)
    }
}

const URL_SECTION_KEYS: [&str; 5] = ["src", "archive", "http", "checksum", "mirrors"];

/// Split a line of the `url` section into its fields, which may all share that line.
fn split_url_fields(line: &str) -> Vec<&str> {
    let starts_url_key = |text: &str| {
        URL_SECTION_KEYS.iter().any(|key| {
            text.strip_prefix(key)
                .is_some_and(|rest| rest.trim_start().starts_with(':'))
        })
    };
    let trimmed = line.trim_start();
    let body = strip_section_keyword(trimmed, "url")
        .unwrap_or(trimmed)
        .trim_start();
    let body = body.strip_prefix('{').map_or(body, str::trim_start);
    // A line opening with a string may be the value of a key on the line before.
    let continues_value = body.starts_with('"');
    if !starts_url_key(body) && !continues_value {
        return vec![line];
    }

    let mut fields = Vec::new();
    let mut start = 0;
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut separated = true;
    for (at, ch) in body.char_indices() {
        if in_string {
            in_string = ch != '"' || escaped;
            escaped = ch == '\\' && !escaped;
            separated = !in_string;
            continue;
        }
        if ch == '#' || body[at..].starts_with("(*") {
            break;
        }
        if separated && depth == 0 && at > start && starts_url_key(&body[at..]) {
            fields.push(&body[start..at]);
            start = at;
        }
        match ch {
            '"' => in_string = true,
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        separated = ch.is_whitespace() || ch == ']';
    }
    if continues_value && fields.is_empty() {
        return vec![line];
    }
    fields.push(&body[start..]);
    fields
}

/// Parse a key: value line
fn parse_key_value(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    if let Some(colon_pos) = line.find(':') {
        let key = line[..colon_pos].trim().to_string();
        let value = line[colon_pos + 1..].trim().to_string();
        Some((key, value))
    } else {
        None
    }
}

/// Clean a value by removing quotes and brackets
fn clean_value(value: &str) -> Option<String> {
    let cleaned = value
        .trim()
        .trim_matches('"')
        .trim_matches('[')
        .trim_matches(']')
        .trim();

    if cleaned.is_empty() {
        None
    } else {
        Some(truncate_field(cleaned.to_string()))
    }
}

/// A string within a field value, with the `{...}` block directly following it.
#[derive(Debug)]
struct ValueString {
    text: String,
    filter: Option<String>,
}

const TRIPLE_QUOTE: &str = "\"\"\"";

/// Quote- and comment-aware reader for a string, formula, or `[...]` list value.
#[derive(Default)]
struct ValueScanner {
    strings: Vec<ValueString>,
    text: String,
    delimiter: Option<&'static str>,
    /// The current line ended in a backslash, which joins it to the next.
    continued: bool,
    comment_depth: usize,
    nesting: usize,
    brace_depth: usize,
    filter: String,
    filter_target: Option<usize>,
    can_filter: bool,
    started: bool,
    bracketed: bool,
    dangling_operator: bool,
    /// An unbracketed value that is whole unless a later line continues it.
    complete: bool,
    refused: bool,
    closed: bool,
}

impl ValueScanner {
    fn scan_line(&mut self, line: &str) {
        let mut rest = line;
        while !self.closed && !self.refused {
            let Some(ch) = rest.chars().next() else {
                break;
            };
            let mut width = ch.len_utf8();
            let in_filter = self.brace_depth > 0;

            if self.comment_depth > 0 {
                if rest.starts_with("*)") {
                    self.comment_depth -= 1;
                    width = 2;
                } else if rest.starts_with("(*") {
                    self.comment_depth += 1;
                    width = 2;
                }
                rest = &rest[width..];
                continue;
            }

            if let Some(delimiter) = self.delimiter {
                if rest.starts_with(delimiter) {
                    width = delimiter.len();
                    self.end_string();
                } else if ch == '\\' {
                    if let Some(escaped) = rest[width..].chars().next() {
                        width += escaped.len_utf8();
                        if !matches!(escaped, '"' | '\\') {
                            self.text.push(ch);
                        }
                        self.text.push(escaped);
                    } else {
                        self.continued = true;
                    }
                } else {
                    self.text.push(ch);
                }
            } else if ch == '#' {
                break;
            } else if rest.starts_with("(*") {
                self.comment_depth = 1;
                rest = &rest[2..];
                continue;
            } else if !ch.is_whitespace() {
                if !self.started {
                    if !matches!(ch, '[' | '(' | '"') {
                        self.refused = true;
                        break;
                    }
                    self.started = true;
                    self.bracketed = ch == '[';
                } else if self.complete && !matches!(ch, '{' | '&' | '|') {
                    self.refused = true;
                    break;
                }
                self.dangling_operator = !in_filter && matches!(ch, '&' | '|');
                let can_filter = std::mem::take(&mut self.can_filter);
                match ch {
                    '"' => {
                        let delimiter = if rest.starts_with(TRIPLE_QUOTE) {
                            TRIPLE_QUOTE
                        } else {
                            "\""
                        };
                        width = delimiter.len();
                        self.delimiter = Some(delimiter);
                    }
                    '{' => {
                        if !in_filter {
                            self.filter.clear();
                            self.filter_target =
                                self.strings.len().checked_sub(1).filter(|_| can_filter);
                        }
                        self.brace_depth += 1;
                    }
                    '}' => self.brace_depth = self.brace_depth.saturating_sub(1),
                    '[' => self.nesting += 1,
                    ']' => {
                        self.nesting = self.nesting.saturating_sub(1);
                        self.closed = self.bracketed && self.nesting == 0;
                    }
                    '(' if !in_filter => self.nesting += 1,
                    ')' if !in_filter => self.nesting = self.nesting.saturating_sub(1),
                    _ => {}
                }
            }

            if in_filter || self.brace_depth > 0 {
                self.filter.push_str(&rest[..width]);
                if self.brace_depth == 0 {
                    self.end_filter();
                }
            }
            self.complete = self.is_whole();
            rest = &rest[width..];
        }
    }

    fn end_string(&mut self) {
        self.delimiter = None;
        let text = std::mem::take(&mut self.text);
        if self.brace_depth == 0 && self.strings.len() < MAX_ITERATION_COUNT {
            self.strings.push(ValueString { text, filter: None });
            self.can_filter = true;
        }
    }

    fn end_filter(&mut self) {
        if let Some(target) = self.filter_target.take() {
            self.strings[target].filter = Some(std::mem::take(&mut self.filter));
        }
    }

    fn end_line(&mut self) {
        if !std::mem::take(&mut self.continued) && self.delimiter.is_some() {
            self.text.push(' ');
        }
        if self.brace_depth > 0 && !self.filter.ends_with(' ') {
            self.filter.push(' ');
        }
    }

    fn is_whole(&self) -> bool {
        self.started
            && !self.bracketed
            && !self.dangling_operator
            && self.nesting == 0
            && self.brace_depth == 0
            && self.delimiter.is_none()
    }
}

/// The rest of a line that opens a `keyword` section.
fn strip_section_keyword<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    line.trim_start().strip_prefix(keyword).filter(|rest| {
        rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || c == '"' || c == '{')
    })
}

/// Whether a line opens a section, which no unclosed section can legitimately contain.
fn starts_section(line: &str) -> bool {
    ["url", "extra-source"]
        .iter()
        .any(|keyword| strip_section_keyword(line, keyword).is_some())
}

/// Whether a line opens a new field, which no unclosed value can legitimately contain.
fn starts_field(line: &str) -> bool {
    let line = line.trim_start();
    let ident_end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .unwrap_or(line.len());
    line.starts_with(|c: char| c.is_ascii_alphabetic())
        && line[ident_end..]
            .trim_start()
            .strip_prefix(':')
            // This excludes `package:variable` references inside filters.
            .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t', '[', '"']))
}

/// Read a string, formula, or list value from line `*i` on; `None` means that line holds something else.
fn scan_value(
    lines: &[Line],
    i: &mut usize,
    first_value: &str,
    is_boundary: fn(&str) -> bool,
) -> Option<Vec<ValueString>> {
    let mut scanner = ValueScanner::default();
    let mut end = *i;
    scanner.scan_line(first_value);
    if scanner.refused && !scanner.started {
        return None;
    }
    scanner.end_line();

    while !scanner.closed {
        let Some(line) = lines.get(end + 1) else {
            break;
        };
        if !line.in_string
            && scanner.comment_depth == 0
            && scanner.delimiter != Some(TRIPLE_QUOTE)
            && is_boundary(line.text)
        {
            break;
        }
        if end - *i >= MAX_ITERATION_COUNT {
            warn!("scan_value: exceeded MAX_ITERATION_COUNT, breaking");
            break;
        }
        scanner.scan_line(line.text.trim());
        if scanner.refused {
            break;
        }
        scanner.end_line();
        end += 1;
    }

    if (scanner.started && !scanner.closed && !scanner.complete)
        || (!scanner.started && scanner.comment_depth > 0)
    {
        warn!("Unterminated OPAM value starting on line {}", *i + 1);
        scanner.end_filter();
    }
    // Consuming every line read, whatever the outcome, keeps the whole parse linear.
    *i = end;
    Some(scanner.strings)
}

/// Read a field holding one string or a list of strings.
fn parse_string_list(lines: &[Line], i: &mut usize, first_value: &str) -> Vec<String> {
    match scan_value(lines, i, first_value, starts_field) {
        Some(strings) => strings
            .into_iter()
            .map(|string| string.text.trim().to_string())
            .filter(|text| !text.is_empty())
            .map(truncate_field)
            .collect(),
        None => clean_value(first_value.split('#').next().unwrap_or_default())
            .into_iter()
            .collect(),
    }
}

/// Read a field holding one string, taking the first entry of a list.
fn parse_string(lines: &[Line], i: &mut usize, first_value: &str) -> Option<String> {
    parse_string_list(lines, i, first_value).into_iter().next()
}

/// Combine `license:` entries, which opam defines as a conjunction.
fn join_licenses(licenses: &[String]) -> Option<String> {
    if licenses.len() < 2 {
        return licenses.first().cloned();
    }
    let operands: Vec<String> = licenses
        .iter()
        .map(|license| {
            if license.to_ascii_lowercase().contains(" or ") {
                format!("({license})")
            } else {
                license.clone()
            }
        })
        .collect();
    Some(truncate_field(operands.join(" AND ")))
}

/// Read every package named in a `depends:` formula, with its filter.
fn parse_dependencies(lines: &[Line], i: &mut usize, first_value: &str) -> Vec<ValueString> {
    scan_value(lines, i, first_value, starts_field)
        .unwrap_or_default()
        .into_iter()
        .filter(|string| !string.text.trim().is_empty())
        .collect()
}

/// Extract version constraint from {>= "1.0"} format
fn extract_version_constraint(version_part: &str) -> String {
    static SINGLE_CONSTRAINT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\{\s*([<>=!]+)\s*"([^"]*)"\s*\}"#).expect("valid constraint regex")
    });
    if let Some(caps) = SINGLE_CONSTRAINT.captures(version_part) {
        let op = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let ver = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if !op.is_empty() && !ver.is_empty() {
            return format!("{} {}", op, ver);
        }
    }

    // If regex parsing fails, try to extract raw content
    let content = version_part
        .trim_matches('{')
        .trim_matches('}')
        .trim_matches('"')
        .trim();

    content.replace('"', "")
}

/// Parse `checksum:` entries of the form `algo=hash`
fn parse_checksums(lines: &[Line], i: &mut usize, first_value: &str, data: &mut OpamData) {
    for entry in parse_string_list(lines, i, first_value) {
        let Some((algorithm, digest)) = entry.split_once('=') else {
            continue;
        };
        let digest = digest.trim();
        match algorithm.trim() {
            "sha1" => data.sha1 = Sha1Digest::from_hex(digest).ok(),
            "md5" => data.md5 = Md5Digest::from_hex(digest).ok(),
            "sha256" => data.sha256 = Sha256Digest::from_hex(digest).ok(),
            "sha512" => data.sha512 = Sha512Digest::from_hex(digest).ok(),
            _ => {}
        }
    }
}

/// Build description from synopsis and description
fn build_description(synopsis: &Option<String>, description: &Option<String>) -> Option<String> {
    let parts: Vec<&str> = vec![synopsis.as_deref(), description.as_deref()]
        .into_iter()
        .filter(|p| p.is_some())
        .flatten()
        .collect();

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

/// Extract parties from authors and maintainers
fn extract_parties(authors: &[String], maintainers: &[String]) -> Vec<Party> {
    let authors = authors.iter().map(|entry| build_party(entry, "author"));
    let maintainers = maintainers
        .iter()
        .map(|entry| build_party(entry, "maintainer"));
    authors.chain(maintainers).flatten().collect()
}

/// Split a single `Name <contact>` entry or classify a bare contact; other shapes stay whole.
fn build_party(entry: &str, role: &str) -> Option<Party> {
    let entry = entry.trim();
    let one_contact =
        entry.ends_with('>') && entry.matches('<').count() == 1 && entry.matches('>').count() == 1;
    // Bracketed text that is no address, such as `<then at Inria>`, stays part of the name.
    let is_contact = |contact: &str| {
        let contact = contact.trim();
        contact.is_empty() || is_bare_email(contact) || is_web_url(contact)
    };
    let (name, contact) = if one_contact {
        match split_name_email(entry) {
            (name, Some(contact)) if is_contact(&contact) => (name, Some(contact)),
            _ => (Some(entry.to_string()), None),
        }
    } else if is_bare_email(entry) || is_web_url(entry) {
        (None, Some(entry.to_string()))
    } else {
        (Some(entry.to_string()), None)
    };
    let non_empty = |value: String| {
        let value = value.trim();
        (!value.is_empty()).then(|| truncate_field(value.to_string()))
    };
    let name = name.and_then(non_empty);
    let (url, email) = match contact.and_then(non_empty) {
        Some(contact) if is_web_url(&contact) => (Some(contact), None),
        contact => (None, contact),
    };
    if name.is_none() && email.is_none() && url.is_none() {
        return None;
    }

    Some(Party {
        r#type: Some(PartyType::Person),
        role: Some(role.to_string()),
        name,
        email,
        url,
        organization: None,
        organization_url: None,
        timezone: None,
    })
}

fn is_bare_email(value: &str) -> bool {
    !value.contains(|c: char| c.is_whitespace() || matches!(c, ',' | '<' | '>' | '(' | ':'))
        && value
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
}

fn is_web_url(value: &str) -> bool {
    (value.starts_with("https://") || value.starts_with("http://"))
        && !value.contains(char::is_whitespace)
}

/// Extract dependencies into Dependency objects
fn extract_dependencies(dependencies: &[ValueString]) -> Vec<Dependency> {
    dependencies
        .iter()
        .map(|dependency| {
            let name = truncate_field(dependency.text.clone());
            let filter = dependency.filter.as_deref().map(str::trim);
            let requirement = filter.map(extract_version_constraint).unwrap_or_default();
            let (is_runtime, is_optional) = dependency_flags(filter);
            Dependency {
                purl: crate::parsers::utils::simple_purl("opam", &name, None),
                extracted_requirement: Some(truncate_field(requirement)),
                scope: Some("dependency".to_string()),
                is_runtime,
                is_optional,
                is_pinned: Some(false),
                is_direct: Some(true),
                resolved_package: None,
                extra_data: None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::PackageParser;

    #[test]
    fn test_is_match_with_opam_extension() {
        let path = Path::new("sample.opam");
        assert!(OpamParser::is_match(path));
    }

    #[test]
    fn test_is_match_with_opam_name() {
        let path = Path::new("opam");
        assert!(OpamParser::is_match(path));
    }

    #[test]
    fn test_is_match_with_non_opam() {
        let path = Path::new("sample.txt");
        assert!(!OpamParser::is_match(path));
    }

    #[test]
    fn test_opam_purls_are_encoded_rather_than_formatted() {
        // Names come from a quoted opam field, so anything but a quote reaches the
        // PURL. Splicing them in unencoded produced strings that either failed to
        // parse or silently changed meaning: a `/` became a namespace separator
        // and text after a `#` became a subpath.
        use std::str::FromStr;

        for (name, version, expected) in [
            ("conf gmp", None, "pkg:opam/conf%20gmp"),
            ("ocaml/evil", None, "pkg:opam/ocaml%2Fevil"),
            ("sharp#frag", None, "pkg:opam/sharp%23frag"),
            // Already-percent-encoded text is data, not encoding: the real name is
            // the literal six characters, so it must survive a round trip.
            ("pct%20", None, "pkg:opam/pct%2520"),
            ("my pkg", Some("1.0 beta"), "pkg:opam/my%20pkg@1.0%20beta"),
        ] {
            let purl = crate::parsers::utils::simple_purl("opam", name, version)
                .expect("a non-empty name should yield a purl");
            assert_eq!(purl, expected);

            let parsed = packageurl::PackageUrl::from_str(&purl).expect("purl should parse");
            assert_eq!(parsed.name(), name);
            assert_eq!(parsed.namespace(), None);
            assert_eq!(parsed.subpath(), None);
            assert_eq!(parsed.version(), version);
            assert_eq!(parsed.to_string(), purl, "purl should round-trip");
        }

        assert_eq!(
            crate::parsers::utils::simple_purl("opam", "   ", None),
            None
        );
    }

    #[test]
    fn test_parse_key_value() {
        let (key, value) = parse_key_value("name: \"js_of_ocaml\"").unwrap();
        assert_eq!(key, "name");
        assert_eq!(value, "\"js_of_ocaml\"");
    }

    #[test]
    fn test_clean_value() {
        assert_eq!(
            clean_value("\"js_of_ocaml\""),
            Some("js_of_ocaml".to_string())
        );
        assert_eq!(clean_value("\"\""), None);
    }

    #[test]
    fn test_extract_version_constraint() {
        let result = extract_version_constraint(r#"{>= "4.02.0"}"#);
        assert_eq!(result, ">= 4.02.0");
    }

    fn dependencies_of(package: &PackageData) -> Vec<(&str, &str)> {
        package
            .dependencies
            .iter()
            .map(|dep| {
                (
                    dep.purl.as_deref().unwrap_or_default(),
                    dep.extracted_requirement.as_deref().unwrap_or_default(),
                )
            })
            .collect()
    }

    fn author_names(package: &PackageData) -> Vec<&str> {
        package
            .parties
            .iter()
            .filter(|party| party.role.as_deref() == Some("author"))
            .filter_map(|party| party.name.as_deref())
            .collect()
    }

    #[test]
    fn test_parse_opam_single_line_lists_do_not_swallow_following_fields() {
        let package = parse_opam(
            r#"depends: [ "dune" {>= "2.0.0"} "ocaml" "lwt" {with-test} ]
authors: ["Jane Doe" "John Roe"]
homepage: "https://example.org"
license: "MIT"
"#,
            None,
        );

        assert_eq!(
            dependencies_of(&package),
            [
                ("pkg:opam/dune", ">= 2.0.0"),
                ("pkg:opam/ocaml", ""),
                ("pkg:opam/lwt", "with-test"),
            ]
        );
        assert_eq!(author_names(&package), ["Jane Doe", "John Roe"]);
        assert_eq!(package.homepage_url.as_deref(), Some("https://example.org"));
        assert_eq!(
            package.declared_license_expression_spdx.as_deref(),
            Some("MIT")
        );
    }

    #[test]
    fn test_parse_opam_unbracketed_depends() {
        let package = parse_opam(
            r#"authors: "Jane Doe <jane@example.com>"
depends: "dune" {>= "3.0"} # trailing comment
homepage: "https://example.org"
license: "MIT"
"#,
            None,
        );

        assert_eq!(dependencies_of(&package), [("pkg:opam/dune", ">= 3.0")]);
        assert_eq!(author_names(&package), ["Jane Doe"]);
        assert_eq!(package.homepage_url.as_deref(), Some("https://example.org"));
        assert_eq!(package.extracted_license_statement.as_deref(), Some("MIT"));
    }

    #[test]
    fn test_parse_opam_keeps_items_on_bracket_lines_and_ignores_quoted_or_commented_brackets() {
        let package = parse_opam(
            r#"depends:
[ "ocaml" {>= "4.08" & < "5.0"}
  # comment with ] bracket
  (* block ] comment "ghost" *)
  "dune" {>= "2.0"} # see [1]
  "odd]name"
  "lwt" {
    >= "5.0" &
    with-test
  }
  "last" ]
license: "MIT"
"#,
            None,
        );

        assert_eq!(
            dependencies_of(&package),
            [
                ("pkg:opam/ocaml", ">= 4.08 & < 5.0"),
                ("pkg:opam/dune", ">= 2.0"),
                ("pkg:opam/odd%5Dname", ""),
                ("pkg:opam/lwt", ">= 5.0 & with-test"),
                ("pkg:opam/last", ""),
            ]
        );
        assert_eq!(package.extracted_license_statement.as_deref(), Some("MIT"));
    }

    #[test]
    fn test_parse_opam_reads_every_alternative_of_a_dependency_formula() {
        let package = parse_opam(r#"depends: [ ("lwt" {>= "5.0"} | "async") "dune" ]"#, None);

        assert_eq!(
            dependencies_of(&package),
            [
                ("pkg:opam/lwt", ">= 5.0"),
                ("pkg:opam/async", ""),
                ("pkg:opam/dune", ""),
            ]
        );
    }

    #[test]
    fn test_parse_opam_multiline_and_list_valued_fields() {
        let package = parse_opam(
            r#"authors: [ "A \"Ace\" One"
  "B Two" ] # ] trailing
homepage: [
  "https://example.org"
  "https://mirror.example.org"
]
bug-reports: ["https://example.org/bugs"]
license: [
  "MIT"
  "Apache-2.0 OR ISC"
]
"#,
            None,
        );

        assert_eq!(author_names(&package), [r#"A "Ace" One"#, "B Two"]);
        assert_eq!(package.homepage_url.as_deref(), Some("https://example.org"));
        assert_eq!(
            package.bug_tracking_url.as_deref(),
            Some("https://example.org/bugs")
        );
        assert_eq!(
            package.extracted_license_statement.as_deref(),
            Some("MIT AND (Apache-2.0 OR ISC)")
        );
        assert_eq!(
            package.declared_license_expression_spdx.as_deref(),
            Some("(Apache-2.0 OR ISC) AND MIT")
        );
    }

    #[test]
    fn test_parse_opam_license_list_keeps_entries_beside_an_unrecognized_one() {
        let package = parse_opam(r#"license: ["MIT" "totally custom terms zzz"]"#, None);

        assert_eq!(
            package.extracted_license_statement.as_deref(),
            Some("MIT AND totally custom terms zzz")
        );
        assert_eq!(
            package.declared_license_expression_spdx.as_deref(),
            Some("LicenseRef-scancode-unknown-license-reference AND MIT")
        );
    }

    #[test]
    fn test_parse_opam_takes_archive_source_only_from_the_url_section() {
        let md5 = "b".repeat(32);
        let sha512 = "c".repeat(128);
        let url = format!(
            "url {{\n  src: \"https://example.org/pkg.tar.gz\"\n  checksum: \"md5={md5}\"\n}}\n"
        );
        let extra = format!(
            "extra-source \"fix.patch\" {{\n  src:\n    \"https://example.org/fix.patch\"\n  checksum: [\n    \"sha512={sha512}\"\n  ]\n}}\n"
        );

        for text in [format!("{url}{extra}"), format!("{extra}{url}")] {
            let package = parse_opam(&text, None);

            assert_eq!(
                package.download_url.as_deref(),
                Some("https://example.org/pkg.tar.gz")
            );
            assert_eq!(package.md5, Md5Digest::from_hex(&md5).ok());
            assert_eq!(package.sha512, None);
        }
    }

    #[test]
    fn test_parse_opam_inline_and_commented_checksums() {
        let sha256 = "a".repeat(64);
        let md5 = "b".repeat(32);

        for checksum in [
            format!(r#"checksum: ["sha256={sha256}" "md5={md5}"]"#),
            format!("checksum: [\n    # see [1]\n\n    \"sha256={sha256}\"\n    \"md5={md5}\" ]"),
            format!("checksum:\n    [\"sha256={sha256}\"\n     \"md5={md5}\"]"),
        ] {
            let package = parse_opam(&format!("url {{\n  {checksum}\n}}\n"), None);

            assert_eq!(package.sha256, Sha256Digest::from_hex(&sha256).ok());
            assert_eq!(package.md5, Md5Digest::from_hex(&md5).ok());
        }
    }

    #[test]
    fn test_parse_opam_unterminated_values_stop_at_the_next_field() {
        for depends in [
            "depends: [\n  \"dune\"",
            "depends: [ \"dune\" {>= \"2.0\"",
            "depends: [\n  \"dune\"\n  \"broken",
        ] {
            let package = parse_opam(
                &format!("{depends}\nhomepage: \"https://example.org\"\nlicense: \"MIT\"\n"),
                None,
            );

            assert_eq!(package.dependencies.len(), 1, "{depends}");
            assert_eq!(
                package.dependencies[0].purl.as_deref(),
                Some("pkg:opam/dune")
            );
            assert_eq!(package.homepage_url.as_deref(), Some("https://example.org"));
            assert_eq!(package.extracted_license_statement.as_deref(), Some("MIT"));
        }
    }

    #[test]
    fn test_parse_opam_consumes_unterminated_comments_and_repeated_openers_linearly() {
        for text in [
            "depends: [\n".repeat(50_000),
            "depends: (*\n".repeat(50_000),
            format!("depends: \"\"\"\n{}", "filler\n".repeat(50_000)),
            format!("depends: [ \"\"\n{}", "{ [\n".repeat(50_000)),
        ] {
            assert!(parse_opam(&text, None).dependencies.len() <= 1);
        }
    }

    #[test]
    fn test_parse_opam_continues_unbracketed_formulas_across_lines() {
        for depends in [
            "depends: \"dune\"\n  {>= \"3.0\"}\n  | \"async\"",
            "depends:\n  \"dune\" {>= \"3.0\"} |\n  # alternative\n  \"async\"",
            "depends: \"dune\" {>= \"3.0\"}\n  (* alternative\n *)\n  |\n  \"async\"",
        ] {
            let package = parse_opam(
                &format!("{depends}\nurl {{\n  src: \"https://example.org/a.tgz\"\n}}\n"),
                None,
            );

            assert_eq!(
                dependencies_of(&package),
                [("pkg:opam/dune", ">= 3.0"), ("pkg:opam/async", "")],
                "{depends}"
            );
            assert_eq!(
                package.download_url.as_deref(),
                Some("https://example.org/a.tgz")
            );
        }
    }

    #[test]
    fn test_parse_opam_ignores_braces_in_extra_source_comments_and_strings() {
        let md5 = "b".repeat(32);
        let text = format!(
            "extra-source \"a}}.patch\"\n{{ # }}\n  (* }}\n  *)\n  src: \"https://example.org/a}}\"\n  # }}\n  checksum: \"md5={md5}\"\n}}\nhomepage: \"https://example.org\"\n"
        );
        let package = parse_opam(&text, None);

        assert_eq!(package.download_url, None);
        assert_eq!(package.md5, None);
        assert_eq!(package.homepage_url.as_deref(), Some("https://example.org"));
    }

    #[test]
    fn test_parse_opam_skips_extra_source_however_its_header_is_laid_out() {
        let md5 = "b".repeat(32);
        let body = format!("src: \"https://example.org/fix.patch\"\n  checksum: \"md5={md5}\"");

        for header in [
            "extra-source\t\"fix.patch\" {",
            "extra-source\n\"fix.patch\"\n{",
            "extra-source\"fix.patch\"{",
        ] {
            let package = parse_opam(
                &format!(
                    "{header}\n  {body}\n}} url {{\n  src: \"https://example.org/a.tgz\"\n}}\n"
                ),
                None,
            );

            assert_eq!(
                package.download_url.as_deref(),
                Some("https://example.org/a.tgz"),
                "{header}"
            );
            assert_eq!(package.md5, None, "{header}");
        }
    }

    #[test]
    fn test_parse_opam_does_not_reread_comments_before_an_unusable_value() {
        for tail in ["x", "homepage: \"https://example.org\""] {
            let text = format!(
                "{}{}{tail}\n",
                "depends: (*\n".repeat(40_000),
                "*)\n".repeat(40_000)
            );

            assert!(parse_opam(&text, None).dependencies.is_empty());
        }
    }

    #[test]
    fn test_parse_opam_splits_party_contacts() {
        let parties = extract_parties(
            &[
                "Jane Doe <jane@example.com>".to_string(),
                "John Roe <>".to_string(),
                "A <a@example.com>, B <b@example.com>".to_string(),
                "C <c@example.com> and others".to_string(),
                "D <d@example.com".to_string(),
                "<>".to_string(),
                "Name <then at Inria>".to_string(),
            ],
            &[
                "<team@example.com>".to_string(),
                "solo@example.com".to_string(),
                "The Demo Team".to_string(),
                "https://example.org/issues".to_string(),
                "Bot <https://example.org/bot>".to_string(),
            ],
        );
        let parties: Vec<_> = parties
            .iter()
            .map(|party| {
                (
                    party.name.as_deref(),
                    party.email.as_deref(),
                    party.url.as_deref(),
                )
            })
            .collect();

        assert_eq!(
            parties,
            [
                (Some("Jane Doe"), Some("jane@example.com"), None),
                (Some("John Roe"), None, None),
                (Some("A <a@example.com>, B <b@example.com>"), None, None),
                (Some("C <c@example.com> and others"), None, None),
                (Some("D <d@example.com"), None, None),
                (Some("Name <then at Inria>"), None, None),
                (None, Some("team@example.com"), None),
                (None, Some("solo@example.com"), None),
                (Some("The Demo Team"), None, None),
                (None, None, Some("https://example.org/issues")),
                (Some("Bot"), None, Some("https://example.org/bot")),
            ]
        );
    }

    #[test]
    fn test_path_identity_reads_opam_repository_layout() {
        for (path, expected) in [
            ("sample.opam", Some(("sample", None))),
            (".opam", None),
            ("opam", None),
            ("packages/foo/foo.1.2.3/opam", Some(("foo", Some("1.2.3")))),
            (
                "/repo/packages/conf-g++/conf-g++.1.0/opam",
                Some(("conf-g++", Some("1.0"))),
            ),
            ("packages/foo/bar.1.0/opam", None),
            ("foo.1.0/opam", None),
            ("packages/foo/foo/opam", None),
            ("packages/foo/foo./opam", None),
            ("packages/1.0/1.0.1/opam", None),
            ("packages/foo/foo.1.2.3/other", None),
        ] {
            let identity = PathIdentity::from_path(Path::new(path));
            assert_eq!(
                identity.map(|identity| (identity.name, identity.version)),
                expected,
                "{path}"
            );
        }
    }

    #[test]
    fn test_parse_opam_names_package_after_repository_directory() {
        let identity = PathIdentity::from_path(Path::new("packages/foo/foo.1.2.3/opam"));
        let package = parse_opam("synopsis: \"A foo\"\n", identity);
        assert_eq!(package.name.as_deref(), Some("foo"));
        assert_eq!(package.version.as_deref(), Some("1.2.3"));
        assert_eq!(package.purl.as_deref(), Some("pkg:opam/foo@1.2.3"));

        let package = parse_opam("version: \"2.0\"\n", identity);
        assert_eq!(package.version.as_deref(), Some("2.0"));

        let package = parse_opam("name: \"other\"\n", identity);
        assert_eq!(package.name.as_deref(), Some("other"));
        assert_eq!(package.version, None);
    }

    #[test]
    fn test_parse_opam_reads_singular_author_and_http_source() {
        let package = parse_opam(
            r#"author: "Jane Doe <jane@example.com>"
url {
  http: "https://example.org/pkg.tbz"
  checksum: "md5=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
}
"#,
            None,
        );

        assert_eq!(author_names(&package), ["Jane Doe"]);
        assert_eq!(
            package.download_url.as_deref(),
            Some("https://example.org/pkg.tbz")
        );
        assert_eq!(
            package.md5,
            Md5Digest::from_hex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").ok()
        );
    }

    #[test]
    fn test_parse_opam_reads_fields_following_a_value_on_the_next_line() {
        let md5 = "b".repeat(32);
        for text in [
            format!(
                "url {{\n  src:\n    \"https://example.org/a.tgz\" checksum: [\"md5={md5}\"]\n}}\n"
            ),
            format!(
                "url {{\n  src:\n    \"https://example.org/a.tgz\"\n  checksum: [\"md5={md5}\"]\n}}\n"
            ),
            format!(
                "url {{\n  http:\n    \"https://example.org/a.tgz\" checksum: \"md5={md5}\"\n}}\n"
            ),
        ] {
            let package = parse_opam(&text, None);

            assert_eq!(
                package.download_url.as_deref(),
                Some("https://example.org/a.tgz"),
                "{text}"
            );
            assert_eq!(package.md5, Md5Digest::from_hex(&md5).ok(), "{text}");
        }
    }

    #[test]
    fn test_parse_opam_scalar_fields_ignore_comments_and_may_start_on_the_next_line() {
        let package = parse_opam(
            r#"name: "demo" # name
version: "1.0" (* release *)
synopsis:
  # about
  "Demo # not a comment \
  (* either *)"
description: "Longer text" # more
dev-repo: "git+https://example.org/demo.git#main" # mirror
url {
  src: "https://example.org/demo.tgz" (* archive *)
}
"#,
            None,
        );

        assert_eq!(package.purl.as_deref(), Some("pkg:opam/demo@1.0"));
        assert_eq!(
            package.description.as_deref(),
            Some("Demo # not a comment (* either *)\nLonger text")
        );
        assert_eq!(
            package.vcs_url.as_deref(),
            Some("git+https://example.org/demo.git#main")
        );
        assert_eq!(
            package.download_url.as_deref(),
            Some("https://example.org/demo.tgz")
        );
    }

    #[test]
    fn test_parse_opam_skips_fields_inside_block_comments() {
        let package = parse_opam(
            r#"homepage: "https://example.org"
(* outer (* nested *)
homepage: "https://commented.example.org"
license: "GPL-3.0-only"
depends: [ "ghost" ]
*)
depends: [ "dune" ] (*
version: "9.9"
*)
description: """
(* quoted, so kept *)
"""
"#,
            None,
        );

        assert_eq!(package.homepage_url.as_deref(), Some("https://example.org"));
        assert_eq!(package.extracted_license_statement, None);
        assert_eq!(package.version, None);
        assert_eq!(dependencies_of(&package), [("pkg:opam/dune", "")]);
        assert_eq!(
            package.description.as_deref(),
            Some("(* quoted, so kept *)")
        );
    }

    #[test]
    fn test_parse_opam_never_reads_fields_from_inside_a_multiline_string() {
        let package = parse_opam(
            r#"authors: ["Example team
homepage: https://example.org/team
"]
post-messages: """
bug-reports: "https://example.org/in-a-message"
url { src: "https://example.org/in-a-message.tgz" }
"""
x-note: "joined \
version: 9"
license: "MIT"
"#,
            None,
        );

        assert_eq!(
            author_names(&package),
            ["Example team homepage: https://example.org/team"]
        );
        assert_eq!(package.homepage_url, None);
        assert_eq!(package.bug_tracking_url, None);
        assert_eq!(package.download_url, None);
        assert_eq!(package.version, None);
        assert_eq!(package.extracted_license_statement.as_deref(), Some("MIT"));
    }

    #[test]
    fn test_parse_opam_reads_archive_and_url_sections_sharing_lines() {
        let md5 = "b".repeat(32);
        let fields = format!(r#"checksum: ["md5={md5}"]"#);

        for url in [
            format!(r#"url {{ src: "https://example.org/a.tgz" {fields} }}"#),
            format!(r#"url{{archive:"https://example.org/a.tgz" {fields}}}"#),
            format!("url {{ {fields}\n  archive: \"https://example.org/a.tgz\" }}"),
            format!("url\n{{ src: \"https://example.org/a.tgz\" {fields} }}"),
            format!("url {{\n  src: \"https://example.org/a.tgz\" {fields}\n}}"),
        ] {
            let package = parse_opam(&format!("{url}\nlicense: \"MIT\"\n"), None);

            assert_eq!(
                package.download_url.as_deref(),
                Some("https://example.org/a.tgz"),
                "{url}"
            );
            assert_eq!(package.md5, Md5Digest::from_hex(&md5).ok(), "{url}");
            assert_eq!(package.extracted_license_statement.as_deref(), Some("MIT"));
        }
    }

    #[test]
    fn test_split_url_fields_ignores_keys_inside_strings_and_comments() {
        assert_eq!(
            split_url_fields(r#"url { src: "a src: \" checksum: b" } # src: "c""#),
            [r#"src: "a src: \" checksum: b" } # src: "c""#]
        );
        for line in [r#"homepage: "x" src: "y""#, r#"url homepage: "x""#, "url {"] {
            assert_eq!(split_url_fields(line), [line]);
        }
    }

    #[test]
    fn test_parse_opam_dependency_flags_follow_filters() {
        let package = parse_opam(
            r#"depends: [
  "dune" {>= "3.0"}
  "ocamlfind" {build}
  "alcotest" {with-test & >= "1.0"}
  "autoconf" {dev}
]
"#,
            None,
        );
        let flags: Vec<_> = package
            .dependencies
            .iter()
            .map(|dep| (dep.is_runtime, dep.is_optional))
            .collect();

        assert_eq!(
            flags,
            [
                (Some(true), Some(false)),
                (Some(false), Some(false)),
                (Some(false), Some(true)),
                (None, None),
            ]
        );
    }

    #[test]
    fn test_starts_field_ignores_package_variables() {
        assert!(starts_field("homepage: \"x\""));
        assert!(starts_field("depends:["));
        assert!(!starts_field("ocaml:version >= \"5.0\""));
        assert!(!starts_field("\"dune\" {>= \"2.0\"}"));
    }

    #[test]
    fn test_build_description() {
        let synopsis = Some("Short description".to_string());
        let description = Some("Long description".to_string());
        let result = build_description(&synopsis, &description);
        assert_eq!(
            result,
            Some("Short description\nLong description".to_string())
        );
    }

    #[test]
    fn test_parse_opam_keeps_fields_after_single_line_description() {
        let package = parse_opam(
            r#"opam-version: "2.0"
name: "dune-rpc"
version: "3.23.0"
description: "Library to connect and control a running dune instance"
maintainer: ["Jane Street Group, LLC <opensource@janestreet.com>"]
authors: ["Jane Street Group, LLC <opensource@janestreet.com>"]
license: "MIT"
homepage: "https://github.com/ocaml/dune"
bug-reports: "https://github.com/ocaml/dune/issues"
depends: [
  "dune" {>= "3.23"}
  "ocamlc-loc"
  "stdune" {= version}
  "odoc" {with-doc}
]
dev-repo: "git+https://github.com/ocaml/dune.git"
"#,
            None,
        );

        assert_eq!(package.name.as_deref(), Some("dune-rpc"));
        assert_eq!(package.version.as_deref(), Some("3.23.0"));
        assert_eq!(
            package.description.as_deref(),
            Some("Library to connect and control a running dune instance")
        );
        assert_eq!(
            package.homepage_url.as_deref(),
            Some("https://github.com/ocaml/dune")
        );
        assert_eq!(
            package.bug_tracking_url.as_deref(),
            Some("https://github.com/ocaml/dune/issues")
        );
        assert_eq!(
            package.vcs_url.as_deref(),
            Some("git+https://github.com/ocaml/dune.git")
        );
        assert_eq!(
            package.declared_license_expression_spdx.as_deref(),
            Some("MIT")
        );
        assert_eq!(package.dependencies.len(), 4);
        assert_eq!(
            package.dependencies[0].purl.as_deref(),
            Some("pkg:opam/dune")
        );
        assert_eq!(
            package.dependencies[0].extracted_requirement.as_deref(),
            Some(">= 3.23")
        );
        assert_eq!(
            package.dependencies[2].extracted_requirement.as_deref(),
            Some("= version")
        );
        assert_eq!(
            package.dependencies[3].extracted_requirement.as_deref(),
            Some("with-doc")
        );
    }

    #[test]
    fn test_parse_opam_keeps_fields_after_next_line_description() {
        let package = parse_opam(
            r#"opam-version: "2.0"
name: "chrome-trace"
version: "3.23.0"
description:
  "This library offers no backwards compatibility guarantees. Use at your own risk."
maintainer: ["Jane Street Group, LLC <opensource@janestreet.com>"]
license: "MIT"
depends: [
  "dune" {>= "3.23"}
  "ocaml" {>= "4.14"}
  "odoc" {with-doc}
]
dev-repo: "git+https://github.com/ocaml/dune.git"
"#,
            None,
        );

        assert_eq!(package.name.as_deref(), Some("chrome-trace"));
        assert_eq!(
            package.description.as_deref(),
            Some(
                "This library offers no backwards compatibility guarantees. Use at your own risk."
            )
        );
        assert_eq!(
            package.vcs_url.as_deref(),
            Some("git+https://github.com/ocaml/dune.git")
        );
        assert_eq!(package.dependencies.len(), 3);
        assert_eq!(
            package.dependencies[1].purl.as_deref(),
            Some("pkg:opam/ocaml")
        );
        assert_eq!(
            package.dependencies[1].extracted_requirement.as_deref(),
            Some(">= 4.14")
        );
        assert_eq!(
            package.dependencies[2].extracted_requirement.as_deref(),
            Some("with-doc")
        );
    }

    #[test]
    fn test_parse_opam_reads_multiline_quoted_description_in_full() {
        for description in [
            "description: \"\nSaid \\\"hi\\\"\nto all.\n\"",
            "description: \"Said \\\"hi\\\"\nto all.\"",
            "description:\n  \"Said \\\"hi\\\"\n  to all.\"",
            "description: \"\"\"\nSaid \"hi\"\nto all.\n\"\"\"",
        ] {
            let package = parse_opam(&format!("{description}\nversion: \"1\"\n"), None);

            assert_eq!(
                package.description.as_deref(),
                Some("Said \"hi\" to all."),
                "{description}"
            );
            assert_eq!(package.version.as_deref(), Some("1"));
        }
    }

    #[test]
    fn test_extract_parties() {
        let authors = vec!["Author One".to_string()];
        let maintainers = vec!["maintainer@example.com".to_string()];
        let parties = extract_parties(&authors, &maintainers);

        assert_eq!(parties.len(), 2);
        assert_eq!(parties[0].name, Some("Author One".to_string()));
        assert_eq!(parties[0].role, Some("author".to_string()));
        assert_eq!(parties[1].email, Some("maintainer@example.com".to_string()));
        assert_eq!(parties[1].role, Some("maintainer".to_string()));
    }

    #[test]
    fn test_normalize_opam_declared_license_preserves_scancode_style_expression() {
        let (declared, declared_spdx, detections) = normalize_opam_declared_license(Some(
            "LGPL-3.0-only with OCaml-LGPL-linking-exception",
        ));

        assert_eq!(
            declared.as_deref(),
            Some("lgpl-3.0 WITH ocaml-lgpl-linking-exception")
        );
        assert_eq!(
            declared_spdx.as_deref(),
            Some("LGPL-3.0-only WITH OCaml-LGPL-linking-exception")
        );
        assert_eq!(detections.len(), 1);
        assert_eq!(
            detections[0].license_expression,
            "lgpl-3.0 WITH ocaml-lgpl-linking-exception"
        );
    }
}
