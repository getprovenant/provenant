// SPDX-FileCopyrightText: nexB Inc. and others
// ScanCode is a trademark of nexB Inc.
// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0
// Derived from ScanCode Toolkit (Apache-2.0); modified. See NOTICE.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{self, Write};
use std::path::Path;

use sha1::{Digest, Sha1};

use crate::license_detection::spdx_exceptions::embedded_spdx_exception_ids;
use crate::output_schema::{
    Output, OutputFileInfo as FileInfo, OutputFileType, OutputLicenseDetection,
    OutputMatch as Match, OutputPackage,
};
use crate::utils::time::{convert_header_timestamp_to_iso_utc, fallback_iso_utc_timestamp};

use super::sbom;
use super::shared::{sorted_files, xml_escape};
use super::spdx_plan::{
    SpdxPackagePlan, inventory_spdx_ids, plan_spdx_packages, primary_package_name,
    sanitize_spdx_package_name,
};
use super::{OutputWriteConfig, SPDX_DOCUMENT_NOTICE};

const DEPENDS_ON_RELATIONSHIP: &str = "http://spdx.org/rdf/terms#relationshipType_dependsOn";

const EMPTY_SHA1_HEX: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";

const WITH_EXCEPTION_REF_PREFIX: &str = "LicenseRef-provenant-";
// Must not be a symbol SPDX tooling already knows as an exception.
const UNATTACHED_EXCEPTION_REF_PREFIX: &str = "LicenseRef-provenant-unattached-";

struct ExtractedLicenseInfo {
    license_id: String,
    name: String,
    extracted_text: String,
    comment: String,
}

pub(crate) fn write_spdx_tag_value(
    output: &Output,
    writer: &mut dyn Write,
    config: &OutputWriteConfig,
) -> io::Result<()> {
    let files = spdx_files(output);
    let inventory = sbom::build_inventory(output);
    let fallback_name = primary_package_name(output, config);
    // Promoted dependencies intentionally own no scanned files; do not treat
    // an empty file list as "no results" when the inventory still has packages.
    if files.is_empty() && inventory.is_empty() {
        writeln!(writer, "# No results for package '{}'.", fallback_name)?;
        return Ok(());
    }

    let plans = plan_spdx_packages(output, &files, config, &inventory);
    let entry_ids = inventory_spdx_ids(&inventory);
    let dependency_edges = sbom::dependency_edges(&inventory, &output.dependencies, &entry_ids);
    let document_namespace = document_namespace_for(output, config);
    let exceptions = SpdxExceptions::load(output)?;
    let extracted_license_infos = spdx_extracted_license_infos(output, &files, &plans, &exceptions);
    let created = spdx_created_timestamp(output);
    let creator = spdx_creator();

    // Global file index → SPDXRef so CONTAINS relationships can point at files.
    let mut file_spdx_ids: HashMap<&str, String> = HashMap::new();
    for (file_index, file) in (1usize..).zip(files.iter()) {
        file_spdx_ids.insert(file.path.as_str(), format!("SPDXRef-{file_index}"));
    }

    writeln!(writer, "## Document Information")?;
    writeln!(writer, "SPDXVersion: SPDX-2.2")?;
    writeln!(writer, "DataLicense: CC0-1.0")?;
    writeln!(writer, "SPDXID: SPDXRef-DOCUMENT")?;
    writeln!(writer, "DocumentName: SPDX Document created by Provenant")?;
    writeln!(writer, "DocumentNamespace: {}", document_namespace)?;
    writeln!(
        writer,
        "DocumentComment: <text>{}</text>",
        sanitize_spdx_text_content(SPDX_DOCUMENT_NOTICE)
    )?;
    writeln!(writer, "## Creation Information")?;
    writeln!(writer, "Creator: {}", creator)?;
    writeln!(writer, "Created: {}", created)?;

    // Tag-value binds a file to the closest preceding package, so each file follows
    // its first owner; further owners rely on the explicit CONTAINS relationships.
    let mut written_files: HashSet<&str> = HashSet::new();
    for plan in plans.iter().filter(|plan| plan.role.files_analyzed()) {
        write_spdx_tag_value_package(writer, plan, &exceptions)?;
        let unwritten: Vec<&FileInfo> = plan
            .files
            .iter()
            .copied()
            .filter(|file| written_files.insert(file.path.as_str()))
            .collect();
        if unwritten.is_empty() {
            continue;
        }
        writeln!(writer, "## File Information")?;
        for file in unwritten {
            if let Some(file_id) = file_spdx_ids.get(file.path.as_str()) {
                write_spdx_tag_value_file(writer, file, file_id, config, &exceptions)?;
            }
        }
    }

    // Promoted dependencies own no files, so they trail every file.
    for plan in plans.iter().filter(|plan| !plan.role.files_analyzed()) {
        write_spdx_tag_value_package(writer, plan, &exceptions)?;
    }

    writeln!(writer, "## Relationships")?;
    for plan in &plans {
        // The document DESCRIBES the scanned subject packages; promoted
        // dependencies are attached to the graph via DEPENDS_ON below instead.
        if plan.role.is_described_by_document() {
            writeln!(
                writer,
                "Relationship: SPDXRef-DOCUMENT DESCRIBES {}",
                plan.spdx_id
            )?;
        }
        for file in &plan.files {
            if let Some(file_id) = file_spdx_ids.get(file.path.as_str()) {
                writeln!(
                    writer,
                    "Relationship: {} CONTAINS {}",
                    plan.spdx_id, file_id
                )?;
            }
        }
    }
    for (owner_id, dependency_ids) in &dependency_edges {
        for dependency_id in dependency_ids {
            writeln!(
                writer,
                "Relationship: {} DEPENDS_ON {}",
                owner_id, dependency_id
            )?;
        }
    }

    if !extracted_license_infos.is_empty() {
        writeln!(writer, "## License Information")?;
        for info in extracted_license_infos {
            writeln!(writer, "LicenseID: {}", info.license_id)?;
            writeln!(
                writer,
                "ExtractedText: <text>{}",
                sanitize_spdx_text_content(&info.extracted_text)
            )?;
            writeln!(writer, "</text>")?;
            writeln!(writer, "LicenseName: {}", info.name)?;
            writeln!(
                writer,
                "LicenseComment: <text>{}",
                sanitize_spdx_text_content(&info.comment)
            )?;
            writeln!(writer, "</text>")?;
        }
    }

    Ok(())
}

fn write_spdx_tag_value_file(
    writer: &mut dyn Write,
    file: &FileInfo,
    file_id: &str,
    config: &OutputWriteConfig,
    exceptions: &SpdxExceptions,
) -> io::Result<()> {
    let file_license_info = spdx_file_license_info(file, exceptions);
    let file_license_concluded = spdx_file_license_concluded(file, exceptions);
    writeln!(
        writer,
        "FileName: {}",
        spdx_relative_file_name(&file.path, config.scanned_path.as_deref())
    )?;
    writeln!(writer, "SPDXID: {file_id}")?;
    writeln!(
        writer,
        "FileChecksum: SHA1: {}",
        file.sha1.as_deref().unwrap_or(EMPTY_SHA1_HEX)
    )?;
    writeln!(
        writer,
        "LicenseConcluded: {}",
        spdx_tv_license_value(file_license_concluded.as_deref())
    )?;
    if file_license_info.is_empty() {
        writeln!(writer, "LicenseInfoInFile: NONE")?;
    } else {
        for license_id in file_license_info {
            writeln!(writer, "LicenseInfoInFile: {}", license_id)?;
        }
    }

    if file.copyrights.is_empty() {
        writeln!(writer, "FileCopyrightText: NONE")?;
    } else {
        writeln!(
            writer,
            "FileCopyrightText: {}",
            format_spdx_text_field(&spdx_file_copyright_text(file))
        )?;
    }

    writeln!(writer)
}

/// Write one SPDX tag-value `## Package Information` block.
fn write_spdx_tag_value_package(
    writer: &mut dyn Write,
    plan: &SpdxPackagePlan<'_>,
    exceptions: &SpdxExceptions,
) -> io::Result<()> {
    let package_copyright_text = spdx_package_copyright_text(&plan.files);
    let package_license_concluded = spdx_package_license_concluded(plan.package)
        .map(|expression| exceptions.render(&expression));
    let package_license_declared = spdx_package_license_declared(plan.package)
        .map(|expression| exceptions.render(&expression));

    writeln!(writer, "## Package Information")?;
    writeln!(writer, "PackageName: {}", plan.name)?;
    writeln!(writer, "SPDXID: {}", plan.spdx_id)?;
    if let Some(version) = spdx_package_version(plan.package) {
        writeln!(writer, "PackageVersion: {version}")?;
    }
    writeln!(writer, "PackageDownloadLocation: NOASSERTION")?;
    writeln!(writer, "FilesAnalyzed: {}", plan.role.files_analyzed())?;
    // SPDX 2.2: a package verification code and per-file license info are
    // only meaningful (and only valid) when files were analyzed. A promoted
    // dependency owns no scanned files, so both are omitted for it.
    if plan.role.files_analyzed() {
        writeln!(
            writer,
            "PackageVerificationCode: {}",
            spdx_package_verification_code(&plan.files)
        )?;
    }
    writeln!(
        writer,
        "PackageLicenseConcluded: {}",
        spdx_tv_license_value(package_license_concluded.as_deref())
    )?;
    if plan.role.files_analyzed() {
        let package_license_info_from_files =
            spdx_package_license_info_from_files(&plan.files, exceptions);
        for license_id in &package_license_info_from_files {
            writeln!(writer, "PackageLicenseInfoFromFiles: {}", license_id)?;
        }
        if package_license_info_from_files.is_empty() {
            writeln!(writer, "PackageLicenseInfoFromFiles: NONE")?;
        }
    }
    writeln!(
        writer,
        "PackageLicenseDeclared: {}",
        spdx_tv_license_value(package_license_declared.as_deref())
    )?;
    writeln!(
        writer,
        "PackageCopyrightText: {}",
        format_spdx_text_field(&package_copyright_text)
    )?;
    // The purl is the join key for downstream license enrichment; emit it as a
    // package-manager ExternalRef (ADR 0012, issue #1320).
    if let Some(purl) = spdx_package_purl(plan.package) {
        writeln!(writer, "ExternalRef: PACKAGE-MANAGER purl {purl}")?;
    }
    Ok(())
}

/// The package version for an SPDX package, when the inventory package carries a
/// non-empty one. Promoted-dependency packages carry the resolved version from
/// their versioned purl (issue #1320).
fn spdx_package_version(package: Option<&OutputPackage>) -> Option<&str> {
    package
        .and_then(|package| package.version.as_deref())
        .filter(|version| !version.is_empty())
}

/// The package purl for an SPDX package, when present and non-empty.
fn spdx_package_purl(package: Option<&OutputPackage>) -> Option<&str> {
    package
        .and_then(|package| package.purl.as_deref())
        .filter(|purl| !purl.is_empty())
}

pub(crate) fn write_spdx_rdf_xml(
    output: &Output,
    writer: &mut dyn Write,
    config: &OutputWriteConfig,
) -> io::Result<()> {
    let fallback_name = primary_package_name(output, config);
    let files = spdx_files(output);
    let inventory = sbom::build_inventory(output);
    if files.is_empty() && inventory.is_empty() {
        writeln!(
            writer,
            "<!-- No results for package '{}'. -->",
            fallback_name
        )?;
        return Ok(());
    }

    let plans = plan_spdx_packages(output, &files, config, &inventory);
    let entry_ids = inventory_spdx_ids(&inventory);
    let dependency_edges = sbom::dependency_edges(&inventory, &output.dependencies, &entry_ids);
    let document_namespace = document_namespace_for(output, config);
    let document_namespace_xml = xml_escape(&document_namespace);
    let exceptions = SpdxExceptions::load(output)?;
    let extracted_license_infos = spdx_extracted_license_infos(output, &files, &plans, &exceptions);
    let created = xml_escape(&spdx_created_timestamp(output));
    let creator = xml_escape(&spdx_creator());

    let mut file_spdx_ids: HashMap<&str, String> = HashMap::new();
    for (file_index, file) in (1usize..).zip(files.iter()) {
        file_spdx_ids.insert(file.path.as_str(), format!("SPDXRef-{file_index}"));
    }

    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" xmlns:rdfs=\"http://www.w3.org/2000/01/rdf-schema#\" xmlns:spdx=\"http://spdx.org/rdf/terms#\">\n");

    for plan in &plans {
        let package_copyright_text = xml_escape(&spdx_package_copyright_text(&plan.files));
        let package_name = xml_escape(&plan.name);
        let package_license_concluded = spdx_package_license_concluded(plan.package)
            .map(|expression| exceptions.render(&expression));
        let package_license_declared = spdx_package_license_declared(plan.package)
            .map(|expression| exceptions.render(&expression));
        let files_analyzed = plan.role.files_analyzed();

        xml.push_str("  <spdx:Package rdf:about=\"");
        xml.push_str(&document_namespace_xml);
        xml.push('#');
        xml.push_str(&xml_escape(&plan.spdx_id));
        xml.push_str("\">\n");
        xml.push_str(
            "    <spdx:filesAnalyzed rdf:datatype=\"http://www.w3.org/2001/XMLSchema#boolean\">",
        );
        xml.push_str(if files_analyzed { "true" } else { "false" });
        xml.push_str("</spdx:filesAnalyzed>\n");
        xml.push_str(
            "    <spdx:downloadLocation rdf:datatype=\"http://www.w3.org/2001/XMLSchema#anyURI\">NOASSERTION</spdx:downloadLocation>\n",
        );
        xml.push_str("    <spdx:licenseConcluded rdf:resource=\"");
        xml.push_str(&xml_escape(&spdx_rdf_license_resource(
            package_license_concluded.as_deref(),
            &document_namespace,
        )));
        xml.push_str("\"/>\n");
        xml.push_str("    <spdx:licenseDeclared rdf:resource=\"");
        xml.push_str(&xml_escape(&spdx_rdf_license_resource(
            package_license_declared.as_deref(),
            &document_namespace,
        )));
        xml.push_str("\"/>\n");
        // Per-file license info and a verification code are only valid when
        // files were analyzed; a promoted dependency owns no files (ADR 0012).
        if files_analyzed {
            let package_license_info_from_files =
                spdx_package_license_info_from_files(&plan.files, &exceptions);
            if package_license_info_from_files.is_empty() {
                xml.push_str(
                    "    <spdx:licenseInfoFromFiles rdf:resource=\"http://spdx.org/rdf/terms#none\"/>\n",
                );
            } else {
                for license_id in &package_license_info_from_files {
                    xml.push_str("    <spdx:licenseInfoFromFiles rdf:resource=\"");
                    xml.push_str(&xml_escape(&spdx_license_rdf_resource(
                        license_id,
                        &document_namespace,
                    )));
                    xml.push_str("\"/>\n");
                }
            }
            xml.push_str("    <spdx:packageVerificationCode><spdx:PackageVerificationCode><spdx:packageVerificationCodeValue>");
            xml.push_str(&spdx_package_verification_code(&plan.files));
            xml.push_str("</spdx:packageVerificationCodeValue></spdx:PackageVerificationCode></spdx:packageVerificationCode>\n");
        }

        // DEPENDS_ON relationships to the packages this one resolves to.
        if let Some(dependency_ids) = dependency_edges.get(&plan.spdx_id) {
            for dependency_id in dependency_ids {
                xml.push_str("    <spdx:relationship><spdx:Relationship>");
                xml.push_str(&format!(
                    "<spdx:relationshipType rdf:resource=\"{}\"/>",
                    DEPENDS_ON_RELATIONSHIP
                ));
                xml.push_str("<spdx:relatedSpdxElement rdf:resource=\"");
                xml.push_str(&document_namespace_xml);
                xml.push('#');
                xml.push_str(&xml_escape(dependency_id));
                xml.push_str("\"/>");
                xml.push_str("</spdx:Relationship></spdx:relationship>\n");
            }
        }

        for file in &plan.files {
            let Some(file_id) = file_spdx_ids.get(file.path.as_str()) else {
                continue;
            };
            let file_license_info = spdx_file_license_info(file, &exceptions);
            let file_license_concluded = spdx_file_license_concluded(file, &exceptions);
            xml.push_str("    <spdx:relationship><spdx:Relationship>");
            xml.push_str("<spdx:relationshipType rdf:resource=\"http://spdx.org/rdf/terms#relationshipType_contains\"/>");
            xml.push_str("<spdx:relatedSpdxElement><spdx:File rdf:about=\"");
            xml.push_str(&document_namespace_xml);
            xml.push('#');
            xml.push_str(&xml_escape(file_id));
            xml.push_str("\">");
            xml.push_str("<spdx:licenseConcluded rdf:resource=\"");
            xml.push_str(&xml_escape(&spdx_rdf_license_resource(
                file_license_concluded.as_deref(),
                &document_namespace,
            )));
            xml.push_str("\"/>");
            if file_license_info.is_empty() {
                xml.push_str(
                    "<spdx:licenseInfoInFile rdf:resource=\"http://spdx.org/rdf/terms#none\"/>",
                );
            } else {
                for license_id in file_license_info {
                    xml.push_str("<spdx:licenseInfoInFile rdf:resource=\"");
                    xml.push_str(&xml_escape(&spdx_license_rdf_resource(
                        &license_id,
                        &document_namespace,
                    )));
                    xml.push_str("\"/>");
                }
            }
            xml.push_str("<spdx:checksum><spdx:Checksum><spdx:algorithm rdf:resource=\"http://spdx.org/rdf/terms#checksumAlgorithm_sha1\"/>");
            xml.push_str("<spdx:checksumValue>");
            xml.push_str(&xml_escape(file.sha1.as_deref().unwrap_or(EMPTY_SHA1_HEX)));
            xml.push_str("</spdx:checksumValue></spdx:Checksum></spdx:checksum>");
            xml.push_str("<spdx:fileName>");
            xml.push_str(&xml_escape(&spdx_relative_file_name(
                &file.path,
                config.scanned_path.as_deref(),
            )));
            xml.push_str("</spdx:fileName>");
            xml.push_str("<spdx:copyrightText>");
            if file.copyrights.is_empty() {
                xml.push_str("NONE");
            } else {
                xml.push_str(&xml_escape(&spdx_file_copyright_text(file)));
            }
            xml.push_str("</spdx:copyrightText>");
            xml.push_str(
                "</spdx:File></spdx:relatedSpdxElement></spdx:Relationship></spdx:relationship>\n",
            );
        }

        xml.push_str("    <spdx:copyrightText>");
        xml.push_str(&package_copyright_text);
        xml.push_str("</spdx:copyrightText>\n");
        xml.push_str("    <spdx:name>");
        xml.push_str(&package_name);
        xml.push_str("</spdx:name>\n");
        if let Some(version) = spdx_package_version(plan.package) {
            xml.push_str("    <spdx:versionInfo>");
            xml.push_str(&xml_escape(version));
            xml.push_str("</spdx:versionInfo>\n");
        }
        // Purl as a package-manager ExternalRef — the downstream join key
        // (ADR 0012, issue #1320).
        if let Some(purl) = spdx_package_purl(plan.package) {
            xml.push_str("    <spdx:externalRef><spdx:ExternalRef>");
            xml.push_str("<spdx:referenceCategory rdf:resource=\"http://spdx.org/rdf/terms#referenceCategory_packageManager\"/>");
            xml.push_str(
                "<spdx:referenceType rdf:resource=\"http://spdx.org/rdf/references/purl\"/>",
            );
            xml.push_str("<spdx:referenceLocator>");
            xml.push_str(&xml_escape(purl));
            xml.push_str("</spdx:referenceLocator>");
            xml.push_str("</spdx:ExternalRef></spdx:externalRef>\n");
        }
        xml.push_str("  </spdx:Package>\n");
    }

    // spdx-tools expects SpdxDocument rdf:about = documentNamespace + "#SPDXRef-DOCUMENT".
    xml.push_str("  <spdx:SpdxDocument rdf:about=\"");
    xml.push_str(&document_namespace_xml);
    xml.push_str("#SPDXRef-DOCUMENT\">\n");
    xml.push_str("    <spdx:dataLicense rdf:resource=\"http://spdx.org/licenses/CC0-1.0\"/>\n");
    xml.push_str("    <rdfs:comment>");
    xml.push_str(&xml_escape(SPDX_DOCUMENT_NOTICE));
    xml.push_str("</rdfs:comment>\n");
    for info in extracted_license_infos {
        xml.push_str(
            "    <spdx:hasExtractedLicensingInfo><spdx:ExtractedLicensingInfo rdf:about=\"",
        );
        xml.push_str(&document_namespace_xml);
        xml.push('#');
        xml.push_str(&xml_escape(&info.license_id));
        xml.push_str("\">");
        xml.push_str("<spdx:licenseId>");
        xml.push_str(&xml_escape(&info.license_id));
        xml.push_str("</spdx:licenseId>");
        xml.push_str("<spdx:name>");
        xml.push_str(&xml_escape(&info.name));
        xml.push_str("</spdx:name>");
        xml.push_str("<rdfs:comment>");
        xml.push_str(&xml_escape(&info.comment));
        xml.push_str("</rdfs:comment>");
        xml.push_str("<spdx:extractedText>");
        xml.push_str(&xml_escape(&info.extracted_text));
        xml.push_str("</spdx:extractedText>");
        xml.push_str("</spdx:ExtractedLicensingInfo></spdx:hasExtractedLicensingInfo>\n");
    }
    xml.push_str("    <spdx:name>SPDX Document created by Provenant</spdx:name>\n");
    xml.push_str("    <spdx:specVersion>SPDX-2.2</spdx:specVersion>\n");
    xml.push_str("    <spdx:creationInfo><spdx:CreationInfo>");
    xml.push_str("<spdx:creator>");
    xml.push_str(&creator);
    xml.push_str("</spdx:creator>");
    xml.push_str("<spdx:created>");
    xml.push_str(&created);
    xml.push_str("</spdx:created>");
    xml.push_str("</spdx:CreationInfo></spdx:creationInfo>\n");
    for plan in &plans {
        // The document DESCRIBES the scanned subject packages; promoted
        // dependencies are reached via DEPENDS_ON on their owning package.
        if !plan.role.is_described_by_document() {
            continue;
        }
        xml.push_str("    <spdx:relationship><spdx:Relationship>");
        xml.push_str(
            "<spdx:relationshipType rdf:resource=\"http://spdx.org/rdf/terms#relationshipType_describes\"/>",
        );
        xml.push_str("<spdx:relatedSpdxElement rdf:resource=\"");
        xml.push_str(&document_namespace_xml);
        xml.push('#');
        xml.push_str(&xml_escape(&plan.spdx_id));
        xml.push_str("\"/>");
        xml.push_str("</spdx:Relationship></spdx:relationship>\n");
    }
    xml.push_str("  </spdx:SpdxDocument>\n");

    xml.push_str("</rdf:RDF>\n");
    writer.write_all(xml.as_bytes())
}

fn spdx_files(output: &Output) -> Vec<&FileInfo> {
    sorted_files(&output.files)
        .into_iter()
        .filter(|f| f.file_type == OutputFileType::File)
        .collect()
}

fn spdx_package_verification_code(files: &[&FileInfo]) -> String {
    let mut file_sha1s = files
        .iter()
        .map(|f| f.sha1.as_deref().unwrap_or(EMPTY_SHA1_HEX).to_string())
        .collect::<Vec<_>>();
    file_sha1s.sort_unstable();

    let mut hasher = Sha1::new();
    for sha1_hex in file_sha1s {
        hasher.update(sha1_hex.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn spdx_file_copyright_text(file: &FileInfo) -> String {
    file.copyrights
        .iter()
        .map(|copyright| copyright.copyright.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn spdx_file_license_info(file: &FileInfo, exceptions: &SpdxExceptions) -> Vec<String> {
    let mut license_ids = BTreeSet::new();

    for detection in file.license_detections.iter().chain(
        file.package_data
            .iter()
            .flat_map(|package_data| package_data.license_detections.iter())
            .chain(
                file.package_data
                    .iter()
                    .flat_map(|package_data| package_data.other_license_detections.iter()),
            ),
    ) {
        let detection_expression = spdx_detection_expression(detection);
        if detection.matches.is_empty() {
            license_ids.extend(spdx_ids_from_expression(
                &exceptions.render(&detection_expression),
            ));
            continue;
        }

        for detection_match in &detection.matches {
            license_ids.extend(
                spdx_match_symbols(
                    detection,
                    detection_match,
                    &detection_expression,
                    exceptions,
                )
                .filter(|symbol| !symbol.follows_with)
                .map(|symbol| exceptions.output_id(&symbol).into_owned()),
            );
        }
    }

    license_ids.into_iter().collect()
}

/// A detection's expression as written to the document: `WITH` distributed over groups.
fn spdx_detection_expression(detection: &OutputLicenseDetection) -> String {
    spdx_distributed_expression(&detection.license_expression_spdx)
        .unwrap_or_else(|| detection.license_expression_spdx.clone())
}

/// `None` when the expression has no SPDX 2.x form (a group used as the exception).
fn spdx_distributed_expression(expression: &str) -> Option<String> {
    crate::utils::spdx::distribute_with_over_groups(expression)
}

/// A match's terms, resolved against the `WITH` attachments of its detection expression.
fn spdx_match_symbols<'a>(
    detection: &'a OutputLicenseDetection,
    detection_match: &'a Match,
    detection_expression: &'a str,
    exceptions: &'a SpdxExceptions,
) -> impl Iterator<Item = SpdxSymbol<'a>> {
    let expression = if detection_match.license_expression_spdx.is_empty() {
        &detection.license_expression_spdx
    } else {
        &detection_match.license_expression_spdx
    };
    spdx_terms(expression)
        .flat_map(move |symbol| exceptions.resolve_in_detection(symbol, detection_expression))
}

fn spdx_package_license_info_from_files(
    files: &[&FileInfo],
    exceptions: &SpdxExceptions,
) -> Vec<String> {
    let mut unique = BTreeSet::new();
    for file in files {
        for license_id in spdx_file_license_info(file, exceptions) {
            unique.insert(license_id);
        }
    }
    unique.into_iter().collect()
}

/// The package's own declared SPDX expression, straight from parser/assembly
/// -normalized manifest data. `None` (rendered as NOASSERTION) when the
/// package declares nothing we could resolve to a valid SPDX expression; this
/// never falls back to detected evidence, since "declared" specifically means
/// what the package's producer stated.
fn spdx_package_license_declared(package: Option<&OutputPackage>) -> Option<String> {
    package
        .and_then(|pkg| pkg.declared_license_expression_spdx.as_deref())
        .and_then(spdx_validated_expression)
}

/// The best honest SPDX conclusion for the package: the declared expression
/// when present (the single most authoritative source we have), otherwise
/// `other_license_expression_spdx` — license text assembly detected in the
/// package's own files that was not folded into the declared expression (see
/// `reference_following.rs`). Falls back to `None` (NOASSERTION) rather than
/// inventing a conclusion from evidence the package itself doesn't carry.
fn spdx_package_license_concluded(package: Option<&OutputPackage>) -> Option<String> {
    package.and_then(|pkg| {
        pkg.declared_license_expression_spdx
            .as_deref()
            .and_then(spdx_validated_expression)
            .or_else(|| {
                pkg.other_license_expression_spdx
                    .as_deref()
                    .and_then(spdx_validated_expression)
            })
    })
}

/// Re-parse an expression through the same strict SPDX combiner the file
/// conclusion path uses, so malformed package fields (newlines, bad tokens)
/// become `None` / NOASSERTION instead of broken tag-value output.
fn spdx_validated_expression(expression: &str) -> Option<String> {
    if expression.is_empty() {
        return None;
    }
    crate::utils::spdx::combine_license_expressions_preserving_structure_strict([
        expression.to_string()
    ])
    .and_then(|expression| spdx_distributed_expression(&expression))
}

/// The best honest SPDX conclusion for a file: reuses the same three-tier
/// fallback the JSON `detected_license_expression_spdx` field already applies
/// (own detections, then owning package-data detections, then the carried
/// expression). `None` (rendered as NOASSERTION) when nothing was detected.
fn spdx_file_license_concluded(file: &FileInfo, exceptions: &SpdxExceptions) -> Option<String> {
    spdx_file_license_expression(file).map(|expression| exceptions.render(&expression))
}

/// The file's expression before `LicenseRef` rewriting, shared by the written value
/// and the extracted-license definitions.
fn spdx_file_license_expression(file: &FileInfo) -> Option<String> {
    file.detected_license_expression_spdx()
        .and_then(|expression| spdx_distributed_expression(&expression))
}

/// Renders an already-resolved SPDX expression for a tag-value field, or the
/// NOASSERTION placeholder when nothing is known.
fn spdx_tv_license_value(expression: Option<&str>) -> &str {
    expression.unwrap_or("NOASSERTION")
}

/// Renders an already-resolved SPDX expression as an RDF resource. Only a lone
/// license id fits the `rdf:resource` link this writer emits; anything with
/// operators (including `WITH`) would need a nested license-set structure, so it
/// reports NOASSERTION in RDF while tag-value keeps the full expression.
fn spdx_rdf_license_resource(expression: Option<&str>, document_namespace: &str) -> String {
    let symbols: Vec<SpdxSymbol<'_>> = expression
        .map(|expression| spdx_symbols(expression).collect())
        .unwrap_or_default();
    match symbols.as_slice() {
        [symbol] => spdx_license_rdf_resource(symbol.id, document_namespace),
        _ => "http://spdx.org/rdf/terms#noassertion".to_string(),
    }
}

fn spdx_package_copyright_text(files: &[&FileInfo]) -> String {
    let copyrights: BTreeSet<String> = files
        .iter()
        .flat_map(|file| file.copyrights.iter())
        .map(|copyright| copyright.copyright.clone())
        .collect();

    if copyrights.is_empty() {
        "NONE".to_string()
    } else {
        copyrights.into_iter().collect::<Vec<_>>().join("\n")
    }
}

/// Declare every `LicenseRef-` the document can mention, preferring a detection
/// match as the source of its text.
fn spdx_extracted_license_infos(
    output: &Output,
    files: &[&FileInfo],
    plans: &[SpdxPackagePlan<'_>],
    exceptions: &SpdxExceptions,
) -> Vec<ExtractedLicenseInfo> {
    let license_reference_names: HashMap<&str, &str> = output
        .license_references
        .iter()
        .map(|reference| (reference.spdx_license_key.as_str(), reference.name.as_str()))
        .collect();
    let mut seen = HashSet::new();
    let mut infos = Vec::new();
    let mut declare = |symbols: &mut dyn Iterator<Item = SpdxSymbol<'_>>,
                       detection_match: Option<&Match>| {
        for symbol in symbols {
            let license_id = exceptions.output_id(&symbol);
            if !license_id.starts_with("LicenseRef-") || !seen.insert(license_id.to_string()) {
                continue;
            }

            let mut comment = detection_match
                .map(spdx_license_comment)
                .unwrap_or_else(|| "License text was not captured by this scan.".to_string());
            let extracted_text = detection_match
                .and_then(|detection_match| detection_match.matched_text.clone())
                .filter(|text| !text.is_empty())
                .unwrap_or_else(|| comment.clone());
            let name_of = |id| license_reference_names.get(id).copied().unwrap_or(id);
            let name = if let Some((license, exception)) = symbol.with_exception_ref {
                comment = format!(
                    "Stands for {license} WITH {exception}: SPDX 2.x only allows listed \
                     exceptions after WITH. {comment}"
                );
                format!("{} WITH {}", name_of(license), name_of(exception))
            } else {
                if license_id != symbol.id {
                    comment = format!(
                        "License exception {} found without a license it applies to. {comment}",
                        symbol.id
                    );
                }
                name_of(symbol.id).to_string()
            };

            infos.push(ExtractedLicenseInfo {
                license_id: license_id.into_owned(),
                name,
                extracted_text,
                comment,
            });
        }
    };

    let detections = || {
        files.iter().flat_map(|file| {
            file.license_detections
                .iter()
                .chain(file.package_data.iter().flat_map(|package_data| {
                    package_data
                        .license_detections
                        .iter()
                        .chain(package_data.other_license_detections.iter())
                }))
        })
    };
    for detection in detections() {
        let detection_expression = spdx_detection_expression(detection);
        for detection_match in &detection.matches {
            declare(
                &mut spdx_match_symbols(
                    detection,
                    detection_match,
                    &detection_expression,
                    exceptions,
                ),
                Some(detection_match),
            );
        }
    }

    // References that reach a license field without a match of their own.
    for detection in detections() {
        declare(&mut spdx_terms(&spdx_detection_expression(detection)), None);
    }
    for file in files {
        if let Some(expression) = spdx_file_license_expression(file) {
            declare(&mut spdx_terms(&expression), None);
        }
    }
    for plan in plans {
        for expression in [
            spdx_package_license_declared(plan.package),
            spdx_package_license_concluded(plan.package),
        ]
        .into_iter()
        .flatten()
        {
            declare(&mut spdx_terms(&expression), None);
        }
    }

    infos
}

fn spdx_license_comment(detection_match: &Match) -> String {
    if let Some(rule_url) = detection_match.rule_url.as_deref()
        && !rule_url.is_empty()
    {
        format!("See details at {}", rule_url)
    } else {
        detection_match
            .matched_text
            .clone()
            .unwrap_or_else(|| "NOASSERTION".to_string())
    }
}

/// Listed SPDX licenses use the canonical `spdx.org/licenses/` URI; document-
/// scoped `LicenseRef-*` ids point at the matching `ExtractedLicensingInfo`
/// node (`{documentNamespace}#{LicenseRef-…}`) instead of a non-existent
/// listed-license URL.
fn spdx_license_rdf_resource(license_id: &str, document_namespace: &str) -> String {
    if license_id.starts_with("LicenseRef-") {
        format!("{document_namespace}#{license_id}")
    } else {
        format!("http://spdx.org/licenses/{license_id}")
    }
}

struct SpdxSymbol<'a> {
    id: &'a str,
    start: usize,
    follows_with: bool,
    /// Both sides, when `id` spans a whole `license WITH LicenseRef-…` term.
    with_exception_ref: Option<(&'a str, &'a str)>,
}

/// The license and exception symbols of an SPDX expression, in order.
fn spdx_symbols(expression: &str) -> impl Iterator<Item = SpdxSymbol<'_>> {
    // Keep underscores so LicenseRef- and SPDX ids that use them stay intact.
    let is_id_char = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '+' | '_');
    let mut offset = 0;
    let mut follows_with = false;
    expression
        .split_inclusive(move |ch| !is_id_char(ch))
        .filter_map(move |piece| {
            let start = offset;
            offset += piece.len();
            match piece.trim_end_matches(|ch| !is_id_char(ch)) {
                "" | "AND" | "OR" => None,
                "WITH" => {
                    follows_with = true;
                    None
                }
                id => Some(SpdxSymbol {
                    id,
                    start,
                    follows_with: std::mem::take(&mut follows_with),
                    with_exception_ref: None,
                }),
            }
        })
}

/// [`spdx_symbols`], with each `license WITH LicenseRef-…` pair (invalid SPDX 2.x) as one term.
fn spdx_terms(expression: &str) -> impl Iterator<Item = SpdxSymbol<'_>> {
    let mut symbols = spdx_symbols(expression).peekable();
    std::iter::from_fn(move || {
        let mut term = symbols.next()?;
        let license = term.id;
        let license_end = term.start + license.len();
        if let Some(exception) = symbols.next_if(|next| {
            next.follows_with
                && next.id.starts_with("LicenseRef-")
                && expression[license_end..next.start].trim() == "WITH"
        }) {
            term.id = &expression[term.start..exception.start + exception.id.len()];
            term.with_exception_ref = Some((license, exception.id));
        }
        Some(term)
    })
}

/// The *license* identifiers an expression names, for the id-list fields. An
/// exception after `WITH` is not a license and is not valid there.
fn spdx_ids_from_expression(expression: &str) -> Vec<String> {
    spdx_symbols(expression)
        .filter(|symbol| !symbol.follows_with)
        .map(|symbol| symbol.id.to_string())
        .collect()
}

/// Which symbols are license exceptions: embedded license metadata, overridden by
/// the scan's own license references (which cover custom datasets).
struct SpdxExceptions {
    embedded: &'static HashSet<String>,
    referenced: HashMap<String, bool>,
}

impl SpdxExceptions {
    fn load(output: &Output) -> io::Result<Self> {
        let embedded = embedded_spdx_exception_ids().map_err(io::Error::other)?;
        let referenced = output
            .license_references
            .iter()
            .map(|reference| {
                (
                    reference.spdx_license_key.to_ascii_lowercase(),
                    reference.is_exception,
                )
            })
            .collect();
        Ok(Self {
            embedded,
            referenced,
        })
    }

    fn contains(&self, id: &str) -> bool {
        let id = id.to_ascii_lowercase();
        self.referenced
            .get(&id)
            .copied()
            .unwrap_or_else(|| self.embedded.contains(&id))
    }

    /// A lone exception match counts as attached when its detection only uses it after `WITH`.
    fn resolve_in_detection<'a>(
        &self,
        mut symbol: SpdxSymbol<'a>,
        detection_expression: &'a str,
    ) -> Vec<SpdxSymbol<'a>> {
        if symbol.follows_with || !self.contains(symbol.id) {
            return vec![symbol];
        }
        let mut occurrences = spdx_symbols(detection_expression)
            .filter(|other| other.id == symbol.id)
            .peekable();
        if occurrences.peek().is_none() || !occurrences.all(|other| other.follows_with) {
            return vec![symbol];
        }
        if symbol.id.starts_with("LicenseRef-") {
            return spdx_terms(detection_expression)
                .filter(|term| {
                    term.with_exception_ref
                        .is_some_and(|(_, exception)| exception == symbol.id)
                })
                .collect();
        }
        symbol.follows_with = true;
        vec![symbol]
    }

    /// Lone exceptions and `WITH LicenseRef-…` pairs become document-local license references.
    fn output_id<'a>(&self, symbol: &SpdxSymbol<'a>) -> Cow<'a, str> {
        if let Some((license, exception)) = symbol.with_exception_ref {
            return Cow::Owned(format!(
                "{WITH_EXCEPTION_REF_PREFIX}{}-WITH-{}",
                spdx_ref_idstring(license),
                spdx_ref_idstring(exception)
            ));
        }
        if symbol.follows_with || !self.contains(symbol.id) {
            return Cow::Borrowed(symbol.id);
        }
        Cow::Owned(format!(
            "{UNATTACHED_EXCEPTION_REF_PREFIX}{}",
            spdx_ref_idstring(symbol.id)
        ))
    }

    fn render(&self, expression: &str) -> String {
        let mut rendered = String::with_capacity(expression.len());
        let mut copied = 0;
        for symbol in spdx_terms(expression) {
            if let Cow::Owned(replacement) = self.output_id(&symbol) {
                rendered.push_str(&expression[copied..symbol.start]);
                rendered.push_str(&replacement);
                copied = symbol.start + symbol.id.len();
            }
        }
        rendered.push_str(&expression[copied..]);
        rendered
    }
}

/// An id as part of a `LicenseRef-` idstring; only ScanCode refs drop the prefix, keeping others distinct.
fn spdx_ref_idstring(id: &str) -> String {
    id.strip_prefix("LicenseRef-")
        .filter(|key| key.starts_with("scancode-"))
        .unwrap_or(id)
        .replace('+', "-or-later")
        .replace('_', "-")
}

fn spdx_creator() -> String {
    format!("Tool: Provenant-{}", crate::version::BUILD_VERSION)
}

fn spdx_created_timestamp(output: &Output) -> String {
    output
        .headers
        .first()
        .and_then(|h| convert_header_timestamp_to_iso_utc(&h.start_timestamp))
        .unwrap_or_else(|| fallback_iso_utc_timestamp().to_string())
}

fn sanitize_spdx_text_content(value: &str) -> String {
    // SPDX tag-value `<text>` blocks end at the first `</text>`; neutralize
    // embedded closers so source-derived copyright/license text cannot break
    // the document. Fullwidth brackets keep the content readable.
    value
        .replace("</text>", "＜/text＞")
        .replace("</TEXT>", "＜/TEXT＞")
}

fn format_spdx_text_field(value: &str) -> String {
    let sanitized = sanitize_spdx_text_content(value);
    if sanitized.contains('\n') {
        format!("<text>{sanitized}</text>")
    } else {
        sanitized
    }
}

fn spdx_relative_file_name(path: &str, scanned_path: Option<&str>) -> String {
    // Normalize both sides the same way so a CLI root like `./proj` still
    // strips against collected paths that lose the leading `./`.
    let path = Path::new(trim_spdx_dot_slash(path));
    let relative = match scanned_path {
        Some(root) => match path.strip_prefix(Path::new(trim_spdx_dot_slash(root))) {
            Ok(stripped) => stripped.to_string_lossy().into_owned(),
            Err(_) => path.to_string_lossy().into_owned(),
        },
        None => path.to_string_lossy().into_owned(),
    };

    if relative.is_empty() {
        "./.".to_string()
    } else if let Some(stripped) = relative.strip_prefix('/') {
        // Absolute path that did not strip against scanned_path: keep one slash.
        format!("./{stripped}")
    } else {
        format!("./{relative}")
    }
}

fn trim_spdx_dot_slash(path: &str) -> &str {
    path.trim_start_matches("./")
}

fn document_namespace_for(output: &Output, config: &OutputWriteConfig) -> String {
    let base = if output.packages.len() > 1 {
        config
            .scanned_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name().and_then(|n| n.to_str()))
            .map(sanitize_spdx_package_name)
            .unwrap_or_else(|| "provenant-scan".to_string())
    } else {
        primary_package_name(output, config)
    };
    format!(
        "http://spdx.org/spdxdocs/{base}-{}",
        spdx_document_uuid(output)
    )
}

/// A UUID derived from the scan identity (start time, package purls, file paths and
/// checksums), so each scan gets its own namespace while one output stays reproducible.
fn spdx_document_uuid(output: &Output) -> uuid::Uuid {
    let mut hasher = Sha1::new();
    if let Some(header) = output.headers.first() {
        hasher.update(header.start_timestamp.as_bytes());
    }
    for purl in output.packages.iter().filter_map(|p| p.purl.as_deref()) {
        hasher.update(b"\0package\0");
        hasher.update(purl.as_bytes());
    }
    for file in spdx_files(output) {
        hasher.update(b"\0file\0");
        hasher.update(file.path.as_bytes());
        hasher.update(file.sha1.as_deref().unwrap_or(EMPTY_SHA1_HEX).as_bytes());
    }
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_sha1_bytes(bytes).into_uuid()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::license_detection::MatcherKind;
    use crate::models::{
        FileType, LicenseDetection, LineNumber, MatchScore, PackageData, PackageType,
    };

    #[test]
    fn spdx_relative_file_name_uses_path_prefix_not_string_prefix() {
        // Path::strip_prefix fails for /tmp/proj vs /tmp/project/..., so the
        // original path is preserved (with ./ prefix), not truncated to ect/...
        assert_eq!(
            spdx_relative_file_name("/tmp/project/src.rs", Some("/tmp/proj")),
            "./tmp/project/src.rs"
        );
        assert_eq!(
            spdx_relative_file_name("/tmp/proj/src.rs", Some("/tmp/proj")),
            "./src.rs"
        );
    }

    #[test]
    fn spdx_relative_file_name_strips_matching_dot_slash_roots() {
        assert_eq!(
            spdx_relative_file_name("./proj/src.rs", Some("./proj")),
            "./src.rs"
        );
        assert_eq!(
            spdx_relative_file_name("proj/src.rs", Some("./proj")),
            "./src.rs"
        );
    }

    #[test]
    fn format_spdx_text_field_neutralizes_embedded_text_closers() {
        let rendered = format_spdx_text_field("before</text>after\nline2");
        assert!(rendered.starts_with("<text>"));
        assert!(rendered.ends_with("</text>"));
        assert!(!rendered.contains("before</text>after"));
        assert!(rendered.contains("before＜/text＞after"));
    }

    #[test]
    fn plan_spdx_packages_emits_one_package_per_assembled_package() {
        let mut file_a = crate::models::FileInfo::new(
            "a/mix.exs".to_string(),
            "mix.exs".to_string(),
            String::new(),
            "a/mix.exs".to_string(),
            FileType::File,
            None,
            None,
            1,
            None,
            None,
            None,
            None,
            None,
            vec![],
            None,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        file_a.for_packages = vec![crate::models::PackageUid::from_raw("uid-a".to_string())];
        let mut file_b = crate::models::FileInfo::new(
            "b/mix.exs".to_string(),
            "mix.exs".to_string(),
            String::new(),
            "b/mix.exs".to_string(),
            FileType::File,
            None,
            None,
            1,
            None,
            None,
            None,
            None,
            None,
            vec![],
            None,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        file_b.for_packages = vec![crate::models::PackageUid::from_raw("uid-b".to_string())];
        let file_orphan = crate::models::FileInfo::new(
            "README".to_string(),
            "README".to_string(),
            String::new(),
            "README".to_string(),
            FileType::File,
            None,
            None,
            1,
            None,
            None,
            None,
            None,
            None,
            vec![],
            None,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );

        let pkg_a = {
            let mut pkg = crate::models::Package::from_package_data(
                &PackageData {
                    package_type: Some(PackageType::Hex),
                    name: Some("a".to_string()),
                    version: Some("0.1.0".to_string()),
                    purl: Some("pkg:hex/a@0.1.0".to_string()),
                    ..Default::default()
                },
                "a/mix.exs".to_string(),
            );
            pkg.package_uid = crate::models::PackageUid::from_raw("uid-a".to_string());
            pkg
        };
        let pkg_b = {
            let mut pkg = crate::models::Package::from_package_data(
                &PackageData {
                    package_type: Some(PackageType::Hex),
                    name: Some("b".to_string()),
                    version: Some("0.1.0".to_string()),
                    purl: Some("pkg:hex/b@0.1.0".to_string()),
                    ..Default::default()
                },
                "b/mix.exs".to_string(),
            );
            pkg.package_uid = crate::models::PackageUid::from_raw("uid-b".to_string());
            pkg
        };

        let output = crate::models::Output {
            summary: None,
            tallies: None,
            tallies_of_key_files: None,
            tallies_by_facet: None,
            headers: vec![],
            packages: vec![pkg_a, pkg_b],
            dependencies: vec![],
            license_detections: vec![],
            files: vec![file_a, file_b, file_orphan],
            license_references: vec![],
            license_rule_references: vec![],
        };
        let schema = Output::from(&output);
        let files = spdx_files(&schema);
        let inventory = sbom::build_inventory(&schema);
        let plans = plan_spdx_packages(
            &schema,
            &files,
            &OutputWriteConfig {
                format: crate::output::OutputFormat::SpdxTv,
                custom_template: None,
                scanned_path: Some("umbrella".to_string()),
            },
            &inventory,
        );
        assert_eq!(plans.len(), 3);
        assert_eq!(plans[0].spdx_id, "SPDXRef-Package-1");
        assert_eq!(plans[0].name, "a");
        assert_eq!(plans[0].files.len(), 1);
        assert_eq!(plans[1].spdx_id, "SPDXRef-Package-2");
        assert_eq!(plans[2].spdx_id, "SPDXRef-Package-unassigned");
        assert_eq!(plans[2].files.len(), 1);
    }

    #[test]
    fn spdx_file_license_info_includes_manifest_package_data_detections() {
        let mut file = crate::models::FileInfo::new(
            "Cargo.toml".to_string(),
            "Cargo".to_string(),
            ".toml".to_string(),
            "project/Cargo.toml".to_string(),
            FileType::File,
            None,
            None,
            1,
            None,
            None,
            None,
            None,
            None,
            Vec::new(),
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        file.package_data = vec![PackageData {
            package_type: Some(PackageType::Cargo),
            license_detections: vec![LicenseDetection {
                license_expression: "mit".to_string(),
                license_expression_spdx: "MIT".to_string(),
                matches: vec![crate::models::Match {
                    license_expression: "mit".to_string(),
                    license_expression_spdx: "MIT".to_string(),
                    from_file: Some("project/Cargo.toml".to_string()),
                    start_line: LineNumber::ONE,
                    end_line: LineNumber::ONE,
                    matcher: MatcherKind::Declared,
                    score: MatchScore::MAX,
                    matched_length: Some(1),
                    match_coverage: Some(100.0),
                    rule_relevance: Some(100),
                    rule_identifier: String::new(),
                    rule_url: None,
                    matched_text: Some("MIT".to_string()),
                    referenced_filenames: Some(vec!["LICENSE".to_string()]),
                    matched_text_diagnostics: None,
                }],
                detection_log: vec!["unknown-reference-to-local-file".to_string()],
                identifier: String::new(),
            }],
            ..Default::default()
        }];

        let schema_file = crate::output_schema::OutputFileInfo::from(&file);
        assert_eq!(
            spdx_file_license_info(&schema_file, &test_exceptions()),
            vec!["MIT".to_string()]
        );
    }

    fn output_package_with(package_data: PackageData) -> crate::output_schema::OutputPackage {
        let package =
            crate::models::Package::from_package_data(&package_data, "package.json".to_string());
        crate::output_schema::OutputPackage::from(&package)
    }

    #[test]
    fn spdx_package_license_declared_uses_only_the_declared_spdx_expression() {
        let declared = output_package_with(PackageData {
            package_type: Some(PackageType::Npm),
            declared_license_expression_spdx: Some("MIT".to_string()),
            other_license_expression_spdx: Some("Apache-2.0".to_string()),
            ..Default::default()
        });
        assert_eq!(
            spdx_package_license_declared(Some(&declared)),
            Some("MIT".to_string())
        );

        // Never falls back to detected-but-undeclared evidence, and no package
        // (the synthetic/unassigned SPDX plans) means nothing was declared.
        let undeclared = output_package_with(PackageData {
            package_type: Some(PackageType::Npm),
            other_license_expression_spdx: Some("Apache-2.0".to_string()),
            ..Default::default()
        });
        assert_eq!(spdx_package_license_declared(Some(&undeclared)), None);
        assert_eq!(spdx_package_license_declared(None), None);
    }

    #[test]
    fn spdx_package_license_declared_applies_an_exception_to_each_license_of_a_group() {
        let package = output_package_with(PackageData {
            package_type: Some(PackageType::Cargo),
            declared_license_expression_spdx: Some(
                "(Apache-2.0 OR MIT) WITH LLVM-exception".to_string(),
            ),
            ..Default::default()
        });
        let expected = "Apache-2.0 WITH LLVM-exception OR MIT WITH LLVM-exception";
        assert_eq!(
            spdx_package_license_declared(Some(&package)).as_deref(),
            Some(expected)
        );
        assert_eq!(
            spdx_package_license_concluded(Some(&package)).as_deref(),
            Some(expected)
        );
    }

    #[test]
    fn spdx_package_license_helpers_reject_invalid_expressions() {
        let malformed = output_package_with(PackageData {
            package_type: Some(PackageType::Npm),
            declared_license_expression_spdx: Some("MIT\" or malformed".to_string()),
            other_license_expression_spdx: Some("not a@@license".to_string()),
            ..Default::default()
        });
        assert_eq!(spdx_package_license_declared(Some(&malformed)), None);
        assert_eq!(spdx_package_license_concluded(Some(&malformed)), None);

        // Invalid declared must not poison a valid other-license fallback.
        let declared_bad_other_ok = output_package_with(PackageData {
            package_type: Some(PackageType::Npm),
            declared_license_expression_spdx: Some("MIT\" or malformed".to_string()),
            other_license_expression_spdx: Some("Apache-2.0".to_string()),
            ..Default::default()
        });
        assert_eq!(
            spdx_package_license_concluded(Some(&declared_bad_other_ok)),
            Some("Apache-2.0".to_string())
        );
    }

    #[test]
    fn spdx_license_rdf_resource_uses_document_namespace_for_license_refs() {
        let ns = "http://spdx.org/spdxdocs/demo";
        assert_eq!(
            spdx_license_rdf_resource("MIT", ns),
            "http://spdx.org/licenses/MIT"
        );
        assert_eq!(
            spdx_license_rdf_resource("LicenseRef-Custom", ns),
            "http://spdx.org/spdxdocs/demo#LicenseRef-Custom"
        );
        assert_eq!(
            spdx_rdf_license_resource(Some("LicenseRef-Custom"), ns),
            "http://spdx.org/spdxdocs/demo#LicenseRef-Custom"
        );
    }

    #[test]
    fn spdx_package_license_concluded_prefers_declared_then_falls_back_to_other() {
        let declared = output_package_with(PackageData {
            package_type: Some(PackageType::Npm),
            declared_license_expression_spdx: Some("MIT".to_string()),
            other_license_expression_spdx: Some("Apache-2.0".to_string()),
            ..Default::default()
        });
        assert_eq!(
            spdx_package_license_concluded(Some(&declared)),
            Some("MIT".to_string())
        );

        let other_only = output_package_with(PackageData {
            package_type: Some(PackageType::Npm),
            other_license_expression_spdx: Some("Apache-2.0".to_string()),
            ..Default::default()
        });
        assert_eq!(
            spdx_package_license_concluded(Some(&other_only)),
            Some("Apache-2.0".to_string())
        );

        let unknown = output_package_with(PackageData {
            package_type: Some(PackageType::Npm),
            ..Default::default()
        });
        assert_eq!(spdx_package_license_concluded(Some(&unknown)), None);
        assert_eq!(spdx_package_license_concluded(None), None);
    }

    #[test]
    fn spdx_file_license_concluded_reuses_the_detected_spdx_expression() {
        let mut file = crate::models::FileInfo::new(
            "notice.c".to_string(),
            "notice".to_string(),
            ".c".to_string(),
            "project/notice.c".to_string(),
            FileType::File,
            None,
            None,
            1,
            None,
            None,
            None,
            None,
            None,
            Vec::new(),
            None,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        file.license_detections = vec![LicenseDetection {
            license_expression: "mit".to_string(),
            license_expression_spdx: "MIT".to_string(),
            matches: vec![],
            detection_log: vec![],
            identifier: String::new(),
        }];

        let schema_file = crate::output_schema::OutputFileInfo::from(&file);
        assert_eq!(
            spdx_file_license_concluded(&schema_file, &test_exceptions()),
            Some("MIT".to_string())
        );

        let mut undetected = file;
        undetected.license_detections = vec![];
        let schema_undetected = crate::output_schema::OutputFileInfo::from(&undetected);
        assert_eq!(
            spdx_file_license_concluded(&schema_undetected, &test_exceptions()),
            None
        );
    }

    #[test]
    fn spdx_ids_from_expression_drops_the_with_exception_symbol() {
        // The exception after WITH is not a standalone license id (SPDX rejects
        // it in LicenseInfoInFile), but the licenses around it are kept.
        assert_eq!(
            spdx_ids_from_expression("Apache-2.0 WITH LLVM-exception"),
            vec!["Apache-2.0".to_string()]
        );
        assert_eq!(
            spdx_ids_from_expression("(GPL-2.0-only WITH Classpath-exception-2.0) OR MIT"),
            vec!["GPL-2.0-only".to_string(), "MIT".to_string()]
        );
        // Plain expressions are unaffected.
        assert_eq!(
            spdx_ids_from_expression("MIT AND Apache-2.0"),
            vec!["MIT".to_string(), "Apache-2.0".to_string()]
        );
    }

    fn test_exceptions() -> SpdxExceptions {
        SpdxExceptions {
            embedded: embedded_spdx_exception_ids().expect("embedded artifact should load"),
            referenced: HashMap::new(),
        }
    }

    #[test]
    fn lone_exceptions_become_document_local_license_refs() {
        let exceptions = test_exceptions();
        assert_eq!(
            exceptions.render("MIT AND LicenseRef-scancode-commons-clause"),
            "MIT AND LicenseRef-provenant-unattached-scancode-commons-clause"
        );
        assert_eq!(
            exceptions.render("(Classpath-exception-2.0 OR MIT) AND Linux-syscall-note"),
            "(LicenseRef-provenant-unattached-Classpath-exception-2.0 OR MIT) AND \
             LicenseRef-provenant-unattached-Linux-syscall-note"
        );
    }

    #[test]
    fn attached_exceptions_and_exception_named_licenses_are_unchanged() {
        let exceptions = test_exceptions();
        for expression in [
            "Apache-2.0 WITH LLVM-exception",
            "(GPL-2.0-only WITH Classpath-exception-2.0) OR MIT",
            "MPL-2.0-no-copyleft-exception OR MIT",
            "CAL-1.0-Combined-Work-Exception",
            "LicenseRef-scancode-librato-exception",
        ] {
            assert_eq!(exceptions.render(expression), expression);
        }
    }

    #[test]
    fn a_license_ref_exception_after_with_becomes_one_license_ref_with_its_license() {
        let exceptions = test_exceptions();
        assert_eq!(
            exceptions.render(
                "(GPL-2.0-only WITH LicenseRef-scancode-generic-exception) OR \
                 Apache-2.0 WITH LicenseRef-scancode-commons-clause"
            ),
            "(LicenseRef-provenant-GPL-2.0-only-WITH-scancode-generic-exception) OR \
             LicenseRef-provenant-Apache-2.0-WITH-scancode-commons-clause"
        );
        assert_eq!(
            exceptions.render("GPL-2.0+ WITH LicenseRef-scancode-generic-exception"),
            "LicenseRef-provenant-GPL-2.0-or-later-WITH-scancode-generic-exception"
        );
        // A compound left side is not one license, so there is no pair to fold.
        let compound = "(GPL-2.0-only OR MIT) WITH LicenseRef-scancode-generic-exception";
        assert_eq!(exceptions.render(compound), compound);
    }

    fn listed_match_ids(detection_expression: &str, matches: &[&str]) -> Vec<String> {
        let spdx_match = |expression: &&str| crate::models::Match {
            license_expression: String::new(),
            license_expression_spdx: expression.to_string(),
            from_file: None,
            start_line: LineNumber::ONE,
            end_line: LineNumber::ONE,
            matcher: MatcherKind::Aho,
            score: MatchScore::MAX,
            matched_length: None,
            match_coverage: None,
            rule_relevance: None,
            rule_identifier: String::new(),
            rule_url: None,
            matched_text: None,
            referenced_filenames: None,
            matched_text_diagnostics: None,
        };
        let detection = OutputLicenseDetection::from(&LicenseDetection {
            license_expression: String::new(),
            license_expression_spdx: detection_expression.to_string(),
            matches: matches.iter().map(spdx_match).collect(),
            detection_log: vec![],
            identifier: String::new(),
        });
        let exceptions = test_exceptions();

        detection
            .matches
            .iter()
            .flat_map(|detection_match| {
                spdx_match_symbols(
                    &detection,
                    detection_match,
                    &detection.license_expression_spdx,
                    &exceptions,
                )
            })
            .filter(|symbol| !symbol.follows_with)
            .map(|symbol| exceptions.output_id(&symbol).into_owned())
            .collect()
    }

    #[test]
    fn exception_match_inside_a_with_detection_is_not_listed_as_a_license() {
        assert_eq!(
            listed_match_ids(
                "GPL-2.0-only WITH Classpath-exception-2.0",
                &["GPL-2.0-only", "Classpath-exception-2.0"],
            ),
            vec!["GPL-2.0-only"]
        );
        assert_eq!(
            listed_match_ids(
                "GPL-2.0-only WITH LicenseRef-scancode-generic-exception",
                &["GPL-2.0-only", "LicenseRef-scancode-generic-exception"],
            ),
            vec![
                "GPL-2.0-only",
                "LicenseRef-provenant-GPL-2.0-only-WITH-scancode-generic-exception"
            ]
        );
    }

    #[test]
    fn scan_license_references_override_embedded_exception_metadata() {
        let mut exceptions = test_exceptions();
        exceptions
            .referenced
            .insert("licenseref-acme-addendum".to_string(), true);
        assert_eq!(
            exceptions.render("MIT AND LicenseRef-acme-addendum"),
            "MIT AND LicenseRef-provenant-unattached-LicenseRef-acme-addendum"
        );
    }

    #[test]
    fn licenses_differing_only_by_the_license_ref_prefix_get_distinct_ids() {
        let exceptions = test_exceptions();
        assert_ne!(
            exceptions.render("MIT WITH LicenseRef-acme-exception"),
            exceptions.render("LicenseRef-MIT WITH LicenseRef-acme-exception")
        );
    }

    #[test]
    fn spdx_rdf_license_resource_only_resolves_a_single_license_id() {
        let ns = "http://spdx.org/spdxdocs/demo";
        assert_eq!(
            spdx_rdf_license_resource(Some("MIT"), ns),
            "http://spdx.org/licenses/MIT"
        );
        // A compound expression would need a nested RDF license-set structure
        // this writer doesn't build, so it honestly reports NOASSERTION.
        assert_eq!(
            spdx_rdf_license_resource(Some("MIT AND Apache-2.0"), ns),
            "http://spdx.org/rdf/terms#noassertion"
        );
        assert_eq!(
            spdx_rdf_license_resource(Some("GPL-2.0-only WITH Classpath-exception-2.0"), ns),
            "http://spdx.org/rdf/terms#noassertion"
        );
        assert_eq!(
            spdx_rdf_license_resource(None, ns),
            "http://spdx.org/rdf/terms#noassertion"
        );
    }
}
