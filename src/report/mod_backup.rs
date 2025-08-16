// MIT License - Copyright (c) 2025 Nathan Storms

//! Report generation for compliance results and SBOM

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::analysis::BinaryAnalysis;
use crate::rules::{ComplianceResult, RuleStatus};

pub mod human;
pub mod json;
pub mod yaml;
pub mod junit;
pub mod sbom;

pub use sbom::SbomGenerator;

/// Main compliance report
#[derive(Debug, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub metadata: ReportMetadata,
    pub binary_info: BinaryReportInfo,
    pub compliance: ComplianceResult,
    pub summary: ReportSummary,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReportMetadata {
    pub generated_at: chrono::DateTime<chrono::Utc>,
    pub linter_version: String,
    pub spec_version: String,
    pub report_format: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BinaryReportInfo {
    pub file_path: PathBuf,
    pub file_hash: String,
    pub file_size: u64,
    pub binary_format: String,
    pub architecture: String,
    pub compiler: Option<String>,
    pub build_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReportSummary {
    pub compliant: bool,
    pub critical_issues: usize,
    pub warnings: usize,
    pub total_rules_evaluated: usize,
    pub pass_rate: f32,
    pub recommendations: Vec<String>,
    pub next_steps: Vec<String>,
}

impl ComplianceReport {
    pub fn new(
        binary_path: PathBuf,
        compliance: ComplianceResult,
        analysis: BinaryAnalysis,
    ) -> Self {
        let critical_issues = compliance.failed;
        let warnings = compliance.warnings;
        let compliant = compliance.is_compliant(false);
        let total_rules = compliance.total_rules;
        let pass_rate = if total_rules > 0 {
            (compliance.passed as f32) / (total_rules as f32) * 100.0
        } else {
            0.0
        };

        let recommendations = Self::generate_recommendations(&compliance);
        let next_steps = Self::generate_next_steps(&compliance, compliant);

        Self {
            metadata: ReportMetadata {
                generated_at: chrono::Utc::now(),
                linter_version: env!("CARGO_PKG_VERSION").to_string(),
                spec_version: "1.1".to_string(),
                report_format: "betanet-compliance".to_string(),
            },
            binary_info: BinaryReportInfo {
                file_path: binary_path,
                file_hash: analysis.file_hash,
                file_size: analysis.file_size,
                binary_format: format!("{:?}", analysis.binary_info.format),
                architecture: format!("{:?}", analysis.binary_info.architecture),
                compiler: analysis.build_metadata.as_ref().and_then(|m| m.compiler.clone()),
                build_id: analysis.build_metadata.as_ref().and_then(|m| m.build_id.clone()),
            },
            compliance,
            summary: ReportSummary {
                compliant,
                critical_issues,
                warnings,
                total_rules_evaluated: total_rules,
                pass_rate,
                recommendations,
                next_steps,
            },
        }
    }

    fn generate_recommendations(compliance: &ComplianceResult) -> Vec<String> {
        let mut recommendations = Vec::new();
        let mut missing_categories = std::collections::HashSet::new();

        for result in &compliance.results {
            if matches!(result.status, RuleStatus::Fail) {
                if result.rule_id.starts_with("HTX-") {
                    missing_categories.insert("HTX Transport");
                } else if result.rule_id.starts_with("NOISE-") {
                    missing_categories.insert("Noise Protocol");
                } else if result.rule_id.starts_with("BOOTSTRAP-") {
                    missing_categories.insert("Bootstrap/Discovery");
                } else if result.rule_id.starts_with("MIXNET-") {
                    missing_categories.insert("Mixnet Privacy");
                } else if result.rule_id.starts_with("CASHU-") {
                    missing_categories.insert("Cashu Payments");
                } else if result.rule_id.starts_with("GOV-") {
                    missing_categories.insert("Governance");
                }
            }
        }

        for category in missing_categories {
            match category {
                "HTX Transport" => {
                    recommendations.push("Implement HTX transport support with TCP-443 and QUIC-443".to_string());
                    recommendations.push("Add TLS 1.3 with ECH (Encrypted ClientHello) support".to_string());
                    recommendations.push("Implement origin-mirroring and per-connection calibration".to_string());
                }
                "Noise Protocol" => {
                    recommendations.push("Implement Noise XK handshake with proper key separation".to_string());
                    recommendations.push("Add automatic rekeying with specified thresholds (8 GiB, 2^16 frames, 1 hour)".to_string());
                    recommendations.push("Prepare for post-quantum crypto transition (X25519-Kyber768 from 2027)".to_string());
                }
                "Bootstrap/Discovery" => {
                    recommendations.push("Implement rotating rendezvous DHT with BeaconSet-derived IDs".to_string());
                    recommendations.push("Add proof-of-work validation with ≥22 bit difficulty".to_string());
                    recommendations.push("Support mDNS service discovery (_betanet._udp)".to_string());
                }
                "Mixnet Privacy" => {
                    recommendations.push("Implement mixnode selection with BeaconSet randomness".to_string());
                    recommendations.push("Add path diversity enforcement and balanced mode operation".to_string());
                }
                "Cashu Payments" => {
                    recommendations.push("Support 128-byte Cashu voucher format with FROST signatures".to_string());
                    recommendations.push("Implement Lightning settlement integration".to_string());
                }
                "Governance" => {
                    recommendations.push("Implement anti-concentration caps and diversity requirements".to_string());
                    recommendations.push("Add quorum calculation and partition safety checks".to_string());
                }
                _ => {}
            }
        }

        if recommendations.is_empty() {
            recommendations.push("All major compliance areas are implemented - focus on optimization and testing".to_string());
        }

        recommendations
    }

    fn generate_next_steps(compliance: &ComplianceResult, compliant: bool) -> Vec<String> {
        let mut next_steps = Vec::new();

        if !compliant {
            next_steps.push("Address critical compliance failures before deployment".to_string());
            
            if compliance.failed > 10 {
                next_steps.push("Focus on implementing core transport and crypto requirements first".to_string());
            } else {
                next_steps.push("Address remaining compliance issues for full Betanet compatibility".to_string());
            }
        } else {
            next_steps.push("Binary is compliant - ready for Betanet network deployment".to_string());
        }

        if compliance.warnings > 0 {
            next_steps.push("Review warning-level issues for optimal network compatibility".to_string());
        }

        next_steps.push("Run integration tests against live Betanet infrastructure".to_string());
        next_steps.push("Consider security audit for production deployment".to_string());

        next_steps
    }

    pub fn has_failures(&self, strict: bool) -> bool {
        !self.compliance.is_compliant(strict)
    }

}

// src/report/human.rs
/// Human-readable report formatting
use crate::rules::RuleStatus;
use super::ComplianceReport;

pub fn write_human_report(report: &ComplianceReport, output: &Option<PathBuf>) -> Result<()> {
    let content = format_human_report(report);
    
    if let Some(path) = output {
        std::fs::write(path, content)?;
    } else {
        println!("{}", content);
    }
    
    Ok(())
}

fn format_human_report(report: &ComplianceReport) -> String {
    let mut output = String::new();
    
    // Header
    output.push_str("╔═══════════════════════════════════════════════════════════╗\n");
    output.push_str("║              BETANET COMPLIANCE REPORT                   ║\n");
    output.push_str("╚═══════════════════════════════════════════════════════════╝\n\n");
    
    // Summary
    let status_icon = if report.summary.compliant { "✅" } else { "❌" };
    let status_text = if report.summary.compliant { "COMPLIANT" } else { "NON-COMPLIANT" };
    
    output.push_str(&format!("{} {} Binary: {}\n", 
        status_icon, status_text, report.binary_info.file_path.display()));
    output.push_str(&format!("📊 Pass Rate: {:.1}% ({}/{} rules passed)\n", 
        report.summary.pass_rate, 
        report.compliance.passed, 
        report.summary.total_rules_evaluated));
    
    if report.summary.critical_issues > 0 {
        output.push_str(&format!("🚨 Critical Issues: {}\n", report.summary.critical_issues));
    }
    
    if report.summary.warnings > 0 {
        output.push_str(&format!("⚠️  Warnings: {}\n", report.summary.warnings));
    }
    
    output.push_str("\n");
    
    // Binary Information
    output.push_str("📋 BINARY INFORMATION\n");
    output.push_str("═══════════════════════\n");
    output.push_str(&format!("File: {}\n", report.binary_info.file_path.display()));
    output.push_str(&format!("Hash: {}\n", report.binary_info.file_hash));
    output.push_str(&format!("Size: {} bytes\n", report.binary_info.file_size));
    output.push_str(&format!("Format: {}\n", report.binary_info.binary_format));
    output.push_str(&format!("Architecture: {}\n", report.binary_info.architecture));
    
    if let Some(compiler) = &report.binary_info.compiler {
        output.push_str(&format!("Compiler: {}\n", compiler));
    }
    
    if let Some(build_id) = &report.binary_info.build_id {
        output.push_str(&format!("Build ID: {}\n", build_id));
    }
    
    output.push_str("\n");
    
    // Failed Rules (Critical Issues)
    let failed_rules: Vec<_> = report.compliance.results.iter()
        .filter(|r| matches!(r.status, RuleStatus::Fail))
        .collect();
    
    if !failed_rules.is_empty() {
        output.push_str("🚨 CRITICAL ISSUES\n");
        output.push_str("═══════════════════\n");
        
        for rule in failed_rules {
            output.push_str(&format!("❌ {}: {}\n", rule.rule_id, rule.description));
            output.push_str(&format!("   └─ {}\n", rule.message));
        }
        output.push_str("\n");
    }
    
    // Warning Rules
    let warning_rules: Vec<_> = report.compliance.results.iter()
        .filter(|r| matches!(r.status, RuleStatus::Warning))
        .collect();
    
    if !warning_rules.is_empty() {
        output.push_str("⚠️  WARNINGS\n");
        output.push_str("═══════════\n");
        
        for rule in warning_rules {
            output.push_str(&format!("⚠️  {}: {}\n", rule.rule_id, rule.description));
            output.push_str(&format!("   └─ {}\n", rule.message));
        }
        output.push_str("\n");
    }
    
    // Passed Rules Summary
    let passed_rules: Vec<_> = report.compliance.results.iter()
        .filter(|r| matches!(r.status, RuleStatus::Pass))
        .collect();
    
    if !passed_rules.is_empty() {
        output.push_str(&format!("✅ PASSED RULES ({})\n", passed_rules.len()));
        output.push_str("═══════════════════\n");
        
        // Group by category for better readability
        let mut categories = std::collections::HashMap::new();
        for rule in passed_rules {
            let category = if rule.rule_id.starts_with("HTX-") {
                "HTX Transport"
            } else if rule.rule_id.starts_with("NOISE-") {
                "Noise Protocol"
            } else if rule.rule_id.starts_with("BOOTSTRAP-") {
                "Bootstrap/Discovery"
            } else if rule.rule_id.starts_with("TRANSPORT-") {
                "Transport Protocols"
            } else if rule.rule_id.starts_with("MIXNET-") {
                "Mixnet Privacy"
            } else if rule.rule_id.starts_with("CASHU-") {
                "Cashu Payments"
            } else if rule.rule_id.starts_with("GOV-") {
                "Governance"
            } else {
                "Miscellaneous"
            };
            
            categories.entry(category).or_insert_with(Vec::new).push(rule);
        }
        
        for (category, rules) in categories {
            output.push_str(&format!("  📂 {} ({} rules)\n", category, rules.len()));
            for rule in rules {
                output.push_str(&format!("     ✅ {}: {}\n", rule.rule_id, rule.description));
            }
        }
        output.push_str("\n");
    }
    
    // Recommendations
    if !report.summary.recommendations.is_empty() {
        output.push_str("💡 RECOMMENDATIONS\n");
        output.push_str("═══════════════════\n");
        
        for (i, rec) in report.summary.recommendations.iter().enumerate() {
            output.push_str(&format!("{}. {}\n", i + 1, rec));
        }
        output.push_str("\n");
    }
    
    // Next Steps
    if !report.summary.next_steps.is_empty() {
        output.push_str("🎯 NEXT STEPS\n");
        output.push_str("══════════════\n");
        
        for (i, step) in report.summary.next_steps.iter().enumerate() {
            output.push_str(&format!("{}. {}\n", i + 1, step));
        }
        output.push_str("\n");
    }
    
    // Footer
    output.push_str("───────────────────────────────────────────────────────────\n");
    output.push_str(&format!("Generated by Betanet Compliance Linter v{}\n", 
        report.metadata.linter_version));
    output.push_str(&format!("Report generated at: {}\n", 
        report.metadata.generated_at.format("%Y-%m-%d %H:%M:%S UTC")));
    output.push_str("Specification: Betanet v1.1\n");
    
    output
}

// src/report/json.rs
/// JSON report formatting
use super::ComplianceReport;

pub fn write_json_report(report: &ComplianceReport, output: &Option<PathBuf>) -> Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    
    if let Some(path) = output {
        std::fs::write(path, json)?;
    } else {
        println!("{}", json);
    }
    
    Ok(())
}

// src/report/yaml.rs
/// YAML report formatting
use super::ComplianceReport;

pub fn write_yaml_report(report: &ComplianceReport, output: &Option<PathBuf>) -> Result<()> {
    let yaml = serde_yaml::to_string(report)?;
    
    if let Some(path) = output {
        std::fs::write(path, yaml)?;
    } else {
        println!("{}", yaml);
    }
    
    Ok(())
}

// src/report/junit.rs
/// JUnit XML report formatting
use crate::rules::RuleStatus;
use super::ComplianceReport;

pub fn write_junit_report(report: &ComplianceReport, output: &Option<PathBuf>) -> Result<()> {
    let xml = format_junit_xml(report);
    
    if let Some(path) = output {
        std::fs::write(path, xml)?;
    } else {
        println!("{}", xml);
    }
    
    Ok(())
}

fn format_junit_xml(report: &ComplianceReport) -> String {
    let mut xml = String::new();
    
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<testsuite name=\"betanet-compliance\" tests=\"{}\" failures=\"{}\" errors=\"0\" time=\"0\">\n",
        report.compliance.total_rules,
        report.compliance.failed + report.compliance.warnings
    ));
    
    for result in &report.compliance.results {
        let class_name = if result.rule_id.starts_with("HTX-") {
            "HTX"
        } else if result.rule_id.starts_with("NOISE-") {
            "Noise"
        } else if result.rule_id.starts_with("BOOTSTRAP-") {
            "Bootstrap"
        } else if result.rule_id.starts_with("TRANSPORT-") {
            "Transport"
        } else if result.rule_id.starts_with("MIXNET-") {
            "Mixnet"
        } else if result.rule_id.starts_with("CASHU-") {
            "Cashu"
        } else if result.rule_id.starts_with("GOV-") {
            "Governance"
        } else {
            "Misc"
        };
        
        xml.push_str(&format!(
            "  <testcase classname=\"{}\" name=\"{}\" time=\"0\">\n",
            class_name, result.rule_id
        ));
        
        match result.status {
            RuleStatus::Fail => {
                xml.push_str(&format!(
                    "    <failure message=\"{}\">{}</failure>\n",
                    escape_xml(&result.message),
                    escape_xml(&result.description)
                ));
            }
            RuleStatus::Warning => {
                xml.push_str(&format!(
                    "    <failure message=\"Warning: {}\">{}</failure>\n",
                    escape_xml(&result.message),
                    escape_xml(&result.description)
                ));
            }
            RuleStatus::Skip => {
                xml.push_str("    <skipped/>\n");
            }
            RuleStatus::Pass => {
                // No additional content for passed tests
            }
        }
        
        xml.push_str("  </testcase>\n");
    }
    
    xml.push_str("</testsuite>\n");
    xml
}

fn escape_xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// src/report/sbom.rs
/// SBOM (Software Bill of Materials) generation
use serde::{Deserialize, Serialize};
use std::path::Path;
use uuid::Uuid;

use crate::analysis::BinaryAnalysis;

/// SBOM (Software Bill of Materials) generator
pub struct SbomGenerator {
    spec_version: String,
    format: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CycloneDxBom {
    #[serde(rename = "bomFormat")]
    bom_format: String,
    #[serde(rename = "specVersion")]
    spec_version: String,
    #[serde(rename = "serialNumber")]
    serial_number: String,
    version: u32,
    metadata: BomMetadata,
    components: Vec<Component>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BomMetadata {
    timestamp: String,
    tools: Vec<Tool>,
    component: Option<Component>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Tool {
    vendor: String,
    name: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hashes: Option<Vec<Hash>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Component {
    #[serde(rename = "type")]
    component_type: String,
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    name: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hashes: Option<Vec<Hash>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    licenses: Option<Vec<License>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<Vec<Property>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Hash {
    alg: String,
    content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct License {
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<LicenseChoice>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LicenseChoice {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Property {
    name: String,
    value: String,
}

impl SbomGenerator {
    pub fn new() -> Self {
        Self {
            spec_version: "1.4".to_string(),
            format: "CycloneDX".to_string(),
        }
    }

    pub fn generate(&self, analysis: &BinaryAnalysis, output_path: &Path) -> Result<()> {
        let bom = self.create_cyclone_dx_bom(analysis)?;
        let json = serde_json::to_string_pretty(&bom)?;
        
        std::fs::write(output_path, json)?;
        
        Ok(())
    }

    fn create_cyclone_dx_bom(&self, analysis: &BinaryAnalysis) -> Result<CycloneDxBom> {
        let timestamp = chrono::Utc::now().to_rfc3339();
        let serial_number = format!("urn:uuid:{}", Uuid::new_v4());
        
        // Main component (the analyzed binary)
        let main_component = Component {
            component_type: "application".to_string(),
            bom_ref: "main-component".to_string(),
            name: analysis.file_path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string(),
            version: "unknown".to_string(),
            description: Some("Betanet-compliant application binary".to_string()),
            hashes: Some(vec![Hash {
                alg: "SHA-256".to_string(),
                content: analysis.file_hash.clone(),
            }]),
            licenses: None,
            properties: Some(self.create_properties(analysis)),
        };

        // Detected components/libraries
        let mut components = vec![main_component.clone()];
        components.extend(self.extract_components_from_analysis(analysis));

        let bom = CycloneDxBom {
            bom_format: self.format.clone(),
            spec_version: self.spec_version.clone(),
            serial_number,
            version: 1,
            metadata: BomMetadata {
                timestamp,
                tools: vec![Tool {
                    vendor: "Betanet Development Team".to_string(),
                    name: "betanet-linter".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    hashes: None,
                }],
                component: Some(main_component),
            },
            components,
        };

        Ok(bom)
    }

    fn create_properties(&self, analysis: &BinaryAnalysis) -> Vec<Property> {
        let mut properties = vec![
            Property {
                name: "betanet:binary_format".to_string(),
                value: format!("{:?}", analysis.binary_info.format),
            },
            Property {
                name: "betanet:architecture".to_string(),
                value: format!("{:?}", analysis.binary_info.architecture),
            },
            Property {
                name: "betanet:file_size".to_string(),
                value: analysis.file_size.to_string(),
            },
        ];

        if let Some(metadata) = &analysis.build_metadata {
            if let Some(compiler) = &metadata.compiler {
                properties.push(Property {
                    name: "betanet:compiler".to_string(),
                    value: compiler.clone(),
                });
            }

            if let Some(build_id) = &metadata.build_id {
                properties.push(Property {
                    name: "betanet:build_id".to_string(),
                    value: build_id.clone(),
                });
            }

            properties.push(Property {
                name: "betanet:debug_info".to_string(),
                value: metadata.debug_info.to_string(),
            });
        }

        // Add detected Betanet features
        let betanet_features = self.detect_betanet_features(analysis);
        for feature in betanet_features {
            properties.push(Property {
                name: format!("betanet:feature:{}", feature.0),
                value: feature.1,
            });
        }

        properties
    }

    fn detect_betanet_features(&self, analysis: &BinaryAnalysis) -> Vec<(String, String)> {
        let mut features = Vec::new();

        // Detect features based on strings and imports
        for string in &analysis.strings {
            if string.content.contains("/betanet/htx/1.1.0") {
                features.push(("htx_transport".to_string(), "1.1.0".to_string()));
            }
            if string.content.contains("/betanet/htxquic/1.1.0") {
                features.push(("htx_quic_transport".to_string(), "1.1.0".to_string()));
            }
            if string.content.to_lowercase().contains("noise") {
                features.push(("noise_protocol".to_string(), "detected".to_string()));
            }
            if string.content.contains("_betanet._udp") {
                features.push(("mdns_discovery".to_string(), "enabled".to_string()));
            }
        }

        for import in &analysis.imports {
            if import.name.to_lowercase().contains("quic") {
                features.push(("quic_support".to_string(), "library".to_string()));
            }
            if import.name.to_lowercase().contains("tls") || 
               import.name.to_lowercase().contains("ssl") {
                features.push(("tls_support".to_string(), "library".to_string()));
            }
        }

        features.sort();
        features.dedup();
        features
    }

    fn extract_components_from_analysis(&self, analysis: &BinaryAnalysis) -> Vec<Component> {
        let mut components = Vec::new();
        let mut seen_libraries = std::collections::HashSet::new();

        // Extract library components from imports
        for import in &analysis.imports {
            if let Some(library) = &import.library {
                if seen_libraries.insert(library.clone()) {
                    components.push(Component {
                        component_type: "library".to_string(),
                        bom_ref: format!("lib-{}", library),
                        name: library.clone(),
                        version: "unknown".to_string(),
                        description: Some("External library dependency".to_string()),
                        hashes: None,
                        licenses: None,
                        properties: Some(vec![Property {
                            name: "betanet:import_type".to_string(),
                            value: "dynamic".to_string(),
                        }]),
                    });
                }
            }
        }

        components
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;
    use crate::analysis::*;

    fn create_test_analysis() -> BinaryAnalysis {
        BinaryAnalysis {
            file_path: "/test/betanet-app".into(),
            file_hash: "abc123".to_string(),
            file_size: 2048,
            binary_info: BinaryInfo {
                format: BinaryFormat::Elf,
                architecture: Architecture::X86_64,
                endianness: Endianness::Little,
                sections: vec![],
            },
            symbols: vec![],
            strings: vec![
                ExtractedString {
                    content: "/betanet/htx/1.1.0".to_string(),
                    address: 0x1000,
                    encoding: StringEncoding::Ascii,
                }
            ],
            imports: vec![
                Import {
                    name: "SSL_connect".to_string(),
                    library: Some("libssl".to_string()),
                    address: Some(0x2000),
                }
            ],
            exports: vec![],
            build_metadata: Some(BuildMetadata {
                compiler: Some("rustc".to_string()),
                compile_time: None,
                debug_info: true,
                optimization_level: None,
                build_id: Some("build123".to_string()),
            }),
        }
    }

    #[test]
    fn test_human_report_generation() -> Result<()> {
        use crate::rules::*;
        
        let analysis = create_test_analysis();
        let compliance = ComplianceResult {
            total_rules: 5,
            passed: 3,
            failed: 1,
            warnings: 1,
            skipped: 0,
            results: vec![
                RuleResult {
                    rule_id: "HTX-01a".to_string(),
                    description: "TCP transport".to_string(),
                    status: RuleStatus::Pass,
                    severity: RuleSeverity::Error,
                    message: "OK".to_string(),
                    details: None,
                },
                RuleResult {
                    rule_id: "HTX-01b".to_string(),
                    description: "QUIC transport".to_string(),
                    status: RuleStatus::Fail,
                    severity: RuleSeverity::Error,
                    message: "Missing".to_string(),
                    details: None,
                },
            ],
        };
        
        let report = ComplianceReport::new("/test/binary".into(), compliance, analysis);
        let content = format_human_report(&report);
        
        assert!(content.contains("BETANET COMPLIANCE REPORT"));
        assert!(content.contains("NON-COMPLIANT"));
        assert!(content.contains("HTX-01a"));
        
        Ok(())
    }

    #[test]
    fn test_sbom_generation() -> Result<()> {
        let analysis = create_test_analysis();
        let generator = SbomGenerator::new();
        
        let temp_file = NamedTempFile::new()?;
        generator.generate(&analysis, temp_file.path())?;
        
        let content = std::fs::read_to_string(temp_file.path())?;
        let bom: CycloneDxBom = serde_json::from_str(&content)?;
        
        assert_eq!(bom.bom_format, "CycloneDX");
        assert_eq!(bom.spec_version, "1.4");
        assert!(!bom.components.is_empty());
        
        Ok(())
    }
}