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
