// MIT License - Copyright (c) 2025 Nathan Storms

//! Human-readable report formatting

use anyhow::Result;
use std::path::Path;
use crate::report::ComplianceReport;

impl ComplianceReport {
    pub fn write_human(&self, output_path: &Option<std::path::PathBuf>) -> Result<()> {
        let output = self.format_human()?;
        
        match output_path {
            Some(path) => {
                std::fs::write(path, output)?;
            }
            None => {
                println!("{}", output);
            }
        }
        
        Ok(())
    }
    
    fn format_human(&self) -> Result<String> {
        let mut report = String::new();
        
        report.push_str("╔═══════════════════════════════════════════════════════════╗\n");
        report.push_str("║              BETANET COMPLIANCE REPORT                   ║\n");
        report.push_str("╚═══════════════════════════════════════════════════════════╝\n\n");
        
        let status = if self.compliance.failed == 0 { "✅ COMPLIANT" } else { "❌ NON-COMPLIANT" };
        report.push_str(&format!("{} Binary: {}\n", status, self.binary_info.file_path.display()));
        report.push_str(&format!("📊 Pass Rate: {:.1}% ({}/{} rules passed)\n", 
                                self.summary.pass_rate, 
                                self.compliance.passed, 
                                self.compliance.total_rules));
        
        if self.compliance.warnings > 0 {
            report.push_str(&format!("⚠️  Warnings: {}\n", self.compliance.warnings));
        }
        
        if self.compliance.failed > 0 {
            report.push_str(&format!("🚨 Critical Issues: {}\n", self.compliance.failed));
        }
        
        report.push_str("\n");
        
        // Add rule results summary
        for result in &self.compliance.results {
            let icon = match result.status {
                crate::rules::RuleStatus::Pass => "✅",
                crate::rules::RuleStatus::Fail => "❌",
                crate::rules::RuleStatus::Warning => "⚠️",
                crate::rules::RuleStatus::Skip => "⏭️",
            };
            
            report.push_str(&format!("   {} {} - {}\n", icon, result.rule_id, result.message));
            
            if let Some(details) = &result.details {
                report.push_str(&format!("      └─ {:?}\n", details));
            }
        }
        
        // Add recommendations
        if !self.summary.recommendations.is_empty() {
            report.push_str("\n💡 RECOMMENDATIONS\n");
            report.push_str("═══════════════════\n");
            for (i, rec) in self.summary.recommendations.iter().enumerate() {
                report.push_str(&format!("{}. {}\n", i + 1, rec));
            }
        }
        
        // Add next steps
        if !self.summary.next_steps.is_empty() {
            report.push_str("\n🎯 NEXT STEPS\n");
            report.push_str("══════════════\n");
            for (i, step) in self.summary.next_steps.iter().enumerate() {
                report.push_str(&format!("{}. {}\n", i + 1, step));
            }
        }
        
        Ok(report)
    }
}