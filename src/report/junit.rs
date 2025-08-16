// MIT License - Copyright (c) 2025 Nathan Storms

//! JUnit XML report formatting

use anyhow::Result;
use std::path::Path;
use crate::report::ComplianceReport;

impl ComplianceReport {
    pub fn write_junit(&self, output_path: &Option<std::path::PathBuf>) -> Result<()> {
        let output = self.format_junit()?;
        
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
    
    fn format_junit(&self) -> Result<String> {
        let mut xml = String::new();
        
        xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        xml.push('\n');
        xml.push_str(&format!(
            r#"<testsuite name="betanet-compliance" tests="{}" failures="{}" errors="0" skipped="0" time="0">"#,
            self.compliance.total_rules,
            self.compliance.failed
        ));
        xml.push('\n');
        
        for result in &self.compliance.results {
            xml.push_str(&format!(
                r#"  <testcase classname="betanet.compliance" name="{}" time="0">"#,
                result.rule_id
            ));
            xml.push('\n');
            
            match result.status {
                crate::rules::RuleStatus::Fail => {
                    xml.push_str(&format!(
                        r#"    <failure message="{}">{}</failure>"#,
                        result.message,
                        result.details.as_ref().map(|d| format!("{:?}", d)).unwrap_or_default()
                    ));
                    xml.push('\n');
                }
                crate::rules::RuleStatus::Warning => {
                    xml.push_str(&format!(
                        r#"    <system-out>{}: {}</system-out>"#,
                        result.message,
                        result.details.as_ref().map(|d| format!("{:?}", d)).unwrap_or_default()
                    ));
                    xml.push('\n');
                }
                _ => {}
            }
            
            xml.push_str("  </testcase>");
            xml.push('\n');
        }
        
        xml.push_str("</testsuite>");
        xml.push('\n');
        
        Ok(xml)
    }
}