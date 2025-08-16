// MIT License
// 
// Copyright (c) 2025 Nathan Storms
// 
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// 
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
// 
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//! Rule engine for validating Betanet specification compliance

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::analysis::BinaryAnalysis;

pub mod htx;
pub mod noise;
pub mod bootstrap;
pub mod mixnet;
pub mod governance;

/// Rule evaluation result
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleResult {
    pub rule_id: String,
    pub description: String,
    pub status: RuleStatus,
    pub severity: RuleSeverity,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RuleStatus {
    Pass,
    Fail,
    Warning,
    Skip,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RuleSeverity {
    Error,
    Warning,
    Info,
}

/// Complete compliance evaluation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceResult {
    pub total_rules: usize,
    pub passed: usize,
    pub failed: usize,
    pub warnings: usize,
    pub skipped: usize,
    pub results: Vec<RuleResult>,
}

impl ComplianceResult {
    pub fn is_compliant(&self, strict: bool) -> bool {
        self.failed == 0 && (!strict || self.warnings == 0)
    }
}

/// Rule trait for implementing compliance checks
pub trait Rule: Send + Sync {
    fn id(&self) -> &str;
    fn description(&self) -> &str;
    fn severity(&self) -> RuleSeverity;
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult>;
}

/// Rule engine that manages and executes all compliance rules
pub struct RuleEngine {
    rules: HashMap<String, Box<dyn Rule>>,
}

impl RuleEngine {
    pub fn new() -> Result<Self> {
        let mut engine = Self {
            rules: HashMap::new(),
        };

        // Register all rule implementations
        engine.register_htx_rules()?;
        engine.register_noise_rules()?;
        engine.register_bootstrap_rules()?;
        engine.register_mixnet_rules()?;
        engine.register_governance_rules()?;

        Ok(engine)
    }

    pub fn evaluate(
        &self,
        analysis: &BinaryAnalysis,
        included_rules: Option<Vec<String>>,
        excluded_rules: Option<Vec<String>>,
    ) -> Result<ComplianceResult> {
        let mut results = Vec::new();
        let mut passed = 0;
        let mut failed = 0;
        let mut warnings = 0;
        let mut skipped = 0;

        for (rule_id, rule) in &self.rules {
            // Skip excluded rules
            if let Some(ref excluded) = excluded_rules {
                if excluded.contains(rule_id) {
                    skipped += 1;
                    continue;
                }
            }

            // Skip non-included rules if inclusion filter is specified
            if let Some(ref included) = included_rules {
                if !included.contains(rule_id) {
                    skipped += 1;
                    continue;
                }
            }

            let result = rule.evaluate(analysis)?;
            
            match result.status {
                RuleStatus::Pass => passed += 1,
                RuleStatus::Fail => failed += 1,
                RuleStatus::Warning => warnings += 1,
                RuleStatus::Skip => skipped += 1,
            }

            results.push(result);
        }

        Ok(ComplianceResult {
            total_rules: results.len(),
            passed,
            failed,
            warnings,
            skipped,
            results,
        })
    }

    fn register_htx_rules(&mut self) -> Result<()> {
        for rule in htx::get_htx_rules() {
            self.rules.insert(rule.id().to_string(), rule);
        }
        Ok(())
    }

    fn register_noise_rules(&mut self) -> Result<()> {
        for rule in noise::get_noise_rules() {
            self.rules.insert(rule.id().to_string(), rule);
        }
        Ok(())
    }

    fn register_bootstrap_rules(&mut self) -> Result<()> {
        for rule in bootstrap::get_bootstrap_rules() {
            self.rules.insert(rule.id().to_string(), rule);
        }
        Ok(())
    }

    fn register_mixnet_rules(&mut self) -> Result<()> {
        for rule in mixnet::get_mixnet_rules() {
            self.rules.insert(rule.id().to_string(), rule);
        }
        Ok(())
    }

    fn register_governance_rules(&mut self) -> Result<()> {
        for rule in governance::get_governance_rules() {
            self.rules.insert(rule.id().to_string(), rule);
        }
        Ok(())
    }

    pub fn list_rules(&self) -> Vec<&str> {
        self.rules.keys().map(|k| k.as_str()).collect()
    }

    pub fn list_rules_by_category(&self, category: RuleCategory) -> Vec<&str> {
        self.rules.keys()
            .filter(|rule_id| {
                match category {
                    RuleCategory::Htx => rule_id.starts_with("HTX-"),
                    RuleCategory::Noise => rule_id.starts_with("NOISE-"),
                    RuleCategory::Bootstrap => rule_id.starts_with("BOOTSTRAP-"),
                    RuleCategory::Mixnet => rule_id.starts_with("MIXNET-"),
                    RuleCategory::Cashu => rule_id.starts_with("CASHU-"),
                    RuleCategory::Governance => rule_id.starts_with("GOV-"),
                    RuleCategory::Misc => rule_id.starts_with("MISC-"),
                }
            })
            .map(|k| k.as_str())
            .collect()
    }

    pub fn get_rule_metadata(&self, rule_id: &str) -> Option<RuleMetadata> {
        self.rules.get(rule_id).map(|rule| RuleMetadata {
            id: rule_id.to_string(),
            description: rule.description().to_string(),
            severity: rule.severity(),
            spec_section: self.get_spec_section_for_rule(rule_id),
            category: self.get_category_for_rule(rule_id),
            detection_method: DetectionMethod::StaticAnalysis,
            enabled: true,
        })
    }

    fn get_spec_section_for_rule(&self, rule_id: &str) -> String {
        if rule_id.starts_with("HTX-") {
            "§5.1, §11.1".to_string()
        } else if rule_id.starts_with("NOISE-") {
            "§5.3, §11.3".to_string()
        } else if rule_id.starts_with("BOOTSTRAP-") {
            "§6.3-6.5, §11.7".to_string()
        } else if rule_id.starts_with("MIXNET-") {
            "§7, §11.8".to_string()
        } else if rule_id.starts_with("CASHU-") {
            "§9, §11.10".to_string()
        } else if rule_id.starts_with("GOV-") {
            "§10, §11.11".to_string()
        } else {
            "§11".to_string()
        }
    }

    fn get_category_for_rule(&self, rule_id: &str) -> RuleCategory {
        if rule_id.starts_with("HTX-") {
            RuleCategory::Htx
        } else if rule_id.starts_with("NOISE-") {
            RuleCategory::Noise
        } else if rule_id.starts_with("BOOTSTRAP-") {
            RuleCategory::Bootstrap
        } else if rule_id.starts_with("MIXNET-") {
            RuleCategory::Mixnet
        } else if rule_id.starts_with("CASHU-") {
            RuleCategory::Cashu
        } else if rule_id.starts_with("GOV-") {
            RuleCategory::Governance
        } else {
            RuleCategory::Misc
        }
    }
}

#[derive(Debug, Clone)]
pub enum RuleCategory {
    Htx,
    Noise,
    Bootstrap,
    Mixnet,
    Cashu,
    Governance,
    Misc,
}

#[derive(Debug, Clone)]
pub enum DetectionMethod {
    StaticAnalysis,
    BuildMetadata,
    RuntimeTesting,
}

#[derive(Debug, Clone)]
pub struct RuleMetadata {
    pub id: String,
    pub description: String,
    pub severity: RuleSeverity,
    pub spec_section: String,
    pub category: RuleCategory,
    pub detection_method: DetectionMethod,
    pub enabled: bool,
}