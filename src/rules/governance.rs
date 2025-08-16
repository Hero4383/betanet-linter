// MIT License - Copyright (c) 2025 Nathan Storms

//! Governance compliance rules (§10, §11.11)

use anyhow::Result;
use crate::analysis::BinaryAnalysis;
use super::{Rule, RuleResult, RuleStatus, RuleSeverity};

/// GOV-11a: Anti-concentration caps
pub struct GovernanceAntiConcentrationRule;

impl Rule for GovernanceAntiConcentrationRule {
    fn id(&self) -> &str { "GOV-11a" }
    
    fn description(&self) -> &str { 
        "Anti-concentration caps for voting weight (20% per-AS, 25% per-Org)" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut concentration_support = false;
        let mut cap_support = false;
        let mut voting_support = false;
        
        // Check for concentration and voting weight management
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("concentration") || content.contains("cap") && content.contains("vote") {
                concentration_support = true;
            }
            if content.contains("20%") || content.contains("25%") || content.contains("0.2") || content.contains("0.25") {
                cap_support = true;
            }
            if content.contains("vote") || content.contains("weight") || content.contains("power") {
                voting_support = true;
            }
        }
        
        let status = if concentration_support && cap_support && voting_support {
            RuleStatus::Pass
        } else if voting_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Anti-concentration caps detected".to_string(),
            RuleStatus::Warning => "Voting system detected but caps unclear".to_string(),
            _ => format!("Missing anti-concentration caps (Concentration: {}, Cap: {}, Voting: {})", 
                       concentration_support, cap_support, voting_support),
        };
        
        Ok(RuleResult {
            rule_id: self.id().to_string(),
            description: self.description().to_string(),
            status,
            severity: self.severity(),
            message,
            details: None,
        })
    }
}

/// GOV-11b: Diversity requirements
pub struct GovernanceDiversityRule;

impl Rule for GovernanceDiversityRule {
    fn id(&self) -> &str { "GOV-11b" }
    
    fn description(&self) -> &str { 
        "Diversity requirements (≥24 AS groups, ≥3 SCION ISDs)" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut diversity_support = false;
        let mut as_support = false;
        let mut isd_support = false;
        let mut threshold_support = false;
        
        // Check for diversity requirements
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("diversity") || content.contains("diverse") {
                diversity_support = true;
            }
            if content.contains("as") && (content.contains("group") || content.contains("autonomous")) {
                as_support = true;
            }
            if content.contains("isd") || content.contains("isolation") && content.contains("domain") {
                isd_support = true;
            }
            if content.contains("24") || content.contains("3") && content.contains("minimum") {
                threshold_support = true;
            }
        }
        
        let status = if diversity_support && as_support && (isd_support || threshold_support) {
            RuleStatus::Pass
        } else if diversity_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Diversity requirements detected".to_string(),
            RuleStatus::Warning => "Diversity support detected but thresholds unclear".to_string(),
            _ => format!("Missing diversity requirements (Diversity: {}, AS: {}, ISD: {}, Thresholds: {})", 
                       diversity_support, as_support, isd_support, threshold_support),
        };
        
        Ok(RuleResult {
            rule_id: self.id().to_string(),
            description: self.description().to_string(),
            status,
            severity: self.severity(),
            message,
            details: None,
        })
    }
}

/// GOV-11c: Partition safety checks
pub struct GovernancePartitionSafetyRule;

impl Rule for GovernancePartitionSafetyRule {
    fn id(&self) -> &str { "GOV-11c" }
    
    fn description(&self) -> &str { 
        "Partition safety checks for network resilience" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut partition_support = false;
        let mut safety_support = false;
        let mut network_support = false;
        
        // Check for partition safety mechanisms
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("partition") {
                partition_support = true;
            }
            if content.contains("safety") || content.contains("resilience") || content.contains("split") {
                safety_support = true;
            }
            if content.contains("network") && (content.contains("check") || content.contains("detect")) {
                network_support = true;
            }
        }
        
        let status = if partition_support && safety_support {
            RuleStatus::Pass
        } else if safety_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Partition safety checks detected".to_string(),
            RuleStatus::Warning => "Safety mechanisms detected but partition handling unclear".to_string(),
            _ => format!("Missing partition safety (Partition: {}, Safety: {}, Network: {})", 
                       partition_support, safety_support, network_support),
        };
        
        Ok(RuleResult {
            rule_id: self.id().to_string(),
            description: self.description().to_string(),
            status,
            severity: self.severity(),
            message,
            details: None,
        })
    }
}

/// GOV-11d: Quorum calculation
pub struct GovernanceQuorumRule;

impl Rule for GovernanceQuorumRule {
    fn id(&self) -> &str { "GOV-11d" }
    
    fn description(&self) -> &str { 
        "Quorum calculation with 67% weight threshold" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut quorum_support = false;
        let mut threshold_support = false;
        let mut weight_support = false;
        
        // Check for quorum calculation
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("quorum") {
                quorum_support = true;
            }
            if content.contains("67%") || content.contains("0.67") || content.contains("67") && content.contains("percent") {
                threshold_support = true;
            }
            if content.contains("weight") || content.contains("threshold") {
                weight_support = true;
            }
        }
        
        let status = if quorum_support && (threshold_support || weight_support) {
            RuleStatus::Pass
        } else if quorum_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Quorum calculation with 67% threshold detected".to_string(),
            RuleStatus::Warning => "Quorum mechanism detected but threshold unclear".to_string(),
            _ => format!("Missing quorum calculation (Quorum: {}, Threshold: {}, Weight: {})", 
                       quorum_support, threshold_support, weight_support),
        };
        
        Ok(RuleResult {
            rule_id: self.id().to_string(),
            description: self.description().to_string(),
            status,
            severity: self.severity(),
            message,
            details: None,
        })
    }
}

pub fn get_governance_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(GovernanceAntiConcentrationRule),
        Box::new(GovernanceDiversityRule),
        Box::new(GovernancePartitionSafetyRule),
        Box::new(GovernanceQuorumRule),
    ]
}