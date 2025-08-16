// MIT License - Copyright (c) 2025 Nathan Storms

//! Mixnet privacy layer compliance rules (§7, §11.8)

use anyhow::Result;
use crate::analysis::BinaryAnalysis;
use super::{Rule, RuleResult, RuleStatus, RuleSeverity};

/// MIXNET-08a: BeaconSet randomness for mixnode selection
pub struct MixnetBeaconSetRule;

impl Rule for MixnetBeaconSetRule {
    fn id(&self) -> &str { "MIXNET-08a" }
    
    fn description(&self) -> &str { 
        "BeaconSet randomness usage for mixnode selection" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut beacon_support = false;
        let mut mixnode_support = false;
        let mut randomness_support = false;
        
        // Check for BeaconSet and mixnode functionality
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("beacon") || content.contains("beaconset") {
                beacon_support = true;
            }
            if content.contains("mixnode") || content.contains("mix_node") || content.contains("sphinx") {
                mixnode_support = true;
            }
            if content.contains("random") || content.contains("entropy") || content.contains("vrf") {
                randomness_support = true;
            }
        }
        
        // Check for VRF (Verifiable Random Function) support
        for symbol in &analysis.symbols {
            let name = symbol.name.to_lowercase();
            if name.contains("vrf") || name.contains("random") {
                randomness_support = true;
            }
        }
        
        let status = if beacon_support && mixnode_support && randomness_support {
            RuleStatus::Pass
        } else if mixnode_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "BeaconSet mixnode selection detected".to_string(),
            RuleStatus::Warning => "Mixnode support detected but BeaconSet unclear".to_string(),
            _ => format!("Missing BeaconSet randomness (Beacon: {}, Mixnode: {}, Random: {})", 
                       beacon_support, mixnode_support, randomness_support),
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

/// MIXNET-08b: Per-stream entropy implementation
pub struct MixnetStreamEntropyRule;

impl Rule for MixnetStreamEntropyRule {
    fn id(&self) -> &str { "MIXNET-08b" }
    
    fn description(&self) -> &str { 
        "Per-stream entropy with 16-byte stream nonce" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut stream_support = false;
        let mut nonce_support = false;
        let mut entropy_support = false;
        let mut sixteen_byte = false;
        
        // Check for stream-specific entropy
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("stream") && (content.contains("nonce") || content.contains("entropy")) {
                stream_support = true;
            }
            if content.contains("nonce") || content.contains("random") {
                nonce_support = true;
            }
            if content.contains("entropy") || content.contains("seed") {
                entropy_support = true;
            }
            if content.contains("16") && (content.contains("byte") || content.contains("b")) {
                sixteen_byte = true;
            }
        }
        
        let status = if stream_support && nonce_support && entropy_support {
            RuleStatus::Pass
        } else if nonce_support && entropy_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Per-stream entropy implementation detected".to_string(),
            RuleStatus::Warning => "Entropy support detected but stream-specific unclear".to_string(),
            _ => format!("Missing per-stream entropy (Stream: {}, Nonce: {}, Entropy: {}, 16B: {})", 
                       stream_support, nonce_support, entropy_support, sixteen_byte),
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

/// MIXNET-08c: Path diversity enforcement
pub struct MixnetPathDiversityRule;

impl Rule for MixnetPathDiversityRule {
    fn id(&self) -> &str { "MIXNET-08c" }
    
    fn description(&self) -> &str { 
        "Path diversity enforcement with AS group selection" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut diversity_support = false;
        let mut path_support = false;
        let mut as_support = false;
        let mut topology_support = false;
        
        // Check for path diversity implementation
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("diversity") || content.contains("diverse") {
                diversity_support = true;
            }
            if content.contains("path") && (content.contains("select") || content.contains("choose")) {
                path_support = true;
            }
            if content.contains("as") && (content.contains("group") || content.contains("autonomous")) {
                as_support = true;
            }
            if content.contains("topology") || content.contains("network") && content.contains("select") {
                topology_support = true;
            }
        }
        
        let status = if diversity_support && path_support && (as_support || topology_support) {
            RuleStatus::Pass
        } else if diversity_support || path_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Path diversity enforcement detected".to_string(),
            RuleStatus::Warning => "Path selection detected but diversity unclear".to_string(),
            _ => format!("Missing path diversity (Diversity: {}, Path: {}, AS: {}, Topology: {})", 
                       diversity_support, path_support, as_support, topology_support),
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

/// MIXNET-08d: Balanced mode implementation
pub struct MixnetBalancedModeRule;

impl Rule for MixnetBalancedModeRule {
    fn id(&self) -> &str { "MIXNET-08d" }
    
    fn description(&self) -> &str { 
        "Balanced mode with ≥2 hops until peer-trust ≥0.8" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut balanced_mode = false;
        let mut hop_support = false;
        let mut trust_support = false;
        let mut threshold_support = false;
        
        // Check for balanced mode implementation
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("balanced") || content.contains("mode") && content.contains("privacy") {
                balanced_mode = true;
            }
            if content.contains("hop") && (content.contains("2") || content.contains("two")) {
                hop_support = true;
            }
            if content.contains("trust") || content.contains("peer") && content.contains("trust") {
                trust_support = true;
            }
            if content.contains("0.8") || content.contains("80%") || content.contains("threshold") {
                threshold_support = true;
            }
        }
        
        let status = if balanced_mode && hop_support && trust_support {
            RuleStatus::Pass
        } else if trust_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Balanced mode with trust-based hops detected".to_string(),
            RuleStatus::Warning => "Trust mechanism detected but balanced mode unclear".to_string(),
            _ => format!("Missing balanced mode (Mode: {}, Hops: {}, Trust: {}, Threshold: {})", 
                       balanced_mode, hop_support, trust_support, threshold_support),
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

/// MIXNET-08e: Nym mixnet support
pub struct MixnetNymSupportRule;

impl Rule for MixnetNymSupportRule {
    fn id(&self) -> &str { "MIXNET-08e" }
    
    fn description(&self) -> &str { 
        "Nym mixnet protocol support for privacy layer" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut nym_support = false;
        let mut sphinx_support = false;
        let mut layer_support = false;
        
        // Check for Nym mixnet implementation
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("nym") || content.contains("mixnet") {
                nym_support = true;
            }
            if content.contains("sphinx") {
                sphinx_support = true;
            }
            if content.contains("layer") && (content.contains("privacy") || content.contains("mix")) {
                layer_support = true;
            }
        }
        
        // Check for Nym-specific imports
        for import in &analysis.imports {
            let name = import.name.to_lowercase();
            if name.contains("nym") || name.contains("sphinx") {
                nym_support = true;
                if name.contains("sphinx") {
                    sphinx_support = true;
                }
            }
        }
        
        let status = if nym_support && sphinx_support {
            RuleStatus::Pass
        } else if nym_support || sphinx_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Nym mixnet with Sphinx packets detected".to_string(),
            RuleStatus::Warning => "Mixnet support detected but Nym/Sphinx unclear".to_string(),
            _ => format!("Missing Nym mixnet (Nym: {}, Sphinx: {}, Layer: {})", 
                       nym_support, sphinx_support, layer_support),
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

pub fn get_mixnet_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(MixnetBeaconSetRule),
        Box::new(MixnetStreamEntropyRule),
        Box::new(MixnetPathDiversityRule),
        Box::new(MixnetBalancedModeRule),
        Box::new(MixnetNymSupportRule),
    ]
}