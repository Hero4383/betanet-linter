// MIT License - Copyright (c) 2025 Nathan Storms

//! Bootstrap and discovery compliance rules (§6.3-6.5, §11.7)

use anyhow::Result;
use crate::analysis::BinaryAnalysis;
use super::{Rule, RuleResult, RuleStatus, RuleSeverity};

/// BOOTSTRAP-07a: Rotating rendezvous DHT support
pub struct BootstrapRotatingDhtRule;

impl Rule for BootstrapRotatingDhtRule {
    fn id(&self) -> &str { "BOOTSTRAP-07a" }
    
    fn description(&self) -> &str { 
        "Rotating rendezvous DHT bootstrap mechanism" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut dht_support = false;
        let mut rendezvous_support = false;
        let mut rotating_support = false;
        
        // Check for DHT implementation
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("dht") || content.contains("distributed_hash") {
                dht_support = true;
            }
            if content.contains("rendezvous") || content.contains("bootstrap") {
                rendezvous_support = true;
            }
            if content.contains("rotating") || content.contains("ephemeral") {
                rotating_support = true;
            }
        }
        
        // Check symbols for DHT functions
        for symbol in &analysis.symbols {
            let name = symbol.name.to_lowercase();
            if name.contains("dht") || name.contains("kademlia") || name.contains("hash_table") {
                dht_support = true;
            }
        }
        
        let status = if dht_support && (rendezvous_support || rotating_support) {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "Rotating rendezvous DHT support detected".to_string()
        } else {
            format!("Missing DHT bootstrap (DHT: {}, Rendezvous: {}, Rotating: {})", 
                   dht_support, rendezvous_support, rotating_support)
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

/// BOOTSTRAP-07b: BeaconSet-derived ephemeral IDs
pub struct BootstrapBeaconSetRule;

impl Rule for BootstrapBeaconSetRule {
    fn id(&self) -> &str { "BOOTSTRAP-07b" }
    
    fn description(&self) -> &str { 
        "BeaconSet-derived ephemeral ID generation" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut beacon_support = false;
        let mut ephemeral_support = false;
        let mut sha256_support = false;
        
        // Check for BeaconSet and ephemeral ID functionality
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("beacon") || content.contains("beaconset") {
                beacon_support = true;
            }
            if content.contains("ephemeral") || content.contains("epoch") {
                ephemeral_support = true;
            }
            if content.contains("sha256") || content.contains("bn-seed") {
                sha256_support = true;
            }
        }
        
        // Check for crypto imports
        for import in &analysis.imports {
            let name = import.name.to_lowercase();
            if name.contains("sha256") || name.contains("hash") {
                sha256_support = true;
            }
        }
        
        let status = if beacon_support && ephemeral_support && sha256_support {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "BeaconSet ephemeral ID generation detected".to_string()
        } else {
            format!("Missing BeaconSet support (Beacon: {}, Ephemeral: {}, SHA256: {})", 
                   beacon_support, ephemeral_support, sha256_support)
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

/// BOOTSTRAP-07c: Proof-of-work validation (≥22 bits)
pub struct BootstrapPowRule;

impl Rule for BootstrapPowRule {
    fn id(&self) -> &str { "BOOTSTRAP-07c" }
    
    fn description(&self) -> &str { 
        "Proof-of-work validation with ≥22 bit difficulty" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut pow_support = false;
        let mut difficulty_22 = false;
        let mut validation_support = false;
        
        // Check for PoW implementation
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("proof") && content.contains("work") || content.contains("pow") {
                pow_support = true;
            }
            if content.contains("22") && (content.contains("bit") || content.contains("difficulty")) {
                difficulty_22 = true;
            }
            if content.contains("validat") || content.contains("verify") {
                validation_support = true;
            }
        }
        
        // Look for PoW constants
        for string in &analysis.strings {
            if string.content == "22" || string.content == "0x400000" { // 2^22
                difficulty_22 = true;
            }
        }
        
        let status = if pow_support && difficulty_22 && validation_support {
            RuleStatus::Pass
        } else if pow_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "PoW validation with ≥22 bit difficulty detected".to_string(),
            RuleStatus::Warning => "PoW support detected but difficulty unclear".to_string(),
            _ => format!("Missing PoW validation (PoW: {}, 22-bit: {}, Validation: {})", 
                       pow_support, difficulty_22, validation_support),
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

/// BOOTSTRAP-07d: Multi-bucket rate limiting
pub struct BootstrapRateLimitRule;

impl Rule for BootstrapRateLimitRule {
    fn id(&self) -> &str { "BOOTSTRAP-07d" }
    
    fn description(&self) -> &str { 
        "Multi-bucket rate limiting per /24 IPv4 and /56 IPv6" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut rate_limit_support = false;
        let mut bucket_support = false;
        let mut ipv4_prefix = false;
        let mut ipv6_prefix = false;
        
        // Check for rate limiting implementation
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("rate") && content.contains("limit") {
                rate_limit_support = true;
            }
            if content.contains("bucket") || content.contains("token") {
                bucket_support = true;
            }
            if content.contains("/24") || content.contains("24") && content.contains("mask") {
                ipv4_prefix = true;
            }
            if content.contains("/56") || content.contains("56") && content.contains("mask") {
                ipv6_prefix = true;
            }
        }
        
        // Check for networking symbols
        for symbol in &analysis.symbols {
            let name = symbol.name.to_lowercase();
            if name.contains("rate_limit") || name.contains("throttle") {
                rate_limit_support = true;
            }
        }
        
        let status = if rate_limit_support && bucket_support && (ipv4_prefix || ipv6_prefix) {
            RuleStatus::Pass
        } else if rate_limit_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Multi-bucket rate limiting detected".to_string(),
            RuleStatus::Warning => "Rate limiting detected but prefix handling unclear".to_string(),
            _ => format!("Missing rate limiting (Rate: {}, Bucket: {}, IPv4/24: {}, IPv6/56: {})", 
                       rate_limit_support, bucket_support, ipv4_prefix, ipv6_prefix),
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

/// BOOTSTRAP-07e: No deterministic seeds from v1.0
pub struct BootstrapNoLegacySeedsRule;

impl Rule for BootstrapNoLegacySeedsRule {
    fn id(&self) -> &str { "BOOTSTRAP-07e" }
    
    fn description(&self) -> &str { 
        "No legacy deterministic seeds from Betanet 1.0" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut legacy_seeds = false;
        let mut v10_references = false;
        
        // Check for legacy seed patterns (this would need specific known seeds)
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            // Check for known legacy patterns
            if content.contains("seed_v1") || content.contains("legacy_seed") || 
               content.contains("deterministic_seed") {
                legacy_seeds = true;
            }
            if content.contains("1.0") && content.contains("betanet") {
                v10_references = true;
            }
        }
        
        let status = if !legacy_seeds && !v10_references {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "No legacy deterministic seeds detected".to_string()
        } else {
            format!("Legacy seeds detected (Seeds: {}, v1.0 refs: {})", legacy_seeds, v10_references)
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

/// BOOTSTRAP-07f: mDNS service discovery
pub struct BootstrapMdnsRule;

impl Rule for BootstrapMdnsRule {
    fn id(&self) -> &str { "BOOTSTRAP-07f" }
    
    fn description(&self) -> &str { 
        "mDNS service discovery (_betanet._udp)" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut mdns_support = false;
        let mut betanet_service = false;
        
        // Check for mDNS and Betanet service
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("mdns") || content.contains("multicast") && content.contains("dns") {
                mdns_support = true;
            }
            if content.contains("_betanet._udp") || 
               (content.contains("betanet") && content.contains("udp") && content.contains("_")) {
                betanet_service = true;
            }
        }
        
        let status = if mdns_support && betanet_service {
            RuleStatus::Pass
        } else if betanet_service {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "mDNS _betanet._udp service detected".to_string(),
            RuleStatus::Warning => "Betanet service detected but mDNS unclear".to_string(),
            _ => format!("Missing mDNS support (mDNS: {}, Service: {})", mdns_support, betanet_service),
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

pub fn get_bootstrap_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(BootstrapRotatingDhtRule),
        Box::new(BootstrapBeaconSetRule),
        Box::new(BootstrapPowRule),
        Box::new(BootstrapRateLimitRule),
        Box::new(BootstrapNoLegacySeedsRule),
        Box::new(BootstrapMdnsRule),
    ]
}