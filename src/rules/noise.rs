// MIT License - Copyright (c) 2025 Nathan Storms

//! Noise XK protocol compliance rules (§5.3, §11.3)

use anyhow::Result;
use crate::analysis::BinaryAnalysis;
use super::{Rule, RuleResult, RuleStatus, RuleSeverity};

/// NOISE-03a: Noise XK handshake implementation
pub struct NoiseXkHandshakeRule;

impl Rule for NoiseXkHandshakeRule {
    fn id(&self) -> &str { "NOISE-03a" }
    
    fn description(&self) -> &str { 
        "Noise XK handshake protocol implementation" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut noise_support = false;
        let mut xk_pattern = false;
        
        // Check for Noise protocol support
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("noise") && (content.contains("protocol") || content.contains("handshake")) {
                noise_support = true;
            }
            if content.contains("xk") || content.contains("noise_xk") || content.contains("noiseprotocol") {
                xk_pattern = true;
            }
        }
        
        // Check symbols for Noise functions
        for symbol in &analysis.symbols {
            let name = symbol.name.to_lowercase();
            if name.contains("noise") && (name.contains("xk") || name.contains("handshake")) {
                noise_support = true;
                xk_pattern = true;
                break;
            }
        }
        
        let status = if noise_support && xk_pattern {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "Noise XK handshake implementation detected".to_string()
        } else {
            format!("Missing Noise XK handshake (Noise: {}, XK: {})", noise_support, xk_pattern)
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

/// NOISE-03b: Key separation mechanism
pub struct NoiseKeySeparationRule;

impl Rule for NoiseKeySeparationRule {
    fn id(&self) -> &str { "NOISE-03b" }
    
    fn description(&self) -> &str { 
        "Proper key separation for directional keys (K0c, K0s)" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut key_separation = false;
        let mut hkdf_support = false;
        
        // Check for key separation and HKDF
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("k0c") || content.contains("k0s") || 
               content.contains("key") && content.contains("separat") {
                key_separation = true;
            }
            if content.contains("hkdf") || content.contains("expand") && content.contains("label") {
                hkdf_support = true;
            }
        }
        
        let status = if key_separation && hkdf_support {
            RuleStatus::Pass
        } else if hkdf_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Key separation mechanism detected".to_string(),
            RuleStatus::Warning => "HKDF detected but key separation unclear".to_string(),
            _ => format!("Missing key separation (Separation: {}, HKDF: {})", key_separation, hkdf_support),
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

/// NOISE-03c: Nonce lifecycle management
pub struct NoiseNonceLifecycleRule;

impl Rule for NoiseNonceLifecycleRule {
    fn id(&self) -> &str { "NOISE-03c" }
    
    fn description(&self) -> &str { 
        "Proper nonce lifecycle with XOR and counter increment" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut nonce_support = false;
        let mut counter_support = false;
        let mut xor_support = false;
        
        // Check for nonce, counter, and XOR operations
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("nonce") || content.contains("ns") && content.contains("salt") {
                nonce_support = true;
            }
            if content.contains("counter") || content.contains("increment") {
                counter_support = true;
            }
            if content.contains("xor") || content.contains("^") {
                xor_support = true;
            }
        }
        
        // Check symbols for XOR and increment operations
        for symbol in &analysis.symbols {
            let name = symbol.name.to_lowercase();
            if name.contains("xor") || name.contains("increment") || name.contains("counter") {
                if name.contains("xor") { xor_support = true; }
                if name.contains("counter") || name.contains("increment") { counter_support = true; }
            }
        }
        
        let status = if nonce_support && counter_support && xor_support {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "Nonce lifecycle management detected".to_string()
        } else {
            format!("Missing nonce lifecycle (Nonce: {}, Counter: {}, XOR: {})", 
                   nonce_support, counter_support, xor_support)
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

/// NOISE-03d: Rekeying implementation with thresholds
pub struct NoiseRekeyingRule;

impl Rule for NoiseRekeyingRule {
    fn id(&self) -> &str { "NOISE-03d" }
    
    fn description(&self) -> &str { 
        "Automatic rekeying with thresholds (8 GiB, 2^16 frames, 1 hour)" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut rekey_support = false;
        let mut threshold_8gib = false;
        let mut threshold_65536 = false;
        let mut threshold_3600 = false;
        
        // Check for rekeying and specific thresholds
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("rekey") || content.contains("key_update") {
                rekey_support = true;
            }
            // Check for 8 GiB threshold (8589934592 bytes)
            if content.contains("8589934592") || content.contains("8gb") || content.contains("8gib") {
                threshold_8gib = true;
            }
            // Check for 2^16 frames (65536)
            if content.contains("65536") || content.contains("2^16") {
                threshold_65536 = true;
            }
            // Check for 1 hour (3600 seconds)
            if content.contains("3600") || content.contains("1h") || content.contains("hour") {
                threshold_3600 = true;
            }
        }
        
        let threshold_count = [threshold_8gib, threshold_65536, threshold_3600].iter().filter(|&&x| x).count();
        
        let status = if rekey_support && threshold_count >= 2 {
            RuleStatus::Pass
        } else if rekey_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => format!("Rekeying with thresholds detected ({}/3 thresholds found)", threshold_count),
            RuleStatus::Warning => "Rekeying detected but thresholds unclear".to_string(),
            _ => "Missing automatic rekeying implementation".to_string(),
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

/// NOISE-03e: Hybrid X25519-Kyber768 support (post-quantum)
pub struct NoiseHybridCryptoRule;

impl Rule for NoiseHybridCryptoRule {
    fn id(&self) -> &str { "NOISE-03e" }
    
    fn description(&self) -> &str { 
        "Hybrid X25519-Kyber768 post-quantum key agreement" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        // Warning because it's only required from 2027-01-01
        RuleSeverity::Warning 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut x25519_support = false;
        let mut kyber768_support = false;
        let mut hybrid_support = false;
        
        // Check for X25519 and Kyber768 support
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("x25519") {
                x25519_support = true;
            }
            if content.contains("kyber768") || content.contains("kyber-768") {
                kyber768_support = true;
            }
            if content.contains("hybrid") && (content.contains("x25519") || content.contains("kyber")) {
                hybrid_support = true;
            }
        }
        
        // Check for PQC library imports
        for import in &analysis.imports {
            let name = import.name.to_lowercase();
            if name.contains("kyber") || name.contains("pqc") || name.contains("post_quantum") {
                kyber768_support = true;
            }
            if name.contains("x25519") || name.contains("curve25519") {
                x25519_support = true;
            }
        }
        
        let status = if hybrid_support || (x25519_support && kyber768_support) {
            RuleStatus::Pass
        } else if x25519_support {
            RuleStatus::Warning
        } else {
            RuleStatus::Fail
        };
        
        let message = match status {
            RuleStatus::Pass => "Hybrid X25519-Kyber768 support detected".to_string(),
            RuleStatus::Warning => "X25519 detected, Kyber768 preparation recommended for 2027".to_string(),
            _ => "Missing post-quantum cryptography support".to_string(),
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

pub fn get_noise_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(NoiseXkHandshakeRule),
        Box::new(NoiseKeySeparationRule),
        Box::new(NoiseNonceLifecycleRule),
        Box::new(NoiseRekeyingRule),
        Box::new(NoiseHybridCryptoRule),
    ]
}