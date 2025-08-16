// MIT License - Copyright (c) 2025 Nathan Storms

//! HTX Transport compliance rules (§5.1, §11.1)

use anyhow::Result;
use crate::analysis::BinaryAnalysis;
use super::{Rule, RuleResult, RuleStatus, RuleSeverity};

/// HTX-01a: TCP-443 transport support
pub struct HtxTcp443Rule;

impl Rule for HtxTcp443Rule {
    fn id(&self) -> &str { "HTX-01a" }
    
    fn description(&self) -> &str { 
        "Binary supports HTX over TCP-443 transport" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut tcp_support = false;
        let mut port_443_support = false;
        let mut htx_specific = false;
        let mut tls_support = false;
        
        // Enhanced TCP socket API detection
        let tcp_indicators = [
            "socket", "tcp", "bind", "listen", "accept", "connect",
            "sockaddr_in", "sockaddr", "inet_addr", "htons", "ntohs",
            "recv", "send", "recvfrom", "sendto"
        ];
        
        for symbol in &analysis.symbols {
            let name = symbol.name.to_lowercase();
            for indicator in &tcp_indicators {
                if name.contains(indicator) {
                    tcp_support = true;
                    break;
                }
            }
        }
        
        // Enhanced port 443 and HTTPS detection
        let port_indicators = ["443", "https", ":443", "0x1bb", "1187"]; // 1187 = 443 decimal
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            for indicator in &port_indicators {
                if content.contains(indicator) {
                    port_443_support = true;
                    break;
                }
            }
        }
        
        // Check for HTX-specific protocol indicators
        let htx_indicators = ["htx", "betanet", "htx_transport", "htx-transport"];
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            for indicator in &htx_indicators {
                if content.contains(indicator) {
                    htx_specific = true;
                    break;
                }
            }
        }
        
        // Check for TLS/SSL support
        let tls_indicators = ["tls", "ssl", "openssl", "rustls", "mbedtls", "boringssl"];
        for symbol in &analysis.symbols {
            let name = symbol.name.to_lowercase();
            for indicator in &tls_indicators {
                if name.contains(indicator) {
                    tls_support = true;
                    break;
                }
            }
        }
        
        let status = if tcp_support && port_443_support {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            format!("TCP-443 transport support detected (TCP: {}, Port 443: {}, HTX: {}, TLS: {})", 
                    tcp_support, port_443_support, htx_specific, tls_support)
        } else {
            format!("Missing TCP-443 support (TCP: {}, Port 443: {})", tcp_support, port_443_support)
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

/// HTX-01b: QUIC-443 transport support
pub struct HtxQuic443Rule;

impl Rule for HtxQuic443Rule {
    fn id(&self) -> &str { "HTX-01b" }
    
    fn description(&self) -> &str { 
        "Binary supports HTX over QUIC-443 transport" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut quic_support = false;
        let mut udp_support = false;
        
        // Check for QUIC library usage
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("quic") || content.contains("h3") || content.contains("http/3") {
                quic_support = true;
                break;
            }
        }
        
        // Check for UDP socket support
        for symbol in &analysis.symbols {
            let name = symbol.name.to_lowercase();
            if name.contains("udp") || name.contains("sendto") || name.contains("recvfrom") {
                udp_support = true;
                break;
            }
        }
        
        let status = if quic_support && udp_support {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "QUIC-443 transport support detected".to_string()
        } else {
            format!("Missing QUIC-443 support (QUIC: {}, UDP: {})", quic_support, udp_support)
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

/// HTX-01c: ECH (Encrypted ClientHello) support
pub struct HtxEchRule;

impl Rule for HtxEchRule {
    fn id(&self) -> &str { "HTX-01c" }
    
    fn description(&self) -> &str { 
        "TLS implementation includes ECH (Encrypted ClientHello) support" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut ech_support = false;
        let mut tls13_support = false;
        
        // Check for ECH-related strings
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("ech") || content.contains("encrypted_client_hello") || 
               content.contains("client_hello_inner") {
                ech_support = true;
            }
            if content.contains("tls") && (content.contains("1.3") || content.contains("13")) {
                tls13_support = true;
            }
        }
        
        let status = if ech_support && tls13_support {
            RuleStatus::Pass
        } else if tls13_support && !ech_support {
            RuleStatus::Fail
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "ECH support detected in TLS 1.3 implementation".to_string()
        } else {
            format!("Missing ECH support (ECH: {}, TLS 1.3: {})", ech_support, tls13_support)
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

/// HTX-01d: Origin-mirroring capability
pub struct HtxOriginMirroringRule;

impl Rule for HtxOriginMirroringRule {
    fn id(&self) -> &str { "HTX-01d" }
    
    fn description(&self) -> &str { 
        "Origin-mirroring capability for JA3/JA4 fingerprint matching" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut fingerprint_support = false;
        let mut mirroring_support = false;
        
        // Check for fingerprinting libraries
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("ja3") || content.contains("ja4") || 
               content.contains("fingerprint") || content.contains("clienthello") {
                fingerprint_support = true;
            }
            if content.contains("mirror") || content.contains("calibrat") || 
               content.contains("origin") {
                mirroring_support = true;
            }
        }
        
        let status = if fingerprint_support && mirroring_support {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "Origin-mirroring capability detected".to_string()
        } else {
            format!("Missing origin-mirroring (Fingerprint: {}, Mirroring: {})", 
                   fingerprint_support, mirroring_support)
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

/// HTX-01e: Per-connection calibration
pub struct HtxCalibrationRule;

impl Rule for HtxCalibrationRule {
    fn id(&self) -> &str { "HTX-01e" }
    
    fn description(&self) -> &str { 
        "Per-connection calibration mechanism for origin matching" 
    }
    
    fn severity(&self) -> RuleSeverity { 
        RuleSeverity::Error 
    }
    
    fn evaluate(&self, analysis: &BinaryAnalysis) -> Result<RuleResult> {
        let mut calibration_support = false;
        let mut preflight_support = false;
        
        // Check for calibration-related functionality
        for string in &analysis.strings {
            let content = string.content.to_lowercase();
            if content.contains("calibrat") || content.contains("baseline") || 
               content.contains("measure") {
                calibration_support = true;
            }
            if content.contains("preflight") || content.contains("pre-flight") || 
               content.contains("probe") {
                preflight_support = true;
            }
        }
        
        let status = if calibration_support || preflight_support {
            RuleStatus::Pass
        } else {
            RuleStatus::Fail
        };
        
        let message = if status == RuleStatus::Pass {
            "Per-connection calibration mechanism detected".to_string()
        } else {
            "Missing per-connection calibration mechanism".to_string()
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

pub fn get_htx_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(HtxTcp443Rule),
        Box::new(HtxQuic443Rule),
        Box::new(HtxEchRule),
        Box::new(HtxOriginMirroringRule),
        Box::new(HtxCalibrationRule),
    ]
}