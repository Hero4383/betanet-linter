// MIT License - Copyright (c) 2025 Nathan Storms

//! String extraction from binary files

use anyhow::Result;
use std::collections::HashSet;

use super::{ExtractedString, StringEncoding};

pub struct StringExtractor {
    min_length: usize,
    max_length: usize,
}

impl StringExtractor {
    pub fn new() -> Self {
        Self {
            min_length: 4,
            max_length: 1024,
        }
    }

    pub fn with_min_length(mut self, min_length: usize) -> Self {
        self.min_length = min_length;
        self
    }

    pub fn with_max_length(mut self, max_length: usize) -> Self {
        self.max_length = max_length;
        self
    }

    pub fn extract_strings(&self, data: &[u8]) -> Result<Vec<ExtractedString>> {
        let mut strings = Vec::new();
        let mut dedup_set = HashSet::new();

        // Extract ASCII strings
        self.extract_ascii_strings(data, &mut strings, &mut dedup_set)?;
        
        // Extract UTF-8 strings
        self.extract_utf8_strings(data, &mut strings, &mut dedup_set)?;

        // Sort by address for consistent output
        strings.sort_by_key(|s| s.address);

        Ok(strings)
    }

    fn extract_ascii_strings(
        &self,
        data: &[u8],
        strings: &mut Vec<ExtractedString>,
        dedup_set: &mut HashSet<String>,
    ) -> Result<()> {
        let mut current_string = Vec::new();
        let mut start_addr = 0;

        for (i, &byte) in data.iter().enumerate() {
            if byte.is_ascii_graphic() || byte == b' ' || byte == b'\t' {
                if current_string.is_empty() {
                    start_addr = i;
                }
                current_string.push(byte);
            } else {
                if current_string.len() >= self.min_length && current_string.len() <= self.max_length {
                    let string_content = String::from_utf8_lossy(&current_string).to_string();
                    
                    if dedup_set.insert(string_content.clone()) {
                        strings.push(ExtractedString {
                            content: string_content,
                            address: start_addr as u64,
                            encoding: StringEncoding::Ascii,
                        });
                    }
                }
                current_string.clear();
            }
        }

        // Handle string at end of file
        if current_string.len() >= self.min_length && current_string.len() <= self.max_length {
            let string_content = String::from_utf8_lossy(&current_string).to_string();
            
            if dedup_set.insert(string_content.clone()) {
                strings.push(ExtractedString {
                    content: string_content,
                    address: start_addr as u64,
                    encoding: StringEncoding::Ascii,
                });
            }
        }

        Ok(())
    }

    fn extract_utf8_strings(
        &self,
        data: &[u8],
        strings: &mut Vec<ExtractedString>,
        dedup_set: &mut HashSet<String>,
    ) -> Result<()> {
        // Look for UTF-8 strings that might not be pure ASCII
        let string_content = String::from_utf8_lossy(data);
        
        // Split on null bytes and other separators
        for (i, part) in string_content.split(&['\0', '\n', '\r'][..]).enumerate() {
            if part.len() >= self.min_length && part.len() <= self.max_length && !part.is_ascii() {
                if dedup_set.insert(part.to_string()) {
                    strings.push(ExtractedString {
                        content: part.to_string(),
                        address: i as u64, // Approximate address
                        encoding: StringEncoding::Utf8,
                    });
                }
            }
        }

        Ok(())
    }

    /// Extract strings that match specific patterns for Betanet compliance
    pub fn extract_betanet_patterns(&self, data: &[u8]) -> Result<Vec<ExtractedString>> {
        let strings = self.extract_strings(data)?;
        
        // Filter for Betanet-relevant patterns
        let betanet_patterns = [
            "betanet",
            "htx",
            "quic",
            "noise",
            "x25519",
            "kyber768",
            "chacha20",
            "poly1305",
            "sha256",
            "hkdf",
            "ed25519",
            "443", // Port numbers
            "/_betanet._udp", // mDNS
            "0xB7A7", // Bluetooth UUID
            "/betanet/htx/",
            "/betanet/htxquic/",
            "beacon",
            "mixnode",
            "cashu",
            "frost",
            "slsa",
            "provenance",
        ];

        let mut relevant_strings = Vec::new();
        
        for string in strings {
            let content_lower = string.content.to_lowercase();
            
            for pattern in &betanet_patterns {
                if content_lower.contains(pattern) {
                    relevant_strings.push(string.clone());
                    break;
                }
            }
        }

        Ok(relevant_strings)
    }
}