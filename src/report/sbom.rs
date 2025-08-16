// MIT License - Copyright (c) 2025 Nathan Storms

//! SBOM (Software Bill of Materials) generation

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
use crate::analysis::BinaryAnalysis;

#[derive(Debug, Serialize, Deserialize)]
pub struct SbomGenerator;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sbom {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub version: u32,
    pub metadata: SbomMetadata,
    pub components: Vec<SbomComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomMetadata {
    pub timestamp: String,
    pub tools: Vec<SbomTool>,
    pub component: SbomComponent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomTool {
    pub vendor: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub hashes: Vec<SbomHash>,
    pub properties: Vec<SbomProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomHash {
    pub alg: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomProperty {
    pub name: String,
    pub value: String,
}

impl SbomGenerator {
    pub fn new() -> Self {
        Self
    }
    
    pub fn generate(&self, analysis: &BinaryAnalysis, output_path: &Path) -> Result<()> {
        let sbom = self.create_sbom(analysis)?;
        let json = serde_json::to_string_pretty(&sbom)?;
        std::fs::write(output_path, json)?;
        Ok(())
    }
    
    fn create_sbom(&self, analysis: &BinaryAnalysis) -> Result<Sbom> {
        let uuid = uuid::Uuid::new_v4();
        let timestamp = chrono::Utc::now().to_rfc3339();
        
        let main_component = SbomComponent {
            component_type: "application".to_string(),
            name: analysis.file_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string(),
            bom_ref: "main-component".to_string(),
            hashes: vec![SbomHash {
                alg: "SHA-256".to_string(),
                content: analysis.file_hash.clone(),
            }],
            properties: vec![
                SbomProperty {
                    name: "betanet:binary:format".to_string(),
                    value: format!("{:?}", analysis.binary_info.format),
                },
                SbomProperty {
                    name: "betanet:binary:architecture".to_string(),
                    value: format!("{:?}", analysis.binary_info.architecture),
                },
                SbomProperty {
                    name: "betanet:analysis:timestamp".to_string(),
                    value: timestamp.clone(),
                },
                SbomProperty {
                    name: "betanet:analysis:version".to_string(),
                    value: env!("CARGO_PKG_VERSION").to_string(),
                },
                SbomProperty {
                    name: "betanet:spec:version".to_string(),
                    value: "1.1".to_string(),
                },
                SbomProperty {
                    name: "betanet:binary:size".to_string(),
                    value: analysis.file_size.to_string(),
                },
            ],
        };
        
        Ok(Sbom {
            bom_format: "CycloneDX".to_string(),
            spec_version: "1.4".to_string(),
            serial_number: format!("urn:uuid:{}", uuid),
            version: 1,
            metadata: SbomMetadata {
                timestamp,
                tools: vec![SbomTool {
                    vendor: "Betanet Development Team".to_string(),
                    name: "betanet-linter".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
                component: main_component.clone(),
            },
            components: vec![main_component],
        })
    }
}

impl Default for SbomGenerator {
    fn default() -> Self {
        Self::new()
    }
}