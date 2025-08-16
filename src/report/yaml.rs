// MIT License - Copyright (c) 2025 Nathan Storms

//! YAML report formatting

use anyhow::Result;
use std::path::Path;
use crate::report::ComplianceReport;

impl ComplianceReport {
    pub fn write_yaml(&self, output_path: &Option<std::path::PathBuf>) -> Result<()> {
        let output = serde_yaml::to_string(self)?;
        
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
}