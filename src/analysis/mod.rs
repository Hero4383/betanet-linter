// MIT License - Copyright (c) 2025 Nathan Storms

//! Binary analysis engine for extracting information from Betanet binaries

use anyhow::Result;
use std::path::Path;

pub mod binary;
pub mod strings;
pub mod symbols;
pub mod imports;

pub use binary::BinaryParser;
pub use strings::StringExtractor;
pub use symbols::SymbolAnalyzer;
pub use imports::ImportAnalyzer;

/// Complete analysis result for a binary
#[derive(Debug, Clone)]
pub struct BinaryAnalysis {
    pub file_path: std::path::PathBuf,
    pub file_hash: String,
    pub file_size: u64,
    pub binary_info: BinaryInfo,
    pub symbols: Vec<Symbol>,
    pub strings: Vec<ExtractedString>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub build_metadata: Option<BuildMetadata>,
}

#[derive(Debug, Clone)]
pub struct BinaryInfo {
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub endianness: Endianness,
    pub sections: Vec<Section>,
}

#[derive(Debug, Clone)]
pub enum BinaryFormat {
    Elf,
    Pe,
    MachO,
    Unknown,
}

#[derive(Debug, Clone)]
pub enum Architecture {
    X86_64,
    Aarch64,
    X86,
    Arm,
    Unknown,
}

#[derive(Debug, Clone)]
pub enum Endianness {
    Little,
    Big,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
}

#[derive(Debug, Clone)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub symbol_type: SymbolType,
    pub binding: SymbolBinding,
}

#[derive(Debug, Clone)]
pub enum SymbolType {
    Function,
    Object,
    Section,
    File,
    Unknown,
}

#[derive(Debug, Clone)]
pub enum SymbolBinding {
    Local,
    Global,
    Weak,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ExtractedString {
    pub content: String,
    pub address: u64,
    pub encoding: StringEncoding,
}

#[derive(Debug, Clone)]
pub enum StringEncoding {
    Utf8,
    Ascii,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Import {
    pub name: String,
    pub library: Option<String>,
    pub address: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Export {
    pub name: String,
    pub address: u64,
}

#[derive(Debug, Clone)]
pub struct BuildMetadata {
    pub compiler: Option<String>,
    pub compile_time: Option<chrono::DateTime<chrono::Utc>>,
    pub debug_info: bool,
    pub optimization_level: Option<String>,
    pub build_id: Option<String>,
}

/// Main binary analyzer
pub struct BinaryAnalyzer {
    file_path: std::path::PathBuf,
    parser: BinaryParser,
    string_extractor: StringExtractor,
    symbol_analyzer: SymbolAnalyzer,
}

impl BinaryAnalyzer {
    pub fn new(file_path: &Path) -> Result<Self> {
        let parser = BinaryParser::new(file_path)?;
        let string_extractor = StringExtractor::new();
        let symbol_analyzer = SymbolAnalyzer::new();

        Ok(Self {
            file_path: file_path.to_path_buf(),
            parser,
            string_extractor,
            symbol_analyzer,
        })
    }

    pub async fn analyze(&self) -> Result<BinaryAnalysis> {
        let file_metadata = std::fs::metadata(&self.file_path)?;
        let file_hash = self.calculate_file_hash()?;
        
        // Get binary information
        let binary_info = self.parser.get_binary_info()?;
        
        // Extract symbols  
        let object = self.parser.get_object()?;
        let symbols = self.symbol_analyzer.extract_symbols(&object)?;
        
        // Extract strings (including Betanet-specific patterns)
        let strings = self.string_extractor.extract_betanet_patterns(self.parser.get_raw_data())?;
        
        // Extract imports and exports
        let import_analyzer = ImportAnalyzer::new();
        let object = self.parser.get_object()?;
        let imports = import_analyzer.extract_imports(&object)?;
        let exports = import_analyzer.extract_exports(&object)?;
        
        // Extract build metadata
        let build_metadata = self.extract_build_metadata()?;
        
        Ok(BinaryAnalysis {
            file_path: self.file_path.clone(),
            file_hash,
            file_size: file_metadata.len(),
            binary_info,
            symbols,
            strings,
            imports,
            exports,
            build_metadata,
        })
    }
    
    fn extract_build_metadata(&self) -> Result<Option<BuildMetadata>> {
        let mut metadata = BuildMetadata {
            compiler: None,
            compile_time: None,
            debug_info: false,
            optimization_level: None,
            build_id: None,
        };
        
        let mut has_metadata = false;
        
        // Look for compiler information in strings
        let raw_data = self.parser.get_raw_data();
        let strings = self.string_extractor.extract_strings(raw_data)?;
        
        for string in &strings {
            let content = string.content.to_lowercase();
            
            // Detect compiler
            if content.contains("rustc") || content.contains("rust") && content.contains("compiler") {
                metadata.compiler = Some("rustc".to_string());
                has_metadata = true;
            } else if content.contains("gcc") {
                metadata.compiler = Some("gcc".to_string());
                has_metadata = true;
            } else if content.contains("clang") {
                metadata.compiler = Some("clang".to_string());
                has_metadata = true;
            }
            
            // Look for build IDs
            if string.content.len() == 40 && string.content.chars().all(|c| c.is_ascii_hexdigit()) {
                metadata.build_id = Some(string.content.clone());
                has_metadata = true;
            }
        }
        
        // Check for debug information in sections
        let binary_info = self.parser.get_binary_info()?;
        for section in &binary_info.sections {
            if section.name.starts_with(".debug") || section.name == ".symtab" {
                metadata.debug_info = true;
                has_metadata = true;
            }
        }
        
        if has_metadata {
            Ok(Some(metadata))
        } else {
            Ok(None)
        }
    }

    fn calculate_file_hash(&self) -> Result<String> {
        use sha2::{Sha256, Digest};
        use std::fs::File;
        use std::io::Read;

        let mut file = File::open(&self.file_path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0; 8192];

        loop {
            let bytes_read = file.read(&mut buffer)?;
            if bytes_read == 0 {
                break;
            }
            hasher.update(&buffer[..bytes_read]);
        }

        Ok(hex::encode(hasher.finalize()))
    }
}