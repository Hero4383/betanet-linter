// MIT License - Copyright (c) 2025 Nathan Storms

//! Binary file parsing and analysis

use anyhow::{Result, Context};
use goblin::{Object, elf::Elf, pe::PE, mach::Mach};
use memmap2::Mmap;
use std::fs::File;
use std::path::Path;

use super::{BinaryInfo, BinaryFormat, Architecture, Endianness, Section};

pub struct BinaryParser {
    file_path: std::path::PathBuf,
    file: File,
    mmap: Mmap,
}

impl BinaryParser {
    pub fn new(file_path: &Path) -> Result<Self> {
        let file = File::open(file_path)
            .with_context(|| format!("Failed to open binary file: {}", file_path.display()))?;
        
        let mmap = unsafe { Mmap::map(&file) }
            .with_context(|| "Failed to memory map binary file")?;

        Ok(Self {
            file_path: file_path.to_path_buf(),
            file,
            mmap,
        })
    }

    pub fn get_binary_info(&self) -> Result<BinaryInfo> {
        let object = Object::parse(&self.mmap)
            .with_context(|| "Failed to parse binary format")?;
        let (format, architecture, endianness) = match &object {
            Object::Elf(elf) => {
                let arch = match elf.header.e_machine {
                    goblin::elf::header::EM_X86_64 => Architecture::X86_64,
                    goblin::elf::header::EM_AARCH64 => Architecture::Aarch64,
                    goblin::elf::header::EM_386 => Architecture::X86,
                    goblin::elf::header::EM_ARM => Architecture::Arm,
                    _ => Architecture::Unknown,
                };
                
                let endian = match elf.header.endianness() {
                    Ok(goblin::container::Endian::Little) => Endianness::Little,
                    Ok(goblin::container::Endian::Big) => Endianness::Big,
                    Err(_) => Endianness::Unknown,
                };
                
                (BinaryFormat::Elf, arch, endian)
            },
            Object::PE(pe) => {
                let arch = match pe.header.coff_header.machine {
                    goblin::pe::header::COFF_MACHINE_X86_64 => Architecture::X86_64,
                    goblin::pe::header::COFF_MACHINE_X86 => Architecture::X86,
                    goblin::pe::header::COFF_MACHINE_ARM64 => Architecture::Aarch64,
                    _ => Architecture::Unknown,
                };
                
                (BinaryFormat::Pe, arch, Endianness::Little)
            },
            Object::Mach(mach) => {
                let arch = match mach {
                    Mach::Fat(_) => Architecture::Unknown, // Multi-arch binary
                    Mach::Binary(macho) => {
                        match macho.header.cputype {
                            goblin::mach::constants::cputype::CPU_TYPE_X86_64 => Architecture::X86_64,
                            goblin::mach::constants::cputype::CPU_TYPE_ARM64 => Architecture::Aarch64,
                            goblin::mach::constants::cputype::CPU_TYPE_I386 => Architecture::X86,
                            goblin::mach::constants::cputype::CPU_TYPE_ARM => Architecture::Arm,
                            _ => Architecture::Unknown,
                        }
                    }
                };
                
                (BinaryFormat::MachO, arch, Endianness::Little)
            },
            _ => (BinaryFormat::Unknown, Architecture::Unknown, Endianness::Unknown),
        };

        let sections = self.extract_sections()?;

        Ok(BinaryInfo {
            format,
            architecture,
            endianness,
            sections,
        })
    }

    fn extract_sections(&self) -> Result<Vec<Section>> {
        let mut sections = Vec::new();
        let object = Object::parse(&self.mmap)?;

        match &object {
            Object::Elf(elf) => {
                for section in &elf.section_headers {
                    if let Some(name) = elf.shdr_strtab.get_at(section.sh_name) {
                        sections.push(Section {
                            name: name.to_string(),
                            address: section.sh_addr,
                            size: section.sh_size,
                            file_offset: section.sh_offset,
                        });
                    }
                }
            },
            Object::PE(pe) => {
                for section in &pe.sections {
                    let name = String::from_utf8_lossy(&section.name)
                        .trim_end_matches('\0')
                        .to_string();
                    
                    sections.push(Section {
                        name,
                        address: section.virtual_address as u64,
                        size: section.virtual_size as u64,
                        file_offset: section.pointer_to_raw_data as u64,
                    });
                }
            },
            Object::Mach(mach) => {
                match mach {
                    Mach::Binary(macho) => {
                        for segment in &macho.segments {
                            sections.push(Section {
                                name: String::from_utf8_lossy(&segment.segname).to_string(),
                                address: segment.vmaddr,
                                size: segment.vmsize,
                                file_offset: segment.fileoff,
                            });
                        }
                    },
                    Mach::Fat(_) => {
                        // Handle fat binaries - for now, skip
                    }
                }
            },
            _ => {}
        }

        Ok(sections)
    }

    pub fn get_raw_data(&self) -> &[u8] {
        &self.mmap
    }

    pub fn get_object(&self) -> Result<Object> {
        Object::parse(&self.mmap).with_context(|| "Failed to parse object")
    }
}

// src/analysis/symbols.rs
/// Symbol table extraction and analysis

use super::{Symbol, SymbolType, SymbolBinding};

pub struct SymbolAnalyzer;

impl SymbolAnalyzer {
    pub fn new() -> Self {
        Self
    }

    pub fn extract_symbols(&self, object: &Object) -> Result<Vec<Symbol>> {
        let mut symbols = Vec::new();

        match object {
            Object::Elf(elf) => {
                // Extract symbols from symbol table
                for sym in &elf.syms {
                    if let Some(name) = elf.strtab.get_at(sym.st_name) {
                        symbols.push(Symbol {
                            name: name.to_string(),
                            address: sym.st_value,
                            size: sym.st_size,
                            symbol_type: self.elf_symbol_type(sym.st_type()),
                            binding: self.elf_symbol_binding(sym.st_bind()),
                        });
                    }
                }

                // Extract dynamic symbols
                for sym in &elf.dynsyms {
                    if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                        symbols.push(Symbol {
                            name: name.to_string(),
                            address: sym.st_value,
                            size: sym.st_size,
                            symbol_type: self.elf_symbol_type(sym.st_type()),
                            binding: self.elf_symbol_binding(sym.st_bind()),
                        });
                    }
                }
            },
            Object::PE(_pe) => {
                // PE symbol extraction - simplified stub
                // TODO: Implement proper PE symbol extraction with current goblin API
            },
            Object::Mach(mach) => {
                match mach {
                    goblin::mach::Mach::Binary(_macho) => {
                        // Mach-O symbol extraction - simplified stub
                        // TODO: Implement proper Mach-O symbol extraction with current goblin API
                    },
                    _ => {}
                }
            },
            _ => {}
        }

        Ok(symbols)
    }

    fn elf_symbol_type(&self, st_type: u8) -> SymbolType {
        match st_type {
            goblin::elf::sym::STT_FUNC => SymbolType::Function,
            goblin::elf::sym::STT_OBJECT => SymbolType::Object,
            goblin::elf::sym::STT_SECTION => SymbolType::Section,
            goblin::elf::sym::STT_FILE => SymbolType::File,
            _ => SymbolType::Unknown,
        }
    }

    fn elf_symbol_binding(&self, st_bind: u8) -> SymbolBinding {
        match st_bind {
            goblin::elf::sym::STB_LOCAL => SymbolBinding::Local,
            goblin::elf::sym::STB_GLOBAL => SymbolBinding::Global,
            goblin::elf::sym::STB_WEAK => SymbolBinding::Weak,
            _ => SymbolBinding::Unknown,
        }
    }
}

// src/analysis/strings.rs
/// String extraction from binary files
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

// src/analysis/imports.rs
/// Import and export analysis

use super::{Import, Export};

pub struct ImportAnalyzer;

impl ImportAnalyzer {
    pub fn new() -> Self {
        Self
    }

    pub fn extract_imports(&self, object: &Object) -> Result<Vec<Import>> {
        let mut imports = Vec::new();

        match object {
            Object::Elf(elf) => {
                // Extract dynamic imports
                for import in &elf.dynsyms {
                    if import.is_import() {
                        if let Some(name) = elf.dynstrtab.get_at(import.st_name) {
                            imports.push(Import {
                                name: name.to_string(),
                                library: None, // ELF doesn't directly specify library
                                address: Some(import.st_value),
                            });
                        }
                    }
                }
            },
            Object::PE(_pe) => {
                // PE import extraction - simplified stub
                // TODO: Implement proper PE import extraction with current goblin API
            },
            Object::Mach(mach) => {
                match mach {
                    goblin::mach::Mach::Binary(_macho) => {
                        // Extract imports from Mach-O
                        // Mach-O import extraction - simplified stub
                        // TODO: Implement proper Mach-O import extraction with current goblin API
                        /*
                        for import in &macho.imports() {
                            imports.push(Import {
                                name: import.name().to_string(),
                                library: import.dylib.clone(),
                                address: Some(import.address),
                            });
                        }
                        */
                    },
                    _ => {}
                }
            },
            _ => {}
        }

        Ok(imports)
    }

    pub fn extract_exports(&self, object: &Object) -> Result<Vec<Export>> {
        let mut exports = Vec::new();

        match object {
            Object::Elf(elf) => {
                // Extract dynamic exports
                for export in &elf.dynsyms {
                    if export.is_function() && export.st_bind() == goblin::elf::sym::STB_GLOBAL {
                        if let Some(name) = elf.dynstrtab.get_at(export.st_name) {
                            exports.push(Export {
                                name: name.to_string(),
                                address: export.st_value,
                            });
                        }
                    }
                }
            },
            Object::PE(pe) => {
                // Extract exports from export table
                for export in &pe.exports {
                    exports.push(Export {
                        name: export.name.unwrap_or("").to_string(),
                        address: export.offset.unwrap_or(0) as u64,
                    });
                }
            },
            Object::Mach(mach) => {
                match mach {
                    goblin::mach::Mach::Binary(_macho) => {
                        // Extract exports from Mach-O
                        // Mach-O export extraction - simplified stub
                        // TODO: Implement proper Mach-O export extraction with current goblin API
                    },
                    _ => {}
                }
            },
            _ => {}
        }

        Ok(exports)
    }
}