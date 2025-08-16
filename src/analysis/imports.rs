// MIT License - Copyright (c) 2025 Nathan Storms

//! Import and export analysis

use anyhow::Result;
use goblin::Object;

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
            Object::PE(pe) => {
                // Extract imports from import table
                for import in &pe.imports {
                    imports.push(Import {
                        name: import.name.to_string(),
                        library: Some(import.dll.to_string()),
                        address: Some(import.offset as u64),
                    });
                }
            },
            Object::Mach(mach) => {
                match mach {
                    goblin::mach::Mach::Binary(_macho) => {
                        // Mach-O import extraction - simplified stub
                        // TODO: Implement proper Mach-O import extraction with current goblin API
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