// MIT License - Copyright (c) 2025 Nathan Storms

//! Symbol table extraction and analysis

use anyhow::Result;
use goblin::Object;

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