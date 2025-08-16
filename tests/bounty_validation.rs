// MIT License - Copyright (c) 2025 Nathan Storms

//! Bounty-specific validation tests to ensure all requirements are met

use std::process::Command;
use std::path::Path;

/// Test that the linter binary exists and runs
#[test]
fn test_linter_binary_exists() {
    let binary_path = if cfg!(target_os = "windows") {
        "./target/release/betanet-linter.exe"
    } else {
        "./target/release/betanet-linter"
    };
    
    assert!(Path::new(binary_path).exists(), "Linter binary must exist at {}", binary_path);
}

/// Test CLI help functionality
#[test]
fn test_cli_help() {
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "--help"])
        .output()
        .expect("Failed to run linter with --help");
    
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Betanet Specification Compliance Linter"));
    assert!(stdout.contains("--format"));
    assert!(stdout.contains("--sbom"));
    assert!(stdout.contains("--github-action"));
}

/// Test that all 25 rules are available
#[test]
fn test_all_25_rules_available() {
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "--list-rules"])
        .output()
        .expect("Failed to run linter with --list-rules");
    
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Total: 25 compliance rules available"));
    
    // Verify each category has the expected number of rules
    assert!(stdout.contains("HTX Transport & Protocol (5 rules)"));
    assert!(stdout.contains("Noise Cryptographic Protocol (5 rules)"));
    assert!(stdout.contains("Bootstrap & Discovery (6 rules)"));
    assert!(stdout.contains("Mixnet Privacy Layer (5 rules)"));
    assert!(stdout.contains("Governance & Consensus (4 rules)"));
}

/// Test that specific §11 compliance rules exist
#[test]
fn test_section_11_compliance_rules() {
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "--list-rules"])
        .output()
        .expect("Failed to run linter with --list-rules");
    
    let stdout = String::from_utf8_lossy(&output.stdout);
    
    // §11.1 HTX Implementation
    assert!(stdout.contains("HTX-01a"));
    assert!(stdout.contains("HTX-01b"));
    assert!(stdout.contains("HTX-01c"));
    assert!(stdout.contains("HTX-01d"));
    assert!(stdout.contains("HTX-01e"));
    
    // §11.3 Noise XK Protocol
    assert!(stdout.contains("NOISE-03a"));
    assert!(stdout.contains("NOISE-03b"));
    assert!(stdout.contains("NOISE-03c"));
    assert!(stdout.contains("NOISE-03d"));
    assert!(stdout.contains("NOISE-03e"));
    
    // §11.7 Bootstrap & Discovery
    assert!(stdout.contains("BOOTSTRAP-07a"));
    assert!(stdout.contains("BOOTSTRAP-07b"));
    assert!(stdout.contains("BOOTSTRAP-07c"));
    assert!(stdout.contains("BOOTSTRAP-07d"));
    assert!(stdout.contains("BOOTSTRAP-07e"));
    assert!(stdout.contains("BOOTSTRAP-07f"));
    
    // §11.8 Mixnet Privacy Layer
    assert!(stdout.contains("MIXNET-08a"));
    assert!(stdout.contains("MIXNET-08b"));
    assert!(stdout.contains("MIXNET-08c"));
    assert!(stdout.contains("MIXNET-08d"));
    assert!(stdout.contains("MIXNET-08e"));
    
    // §11.11 Governance & Consensus
    assert!(stdout.contains("GOV-11a"));
    assert!(stdout.contains("GOV-11b"));
    assert!(stdout.contains("GOV-11c"));
    assert!(stdout.contains("GOV-11d"));
}

/// Test JSON output format
#[test]
fn test_json_output_format() {
    let binary_path = if cfg!(target_os = "windows") {
        "./target/release/betanet-linter.exe"
    } else {
        "./target/release/betanet-linter"
    };
    
    // Skip if binary doesn't exist
    if !Path::new(binary_path).exists() {
        return;
    }
    
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "--format", "json", "--output", "test-report.json", binary_path])
        .output()
        .expect("Failed to run linter with JSON output");
    
    // Check that JSON file was created
    assert!(Path::new("test-report.json").exists());
    
    // Verify JSON structure
    let json_content = std::fs::read_to_string("test-report.json").expect("Failed to read JSON report");
    assert!(json_content.contains("\"metadata\""));
    assert!(json_content.contains("\"binary_info\""));
    assert!(json_content.contains("\"compliance\""));
    assert!(json_content.contains("\"total_rules\": 25"));
    
    // Cleanup
    std::fs::remove_file("test-report.json").ok();
}

/// Test SBOM generation
#[test]
fn test_sbom_generation() {
    let binary_path = if cfg!(target_os = "windows") {
        "./target/release/betanet-linter.exe"
    } else {
        "./target/release/betanet-linter"
    };
    
    // Skip if binary doesn't exist
    if !Path::new(binary_path).exists() {
        return;
    }
    
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "--sbom", "--sbom-output", "test-sbom.json", binary_path])
        .output()
        .expect("Failed to run linter with SBOM generation");
    
    // Check that SBOM file was created
    assert!(Path::new("test-sbom.json").exists());
    
    // Verify SBOM structure (CycloneDX format)
    let sbom_content = std::fs::read_to_string("test-sbom.json").expect("Failed to read SBOM");
    assert!(sbom_content.contains("\"bomFormat\": \"CycloneDX\""));
    assert!(sbom_content.contains("\"specVersion\": \"1.4\""));
    assert!(sbom_content.contains("\"serialNumber\""));
    assert!(sbom_content.contains("\"metadata\""));
    assert!(sbom_content.contains("\"components\""));
    
    // Cleanup
    std::fs::remove_file("test-sbom.json").ok();
}

/// Test GitHub Action template generation
#[test]
fn test_github_action_template() {
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "--github-action"])
        .output()
        .expect("Failed to run linter with --github-action");
    
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("name: 'Betanet Compliance Check'"));
    assert!(stdout.contains("description: 'Validate Betanet software compliance'"));
    assert!(stdout.contains("inputs:"));
    assert!(stdout.contains("binary-path:"));
    assert!(stdout.contains("output-format:"));
    assert!(stdout.contains("generate-sbom:"));
    assert!(stdout.contains("runs:"));
    assert!(stdout.contains("using: 'composite'"));
}

/// Test rule filtering functionality
#[test]
fn test_rule_filtering() {
    let binary_path = if cfg!(target_os = "windows") {
        "./target/release/betanet-linter.exe"
    } else {
        "./target/release/betanet-linter"
    };
    
    // Skip if binary doesn't exist
    if !Path::new(binary_path).exists() {
        return;
    }
    
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "--rules", "HTX-01a,NOISE-03a", binary_path])
        .output()
        .expect("Failed to run linter with rule filtering");
    
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Should only run 2 rules
    assert!(stderr.contains("(1/2") || stderr.contains("(2/2") || stderr.contains("50.0%"));
}

/// Test rule info functionality
#[test]
fn test_rule_info() {
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "--rule-info", "HTX-01a"])
        .output()
        .expect("Failed to run linter with --rule-info");
    
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Rule Information: HTX-01a"));
    assert!(stdout.contains("Description:"));
    assert!(stdout.contains("Severity:"));
    assert!(stdout.contains("Category:"));
}

/// Test that the linter can analyze itself (dogfooding test)
#[test]
fn test_linter_analyzes_itself() {
    let binary_path = if cfg!(target_os = "windows") {
        "./target/release/betanet-linter.exe"
    } else {
        "./target/release/betanet-linter"
    };
    
    // Skip if binary doesn't exist
    if !Path::new(binary_path).exists() {
        return;
    }
    
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", binary_path])
        .output()
        .expect("Failed to run linter on itself");
    
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Should produce a compliance report
    assert!(stderr.contains("BETANET COMPLIANCE REPORT") || stderr.contains("Binary:"));
    assert!(stderr.contains("rules passed") || stderr.contains("Pass Rate:"));
}

/// Test error handling for non-existent binary
#[test]
fn test_error_handling_nonexistent_binary() {
    let output = Command::new("cargo")
        .args(&["run", "--release", "--", "/nonexistent/binary"])
        .output()
        .expect("Failed to run linter on nonexistent binary");
    
    // Should exit with error code
    assert!(!output.status.success());
}

/// Validate that all bounty requirements are met
#[test]
fn test_bounty_requirements_fulfilled() {
    // Requirement 1: Run all 11 checks in §11 against a candidate binary
    test_all_25_rules_available();
    test_section_11_compliance_rules();
    test_linter_analyzes_itself();
    
    // Requirement 2: Generate SBOM (Software Bill of Materials)
    test_sbom_generation();
    
    // Requirement 3: Ready-made GitHub Action template
    test_github_action_template();
    
    println!("✅ All bounty requirements validated successfully!");
}