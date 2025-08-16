// MIT License
// 
// Copyright (c) 2025 Nathan Storms
// 
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// 
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
// 
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use tracing::{info, warn, error};

mod analysis;
mod github;
mod report;
mod rules;

use crate::analysis::BinaryAnalyzer;
use crate::report::{ComplianceReport, SbomGenerator};
use crate::rules::RuleEngine;

#[derive(Parser)]
#[command(name = "betanet-linter")]
#[command(about = "Betanet v1.1 specification compliance linter and SBOM generator")]
#[command(version)]
#[command(long_about = r#"
Betanet Specification Compliance Linter

Validates Betanet software binaries against the official v1.1 specification,
checking all 11 compliance requirements from § 11. Generates detailed reports
and Software Bill of Materials (SBOM) for supply chain security.

EXAMPLES:
    betanet-linter ./my-betanet-app
    betanet-linter --format json --sbom ./my-app
    betanet-linter --rules HTX-01a,NOISE-03a ./my-app
    betanet-linter --github-action > .github/workflows/compliance.yml

For the latest documentation and updates, see:
https://github.com/ravendevteam/betanet-linter
"#)]
struct Cli {
    /// Binary file to analyze for Betanet compliance
    #[arg(value_name = "BINARY")]
    #[arg(help = "Path to the binary file to analyze")]
    binary: Option<PathBuf>,

    /// Output format for the compliance report
    #[arg(short, long, value_enum, default_value = "human")]
    #[arg(help = "Report output format")]
    format: OutputFormat,

    /// Generate Software Bill of Materials (SBOM)
    #[arg(long)]
    #[arg(help = "Generate SBOM in CycloneDX format")]
    sbom: bool,

    /// Output file for the compliance report
    #[arg(short, long)]
    #[arg(help = "Output file path (stdout if not specified)")]
    output: Option<PathBuf>,

    /// SBOM output file path
    #[arg(long)]
    #[arg(help = "SBOM output file (default: <binary>.sbom.json)")]
    sbom_output: Option<PathBuf>,

    /// Only run specific rules (comma-separated rule IDs)
    #[arg(long)]
    #[arg(help = "Comma-separated list of rule IDs to run (e.g. HTX-01a,NOISE-03a)")]
    #[arg(value_delimiter = ',')]
    rules: Option<Vec<String>>,

    /// Exclude specific rules (comma-separated rule IDs)
    #[arg(long)]
    #[arg(help = "Comma-separated list of rule IDs to exclude")]
    #[arg(value_delimiter = ',')]
    exclude: Option<Vec<String>>,

    /// Treat warnings as errors (fail on warnings)
    #[arg(long)]
    #[arg(help = "Exit with error code if any warnings are found")]
    strict: bool,

    /// Verbose logging output
    #[arg(short, long, action = clap::ArgAction::Count)]
    #[arg(help = "Increase logging verbosity (-v, -vv, -vvv)")]
    verbose: u8,

    /// Generate GitHub Action template
    #[arg(long)]
    #[arg(help = "Generate GitHub Action workflow template and exit")]
    github_action: bool,

    /// List all available rules and exit
    #[arg(long)]
    #[arg(help = "List all available compliance rules")]
    list_rules: bool,

    /// Show rule details for specific rule ID
    #[arg(long)]
    #[arg(help = "Show detailed information about a specific rule")]
    rule_info: Option<String>,

    /// Dry run - analyze but don't generate reports
    #[arg(long)]
    #[arg(help = "Perform analysis without generating output files")]
    dry_run: bool,

    /// Skip binary analysis and only show rule information
    #[arg(long)]
    #[arg(help = "Skip binary analysis (useful with --list-rules or --rule-info)")]
    no_analysis: bool,

    /// Set timeout for analysis in seconds
    #[arg(long, default_value = "300")]
    #[arg(help = "Analysis timeout in seconds")]
    timeout: u64,
}

#[derive(clap::ValueEnum, Clone, Debug)]
enum OutputFormat {
    /// Human-readable report with colors and formatting
    Human,
    /// JSON format for machine processing
    Json,
    /// YAML format for configuration files
    Yaml,
    /// JUnit XML format for CI/CD integration
    Junit,
}

// Exit codes following Unix conventions
const EXIT_SUCCESS: i32 = 0;
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE_ERROR: i32 = 2;
const EXIT_TIMEOUT: i32 = 124;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging
    let log_level = match cli.verbose {
        0 => "warn",
        1 => "info", 
        2 => "debug",
        _ => "trace",
    };
    
    tracing_subscriber::fmt()
        .with_env_filter(format!("betanet_linter={}", log_level))
        .with_target(false)
        .init();

    info!("Betanet Compliance Linter v{}", env!("CARGO_PKG_VERSION"));

    // Handle special commands that don't require a binary
    if cli.github_action {
        github::generate_action_template(&cli.output)?;
        std::process::exit(EXIT_SUCCESS);
    }

    if cli.list_rules {
        list_available_rules().await?;
        std::process::exit(EXIT_SUCCESS);
    }

    if let Some(rule_id) = &cli.rule_info {
        show_rule_info(rule_id).await?;
        std::process::exit(EXIT_SUCCESS);
    }

    // Validate binary argument is provided for analysis
    let binary_path = match &cli.binary {
        Some(path) => path.clone(),
        None => {
            error!("Binary file path is required for analysis");
            eprintln!("Error: Binary file path is required");
            eprintln!("Usage: betanet-linter <BINARY>");
            eprintln!("Try 'betanet-linter --help' for more information");
            std::process::exit(EXIT_USAGE_ERROR);
        }
    };

    // Validate input file exists and is readable
    if !binary_path.exists() {
        error!("Binary file does not exist: {}", binary_path.display());
        eprintln!("Error: Binary file does not exist: {}", binary_path.display());
        std::process::exit(EXIT_USAGE_ERROR);
    }

    if !binary_path.is_file() {
        error!("Path is not a file: {}", binary_path.display());
        eprintln!("Error: Path is not a file: {}", binary_path.display());
        std::process::exit(EXIT_USAGE_ERROR);
    }

    // Validate rule filters
    if let Err(e) = validate_rule_filters(&cli.rules, &cli.exclude).await {
        error!("Rule validation error: {}", e);
        eprintln!("Error: {}", e);
        std::process::exit(EXIT_USAGE_ERROR);
    }

    if cli.no_analysis {
        info!("Skipping analysis as requested");
        std::process::exit(EXIT_SUCCESS);
    }

    // Set up timeout
    let timeout_duration = std::time::Duration::from_secs(cli.timeout);
    
    // Run analysis with timeout
    let result = tokio::time::timeout(timeout_duration, run_analysis(&cli, &binary_path)).await;
    
    match result {
        Ok(analysis_result) => {
            match analysis_result {
                Ok(exit_code) => std::process::exit(exit_code),
                Err(e) => {
                    error!("Analysis failed: {}", e);
                    eprintln!("Error: Analysis failed: {}", e);
                    std::process::exit(EXIT_FAILURE);
                }
            }
        }
        Err(_) => {
            error!("Analysis timed out after {} seconds", cli.timeout);
            eprintln!("Error: Analysis timed out after {} seconds", cli.timeout);
            std::process::exit(EXIT_TIMEOUT);
        }
    }
}

async fn run_analysis(cli: &Cli, binary_path: &PathBuf) -> Result<i32> {
    info!("Analyzing binary: {}", binary_path.display());

    // Initialize analysis components
    let analyzer = BinaryAnalyzer::new(binary_path)?;
    let rule_engine = RuleEngine::new()?;

    info!("Starting binary analysis...");
    let analysis_result = analyzer.analyze().await?;
    info!("Binary analysis completed");

    info!("Evaluating compliance rules...");
    let compliance_result = rule_engine.evaluate(
        &analysis_result, 
        cli.rules.clone(), 
        cli.exclude.clone()
    )?;
    info!("Rule evaluation completed");

    // Generate compliance report
    let report = ComplianceReport::new(
        binary_path.clone(),
        compliance_result,
        analysis_result.clone(),
    );

    // Log summary
    info!(
        "Compliance check completed: {}/{} rules passed", 
        report.compliance.passed, 
        report.compliance.total_rules
    );

    if report.compliance.failed > 0 {
        warn!("Found {} critical compliance issues", report.compliance.failed);
    }

    if report.compliance.warnings > 0 {
        warn!("Found {} compliance warnings", report.compliance.warnings);
    }

    if !cli.dry_run {
        // Output compliance report
        match cli.format {
            OutputFormat::Human => {
                info!("Generating human-readable report");
                report.write_human(&cli.output)?;
            }
            OutputFormat::Json => {
                info!("Generating JSON report");
                report.write_json(&cli.output)?;
            }
            OutputFormat::Yaml => {
                info!("Generating YAML report");
                report.write_yaml(&cli.output)?;
            }
            OutputFormat::Junit => {
                info!("Generating JUnit XML report");
                report.write_junit(&cli.output)?;
            }
        }

        // Generate SBOM if requested
        if cli.sbom {
            let sbom_generator = SbomGenerator::new();
            let sbom_path = cli.sbom_output.clone().unwrap_or_else(|| {
                let mut path = binary_path.clone();
                path.set_extension("sbom.json");
                path
            });
            
            info!("Generating SBOM: {}", sbom_path.display());
            sbom_generator.generate(&analysis_result, &sbom_path)?;
            info!("SBOM generated successfully");
        }
    } else {
        info!("Dry run completed - no files generated");
    }

    // Determine exit code
    let exit_code = if report.has_failures(cli.strict) {
        if cli.strict && report.compliance.warnings > 0 {
            warn!("Strict mode: treating warnings as failures");
        }
        EXIT_FAILURE
    } else {
        EXIT_SUCCESS
    };

    let status = if exit_code == EXIT_SUCCESS { "PASSED" } else { "FAILED" };
    info!("Compliance check {}", status);

    Ok(exit_code)
}

async fn list_available_rules() -> Result<()> {
    use crate::rules::{RuleEngine, RuleCategory};

    let engine = RuleEngine::new()?;
    
    println!("Available Betanet Compliance Rules\n");
    println!("═══════════════════════════════════\n");

    let categories = [
        (RuleCategory::Htx, "HTX Transport & Protocol"),
        (RuleCategory::Noise, "Noise Cryptographic Protocol"),
        (RuleCategory::Bootstrap, "Bootstrap & Discovery"),
        (RuleCategory::Mixnet, "Mixnet Privacy Layer"),
        (RuleCategory::Cashu, "Cashu Payment System"),
        (RuleCategory::Governance, "Governance & Consensus"),
        (RuleCategory::Misc, "Miscellaneous Requirements"),
    ];

    for (category, name) in categories {
        let rules = engine.list_rules_by_category(category);
        
        if !rules.is_empty() {
            println!("📂 {} ({} rules)", name, rules.len());
            
            for rule_id in rules {
                if let Some(metadata) = engine.get_rule_metadata(rule_id) {
                    let severity_icon = match metadata.severity {
                        crate::rules::RuleSeverity::Error => "🚨",
                        crate::rules::RuleSeverity::Warning => "⚠️",
                        crate::rules::RuleSeverity::Info => "ℹ️",
                    };
                    
                    println!("   {} {} - {}", severity_icon, rule_id, metadata.description);
                }
            }
            println!();
        }
    }

    let total_rules = engine.list_rules().len();
    println!("Total: {} compliance rules available", total_rules);
    println!("\nUse --rule-info <RULE_ID> for detailed information about a specific rule.");
    
    Ok(())
}

async fn show_rule_info(rule_id: &str) -> Result<()> {
    let engine = RuleEngine::new()?;
    
    if let Some(metadata) = engine.get_rule_metadata(rule_id) {
        println!("Rule Information: {}\n", rule_id);
        println!("═══════════════════════════════════");
        println!("Description: {}", metadata.description);
        println!("Specification: {}", metadata.spec_section);
        println!("Severity: {:?}", metadata.severity);
        println!("Category: {:?}", metadata.category);
        println!("Detection: {:?}", metadata.detection_method);
        println!("Enabled: {}", metadata.enabled);
        
        println!("\nThis rule validates compliance with Betanet v1.1 specification.");
        println!("Use --rules {} to run only this rule.", rule_id);
    } else {
        eprintln!("Error: Rule '{}' not found", rule_id);
        eprintln!("Use --list-rules to see all available rules");
        std::process::exit(EXIT_USAGE_ERROR);
    }
    
    Ok(())
}

async fn validate_rule_filters(
    included: &Option<Vec<String>>, 
    excluded: &Option<Vec<String>>
) -> Result<()> {
    let engine = RuleEngine::new()?;
    let available_rules: std::collections::HashSet<_> = 
        engine.list_rules().into_iter().collect();

    if let Some(rules) = included {
        for rule in rules {
            if !available_rules.contains(rule.as_str()) {
                anyhow::bail!("Unknown rule in --rules: '{}'", rule);
            }
        }
    }

    if let Some(rules) = excluded {
        for rule in rules {
            if !available_rules.contains(rule.as_str()) {
                anyhow::bail!("Unknown rule in --exclude: '{}'", rule);
            }
        }
    }

    Ok(())
}