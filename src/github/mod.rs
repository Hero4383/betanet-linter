// MIT License - Copyright (c) 2025 Nathan Storms

//! GitHub Actions integration

use anyhow::Result;
use std::path::PathBuf;

pub fn generate_action_template(output: &Option<PathBuf>) -> Result<()> {
    let template = r#"name: 'Betanet Compliance Check'
description: 'Validate Betanet software compliance with v1.1 specification'
author: 'Betanet Development Team'

branding:
  icon: 'shield'
  color: 'blue'

inputs:
  binary-path:
    description: 'Path to the binary to analyze'
    required: true
  
  output-format:
    description: 'Output format (human, json, yaml, junit)'
    required: false
    default: 'json'
  
  generate-sbom:
    description: 'Generate Software Bill of Materials'
    required: false
    default: 'true'
  
  fail-on-warnings:
    description: 'Treat warnings as failures'
    required: false
    default: 'false'
  
  rules:
    description: 'Comma-separated list of rules to run (empty = all)'
    required: false
    default: ''
  
  exclude-rules:
    description: 'Comma-separated list of rules to exclude'
    required: false
    default: ''

outputs:
  compliant:
    description: 'Whether the binary is compliant (true/false)'
  
  report-path:
    description: 'Path to the generated compliance report'
  
  sbom-path:
    description: 'Path to the generated SBOM (if enabled)'

runs:
  using: 'composite'
  steps:
    - name: Download Betanet Linter
      shell: bash
      run: |
        # Download the latest release of betanet-linter
        ARCH=$(uname -m)
        OS=$(uname -s | tr '[:upper:]' '[:lower:]')
        
        if [ "$OS" = "darwin" ]; then
          OS="apple-darwin"
        elif [ "$OS" = "linux" ]; then
          OS="unknown-linux-gnu"
        fi
        
        if [ "$ARCH" = "x86_64" ]; then
          TARGET="x86_64-$OS"
        elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
          TARGET="aarch64-$OS"
        else
          echo "Unsupported architecture: $ARCH"
          exit 1
        fi
        
        DOWNLOAD_URL="https://github.com/Hero4383/betanet-linter/releases/latest/download/betanet-linter-$TARGET.tar.gz"
        
        curl -L "$DOWNLOAD_URL" | tar xz
        chmod +x betanet-linter
        echo "$(pwd)" >> $GITHUB_PATH

    - name: Run Betanet Compliance Check
      shell: bash
      run: |
        ARGS=""
        
        # Build command line arguments
        if [ "${{ inputs.output-format }}" != "human" ]; then
          ARGS="$ARGS --format ${{ inputs.output-format }}"
        fi
        
        if [ "${{ inputs.generate-sbom }}" = "true" ]; then
          ARGS="$ARGS --sbom"
        fi
        
        if [ "${{ inputs.fail-on-warnings }}" = "true" ]; then
          ARGS="$ARGS --strict"
        fi
        
        if [ -n "${{ inputs.rules }}" ]; then
          ARGS="$ARGS --rules ${{ inputs.rules }}"
        fi
        
        if [ -n "${{ inputs.exclude-rules }}" ]; then
          ARGS="$ARGS --exclude ${{ inputs.exclude-rules }}"
        fi
        
        # Set output paths
        REPORT_PATH="betanet-compliance-report.${{ inputs.output-format }}"
        SBOM_PATH="${{ inputs.binary-path }}.sbom.json"
        
        ARGS="$ARGS --output $REPORT_PATH"
        
        if [ "${{ inputs.generate-sbom }}" = "true" ]; then
          ARGS="$ARGS --sbom-output $SBOM_PATH"
        fi
        
        # Run the linter
        set +e
        ./betanet-linter "${{ inputs.binary-path }}" $ARGS
        EXIT_CODE=$?
        set -e
        
        # Set outputs
        if [ $EXIT_CODE -eq 0 ]; then
          echo "compliant=true" >> $GITHUB_OUTPUT
        else
          echo "compliant=false" >> $GITHUB_OUTPUT
        fi
        
        echo "report-path=$REPORT_PATH" >> $GITHUB_OUTPUT
        
        if [ "${{ inputs.generate-sbom }}" = "true" ] && [ -f "$SBOM_PATH" ]; then
          echo "sbom-path=$SBOM_PATH" >> $GITHUB_OUTPUT
        fi
        
        # Upload artifacts
        echo "REPORT_PATH=$REPORT_PATH" >> $GITHUB_ENV
        if [ -f "$SBOM_PATH" ]; then
          echo "SBOM_PATH=$SBOM_PATH" >> $GITHUB_ENV
        fi
        
        exit $EXIT_CODE

    - name: Upload Compliance Report
      if: always()
      uses: actions/upload-artifact@v4
      with:
        name: betanet-compliance-report
        path: ${{ env.REPORT_PATH }}

    - name: Upload SBOM
      if: always() && inputs.generate-sbom == 'true' && env.SBOM_PATH
      uses: actions/upload-artifact@v4
      with:
        name: betanet-sbom
        path: ${{ env.SBOM_PATH }}"#;
    
    if let Some(path) = output {
        std::fs::write(path, template)?;
        println!("GitHub Action template written to: {}", path.display());
    } else {
        println!("{}", template);
    }
    
    Ok(())
}