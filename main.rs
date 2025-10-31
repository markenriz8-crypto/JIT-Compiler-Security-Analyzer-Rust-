use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use colored::*;
use log::{debug, error, info, warn};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

mod analyzer;
mod exploit;
mod jit_engine;
mod memory;
mod patterns;
mod shellcode;
mod utils;

use analyzer::JitAnalyzer;
use exploit::ExploitGenerator;
use jit_engine::JitEngine;
use memory::MemoryManager;

#[derive(Parser)]
#[command(name = "jit-security-analyzer")]
#[command(about = "Advanced JIT Compiler Security Analysis and Exploitation Toolkit")]
#[command(version = "1.0.0")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    
    #[arg(short, long, global = true)]
    verbose: bool,
    
    #[arg(short, long, global = true)]
    output: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Analyze JIT compiled code for vulnerabilities
    Analyze {
        /// Target process ID or binary path
        #[arg(short, long)]
        target: String,
        
        /// Analysis depth (1-5)
        #[arg(short, long, default_value = "3")]
        depth: u8,
        
        /// Focus on specific vulnerability types
        #[arg(short, long)]
        vuln_types: Vec<String>,
        
        /// Enable real-time monitoring
        #[arg(short, long)]
        monitor: bool,
    },
    
    /// Generate exploits for discovered vulnerabilities
    Exploit {
        /// Analysis results file
        #[arg(short, long)]
        analysis_file: PathBuf,
        
        /// Exploit type to generate
        #[arg(short, long)]
        exploit_type: String,
        
        /// Target architecture
        #[arg(short, long, default_value = "x64")]
        arch: String,
        
        /// Payload type
        #[arg(short, long, default_value = "shellcode")]
        payload: String,
    },
    
    /// Fuzz JIT compiler with malformed inputs
    Fuzz {
        /// JIT engine to target
        #[arg(short, long)]
        engine: String,
        
        /// Number of test cases
        #[arg(short, long, default_value = "10000")]
        iterations: u64,
        
        /// Mutation strategy
        #[arg(short, long, default_value = "random")]
        strategy: String,
        
        /// Enable crash detection
        #[arg(short, long)]
        detect_crashes: bool,
    },
    
    /// Monitor JIT compilation in real-time
    Monitor {
        /// Process ID to monitor
        #[arg(short, long)]
        pid: u32,
        
        /// Hook specific functions
        #[arg(short, long)]
        hooks: Vec<String>,
        
        /// Log compilation events
        #[arg(short, long)]
        log_events: bool,
    },
    
    /// Generate custom shellcode for JIT exploitation
    Shellcode {
        /// Shellcode type
        #[arg(short, long)]
        shellcode_type: String,
        
        /// Target architecture
        #[arg(short, long, default_value = "x64")]
        arch: String,
        
        /// Encoder to use
        #[arg(short, long)]
        encoder: Option<String>,
        
        /// Output format
        #[arg(short, long, default_value = "raw")]
        format: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    
    // Initialize logging
    if cli.verbose {
        env_logger::Builder::from_default_env()
            .filter_level(log::LevelFilter::Debug)
            .init();
    } else {
        env_logger::Builder::from_default_env()
            .filter_level(log::LevelFilter::Info)
            .init();
    }
    
    print_banner();
    
    match cli.command {
        Commands::Analyze { target, depth, vuln_types, monitor } => {
            analyze_command(target, depth, vuln_types, monitor, cli.output).await
        }
        Commands::Exploit { analysis_file, exploit_type, arch, payload } => {
            exploit_command(analysis_file, exploit_type, arch, payload, cli.output).await
        }
        Commands::Fuzz { engine, iterations, strategy, detect_crashes } => {
            fuzz_command(engine, iterations, strategy, detect_crashes, cli.output).await
        }
        Commands::Monitor { pid, hooks, log_events } => {
            monitor_command(pid, hooks, log_events, cli.output).await
        }
        Commands::Shellcode { shellcode_type, arch, encoder, format } => {
            shellcode_command(shellcode_type, arch, encoder, format, cli.output).await
        }
    }
}

fn print_banner() {
    println!("{}", r#"
╔══════════════════════════════════════════════════════════════════════════════╗
║                        JIT Security Analyzer v1.0                           ║
║                   Advanced JIT Exploitation Toolkit                         ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  🔍 JIT Vulnerability Analysis        🚀 Real-time JIT Monitoring           ║
║  💥 Exploit Generation                🧬 Shellcode Engineering              ║
║  🎯 Fuzzing & Crash Detection         🛡️  Memory Protection Bypass          ║
║  ⚡ V8, SpiderMonkey, JavaScriptCore  🔬 Control Flow Analysis              ║
╚══════════════════════════════════════════════════════════════════════════════╝
    "#.bright_cyan());
}

async fn analyze_command(
    target: String,
    depth: u8,
    vuln_types: Vec<String>,
    monitor: bool,
    output: Option<PathBuf>,
) -> Result<()> {
    info!("🔍 Starting JIT security analysis...");
    
    let analyzer = JitAnalyzer::new(depth, vuln_types).await?;
    
    let results = if target.parse::<u32>().is_ok() {
        // Target is a PID
        let pid = target.parse::<u32>().unwrap();
        info!("📊 Analyzing process PID: {}", pid);
        analyzer.analyze_process(pid, monitor).await?
    } else {
        // Target is a binary path
        info!("📊 Analyzing binary: {}", target);
        analyzer.analyze_binary(&target).await?
    };
    
    // Display results
    display_analysis_results(&results);
    
    // Save results if output specified
    if let Some(output_path) = output {
        save_analysis_results(&results, &output_path).await?;
        info!("💾 Results saved to: {}", output_path.display());
    }
    
    Ok(())
}

async fn exploit_command(
    analysis_file: PathBuf,
    exploit_type: String,
    arch: String,
    payload: String,
    output: Option<PathBuf>,
) -> Result<()> {
    info!("💥 Generating JIT exploits...");
    
    // Load analysis results
    let analysis_data = fs::read_to_string(&analysis_file)
        .context("Failed to read analysis file")?;
    let analysis_results: serde_json::Value = serde_json::from_str(&analysis_data)
        .context("Failed to parse analysis results")?;
    
    let exploit_gen = ExploitGenerator::new(arch, payload);
    let exploits = exploit_gen.generate_exploits(&analysis_results, &exploit_type).await?;
    
    // Display generated exploits
    for (i, exploit) in exploits.iter().enumerate() {
        println!("\n{} Exploit #{}", "🎯".bright_red(), i + 1);
        println!("Type: {}", exploit.exploit_type.bright_yellow());
        println!("Target: {}", exploit.target.bright_cyan());
        println!("Reliability: {}%", exploit.reliability.to_string().bright_green());
        
        if let Some(ref description) = exploit.description {
            println!("Description: {}", description);
        }
        
        println!("Payload size: {} bytes", exploit.payload.len());
        
        if exploit.payload.len() <= 256 {
            println!("Payload: {}", hex::encode(&exploit.payload));
        }
    }
    
    // Save exploits if output specified
    if let Some(output_path) = output {
        save_exploits(&exploits, &output_path).await?;
        info!("💾 Exploits saved to: {}", output_path.display());
    }
    
    Ok(())
}

async fn fuzz_command(
    engine: String,
    iterations: u64,
    strategy: String,
    detect_crashes: bool,
    output: Option<PathBuf>,
) -> Result<()> {
    info!("🎯 Starting JIT fuzzing campaign...");
    
    let jit_engine = JitEngine::new(&engine).await?;
    let mut fuzzer = jit_engine.create_fuzzer(&strategy)?;
    
    let mut crashes = Vec::new();
    let mut interesting_cases = Vec::new();
    
    for i in 0..iterations {
        if i % 1000 == 0 {
            info!("Progress: {}/{} ({:.1}%)", i, iterations, (i as f64 / iterations as f64) * 100.0);
        }
        
        let test_case = fuzzer.generate_test_case().await?;
        
        match jit_engine.execute_test_case(&test_case).await {
            Ok(result) => {
                if result.is_interesting() {
                    interesting_cases.push((test_case, result));
                }
            }
            Err(e) => {
                if detect_crashes {
                    warn!("💥 Crash detected: {}", e);
                    crashes.push((test_case, e.to_string()));
                }
            }
        }
    }
    
    // Display results
    println!("\n{} Fuzzing Results", "📊".bright_blue());
    println!("Total iterations: {}", iterations.to_string().bright_cyan());
    println!("Crashes found: {}", crashes.len().to_string().bright_red());
    println!("Interesting cases: {}", interesting_cases.len().to_string().bright_yellow());
    
    // Save results if output specified
    if let Some(output_path) = output {
        save_fuzzing_results(&crashes, &interesting_cases, &output_path).await?;
        info!("💾 Fuzzing results saved to: {}", output_path.display());
    }
    
    Ok(())
}

async fn monitor_command(
    pid: u32,
    hooks: Vec<String>,
    log_events: bool,
    output: Option<PathBuf>,
) -> Result<()> {
    info!("👁️  Starting JIT monitoring for PID: {}", pid);
    
    let memory_manager = MemoryManager::new(pid).await?;
    let mut monitor = memory_manager.create_monitor(hooks, log_events)?;
    
    info!("🔗 Hooks installed, monitoring JIT compilation...");
    
    // Start monitoring in background
    let monitoring_handle = tokio::spawn(async move {
        monitor.start_monitoring().await
    });
    
    // Wait for Ctrl+C or monitoring to complete
    tokio::select! {
        result = monitoring_handle => {
            match result {
                Ok(events) => {
                    info!("📊 Monitoring completed, {} events captured", events.len());
                    if let Some(output_path) = output {
                        save_monitoring_events(&events, &output_path).await?;
                    }
                }
                Err(e) => error!("❌ Monitoring failed: {}", e),
            }
        }
        _ = tokio::signal::ctrl_c() => {
            info!("🛑 Monitoring stopped by user");
        }
    }
    
    Ok(())
}

async fn shellcode_command(
    shellcode_type: String,
    arch: String,
    encoder: Option<String>,
    format: String,
    output: Option<PathBuf>,
) -> Result<()> {
    info!("🧬 Generating JIT-specific shellcode...");
    
    let shellcode_gen = shellcode::ShellcodeGenerator::new(&arch);
    let mut shellcode = shellcode_gen.generate(&shellcode_type).await?;
    
    // Apply encoder if specified
    if let Some(encoder_name) = encoder {
        let encoder = shellcode::get_encoder(&encoder_name)?;
        shellcode = encoder.encode(&shellcode)?;
        info!("🔐 Applied {} encoder", encoder_name);
    }
    
    // Display shellcode info
    println!("\n{} Shellcode Generated", "🧬".bright_green());
    println!("Type: {}", shellcode_type.bright_cyan());
    println!("Architecture: {}", arch.bright_yellow());
    println!("Size: {} bytes", shellcode.len().to_string().bright_blue());
    
    // Format output
    match format.as_str() {
        "hex" => println!("Hex: {}", hex::encode(&shellcode)),
        "c" => {
            let c_array = format_as_c_array(&shellcode);
            println!("C Array:\n{}", c_array);
        }
        "python" => {
            let py_bytes = format_as_python_bytes(&shellcode);
            println!("Python:\n{}", py_bytes);
        }
        "raw" => {
            if let Some(output_path) = output.as_ref() {
                fs::write(output_path, &shellcode)?;
                info!("💾 Raw shellcode saved to: {}", output_path.display());
            } else {
                println!("Raw bytes: {} bytes (use --output to save)", shellcode.len());
            }
        }
        _ => {
            error!("❌ Unknown format: {}", format);
            return Ok(());
        }
    }
    
    // Save if output specified and not raw format
    if let Some(output_path) = output {
        if format != "raw" {
            let formatted_output = match format.as_str() {
                "hex" => hex::encode(&shellcode),
                "c" => format_as_c_array(&shellcode),
                "python" => format_as_python_bytes(&shellcode),
                _ => hex::encode(&shellcode),
            };
            fs::write(&output_path, formatted_output)?;
            info!("💾 Formatted shellcode saved to: {}", output_path.display());
        }
    }
    
    Ok(())
}

fn display_analysis_results(results: &serde_json::Value) {
    println!("\n{} JIT Security Analysis Results", "🔍".bright_blue());
    
    if let Some(vulnerabilities) = results.get("vulnerabilities").and_then(|v| v.as_array()) {
        println!("\n{} Vulnerabilities Found: {}", 
                "🚨".bright_red(), 
                vulnerabilities.len().to_string().bright_red());
        
        for (i, vuln) in vulnerabilities.iter().enumerate() {
            if let (Some(vuln_type), Some(severity), Some(description)) = (
                vuln.get("type").and_then(|t| t.as_str()),
                vuln.get("severity").and_then(|s| s.as_str()),
                vuln.get("description").and_then(|d| d.as_str()),
            ) {
                let severity_color = match severity {
                    "Critical" => "bright_red",
                    "High" => "red",
                    "Medium" => "yellow",
                    "Low" => "blue",
                    _ => "white",
                };
                
                println!("\n  {}. {} [{}]", 
                        (i + 1).to_string().bright_cyan(),
                        vuln_type.bright_white(),
                        severity.color(severity_color));
                println!("     {}", description);
                
                if let Some(location) = vuln.get("location").and_then(|l| l.as_str()) {
                    println!("     Location: {}", location.bright_cyan());
                }
            }
        }
    }
    
    if let Some(jit_info) = results.get("jit_info") {
        println!("\n{} JIT Engine Information", "⚙️".bright_blue());
        
        if let Some(engine) = jit_info.get("engine").and_then(|e| e.as_str()) {
            println!("  Engine: {}", engine.bright_cyan());
        }
        
        if let Some(version) = jit_info.get("version").and_then(|v| v.as_str()) {
            println!("  Version: {}", version.bright_yellow());
        }
        
        if let Some(optimizations) = jit_info.get("optimizations").and_then(|o| o.as_array()) {
            println!("  Optimizations: {}", 
                    optimizations.iter()
                        .filter_map(|o| o.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                        .bright_green());
        }
    }
}

async fn save_analysis_results(results: &serde_json::Value, path: &PathBuf) -> Result<()> {
    let json_output = serde_json::to_string_pretty(results)?;
    fs::write(path, json_output)?;
    Ok(())
}

async fn save_exploits(exploits: &[exploit::Exploit], path: &PathBuf) -> Result<()> {
    let json_output = serde_json::to_string_pretty(exploits)?;
    fs::write(path, json_output)?;
    Ok(())
}

async fn save_fuzzing_results(
    crashes: &[(String, String)],
    interesting: &[(String, serde_json::Value)],
    path: &PathBuf,
) -> Result<()> {
    let results = serde_json::json!({
        "crashes": crashes,
        "interesting_cases": interesting,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    });
    
    let json_output = serde_json::to_string_pretty(&results)?;
    fs::write(path, json_output)?;
    Ok(())
}

async fn save_monitoring_events(events: &[serde_json::Value], path: &PathBuf) -> Result<()> {
    let results = serde_json::json!({
        "events": events,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    });
    
    let json_output = serde_json::to_string_pretty(&results)?;
    fs::write(path, json_output)?;
    Ok(())
}

fn format_as_c_array(shellcode: &[u8]) -> String {
    let mut result = String::from("unsigned char shellcode[] = {\n    ");
    
    for (i, byte) in shellcode.iter().enumerate() {
        if i > 0 && i % 12 == 0 {
            result.push_str("\n    ");
        }
        result.push_str(&format!("0x{:02x}", byte));
        if i < shellcode.len() - 1 {
            result.push_str(", ");
        }
    }
    
    result.push_str("\n};\n");
    result.push_str(&format!("unsigned int shellcode_len = {};", shellcode.len()));
    result
}

fn format_as_python_bytes(shellcode: &[u8]) -> String {
    let hex_string = hex::encode(shellcode);
    let mut result = String::from("shellcode = bytes.fromhex(\n    \"");
    
    for (i, chunk) in hex_string.as_bytes().chunks(64).enumerate() {
        if i > 0 {
            result.push_str("\"\n    \"");
        }
        result.push_str(&String::from_utf8_lossy(chunk));
    }
    
    result.push_str("\"\n)");
    result
}
