//! pbprof — CLI tool for symbiotic profiling
//!
//! Usage:
//!   pbprof tui                    — launch interactive TUI dashboard
//!   pbprof report                 — profile self and print report
//!   pbprof run -- cargo bench     — profile a command (TODO)

use symbiotic::bench_integration::BenchProfiler;
#[cfg(feature = "tui")]
use symbiotic::ProfilerConfig;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");

    match cmd {
        #[cfg(feature = "tui")]
        "tui" => {
            let config = ProfilerConfig::default();
            let manager = symbiotic::collectors::CollectorManager::new(&config);
            symbiotic::tui::run(manager)?;
        }

        "report" => {
            let profiler = BenchProfiler::new("pbprof-self");
            // Do some work so there's something to profile
            let mut sum = 0.0f64;
            for i in 0..5_000_000u64 {
                sum += (i as f64).sqrt();
            }
            std::hint::black_box(sum);

            // Check for --json or --trace flags
            if let Some(path) = args.get(1) {
                if path == "--json" {
                    let out = args.get(2).map(|s| s.as_str()).unwrap_or("/tmp/symbiotic.json");
                    if let Err(e) = profiler.export_json(std::path::Path::new(out)) {
                        eprintln!("JSON export failed: {}", e);
                    } else {
                        eprintln!("Exported JSON to {}", out);
                    }
                }
                #[cfg(feature = "profiling")]
                if path == "--trace" {
                    let out = args.get(2).map(|s| s.as_str()).unwrap_or("/tmp/symbiotic-trace.json");
                    if let Err(e) = profiler.export_chrome_trace(std::path::Path::new(out)) {
                        eprintln!("Chrome trace export failed: {}", e);
                    } else {
                        eprintln!("Exported Chrome trace to {} — open in https://ui.perfetto.dev/", out);
                    }
                }
            }

            drop(profiler); // triggers report
        }

        "help" | "--help" | "-h" | _ => {
            eprintln!("symbiotic profiler CLI");
            eprintln!();
            eprintln!("USAGE:");
            eprintln!("  pbprof <COMMAND> [OPTIONS]");
            eprintln!();
            eprintln!("COMMANDS:");
            #[cfg(feature = "tui")]
            eprintln!("  tui                   Launch interactive TUI dashboard");
            #[cfg(not(feature = "tui"))]
            eprintln!("  tui                   (enable 'tui' feature to use)");
            eprintln!("  report                Profile self and print report");
            eprintln!("  report --json [PATH]  Export JSON to file");
            eprintln!("  report --trace [PATH] Export Chrome trace (open in Perfetto)");
            eprintln!("  help                  Show this help");
        }
    }

    Ok(())
}
