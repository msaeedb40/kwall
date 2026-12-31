use kwall_config::KwallConfig;
use kwall_ebpf_verifier::PreflightReport;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("preflight");
    match command {
        "preflight" => {
            let report = PreflightReport::inspect_host();
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        "validate-config" => {
            let path = args
                .get(2)
                .ok_or("usage: kwall-cli validate-config <path>")?;
            let cfg = KwallConfig::from_path(path)?;
            println!("valid config for node `{}`", cfg.node_name);
        }
        "version" => {
            println!("kwall-cli {}", env!("CARGO_PKG_VERSION"));
        }
        other => {
            eprintln!(
                "unknown command `{other}` (expected: preflight | validate-config | version)"
            );
            std::process::exit(2);
        }
    }
    Ok(())
}
