use kwall_agent::AgentRuntime;
use kwall_config::KwallConfig;
use kwall_ebpf_verifier::PreflightReport;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = KwallConfig::from_toml_str("node_name = \"localhost\"\n")?;
    let preflight = PreflightReport::inspect_host();
    let runtime = AgentRuntime::bootstrap(&config, &preflight, true)?;
    println!(
        "kwall-agent ready: node={} ringbuf={} fentry={} standalone={}",
        runtime.status.node_name,
        runtime.status.ringbuf_supported,
        runtime.status.fentry_supported,
        runtime.status.standalone
    );
    Ok(())
}
