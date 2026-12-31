use kwall_server::ControlPlane;
use kwall_storage::InMemoryStore;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cp = ControlPlane::new(InMemoryStore::new());
    let agents = cp.list_agents()?;
    println!("kwall-server ready: registered_agents={}", agents.len());
    Ok(())
}
