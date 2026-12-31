use kwall_api::routes::build_router;
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let app = build_router();
    let addr: SocketAddr = "127.0.0.1:8080".parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("kwall-api listening on http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
