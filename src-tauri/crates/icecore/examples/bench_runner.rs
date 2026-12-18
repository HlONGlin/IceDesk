use std::{env, fs};

use icecore::{CoreConfig, IceCoreEngine};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args()
        .nth(1)
        .ok_or("usage: bench_runner <config.json>")?;
    let raw = fs::read_to_string(path)?;
    let config: CoreConfig = serde_json::from_str(&raw)?;
    let engine = IceCoreEngine::start(config).await?;
    let ports = engine.bound_ports();
    println!(
        "READY mixed={:?} socks={:?} http={:?}",
        ports.mixed_port, ports.socks_port, ports.http_port
    );
    tokio::signal::ctrl_c().await?;
    engine.stop().await;
    Ok(())
}
