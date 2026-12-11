mod config;
mod http;
mod hub;
mod ntrip;
mod rtcm;
mod util;

use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let mut path = "config/caster.toml".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => path = args.next().unwrap_or(path),
            "--help" | "-h" => {
                println!("caster [--config fichier.toml]");
                return;
            }
            _ => {}
        }
    }
    let cfg = match config::Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("erreur de configuration : {e}");
            std::process::exit(1);
        }
    };
    let s = cfg.server.clone();
    let hub = hub::Hub::new(cfg);

    let ntrip_l = bind(&s.bind, s.ntrip_port).await;
    let http_l = bind(&s.http_bind, s.http_port).await;
    util::log(&format!(
        "caster {} : NTRIP {}:{}, web {}:{}, {} mountpoint(s), authentification {}",
        env!("CARGO_PKG_VERSION"),
        s.bind, s.ntrip_port, s.http_bind, s.http_port,
        hub.mounts.len(),
        if hub.auth_required() { "activée" } else { "désactivée" }
    ));

    let h = hub.clone();
    tokio::spawn(async move { serve(ntrip_l, h, true).await });
    let h = hub.clone();
    tokio::spawn(async move { serve(http_l, h, false).await });

    let _ = tokio::signal::ctrl_c().await;
    util::log("arrêt");
}

async fn bind(addr: &str, port: u16) -> TcpListener {
    match TcpListener::bind((addr, port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("impossible d'écouter sur {addr}:{port} : {e}");
            std::process::exit(1);
        }
    }
}

async fn serve(l: TcpListener, hub: Arc<hub::Hub>, ntrip: bool) {
    loop {
        match l.accept().await {
            Ok((s, peer)) => {
                let h = hub.clone();
                if ntrip {
                    tokio::spawn(ntrip::handle(s, peer, h));
                } else {
                    tokio::spawn(http::handle(s, h));
                }
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}
