mod config;
mod http;
mod hub;
mod ntrip;
mod rtcm;
mod upstream;
mod secret;
mod util;

use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("hash-password") {
        hash_password_cmd();
        return;
    }
    let mut path = "config/rtkcast.toml".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => path = args.next().unwrap_or(path),
            "--help" | "-h" => {
                println!("rtkcast [--config fichier.toml]\nrtkcast hash-password [mot_de_passe]   (sans argument : lu sur l'entrée standard)");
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
    let mut cfg = cfg;
    // Variables d'environnement (image Docker) : prioritaires sur le fichier.
    if let Ok(v) = std::env::var("RTKCAST_BIND") {
        cfg.server.bind = v;
    }
    if let Ok(v) = std::env::var("RTKCAST_HTTP_BIND") {
        cfg.server.http_bind = v;
    }
    let s = cfg.server.clone();
    for m in &cfg.mountpoints {
        if m.upstream.is_none() && !secret::is_hash(&m.source_password) {
            util::log(&format!("ATTENTION mountpoint {} : mot de passe en clair, utiliser `rtkcast hash-password`", m.name));
        }
    }
    for m in cfg.mountpoints.iter().filter(|m| m.lat == 0.0 && m.lon == 0.0) {
        util::log(&format!("ATTENTION mountpoint {} : lat/lon non renseignés (absent de la carte, ignoré par NEAR)", m.name));
    }
    for u in &cfg.users {
        if !secret::is_hash(&u.password) {
            util::log(&format!("ATTENTION utilisateur {} : mot de passe en clair, utiliser `rtkcast hash-password`", u.name));
        }
    }
    if cfg.admin.is_none() {
        util::log("réglages web désactivés : ajouter une section [admin] dans rtkcast.toml");
    }
    let hub = hub::Hub::new(cfg);

    let ntrip_l = bind(&s.bind, s.ntrip_port).await;
    let http_l = bind(&s.http_bind, s.http_port).await;
    util::log(&format!(
        "rtkcast {} : NTRIP {}:{}, web {}:{}, {} mountpoint(s), authentification {}",
        env!("CARGO_PKG_VERSION"),
        s.bind, s.ntrip_port, s.http_bind, s.http_port,
        hub.mounts.len(),
        if hub.auth_required() { "activée" } else { "désactivée" }
    ));

    for m in hub.mounts.values().filter(|m| m.cfg.upstream.is_some()) {
        tokio::spawn(upstream::run(hub.clone(), m.clone()));
    }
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
                    tokio::spawn(http::handle(s, peer, h));
                }
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}

/// `rtkcast hash-password [mot de passe]` : affiche le haché à mettre dans le TOML.
fn hash_password_cmd() {
    let pw = match std::env::args().nth(2) {
        Some(p) => p,
        None => {
            let mut l = String::new();
            if std::io::stdin().read_line(&mut l).is_err() {
                std::process::exit(1);
            }
            l.trim_end_matches(['\r', '\n']).to_string()
        }
    };
    if pw.is_empty() {
        eprintln!("mot de passe vide");
        std::process::exit(1);
    }
    println!("{}", secret::hash(&pw));
}
