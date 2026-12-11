//! Protocole NTRIP v1 et v2 : bases (sources) et rovers (clients).
use crate::hub::*;
use crate::rtcm::{Frame, Parser};
use crate::util::*;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::broadcast::error::RecvError;

struct Request {
    method: String,
    path: String,
    /// Mot de passe de la ligne "SOURCE motdepasse /MOUNT" (NTRIP v1).
    v1_password: Option<String>,
    headers: HashMap<String, String>,
}

impl Request {
    fn parse(head: &str) -> Option<Request> {
        let mut lines = head.split("\r\n");
        let t: Vec<&str> = lines.next()?.split_whitespace().collect();
        let method = t.first()?.to_string();
        let (path, v1_password) = if method == "SOURCE" {
            (t.get(2)?.to_string(), Some(t.get(1)?.to_string()))
        } else {
            (t.get(1)?.to_string(), None)
        };
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        Some(Request { method, path, v1_password, headers })
    }

    fn mount(&self) -> &str {
        self.path.trim_start_matches('/').split('?').next().unwrap_or("")
    }

    fn v2(&self) -> bool {
        self.headers.contains_key("ntrip-version")
    }

    /// (identifiant, mot de passe) de l'en-tête Authorization: Basic.
    fn basic(&self) -> Option<(String, String)> {
        let h = self.headers.get("authorization")?;
        let b64 = h.strip_prefix("Basic ").or_else(|| h.strip_prefix("basic "))?;
        let raw = String::from_utf8(base64_decode(b64)?).ok()?;
        let (u, p) = raw.split_once(':')?;
        Some((u.to_string(), p.to_string()))
    }
}

pub(crate) async fn read_head(s: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..p]).into_owned();
            return Some((head, buf[p + 4..].to_vec()));
        }
        if buf.len() > 8192 {
            return None;
        }
        let left = deadline.checked_duration_since(Instant::now())?;
        let n = tokio::time::timeout(left, s.read(&mut tmp)).await.ok()?.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

pub async fn handle(mut s: TcpStream, peer: SocketAddr, hub: Arc<Hub>) {
    let ip = peer.ip();
    let _ = s.set_nodelay(true);
    if hub.is_banned(ip) {
        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n").await;
        return;
    }
    let Some((head, rest)) = read_head(&mut s).await else { return };
    let Some(req) = Request::parse(&head) else { return };
    match req.method.as_str() {
        "SOURCE" => source_v1(s, ip, hub, req, rest).await,
        "POST" => source_v2(s, ip, hub, req, rest).await,
        "GET" if req.mount().is_empty() => {
            let _ = s.write_all(sourcetable(&hub, req.v2()).as_bytes()).await;
        }
        "GET" => rover(s, ip, hub, req).await,
        _ => {
            let _ = s.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n").await;
        }
    }
}

// ---------------------------------------------------------------- sourcetable

pub fn sourcetable(hub: &Hub, v2: bool) -> String {
    let mut names: Vec<&String> = hub.mounts.keys().collect();
    names.sort();
    let mut body = String::new();
    for n in names {
        let m = &hub.mounts[n];
        let st = m.state.lock().unwrap();
        if !st.online {
            continue;
        }
        let msgs: Vec<String> = st.types.keys().map(|t| t.to_string()).collect();
        body.push_str(&format!(
            "STR;{};{};{};{};2;{};NET;{};{:.2};{:.2};0;0;rtkcast;none;{};N;9600;\r\n",
            m.cfg.name,
            m.cfg.identifier.as_deref().unwrap_or(&m.cfg.name),
            m.cfg.format,
            msgs.join(","),
            m.cfg.nav_system,
            m.cfg.country,
            m.cfg.lat,
            m.cfg.lon,
            if hub.auth_required() { "B" } else { "N" },
        ));
    }
    if hub.cfg.server.near {
        let on: Vec<_> = hub.mounts.values().filter(|m| m.state.lock().unwrap().online).collect();
        if !on.is_empty() {
            let n = on.len() as f64;
            let (lat, lon) = (on.iter().map(|m| m.cfg.lat).sum::<f64>() / n, on.iter().map(|m| m.cfg.lon).sum::<f64>() / n);
            body.push_str(&format!(
                "STR;{};Base la plus proche;{};;2;{};NET;{};{:.2};{:.2};1;1;rtkcast;none;{};N;9600;\r\n",
                hub.cfg.server.near_name,
                on[0].cfg.format,
                on[0].cfg.nav_system,
                on[0].cfg.country,
                lat,
                lon,
                if hub.auth_required() { "B" } else { "N" },
            ));
        }
    }
    body.push_str("ENDSOURCETABLE\r\n");
    let first = if v2 { "HTTP/1.1 200 OK" } else { "SOURCETABLE 200 OK" };
    format!(
        "{first}\r\nNtrip-Version: Ntrip/2.0\r\nServer: rtkcast/{}\r\nContent-Type: gnss/sourcetable\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        env!("CARGO_PKG_VERSION"),
        body.len()
    )
}

// --------------------------------------------------------------------- source

async fn source_v1(mut s: TcpStream, ip: IpAddr, hub: Arc<Hub>, req: Request, rest: Vec<u8>) {
    let pass = req.v1_password.clone().unwrap_or_default();
    let Some(mount) = hub.mounts.get(req.mount()).cloned() else {
        let _ = s.write_all(b"ERROR - Mount Point Invalid\r\n").await;
        return;
    };
    if mount.cfg.upstream.is_some() {
        let _ = s.write_all(b"ERROR - Mount Point is relayed\r\n").await;
        return;
    }
    if !hub.verify(Some(&mount.cfg.source_password), &pass).await {
        hub.auth_failed(ip);
        let _ = s.write_all(b"ERROR - Bad Password\r\n").await;
        return;
    }
    hub.auth_ok(ip);
    run_source(s, ip, hub, mount, rest, false, false).await;
}

async fn source_v2(mut s: TcpStream, ip: IpAddr, hub: Arc<Hub>, req: Request, rest: Vec<u8>) {
    let Some(mount) = hub.mounts.get(req.mount()).cloned() else {
        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n").await;
        return;
    };
    if mount.cfg.upstream.is_some() {
        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n").await;
        return;
    }
    let ok = match req.basic() {
        Some((_, p)) => hub.verify(Some(&mount.cfg.source_password), &p).await,
        None => false,
    };
    if !ok {
        hub.auth_failed(ip);
        let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"NTRIP\"\r\nConnection: close\r\n\r\n").await;
        return;
    }
    hub.auth_ok(ip);
    let chunked = req.headers.get("transfer-encoding").map(|v| v.to_ascii_lowercase().contains("chunked")).unwrap_or(false);
    run_source(s, ip, hub, mount, rest, chunked, true).await;
}

pub(crate) fn ingest(hub: &Hub, mount: &Mount, parser: &mut Parser, frames: &mut Vec<Frame>, data: &[u8]) {
    parser.push(data, frames);
    hub.bytes_in.fetch_add(data.len() as u64, Relaxed);
    let mut st = mount.state.lock().unwrap();
    st.last_data = Some(Instant::now());
    st.crc_errors = parser.crc_errors;
    for f in frames.drain(..) {
        st.frames += 1;
        st.bytes += f.data.len() as u64;
        *st.types.entry(f.msg_type).or_insert(0) += 1;
        if is_static(f.msg_type) {
            st.statics.insert(f.msg_type, f.data.clone());
        }
        let _ = mount.tx.send(f.data);
    }
}

async fn run_source(mut s: TcpStream, ip: IpAddr, hub: Arc<Hub>, mount: Arc<Mount>, rest: Vec<u8>, chunked: bool, v2: bool) {
    let name = mount.cfg.name.clone();
    if mount.busy.compare_exchange(false, true, Relaxed, Relaxed).is_err() {
        let msg: &[u8] = if v2 {
            b"HTTP/1.1 409 Conflict\r\nConnection: close\r\n\r\n"
        } else {
            b"ERROR - Mount Point taken or invalid\r\n"
        };
        let _ = s.write_all(msg).await;
        return;
    }
    let reply: &[u8] = if v2 {
        b"HTTP/1.1 200 OK\r\nNtrip-Version: Ntrip/2.0\r\nConnection: close\r\n\r\n"
    } else {
        b"ICY 200 OK\r\n\r\n"
    };
    if s.write_all(reply).await.is_err() {
        mount.busy.store(false, Relaxed);
        return;
    }
    {
        let mut st = mount.state.lock().unwrap();
        *st = MountState { online: true, since: Some(Instant::now()), last_data: Some(Instant::now()), source_ip: Some(ip), ..Default::default() };
    }
    log(&format!("BASE {name} connectée depuis {ip} ({})", if v2 { "v2" } else { "v1" }));

    let timeout = Duration::from_secs(hub.cfg.server.base_timeout_secs);
    let mut parser = Parser::new();
    let mut dech = Dechunk::new();
    let mut frames = Vec::new();
    let mut raw = vec![0u8; 4096];
    let mut plain = Vec::new();
    let mut pending = rest;
    let reason = loop {
        if !pending.is_empty() {
            if chunked {
                plain.clear();
                if dech.push(&pending, &mut plain).is_err() {
                    break "flux chunked invalide";
                }
                ingest(&hub, &mount, &mut parser, &mut frames, &plain);
                if dech.done {
                    break "fin du flux";
                }
            } else {
                ingest(&hub, &mount, &mut parser, &mut frames, &pending);
            }
            pending.clear();
        }
        match tokio::time::timeout(timeout, s.read(&mut raw)).await {
            Err(_) => break "aucune donnée (base morte)",
            Ok(Ok(0)) | Ok(Err(_)) => break "connexion fermée",
            Ok(Ok(n)) => pending.extend_from_slice(&raw[..n]),
        }
    };
    {
        let mut st = mount.state.lock().unwrap();
        st.online = false;
        st.statics.clear();
    }
    mount.busy.store(false, Relaxed);
    log(&format!("BASE {name} déconnectée : {reason}"));
}

// ---------------------------------------------------------------------- rover

async fn rover(mut s: TcpStream, ip: IpAddr, hub: Arc<Hub>, req: Request) {
    let v2 = req.v2();
    let mount_name = req.mount().to_string();
    let near = hub.cfg.server.near && mount_name == hub.cfg.server.near_name;
    let fixed = if near { None } else { hub.mounts.get(&mount_name).cloned() };
    if !near && fixed.is_none() {
        // Les clients v1 reçoivent la sourcetable quand le mountpoint n'existe pas.
        let out = if v2 {
            "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
        } else {
            sourcetable(&hub, false)
        };
        let _ = s.write_all(out.as_bytes()).await;
        return;
    }
    let mut user = String::from("-");
    if hub.auth_required() {
        let mut ok = false;
        if let Some((u, p)) = req.basic() {
            if hub.check_user(&u, &p, &mount_name).await {
                user = u;
                ok = true;
            }
        }
        if !ok {
            hub.auth_failed(ip);
            log(&format!("AUTH refus {ip} sur {mount_name}"));
            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"NTRIP\"\r\nConnection: close\r\n\r\n").await;
            return;
        }
        hub.auth_ok(ip);
    }
    let mut guard = match hub.register(&user, fixed.as_ref(), &mount_name, ip) {
        Ok(g) => g,
        Err(why) => {
            log(&format!("REFUS {ip} {mount_name} : {why}"));
            let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n").await;
            return;
        }
    };
    let rv = guard.rover.clone();
    let (mut rd, mut wr) = s.into_split();
    let header: &[u8] = if v2 {
        b"HTTP/1.1 200 OK\r\nNtrip-Version: Ntrip/2.0\r\nContent-Type: gnss/data\r\nConnection: close\r\n\r\n"
    } else {
        b"ICY 200 OK\r\n\r\n"
    };
    if wr.write_all(header).await.is_err() {
        return;
    }
    // Base suivie et abonnement à son flux. Pour NEAR, rien tant que le rover n'a pas
    // envoyé sa position GGA. On s'abonne avant de lire les messages mémorisés.
    let mut cur: Option<Arc<Mount>> = None;
    let mut rx: Option<tokio::sync::broadcast::Receiver<Bytes>> = None;
    if let Some(m) = fixed {
        rx = Some(m.tx.subscribe());
        let statics: Vec<Bytes> = m.state.lock().unwrap().statics.values().cloned().collect();
        for f in statics {
            if wr.write_all(&f).await.is_err() {
                return;
            }
        }
        cur = Some(m);
    }
    log(&format!("ROVER {user}@{ip} -> {mount_name}"));

    let mut inbuf = [0u8; 512];
    let mut line: Vec<u8> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        let mut reeval = false;
        tokio::select! {
            r = rd.read(&mut inbuf) => match r {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    line.extend_from_slice(&inbuf[..n]);
                    while let Some(p) = line.iter().position(|&b| b == b'\n') {
                        if let Ok(txt) = std::str::from_utf8(&line[..p]) {
                            if let Some(g) = parse_gga(txt.trim()) {
                                *rv.gga.lock().unwrap() = Some(g);
                                reeval = true;
                            }
                        }
                        line.drain(..=p);
                    }
                    if line.len() > 1024 { line.clear(); }
                }
            },
            f = async {
                match rx.as_mut() {
                    Some(r) => r.recv().await,
                    None => std::future::pending().await,
                }
            } => match f {
                Ok(frame) => {
                    let w = tokio::time::timeout(Duration::from_secs(10), wr.write_all(&frame)).await;
                    if !matches!(w, Ok(Ok(()))) { break; }
                    rv.bytes_out.fetch_add(frame.len() as u64, Relaxed);
                    hub.bytes_out.fetch_add(frame.len() as u64, Relaxed);
                }
                Err(RecvError::Lagged(n)) => { rv.lagged.fetch_add(n, Relaxed); }
                Err(RecvError::Closed) => break,
            },
            _ = tick.tick(), if near => { reeval = true; }
        }

        // NEAR : choisir ou changer de base selon la dernière position connue.
        if near && reeval {
            let g = *rv.gga.lock().unwrap();
            if let Some(g) = g {
                if let Some(best) = hub.nearest(g.lat, g.lon, cur.as_ref()) {
                    if !cur.as_ref().is_some_and(|c| Arc::ptr_eq(c, &best)) {
                        // Abonnement d'abord, puis messages mémorisés : on ne perd aucune trame.
                        rx = Some(best.tx.subscribe());
                        let statics: Vec<Bytes> = best.state.lock().unwrap().statics.values().cloned().collect();
                        for f in statics {
                            if wr.write_all(&f).await.is_err() {
                                return;
                            }
                        }
                        guard.attach(&best);
                        log(&format!("NEAR {user}@{ip} -> {} ({:.1} km)", best.cfg.name, Hub::distance_km(g.lat, g.lon, best.cfg.lat, best.cfg.lon)));
                        cur = Some(best);
                    }
                }
            }
        }
    }
    log(&format!("ROVER {user}@{ip} quitte {mount_name}"));
}

/// Lit une trame NMEA GGA : latitude, longitude, qualité (4 = RTK fixe, 5 = flottant).
pub fn parse_gga(l: &str) -> Option<Gga> {
    let body = l.strip_prefix('$')?.split('*').next()?;
    let f: Vec<&str> = body.split(',').collect();
    if f.len() < 7 || !f[0].ends_with("GGA") {
        return None;
    }
    let coord = |v: &str, hemi: &str, deg: usize| -> Option<f64> {
        if v.len() < deg + 1 {
            return None;
        }
        let d: f64 = v[..deg].parse().ok()?;
        let m: f64 = v[deg..].parse().ok()?;
        let x = d + m / 60.0;
        Some(if hemi == "S" || hemi == "W" { -x } else { x })
    };
    Some(Gga { lat: coord(f[2], f[3], 2)?, lon: coord(f[4], f[5], 3)?, fix: f[6].parse().ok()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gga() {
        let g = parse_gga("$GNGGA,123519,4228.1234,N,00159.5678,E,4,12,0.8,1200.0,M,,,,*47").unwrap();
        assert!((g.lat - 42.468723).abs() < 1e-5);
        assert!((g.lon - 1.992797).abs() < 1e-5);
        assert_eq!(g.fix, 4);
        assert!(parse_gga("$GNRMC,1,2").is_none());
    }

    #[test]
    fn requests() {
        let r = Request::parse("SOURCE pw /ERR01\r\nSource-Agent: x").unwrap();
        assert_eq!((r.mount(), r.v1_password.as_deref()), ("ERR01", Some("pw")));
        let r = Request::parse("GET /ERR01 HTTP/1.1\r\nNtrip-Version: Ntrip/2.0\r\nAuthorization: Basic dTpw").unwrap();
        assert!(r.v2());
        assert_eq!(r.basic(), Some(("u".into(), "p".into())));
    }
}
