//! Mini serveur HTTP : tableau de bord et API JSON (lecture seule).
use crate::hub::*;
use crate::util::*;
use std::fmt::Write as _;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const INDEX: &str = include_str!("../static/index.html");

pub async fn handle(mut s: TcpStream, hub: Arc<Hub>) {
    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut t = req.lines().next().unwrap_or("").split_whitespace();
    let (method, path) = (t.next().unwrap_or(""), t.next().unwrap_or(""));
    let path = path.split('?').next().unwrap_or("");
    let (status, ctype, body) = if method != "GET" {
        ("405 Method Not Allowed", "text/plain", String::new())
    } else {
        match path {
            "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", INDEX.to_string()),
            "/api/status" => ("200 OK", "application/json", status(&hub)),
            "/api/mountpoints" => ("200 OK", "application/json", mountpoints(&hub)),
            "/api/rovers" => ("200 OK", "application/json", rovers(&hub)),
            _ => ("404 Not Found", "text/plain", "introuvable".into()),
        }
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(body.as_bytes()).await;
}

fn status(h: &Hub) -> String {
    let online = h.mounts.values().filter(|m| m.state.lock().unwrap().online).count();
    format!(
        "{{\"version\":{},\"host\":{},\"map_tiles\":{},\"map_attribution\":{},\"uptime\":{},\"mounts_total\":{},\"mounts_online\":{},\"rovers\":{},\"max_rovers\":{},\"bytes_in\":{},\"bytes_out\":{},\"auth\":{}}}",
        json_str(env!("CARGO_PKG_VERSION")),
        json_str(&h.cfg.server.host_name),
        json_str(&h.cfg.server.map_tiles),
        json_str(&h.cfg.server.map_attribution),
        h.started.elapsed().as_secs(),
        h.mounts.len(),
        online,
        h.rovers.lock().unwrap().len(),
        h.cfg.server.max_rovers,
        h.bytes_in.load(Relaxed),
        h.bytes_out.load(Relaxed),
        h.auth_required()
    )
}

fn mountpoints(h: &Hub) -> String {
    let mut names: Vec<&String> = h.mounts.keys().collect();
    names.sort();
    let mut o = String::from("[");
    for (i, n) in names.iter().enumerate() {
        let m = &h.mounts[*n];
        let st = m.state.lock().unwrap();
        if i > 0 {
            o.push(',');
        }
        let msgs: Vec<String> = st.types.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        let _ = write!(
            o,
            "{{\"name\":{},\"identifier\":{},\"online\":{},\"uptime\":{},\"idle\":{},\"rovers\":{},\"frames\":{},\"bytes\":{},\"crc_errors\":{},\"lat\":{},\"lon\":{},\"source_ip\":{},\"upstream\":{},\"messages\":{{{}}}}}",
            json_str(&m.cfg.name),
            json_str(m.cfg.identifier.as_deref().unwrap_or(&m.cfg.name)),
            st.online,
            st.since.filter(|_| st.online).map(|t| t.elapsed().as_secs()).unwrap_or(0),
            st.last_data.map(|t| t.elapsed().as_secs() as i64).unwrap_or(-1),
            m.rovers.load(Relaxed),
            st.frames,
            st.bytes,
            st.crc_errors,
            m.cfg.lat,
            m.cfg.lon,
            st.source_ip.map(|i| json_str(&i.to_string())).unwrap_or("null".into()),
            m.cfg.upstream.as_deref().and_then(|u| crate::upstream::Upstream::parse(u).ok()).map(|u| json_str(&u.display())).unwrap_or("null".into()),
            msgs.join(",")
        );
    }
    o.push(']');
    o
}

fn rovers(h: &Hub) -> String {
    let mut list: Vec<Arc<Rover>> = h.rovers.lock().unwrap().values().cloned().collect();
    list.sort_by_key(|r| r.id);
    let items: Vec<String> = list
        .iter()
        .map(|r| {
            let g = *r.gga.lock().unwrap();
            let pos = match g {
                Some(g) => format!("\"fix\":{},\"lat\":{:.6},\"lon\":{:.6}", g.fix, g.lat, g.lon),
                None => "\"fix\":null,\"lat\":null,\"lon\":null".into(),
            };
            format!(
                "{{\"id\":{},\"user\":{},\"mount\":{},\"ip\":{},\"uptime\":{},\"bytes_out\":{},\"lagged\":{},{}}}",
                r.id,
                json_str(&r.user),
                json_str(&r.mount.lock().unwrap()),
                json_str(&r.ip.to_string()),
                r.since.elapsed().as_secs(),
                r.bytes_out.load(Relaxed),
                r.lagged.load(Relaxed),
                pos
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}
