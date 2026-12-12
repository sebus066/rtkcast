//! Serveur HTTP : tableau de bord, API JSON, et réglages administrateur (connexion par session).
use crate::config::UserCfg;
use crate::hub::*;
use crate::util::*;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const INDEX: &str = include_str!("../static/index.html");
const SESSION_SECS: u64 = 12 * 3600;
const MAX_BODY: usize = 4096;

struct Reply {
    status: &'static str,
    ctype: &'static str,
    /// Lignes d'en-tête supplémentaires, chacune terminée par \r\n.
    extra: String,
    body: String,
}

fn reply(status: &'static str, ctype: &'static str, body: impl Into<String>) -> Reply {
    Reply { status, ctype, extra: String::new(), body: body.into() }
}

fn json_reply(status: &'static str, body: impl Into<String>) -> Reply {
    reply(status, "application/json", body)
}

fn err(status: &'static str, msg: &str) -> Reply {
    json_reply(status, format!("{{\"error\":{}}}", json_str(msg)))
}

pub async fn handle(mut s: TcpStream, peer: SocketAddr, hub: Arc<Hub>) {
    let ip = peer.ip();
    let Some((head, mut body)) = crate::ntrip::read_head(&mut s).await else { return };
    let mut lines = head.split("\r\n");
    let mut t = lines.next().unwrap_or("").split_whitespace();
    let method = t.next().unwrap_or("").to_string();
    let path = t.next().unwrap_or("").split('?').next().unwrap_or("").to_string();
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let len: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if len > MAX_BODY {
        send(&mut s, &reply("413 Payload Too Large", "text/plain", "trop gros")).await;
        return;
    }
    while body.len() < len {
        let mut buf = [0u8; 1024];
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => body.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
    body.truncate(len);
    let token = headers.get("cookie").and_then(|c| cookie(c, "rtk_session"));
    let r = route(&hub, ip, &method, &path, token, &body).await;
    send(&mut s, &r).await;
}

async fn send(s: &mut TcpStream, r: &Reply) {
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{}\r\n",
        r.status,
        r.ctype,
        r.body.len(),
        r.extra
    );
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(r.body.as_bytes()).await;
}

async fn route(hub: &Arc<Hub>, ip: IpAddr, method: &str, path: &str, token: Option<String>, body: &[u8]) -> Reply {
    let logged_in = |hub: &Arc<Hub>| token.as_deref().is_some_and(|t| hub.session_ok(t));
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => reply("200 OK", "text/html; charset=utf-8", INDEX),
        ("GET", "/api/status") => json_reply("200 OK", status(hub)),
        ("GET", "/api/mountpoints") => json_reply("200 OK", mountpoints(hub)),
        ("GET", "/api/rovers") => json_reply("200 OK", rovers(hub)),
        ("GET", "/api/admin/session") => {
            let enabled = hub.cfg.admin.is_some();
            let admin = enabled && logged_in(hub);
            json_reply("200 OK", format!("{{\"enabled\":{enabled},\"admin\":{admin}}}"))
        }
        ("POST", "/api/admin/login") => login(hub, ip, body).await,
        ("POST", "/api/admin/logout") => {
            if let Some(t) = &token {
                hub.sessions.lock().unwrap().remove(t);
            }
            let mut r = json_reply("200 OK", "{\"ok\":true}");
            r.extra = "Set-Cookie: rtk_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n".into();
            r
        }
        (m, p) if p.starts_with("/api/admin/") && (m == "GET" || m == "POST") => {
            if !logged_in(hub) {
                return json_reply("401 Unauthorized", "{\"error\":\"connexion requise\"}");
            }
            match (m, p) {
                ("GET", "/api/admin/users") => json_reply("200 OK", users_json(hub)),
                ("POST", "/api/admin/users") => save_user(hub, body).await,
                ("POST", "/api/admin/users/delete") => delete_user(hub, body),
                _ => reply("404 Not Found", "text/plain", "introuvable"),
            }
        }
        ("GET", _) => reply("404 Not Found", "text/plain", "introuvable"),
        _ => reply("405 Method Not Allowed", "text/plain", ""),
    }
}

async fn login(hub: &Arc<Hub>, ip: IpAddr, body: &[u8]) -> Reply {
    let Some(admin) = hub.cfg.admin.clone() else {
        return err("404 Not Found", "réglages désactivés");
    };
    if hub.is_banned(ip) {
        return err("403 Forbidden", "trop d'échecs, réessayez plus tard");
    }
    let pw = form(body).remove("password").unwrap_or_default();
    if !hub.verify(Some(&admin.password), &pw).await {
        hub.auth_failed(ip);
        return err("401 Unauthorized", "mot de passe incorrect");
    }
    hub.auth_ok(ip);
    let tok = hub.new_session();
    let mut r = json_reply("200 OK", "{\"ok\":true}");
    r.extra = format!("Set-Cookie: rtk_session={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECS}\r\n");
    r
}

fn users_json(hub: &Hub) -> String {
    let users = hub.users.read().unwrap();
    let items: Vec<String> = users
        .iter()
        .map(|u| {
            let m: Vec<String> = u.mounts.iter().map(|m| json_str(m)).collect();
            format!("{{\"name\":{},\"max_connections\":{},\"mounts\":[{}]}}", json_str(&u.name), u.max_connections, m.join(","))
        })
        .collect();
    format!("[{}]", items.join(","))
}

/// Crée ou modifie un rover. Un champ absent garde sa valeur actuelle ; un mot de passe vide aussi.
async fn save_user(hub: &Arc<Hub>, body: &[u8]) -> Reply {
    let f = form(body);
    let name = f.get("name").map(|s| s.trim().to_string()).unwrap_or_default();
    if !crate::config::valid_name(&name) {
        return err("400 Bad Request", "identifiant invalide (lettres, chiffres, . _ - ; 32 caractères max)");
    }
    let existing = hub.users.read().unwrap().iter().find(|u| u.name == name).cloned();
    let password = f.get("password").cloned().unwrap_or_default();
    let stored = if password.is_empty() {
        match &existing {
            Some(u) => u.password.clone(),
            None => return err("400 Bad Request", "un mot de passe est requis pour un nouvel identifiant"),
        }
    } else if password.chars().count() < 6 {
        return err("400 Bad Request", "mot de passe trop court (6 caractères minimum)");
    } else if password.len() > 200 {
        return err("400 Bad Request", "mot de passe trop long");
    } else {
        tokio::task::spawn_blocking(move || crate::secret::hash(&password)).await.unwrap_or_default()
    };
    if stored.is_empty() {
        return err("500 Internal Server Error", "hachage du mot de passe impossible");
    }
    let max = f
        .get("max_connections")
        .and_then(|v| v.parse::<usize>().ok())
        .or(existing.as_ref().map(|u| u.max_connections))
        .unwrap_or(3);
    if !(1..=1000).contains(&max) {
        return err("400 Bad Request", "nombre de connexions invalide (1 à 1000)");
    }
    let mounts: Vec<String> = match f.get("mounts") {
        Some(m) => m.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        None => existing.as_ref().map(|u| u.mounts.clone()).unwrap_or_default(),
    };
    if let Some(bad) = mounts.iter().find(|m| !hub.mounts.contains_key(*m)) {
        return err("400 Bad Request", &format!("point de montage inconnu : {bad}"));
    }
    let mut next: Vec<UserCfg> = hub.users.read().unwrap().iter().filter(|u| u.name != name).cloned().collect();
    next.push(UserCfg { name, password: stored, mounts, max_connections: max });
    next.sort_by(|a, b| a.name.cmp(&b.name));
    commit(hub, next)
}

fn delete_user(hub: &Arc<Hub>, body: &[u8]) -> Reply {
    let name = form(body).remove("name").unwrap_or_default();
    let current: Vec<UserCfg> = hub.users.read().unwrap().clone();
    if !current.iter().any(|u| u.name == name) {
        return err("404 Not Found", "identifiant inconnu");
    }
    let next: Vec<UserCfg> = current.into_iter().filter(|u| u.name != name).collect();
    commit(hub, next)
}

/// Écrit la liste dans le fichier de configuration, puis l'applique tout de suite.
fn commit(hub: &Arc<Hub>, next: Vec<UserCfg>) -> Reply {
    let _w = hub.write_lock.lock().unwrap();
    if let Err(e) = crate::config::write_users(&hub.cfg.path, &next) {
        return err("500 Internal Server Error", &e);
    }
    let n = next.len();
    *hub.users.write().unwrap() = next;
    log(&format!("RÉGLAGES : {n} rover(s) enregistré(s)"));
    json_reply("200 OK", "{\"ok\":true}")
}

/// Décode un corps application/x-www-form-urlencoded.
fn form(body: &[u8]) -> HashMap<String, String> {
    let dec = |s: &str| percent_decode(&s.replace('+', " ")).unwrap_or_default();
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (dec(k), dec(v)))
        .collect()
}

fn cookie(header: &str, name: &str) -> Option<String> {
    header
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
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
