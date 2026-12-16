//! Serveur HTTP : tableau de bord, API JSON, et réglages administrateur (connexion par session).
use crate::config::{AdminAccount, AdminCfg, Config, MountCfg, Server, UserCfg, valid_name, ROLES};
use crate::hub::*;
use crate::upstream::Upstream;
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

/// Adresse réelle du client. Derrière un reverse proxy (Caddy), le pair est une
/// adresse privée du réseau Docker : on lit alors la dernière entrée de
/// X-Forwarded-For, celle ajoutée par le proxy. Une adresse publique ne peut
/// jamais utiliser cet en-tête pour se faire passer pour une autre.
pub fn client_ip(peer: IpAddr, forwarded: Option<&str>) -> IpAddr {
    if !is_private(peer) {
        return peer;
    }
    forwarded
        .and_then(|f| f.rsplit(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer)
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_loopback(),
        IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
    }
}

pub async fn handle(mut s: TcpStream, peer: SocketAddr, hub: Arc<Hub>) {
    let peer_ip = peer.ip();
    let Some((head, mut body)) = crate::ntrip::read_head(&mut s).await else { return };
    let mut lines = head.split("\r\n");
    let mut t = lines.next().unwrap_or("").split_whitespace();
    let method = t.next().unwrap_or("").to_string();
    let path = t.next().unwrap_or("").split('?').next().unwrap_or("").to_string();
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let ip = client_ip(peer_ip, headers.get("x-forwarded-for").map(String::as_str));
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
    let me = token.as_deref().and_then(|t| hub.session(t));
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => reply("200 OK", "text/html; charset=utf-8", INDEX),
        ("GET", "/api/status") => json_reply("200 OK", status(hub)),
        ("GET", "/api/mountpoints") => json_reply("200 OK", mountpoints(hub)),
        ("GET", "/api/rovers") => json_reply("200 OK", rovers(hub)),
        ("GET", "/api/admin/session") => {
            let enabled = hub.cfg.admin.is_some();
            let (logged, name, role) = match &me {
                Some(m) => (true, m.name.clone(), if m.admin { "admin" } else { "lecture" }),
                None => (false, String::new(), ""),
            };
            json_reply("200 OK", format!("{{\"enabled\":{enabled},\"admin\":{logged},\"name\":{},\"role\":{}}}", json_str(&name), json_str(role)))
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
            let Some(me) = me.clone() else {
                return json_reply("401 Unauthorized", "{\"error\":\"connexion requise\"}");
            };
            // Le rôle lecture ne peut rien modifier, sauf son propre mot de passe.
            if m == "POST" && !me.admin && p != "/api/admin/admin-password" {
                return json_reply("403 Forbidden", "{\"error\":\"réservé au rôle administrateur\"}");
            }
            match (m, p) {
                ("GET", "/api/admin/accounts") => accounts_json(hub),
                ("POST", "/api/admin/accounts") => save_account(hub, &me, token.as_deref(), body).await,
                ("POST", "/api/admin/accounts/delete") => delete_account(hub, &me, body),
                ("GET", "/api/admin/users") => json_reply("200 OK", users_json(hub)),
                ("POST", "/api/admin/users") => save_user(hub, body).await,
                ("POST", "/api/admin/users/delete") => delete_user(hub, body),
                ("POST", "/api/admin/upstream") => list_upstream(body).await,
                ("GET", "/api/admin/config") => match config_json(hub) {
                    Ok(j) => json_reply("200 OK", j),
                    Err(e) => err("500 Internal Server Error", &e),
                },
                ("POST", "/api/admin/server") => save_server(hub, body),
                ("POST", "/api/admin/mount") => save_mount(hub, body).await,
                ("POST", "/api/admin/mount/delete") => delete_mount(hub, body),
                ("POST", "/api/admin/admin-password") => change_own_password(hub, &me, token.as_deref(), body).await,
                _ => reply("404 Not Found", "text/plain", "introuvable"),
            }
        }
        ("GET", _) => reply("404 Not Found", "text/plain", "introuvable"),
        _ => reply("405 Method Not Allowed", "text/plain", ""),
    }
}

async fn login(hub: &Arc<Hub>, ip: IpAddr, body: &[u8]) -> Reply {
    if hub.cfg.admin.is_none() {
        return err("404 Not Found", "réglages désactivés");
    }
    if hub.is_banned(ip) {
        return err("403 Forbidden", "trop d'échecs, réessayez plus tard");
    }
    let mut f = form(body);
    // Sans nom (anciens formulaires), on tente le compte `admin`.
    let name = f.remove("name").filter(|n| !n.is_empty()).unwrap_or_else(|| "admin".into());
    let pw = f.remove("password").unwrap_or_default();
    let account = hub.admin_accounts.read().unwrap().iter().find(|a| a.name == name).cloned();
    let stored = account.as_ref().map(|a| a.password.clone());
    let ok = hub.verify(stored.as_deref(), &pw).await;
    let Some(acc) = account.filter(|_| ok) else {
        hub.auth_failed(ip);
        log(&format!("AUTH admin refus {ip} (compte {name})"));
        return err("401 Unauthorized", "identifiant ou mot de passe incorrect");
    };
    hub.auth_ok(ip);
    log(&format!("AUTH admin ok {ip} (compte {})", acc.name));
    let tok = hub.new_session(&acc.name, acc.role == "admin");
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

/// Points de montage et réglages du serveur, lus dans le fichier. Jamais de mot de passe ni d'identifiant de relais.
fn config_json(hub: &Hub) -> Result<String, String> {
    let c = Config::read(&hub.cfg.path)?;
    let s = &c.server;
    let mounts: Vec<String> = c
        .mountpoints
        .iter()
        .map(|m| {
            let relay = m.upstream.as_deref().and_then(|u| Upstream::parse(u).ok()).map(|u| u.display()).unwrap_or_default();
            format!(
                "{{\"name\":{},\"identifier\":{},\"lat\":{},\"lon\":{},\"max_rovers\":{},\"relay\":{},\"relay_src\":{},\"send_gga\":{},\"has_password\":{}}}",
                json_str(&m.name),
                json_str(m.identifier.as_deref().unwrap_or("")),
                m.lat,
                m.lon,
                m.max_rovers.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                m.upstream.is_some(),
                json_str(&relay),
                m.upstream_send_gga,
                !m.source_password.is_empty()
            )
        })
        .collect();
    Ok(format!(
        "{{\"server\":{{\"host_name\":{},\"max_rovers\":{},\"base_timeout_secs\":{},\"ban_after\":{},\"ban_secs\":{},\"near\":{},\"near_name\":{},\"near_hysteresis_km\":{},\"map_tiles\":{},\"map_attribution\":{},\"bind\":{},\"ntrip_port\":{},\"http_port\":{}}},\"mountpoints\":[{}]}}",
        json_str(&s.host_name),
        s.max_rovers,
        s.base_timeout_secs,
        s.ban_after,
        s.ban_secs,
        s.near,
        json_str(&s.near_name),
        s.near_hysteresis_km,
        json_str(&s.map_tiles),
        json_str(&s.map_attribution),
        json_str(&s.bind),
        s.ntrip_port,
        s.http_port,
        mounts.join(",")
    ))
}

/// Crée ou modifie un rover. Un champ absent garde sa valeur actuelle ; un mot de passe vide aussi.
async fn save_user(hub: &Arc<Hub>, body: &[u8]) -> Reply {
    let f = form(body);
    let name = f.get("name").map(|s| s.trim().to_string()).unwrap_or_default();
    if !valid_name(&name) {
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
        hash_async(password).await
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

/// Rovers : appliqué tout de suite, sans redémarrage.
fn commit(hub: &Arc<Hub>, next: Vec<UserCfg>) -> Reply {
    commit_config(hub, false, move |c| c.users = next)
}

/// Écrit la configuration (lue dans le fichier, plus les rovers actuels), puis la valide.
/// `restart` : le caster redémarre pour appliquer le changement ; Docker le relance.
fn commit_config(hub: &Arc<Hub>, restart: bool, change: impl FnOnce(&mut Config)) -> Reply {
    let _w = hub.write_lock.lock().unwrap();
    let mut c = match Config::read(&hub.cfg.path) {
        Ok(c) => c,
        Err(e) => return err("500 Internal Server Error", &e),
    };
    c.users = hub.users.read().unwrap().clone();
    change(&mut c);
    if let Err(e) = c.validate() {
        return err("400 Bad Request", &e);
    }
    if let Err(e) = crate::config::write_config(&hub.cfg.path, &c) {
        return err("500 Internal Server Error", &e);
    }
    *hub.users.write().unwrap() = c.users.clone();
    log(&format!("RÉGLAGES : configuration enregistrée{}", if restart { ", redémarrage" } else { "" }));
    if restart {
        schedule_restart();
    }
    json_reply("200 OK", format!("{{\"ok\":true,\"restart\":{restart}}}"))
}

/// Termine le processus après la réponse ; `restart: unless-stopped` de Docker le relance.
fn schedule_restart() {
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(800)).await;
        log("RÉGLAGES : redémarrage du caster");
        std::process::exit(0);
    });
}

async fn hash_async(pw: String) -> String {
    tokio::task::spawn_blocking(move || crate::secret::hash(&pw)).await.unwrap_or_default()
}

fn save_server(hub: &Arc<Hub>, body: &[u8]) -> Reply {
    let cur = match Config::read(&hub.cfg.path) {
        Ok(c) => c,
        Err(e) => return err("500 Internal Server Error", &e),
    };
    match server_from_form(&form(body), &cur.server) {
        Ok(new) => commit_config(hub, true, move |c| c.server = new),
        Err(e) => err("400 Bad Request", &e),
    }
}

/// Réglages du serveur modifiables sur le web. Le port et l'adresse d'écoute restent dans le fichier.
fn server_from_form(f: &HashMap<String, String>, s: &Server) -> Result<Server, String> {
    let text = |k: &str, d: &str| f.get(k).map(|v| v.trim().to_string()).unwrap_or_else(|| d.to_string());
    fn num<T: std::str::FromStr>(v: &str, what: &str) -> Result<T, String> {
        v.parse().map_err(|_| format!("{what} : nombre invalide"))
    }
    Ok(Server {
        bind: s.bind.clone(),
        ntrip_port: s.ntrip_port,
        http_bind: s.http_bind.clone(),
        http_port: s.http_port,
        max_rovers: num(&text("max_rovers", &s.max_rovers.to_string()), "nombre maximal de rovers")?,
        base_timeout_secs: num(&text("base_timeout_secs", &s.base_timeout_secs.to_string()), "délai de base muette")?,
        ban_after: num(&text("ban_after", &s.ban_after.to_string()), "échecs avant bannissement")?,
        ban_secs: num(&text("ban_secs", &s.ban_secs.to_string()), "durée du bannissement")?,
        host_name: text("host_name", &s.host_name),
        near: f.contains_key("near"),
        near_name: text("near_name", &s.near_name),
        near_hysteresis_km: num(&text("near_hysteresis_km", &s.near_hysteresis_km.to_string()), "hystérésis NEAR")?,
        map_tiles: text("map_tiles", &s.map_tiles),
        map_attribution: text("map_attribution", &s.map_attribution),
    })
}

/// Ajoute ou modifie un point de montage. `mode` = base (mot de passe) ou relais (adresse amont).
async fn save_mount(hub: &Arc<Hub>, body: &[u8]) -> Reply {
    let f = form(body);
    let get = |k: &str| f.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
    let name = get("name");
    if !valid_name(&name) {
        return err("400 Bad Request", "nom de point de montage invalide (lettres, chiffres, . _ - ; 32 caractères max)");
    }
    let cur = match Config::read(&hub.cfg.path) {
        Ok(c) => c,
        Err(e) => return err("500 Internal Server Error", &e),
    };
    let existing = cur.mountpoints.iter().find(|m| m.name == name).cloned();
    let relay = get("mode") == "relais";
    let coord = |k: &str, old: Option<f64>| -> Result<f64, String> {
        let v = get(k);
        if v.is_empty() {
            return Ok(old.unwrap_or(0.0));
        }
        v.replace(',', ".").parse::<f64>().map_err(|_| format!("{k} : nombre invalide"))
    };
    let lat = match coord("lat", existing.as_ref().map(|m| m.lat)) {
        Ok(v) => v,
        Err(e) => return err("400 Bad Request", &e),
    };
    let lon = match coord("lon", existing.as_ref().map(|m| m.lon)) {
        Ok(v) => v,
        Err(e) => return err("400 Bad Request", &e),
    };
    let max_rovers = match get("max_rovers").as_str() {
        "" => None,
        v => match v.parse::<usize>() {
            Ok(n) if n > 0 => Some(n),
            _ => return err("400 Bad Request", "rovers max : nombre entier positif attendu, ou vide"),
        },
    };
    let identifier = Some(get("identifier")).filter(|v| !v.is_empty());
    let (source_password, upstream) = if relay {
        let typed = get("upstream");
        let url = if !typed.is_empty() {
            typed
        } else {
            match existing.as_ref().and_then(|m| m.upstream.clone()) {
                Some(u) => u,
                None => return err("400 Bad Request", "adresse du caster amont requise (ntrip://utilisateur:motdepasse@hôte:port/MOUNT)"),
            }
        };
        if let Err(e) = Upstream::parse(&url) {
            return err("400 Bad Request", &e);
        }
        (String::new(), Some(url))
    } else {
        let typed = get("source_password");
        let stored = if typed.is_empty() {
            match existing.as_ref() {
                Some(m) if m.upstream.is_none() && !m.source_password.is_empty() => m.source_password.clone(),
                _ => return err("400 Bad Request", "mot de passe de la base requis pour un nouveau point de montage"),
            }
        } else {
            if typed.chars().count() < 6 {
                return err("400 Bad Request", "mot de passe de la base trop court (6 caractères minimum)");
            }
            let h = hash_async(typed).await;
            if h.is_empty() {
                return err("500 Internal Server Error", "hachage impossible");
            }
            h
        };
        (stored, None)
    };
    let m = MountCfg {
        name: name.clone(),
        source_password,
        identifier,
        format: existing.as_ref().map(|m| m.format.clone()).unwrap_or_else(|| "RTCM 3.2".into()),
        nav_system: existing.as_ref().map(|m| m.nav_system.clone()).unwrap_or_else(|| "GPS+GLO+GAL+BDS".into()),
        country: existing.as_ref().map(|m| m.country.clone()).unwrap_or_else(|| "FRA".into()),
        lat,
        lon,
        max_rovers,
        upstream,
        upstream_send_gga: relay && f.contains_key("upstream_send_gga"),
    };
    commit_config(hub, true, move |c| match c.mountpoints.iter().position(|x| x.name == name) {
        Some(i) => c.mountpoints[i] = m,
        None => c.mountpoints.push(m),
    })
}

fn delete_mount(hub: &Arc<Hub>, body: &[u8]) -> Reply {
    let name = form(body).remove("name").unwrap_or_default();
    let exists = Config::read(&hub.cfg.path).map(|c| c.mountpoints.iter().any(|m| m.name == name)).unwrap_or(false);
    if !exists {
        return err("404 Not Found", "point de montage inconnu");
    }
    commit_config(hub, true, move |c| c.mountpoints.retain(|m| m.name != name))
}

/// Liste des comptes d'administration, sans les mots de passe.
fn accounts_json(hub: &Hub) -> Reply {
    let list = hub.admin_accounts.read().unwrap();
    let items: Vec<String> = list
        .iter()
        .map(|a| format!("{{\"name\":{},\"role\":{}}}", json_str(&a.name), json_str(&a.role)))
        .collect();
    json_reply("200 OK", format!("{{\"accounts\":[{}]}}", items.join(",")))
}

/// Il doit toujours rester au moins un compte administrateur.
fn check_admins_left(next: &[AdminAccount]) -> Result<(), String> {
    if next.iter().any(|a| a.role == "admin") {
        Ok(())
    } else {
        Err("il doit rester au moins un compte administrateur".into())
    }
}

/// Écrit la liste des comptes dans le fichier, puis la met à jour sans redémarrer.
fn commit_accounts(hub: &Arc<Hub>, next: Vec<AdminAccount>) -> Reply {
    let accounts = next.clone();
    let r = commit_config(hub, false, move |c| {
        c.admin = Some(AdminCfg { password: String::new(), accounts });
    });
    if r.status.starts_with("200") {
        *hub.admin_accounts.write().unwrap() = next;
    }
    r
}

/// Ajoute un compte ou modifie son rôle et son mot de passe (vide = inchangé).
async fn save_account(hub: &Arc<Hub>, me: &Session, token: Option<&str>, body: &[u8]) -> Reply {
    let mut f = form(body);
    let name = f.remove("name").unwrap_or_default().trim().to_string();
    let role = f.remove("role").unwrap_or_default();
    let pw = f.remove("password").unwrap_or_default();
    if !valid_name(&name) {
        return err("400 Bad Request", "nom de compte invalide (lettres, chiffres, . _ - ; 32 caractères max)");
    }
    if !ROLES.contains(&role.as_str()) {
        return err("400 Bad Request", "rôle inconnu (admin ou lecture)");
    }
    if !pw.is_empty() && pw.chars().count() < 8 {
        return err("400 Bad Request", "mot de passe trop court (8 caractères minimum)");
    }
    let existing = hub.admin_accounts.read().unwrap().iter().find(|a| a.name == name).cloned();
    if existing.is_none() && pw.is_empty() {
        return err("400 Bad Request", "mot de passe requis pour un nouveau compte");
    }
    if name == me.name && role != "admin" {
        return err("400 Bad Request", "vous ne pouvez pas retirer votre propre rôle administrateur");
    }
    let new_hash = if pw.is_empty() { None } else { Some(hash_async(pw).await) };
    if new_hash.as_deref() == Some("") {
        return err("500 Internal Server Error", "hachage impossible");
    }
    let mut next = hub.admin_accounts.read().unwrap().clone();
    match next.iter_mut().find(|a| a.name == name) {
        Some(a) => {
            a.role = role;
            if let Some(h) = &new_hash {
                a.password = h.clone();
            }
        }
        None => next.push(AdminAccount { name: name.clone(), password: new_hash.unwrap_or_default(), role }),
    }
    if let Err(e) = check_admins_left(&next) {
        return err("400 Bad Request", &e);
    }
    let r = commit_accounts(hub, next);
    if r.status.starts_with("200") {
        hub.drop_sessions_of(&name, token);
    }
    r
}

/// Supprime un compte (jamais le sien, jamais le dernier administrateur).
fn delete_account(hub: &Arc<Hub>, me: &Session, body: &[u8]) -> Reply {
    let name = form(body).remove("name").unwrap_or_default();
    if name == me.name {
        return err("400 Bad Request", "vous ne pouvez pas supprimer votre propre compte");
    }
    let mut next = hub.admin_accounts.read().unwrap().clone();
    let before = next.len();
    next.retain(|a| a.name != name);
    if next.len() == before {
        return err("404 Not Found", "compte introuvable");
    }
    if let Err(e) = check_admins_left(&next) {
        return err("400 Bad Request", &e);
    }
    let r = commit_accounts(hub, next);
    if r.status.starts_with("200") {
        hub.drop_sessions_of(&name, None);
    }
    r
}

/// Change le mot de passe du compte connecté ; les autres sessions du compte sont fermées.
async fn change_own_password(hub: &Arc<Hub>, me: &Session, token: Option<&str>, body: &[u8]) -> Reply {
    let pw = form(body).remove("password").unwrap_or_default();
    if pw.chars().count() < 8 {
        return err("400 Bad Request", "mot de passe trop court (8 caractères minimum)");
    }
    let h = hash_async(pw).await;
    if h.is_empty() {
        return err("500 Internal Server Error", "hachage impossible");
    }
    let mut next = hub.admin_accounts.read().unwrap().clone();
    if let Some(a) = next.iter_mut().find(|a| a.name == me.name) {
        a.password = h;
    }
    let r = commit_accounts(hub, next);
    if r.status.starts_with("200") {
        hub.drop_sessions_of(&me.name, token);
    }
    r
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

/// Liste les points de montage d'un caster amont (menu du formulaire de relais).
async fn list_upstream(body: &[u8]) -> Reply {
    let url = form(body).remove("url").unwrap_or_default();
    let up = match crate::upstream::Upstream::parse(&url) {
        Ok(u) => u,
        Err(_) => return err("400 Bad Request", "adresse amont invalide (ntrip://utilisateur:motdepasse@hôte:port)"),
    };
    match crate::upstream::list_mounts(&up).await {
        Ok(list) => {
            let items: Vec<String> = list
                .iter()
                .map(|m| {
                    format!(
                        "{{\"name\":{},\"identifier\":{},\"format\":{},\"country\":{},\"lat\":{},\"lon\":{}}}",
                        json_str(&m.name), json_str(&m.identifier), json_str(&m.format), json_str(&m.country), m.lat, m.lon
                    )
                })
                .collect();
            json_reply("200 OK", format!("{{\"mounts\":[{}]}}", items.join(",")))
        }
        Err(e) => err("502 Bad Gateway", &format!("liste impossible : {e}")),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn public_peer_ignores_forwarded_header() {
        assert_eq!(client_ip(ip("37.168.1.2"), Some("9.9.9.9")), ip("37.168.1.2"));
    }

    #[test]
    fn private_peer_uses_last_forwarded_entry() {
        // Le proxy ajoute l'adresse qu'il a reçue en dernier ; la première peut être forgée.
        assert_eq!(client_ip(ip("172.18.0.3"), Some("1.1.1.1, 37.168.1.2")), ip("37.168.1.2"));
    }

    #[test]
    fn private_peer_without_header_keeps_peer() {
        assert_eq!(client_ip(ip("172.18.0.3"), None), ip("172.18.0.3"));
        assert_eq!(client_ip(ip("172.18.0.3"), Some("pas une ip")), ip("172.18.0.3"));
    }

    #[test]
    fn detects_private_ranges() {
        assert!(is_private(ip("192.168.1.4")));
        assert!(is_private(ip("127.0.0.1")));
        assert!(is_private(ip("fd00::1")));
        assert!(!is_private(ip("37.168.1.2")));
        assert!(!is_private(ip("2001:db8::1")));
    }
}
