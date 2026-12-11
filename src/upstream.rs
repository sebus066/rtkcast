//! Mode relais : un mountpoint alimenté par un autre caster plutôt que par une base locale.
//! RTKcast s'y connecte comme un rover (NTRIP v2, Basic), puis rediffuse le flux à ses propres rovers.
use crate::hub::*;
use crate::rtcm::Parser;
use crate::util::*;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct Upstream {
    pub host: String,
    pub port: u16,
    pub mount: String,
    pub user: String,
    pub pass: String,
}

impl Upstream {
    /// `ntrip://[utilisateur[:motdepasse]@]hôte[:port]/MOUNT` (%XX accepté dans l'identifiant et le mot de passe).
    pub fn parse(url: &str) -> Result<Upstream, String> {
        let rest = url.strip_prefix("ntrip://").ok_or("l'adresse doit commencer par ntrip:// (TLS non géré)")?;
        let (authority, mount) = rest.split_once('/').ok_or("point de montage manquant (…/MOUNT)")?;
        if mount.is_empty() || mount.contains(char::is_whitespace) {
            return Err("point de montage invalide".into());
        }
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let (user, pass) = match userinfo {
            Some(u) => {
                let (a, b) = u.split_once(':').unwrap_or((u, ""));
                (percent_decode(a).ok_or("identifiant mal encodé")?, percent_decode(b).ok_or("mot de passe mal encodé")?)
            }
            None => (String::new(), String::new()),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "port invalide")?),
            None => (hostport, 2101),
        };
        if host.is_empty() {
            return Err("hôte manquant".into());
        }
        Ok(Upstream { host: host.into(), port, mount: mount.into(), user, pass })
    }

    /// Forme sans identifiants, pour les journaux et l'API.
    pub fn display(&self) -> String {
        format!("{}:{}/{}", self.host, self.port, self.mount)
    }
}

/// Trame GGA avec la position (lat, lon) du mountpoint, pour les casters qui l'exigent.
pub fn gga_sentence(lat: f64, lon: f64) -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let coord = |v: f64, deg_w: usize| {
        let a = v.abs();
        format!("{:0w$}{:07.4}", a.trunc() as u32, a.fract() * 60.0, w = deg_w)
    };
    let body = format!(
        "GPGGA,{:02}{:02}{:02},{},{},{},{},1,12,1.0,0.0,M,0.0,M,,",
        (t / 3600) % 24,
        (t / 60) % 60,
        t % 60,
        coord(lat, 2),
        if lat >= 0.0 { "N" } else { "S" },
        coord(lon, 3),
        if lon >= 0.0 { "E" } else { "W" },
    );
    let cs = body.bytes().fold(0u8, |a, b| a ^ b);
    format!("${body}*{cs:02X}\r\n")
}

pub async fn run(hub: Arc<Hub>, mount: Arc<Mount>) {
    let name = mount.cfg.name.clone();
    let Some(up) = mount.cfg.upstream.as_deref().and_then(|u| Upstream::parse(u).ok()) else { return };
    let mut delay = 1u64;
    loop {
        let started = Instant::now();
        let why = match session(&hub, &mount, &up).await {
            Ok(w) | Err(w) => w,
        };
        let was_online = {
            let mut st = mount.state.lock().unwrap();
            let was = st.online;
            if was {
                log(&format!("RELAIS {name} perdu ({}) : {why}", up.display()));
            } else {
                log(&format!("RELAIS {name} échec ({}) : {why}", up.display()));
            }
            st.online = false;
            st.statics.clear();
            was
        };
        // Reconnexion progressive : 1 s, 2 s, 4 s… plafonnée à 30 s ; repart de 1 s dès qu'une
        // session a effectivement fourni des données.
        delay = if was_online || started.elapsed() > Duration::from_secs(30) { 1 } else { (delay * 2).min(30) };
        tokio::time::sleep(Duration::from_secs(delay)).await;
    }
}

async fn session(hub: &Arc<Hub>, mount: &Arc<Mount>, up: &Upstream) -> Result<String, String> {
    let secs = Duration::from_secs(10);
    let mut s = tokio::time::timeout(secs, TcpStream::connect((up.host.as_str(), up.port)))
        .await
        .map_err(|_| "délai de connexion dépassé".to_string())?
        .map_err(|e| format!("connexion : {e}"))?;
    let _ = s.set_nodelay(true);
    let peer: Option<IpAddr> = s.peer_addr().ok().map(|a| a.ip());
    let auth = if up.user.is_empty() && up.pass.is_empty() {
        String::new()
    } else {
        format!("Authorization: Basic {}\r\n", base64_encode(format!("{}:{}", up.user, up.pass).as_bytes()))
    };
    let req = format!(
        "GET /{} HTTP/1.1\r\nHost: {}:{}\r\nNtrip-Version: Ntrip/2.0\r\nUser-Agent: NTRIP rtkcast/{}\r\n{}Connection: close\r\n\r\n",
        up.mount, up.host, up.port, env!("CARGO_PKG_VERSION"), auth
    );
    s.write_all(req.as_bytes()).await.map_err(|e| format!("envoi : {e}"))?;
    let (head, rest) = crate::ntrip::read_head(&mut s).await.ok_or("pas de réponse")?;
    let status = head.lines().next().unwrap_or("").to_string();
    let ok = status.starts_with("ICY 200") || (status.starts_with("HTTP/") && status.split_whitespace().nth(1) == Some("200"));
    if !ok {
        let hint = if status.starts_with("SOURCETABLE") { " (point de montage inconnu)" } else { "" };
        return Err(format!("réponse « {status} »{hint}"));
    }
    let chunked = head.to_ascii_lowercase().contains("transfer-encoding: chunked");
    {
        let mut st = mount.state.lock().unwrap();
        // En ligne seulement à la première trame : un caster dont la base est tombée accepte
        // la connexion mais n'envoie rien, et ne doit pas figurer dans la sourcetable.
        *st = MountState { online: false, last_data: Some(Instant::now()), source_ip: peer, ..Default::default() };
    }

    let timeout = Duration::from_secs(hub.cfg.server.base_timeout_secs);
    let (mut rd, mut wr) = s.into_split();
    let mut parser = Parser::new();
    let mut dech = Dechunk::new();
    let (mut frames, mut plain) = (Vec::new(), Vec::new());
    let mut raw = vec![0u8; 4096];
    let mut pending = rest;
    let mut last_rx = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    let send_gga = mount.cfg.upstream_send_gga;
    loop {
        if !pending.is_empty() {
            last_rx = Instant::now();
            let data: &[u8] = if chunked {
                plain.clear();
                if dech.push(&pending, &mut plain).is_err() {
                    return Err("flux chunked invalide".into());
                }
                &plain
            } else {
                &pending
            };
            crate::ntrip::ingest(hub, mount, &mut parser, &mut frames, data);
            {
                let mut st = mount.state.lock().unwrap();
                if !st.online && st.frames > 0 {
                    st.online = true;
                    st.since = Some(Instant::now());
                    log(&format!("RELAIS {} en ligne via {}", mount.cfg.name, up.display()));
                }
            }
            if chunked && dech.done {
                return Ok("fin du flux".into());
            }
            pending.clear();
        }
        tokio::select! {
            r = rd.read(&mut raw) => match r {
                Ok(0) => return Ok("connexion fermée par le caster amont".into()),
                Err(e) => return Err(format!("lecture : {e}")),
                Ok(n) => pending.extend_from_slice(&raw[..n]),
            },
            _ = tokio::time::sleep_until((last_rx + timeout).into()) => return Ok("aucune donnée du caster amont".into()),
            _ = tick.tick(), if send_gga => {
                let g = gga_sentence(mount.cfg.lat, mount.cfg.lon);
                wr.write_all(g.as_bytes()).await.map_err(|e| format!("envoi GGA : {e}"))?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_urls() {
        let u = Upstream::parse("ntrip://rov:p%40ss@caster.exemple.org:2102/NEAR").unwrap();
        assert_eq!((u.user.as_str(), u.pass.as_str(), u.host.as_str(), u.port, u.mount.as_str()), ("rov", "p@ss", "caster.exemple.org", 2102, "NEAR"));
        assert_eq!(u.display(), "caster.exemple.org:2102/NEAR");
        let u = Upstream::parse("ntrip://hote/ERR01").unwrap();
        assert_eq!((u.user.as_str(), u.port), ("", 2101));
        let u = Upstream::parse("ntrip://a:b@c@hote:1/M").unwrap();
        assert_eq!((u.user.as_str(), u.pass.as_str(), u.host.as_str()), ("a", "b@c", "hote"));
        for bad in ["http://h/M", "ntrip://h", "ntrip://h/", "ntrip://:12/M", "ntrip://h:xx/M", "ntrip://u:%zz@h/M"] {
            assert!(Upstream::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn gga_is_valid() {
        let g = gga_sentence(42.4417, -2.0292);
        let l = g.trim();
        let (body, cs) = l[1..].split_once('*').unwrap();
        assert_eq!(u8::from_str_radix(cs, 16).unwrap(), body.bytes().fold(0, |a, b| a ^ b));
        let p = crate::ntrip::parse_gga(l).unwrap();
        assert!((p.lat - 42.4417).abs() < 1e-4 && (p.lon + 2.0292).abs() < 1e-4, "{l}");
    }
}
