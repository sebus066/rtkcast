//! État partagé : mountpoints, rovers connectés, bannissements.
use crate::config::*;
use bytes::Bytes;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

#[derive(Default)]
pub struct MountState {
    pub online: bool,
    pub since: Option<Instant>,
    pub last_data: Option<Instant>,
    /// Derniers messages "statiques" (1005, 1033…) rejoués aux nouveaux rovers.
    pub statics: BTreeMap<u16, Bytes>,
    pub types: BTreeMap<u16, u64>,
    pub bytes: u64,
    pub frames: u64,
    pub crc_errors: u64,
    pub source_ip: Option<IpAddr>,
}

pub struct Mount {
    pub cfg: MountCfg,
    pub tx: broadcast::Sender<Bytes>,
    pub state: Mutex<MountState>,
    pub rovers: AtomicUsize,
    pub busy: AtomicBool,
}

#[derive(Clone, Copy)]
pub struct Gga {
    pub lat: f64,
    pub lon: f64,
    pub fix: u8,
}

pub struct Rover {
    pub id: u64,
    pub user: String,
    /// Mountpoint actuellement suivi (change pour un rover NEAR).
    pub mount: Mutex<String>,
    pub ip: IpAddr,
    pub since: Instant,
    pub bytes_out: AtomicU64,
    pub lagged: AtomicU64,
    pub gga: Mutex<Option<Gga>>,
}

pub struct Hub {
    pub cfg: Config,
    pub mounts: HashMap<String, Arc<Mount>>,
    pub rovers: Mutex<HashMap<u64, Arc<Rover>>>,
    bans: Mutex<HashMap<IpAddr, (u32, Option<Instant>)>>,
    next_id: AtomicU64,
    pub started: Instant,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

/// Les types dont le dernier exemplaire est mémorisé pour les nouveaux arrivants.
pub fn is_static(t: u16) -> bool {
    matches!(t, 1005 | 1006 | 1007 | 1008 | 1033 | 1230)
}

impl Hub {
    pub fn new(cfg: Config) -> Arc<Hub> {
        let mounts = cfg
            .mountpoints
            .iter()
            .map(|m| {
                let (tx, _) = broadcast::channel(64);
                let mount = Mount {
                    cfg: m.clone(),
                    tx,
                    state: Mutex::new(MountState::default()),
                    rovers: AtomicUsize::new(0),
                    busy: AtomicBool::new(false),
                };
                (m.name.clone(), Arc::new(mount))
            })
            .collect();
        Arc::new(Hub {
            cfg,
            mounts,
            rovers: Mutex::new(HashMap::new()),
            bans: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            started: Instant::now(),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        })
    }

    pub fn auth_required(&self) -> bool {
        !self.cfg.users.is_empty()
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        match self.bans.lock().unwrap().get(&ip) {
            Some((_, Some(until))) => *until > Instant::now(),
            _ => false,
        }
    }

    pub fn auth_failed(&self, ip: IpAddr) {
        let s = &self.cfg.server;
        let mut b = self.bans.lock().unwrap();
        let e = b.entry(ip).or_insert((0, None));
        e.0 += 1;
        if e.0 >= s.ban_after {
            e.0 = 0;
            e.1 = Some(Instant::now() + Duration::from_secs(s.ban_secs));
            crate::util::log(&format!("AUTH {ip} banni {} s", s.ban_secs));
        }
    }

    pub fn auth_ok(&self, ip: IpAddr) {
        self.bans.lock().unwrap().remove(&ip);
    }

    /// Vérifie identifiant, mot de passe et droit sur le mountpoint.
    pub fn check_user(&self, user: &str, pass: &str, mount: &str) -> Result<(), ()> {
        let mut found = false;
        for u in &self.cfg.users {
            // On parcourt tout le monde pour ne pas révéler quel identifiant existe.
            if crate::util::ct_eq(&u.name, user) & crate::util::ct_eq(&u.password, pass) {
                found = u.mounts.is_empty() || u.mounts.iter().any(|m| m == mount);
            }
        }
        if found { Ok(()) } else { Err(()) }
    }

    /// Distance en km entre deux positions (haversine).
    pub fn distance_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
        let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
        let (dp, dl) = ((lat2 - lat1).to_radians(), (lon2 - lon1).to_radians());
        let a = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
        6371.0 * 2.0 * a.sqrt().asin()
    }

    /// Base à suivre pour un rover en (lat, lon) : la plus proche parmi les bases en ligne
    /// et non pleines. Le rover ne quitte sa base actuelle que si elle est hors ligne ou si
    /// la nouvelle est plus proche d'au moins `near_hysteresis_km`.
    pub fn nearest(&self, lat: f64, lon: f64, current: Option<&Arc<Mount>>) -> Option<Arc<Mount>> {
        let dist = |m: &Mount| Hub::distance_km(lat, lon, m.cfg.lat, m.cfg.lon);
        let mut best: Option<(f64, &Arc<Mount>)> = None;
        for m in self.mounts.values() {
            let full = m.rovers.load(Relaxed) >= m.cfg.max_rovers.unwrap_or(usize::MAX)
                && !current.is_some_and(|c| Arc::ptr_eq(c, m));
            if full || !m.state.lock().unwrap().online {
                continue;
            }
            let d = dist(m);
            let better = match best {
                None => true,
                Some((bd, bm)) => d < bd || (d == bd && m.cfg.name < bm.cfg.name),
            };
            if better {
                best = Some((d, m));
            }
        }
        let (bd, bm) = best?;
        if let Some(c) = current {
            if c.state.lock().unwrap().online && bd + self.cfg.server.near_hysteresis_km >= dist(c) {
                return Some(c.clone());
            }
        }
        Some(bm.clone())
    }

    /// Enregistre un rover. `mount` est None pour NEAR : la base est choisie plus tard.
    pub fn register(self: &Arc<Self>, user: &str, mount: Option<&Arc<Mount>>, label: &str, ip: IpAddr) -> Result<RoverGuard, &'static str> {
        let mut reg = self.rovers.lock().unwrap();
        if reg.len() >= self.cfg.server.max_rovers {
            return Err("serveur plein");
        }
        if let Some(m) = mount {
            if m.rovers.load(Relaxed) >= m.cfg.max_rovers.unwrap_or(usize::MAX) {
                return Err("mountpoint plein");
            }
        }
        if let Some(u) = self.cfg.users.iter().find(|u| u.name == user) {
            if reg.values().filter(|r| r.user == user).count() >= u.max_connections {
                return Err("trop de connexions pour cet identifiant");
            }
        }
        let rover = Arc::new(Rover {
            id: self.next_id.fetch_add(1, Relaxed),
            user: user.to_string(),
            mount: Mutex::new(label.to_string()),
            ip,
            since: Instant::now(),
            bytes_out: AtomicU64::new(0),
            lagged: AtomicU64::new(0),
            gga: Mutex::new(None),
        });
        reg.insert(rover.id, rover.clone());
        let mut guard = RoverGuard { hub: self.clone(), mount: None, rover, label_prefix: label.to_string() };
        if let Some(m) = mount {
            guard.attach(m);
        }
        Ok(guard)
    }
}

pub struct RoverGuard {
    hub: Arc<Hub>,
    mount: Option<Arc<Mount>>,
    label_prefix: String,
    pub rover: Arc<Rover>,
}

impl RoverGuard {
    /// Rattache le rover à une base (compteurs et nom affiché).
    pub fn attach(&mut self, m: &Arc<Mount>) {
        if let Some(old) = self.mount.take() {
            old.rovers.fetch_sub(1, Relaxed);
        }
        m.rovers.fetch_add(1, Relaxed);
        let label = if self.label_prefix == m.cfg.name {
            m.cfg.name.clone()
        } else {
            format!("{} → {}", self.label_prefix, m.cfg.name)
        };
        *self.rover.mount.lock().unwrap() = label;
        self.mount = Some(m.clone());
    }
}

impl Drop for RoverGuard {
    fn drop(&mut self) {
        self.hub.rovers.lock().unwrap().remove(&self.rover.id);
        if let Some(m) = &self.mount {
            m.rovers.fetch_sub(1, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn haversine() {
        // 1° de latitude ≈ 111,2 km
        assert!((Hub::distance_km(42.0, 1.0, 43.0, 1.0) - 111.2).abs() < 0.3);
        assert!(Hub::distance_km(42.0, 1.0, 42.0, 1.0) < 1e-9);
    }
}
