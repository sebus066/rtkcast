//! Configuration TOML de RTKcast.
use serde::Deserialize;

#[derive(Deserialize, Clone)]
#[serde(default)]
pub struct Server {
    /// Adresse d'écoute NTRIP.
    pub bind: String,
    pub ntrip_port: u16,
    /// L'interface web expose les IP des rovers : locale par défaut.
    pub http_bind: String,
    pub http_port: u16,
    /// Nombre maximal de rovers, tous mountpoints confondus.
    pub max_rovers: usize,
    /// Sans données pendant ce délai, la base est considérée morte.
    pub base_timeout_secs: u64,
    /// Échecs d'authentification avant bannissement d'une IP.
    pub ban_after: u32,
    pub ban_secs: u64,
    /// Nom affiché dans la sourcetable.
    pub host_name: String,
    /// Fond de carte du tableau de bord : modèle d'URL de tuiles ({z}/{x}/{y}), vide = sans fond.
    pub map_tiles: String,
    pub map_attribution: String,
    /// Mountpoint virtuel qui branche chaque rover sur la base la plus proche.
    pub near: bool,
    pub near_name: String,
    /// Un rover ne change de base que si la nouvelle est plus proche de cette distance (km).
    pub near_hysteresis_km: f64,
}

impl Default for Server {
    fn default() -> Self {
        Server {
            bind: "0.0.0.0".into(),
            ntrip_port: 2101,
            http_bind: "127.0.0.1".into(),
            http_port: 8080,
            max_rovers: 1000,
            base_timeout_secs: 30,
            ban_after: 5,
            ban_secs: 600,
            host_name: "localhost".into(),
            map_tiles: "https://data.geopf.fr/wmts?SERVICE=WMTS&REQUEST=GetTile&VERSION=1.0.0&LAYER=GEOGRAPHICALGRIDSYSTEMS.PLANIGNV2&STYLE=normal&TILEMATRIXSET=PM&TILEMATRIX={z}&TILEROW={y}&TILECOL={x}&FORMAT=image/png".into(),
            map_attribution: "Fond : IGN".into(),
            near: true,
            near_name: "NEAR".into(),
            near_hysteresis_km: 5.0,
        }
    }
}

#[derive(Deserialize, Clone)]
pub struct MountCfg {
    pub name: String,
    /// Mot de passe que la base doit présenter pour alimenter ce mountpoint.
    #[serde(default)]
    pub source_password: String,
    /// Relais : au lieu d'attendre une base, ce mountpoint se connecte comme rover à un autre
    /// caster, `ntrip://utilisateur:motdepasse@hôte:port/MOUNT`, et rediffuse son flux.
    pub upstream: Option<String>,
    /// Envoie périodiquement une GGA (position lat/lon du mountpoint) au caster amont.
    #[serde(default)]
    pub upstream_send_gga: bool,
    pub identifier: Option<String>,
    #[serde(default = "d_format")]
    pub format: String,
    #[serde(default = "d_nav")]
    pub nav_system: String,
    #[serde(default = "d_country")]
    pub country: String,
    #[serde(default)]
    pub lat: f64,
    #[serde(default)]
    pub lon: f64,
    pub max_rovers: Option<usize>,
}

fn d_format() -> String { "RTCM 3.2".into() }
fn d_nav() -> String { "GPS+GLO+GAL+BDS".into() }
fn d_country() -> String { "FRA".into() }

/// Réglages web : connexion administrateur. Sans cette section, les réglages sont désactivés.
#[derive(Deserialize, Clone)]
pub struct AdminCfg {
    /// Haché argon2id du mot de passe administrateur.
    pub password: String,
}

#[derive(Deserialize, Clone)]
pub struct UserCfg {
    pub name: String,
    pub password: String,
    /// Mountpoints autorisés ; vide = tous.
    #[serde(default)]
    pub mounts: Vec<String>,
    /// Connexions simultanées maximales pour cet identifiant.
    #[serde(default = "d_conn")]
    pub max_connections: usize,
}

fn d_conn() -> usize { 3 }

#[derive(Deserialize, Default, Clone)]
pub struct Config {
    #[serde(default)]
    pub server: Server,
    #[serde(default, rename = "mountpoint")]
    pub mountpoints: Vec<MountCfg>,
    #[serde(default, rename = "user")]
    pub users: Vec<UserCfg>,
    #[serde(default)]
    pub admin: Option<AdminCfg>,
    /// Fichier lu au démarrage, réécrit par les réglages web.
    #[serde(skip)]
    pub path: String,
}

impl Config {
    pub fn load(path: &str) -> Result<Config, String> {
        let txt = std::fs::read_to_string(path).map_err(|e| format!("lecture de {path} : {e}"))?;
        let mut cfg: Config = toml::from_str(&txt).map_err(|e| format!("{path} : {e}"))?;
        cfg.path = path.to_string();
        if cfg.mountpoints.is_empty() {
            return Err("aucun [[mountpoint]] dans la configuration".into());
        }
        if cfg.server.near && cfg.mountpoints.iter().any(|m| m.name == cfg.server.near_name) {
            return Err(format!("le nom {} est réservé au mountpoint automatique (server.near_name)", cfg.server.near_name));
        }
        for m in &cfg.mountpoints {
            match &m.upstream {
                Some(u) => {
                    crate::upstream::Upstream::parse(u).map_err(|e| format!("mountpoint {} : upstream : {e}", m.name))?;
                    if m.upstream_send_gga && m.lat == 0.0 && m.lon == 0.0 {
                        return Err(format!("mountpoint {} : upstream_send_gga demande lat et lon", m.name));
                    }
                }
                None if m.source_password.is_empty() => {
                    return Err(format!("mountpoint {} : source_password manquant (ou upstream)", m.name));
                }
                None => {}
            }
        }
        let secrets = cfg.mountpoints.iter().map(|m| (format!("mountpoint {}", m.name), &m.source_password))
            .chain(cfg.users.iter().map(|u| (format!("utilisateur {}", u.name), &u.password)));
        for (what, pw) in secrets {
            if crate::secret::is_hash(pw) && !crate::secret::valid_hash(pw) {
                return Err(format!("{what} : haché argon2 invalide (le recopier en entier avec `rtkcast hash-password`)"));
            }
        }
        Ok(cfg)
    }
}

/// Identifiant de rover : lettres, chiffres, `.`, `_` et `-`, 32 caractères au plus.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Remplace les blocs [[user]] du fichier par `users`, en gardant le reste tel quel.
/// Les commentaires situés à l'intérieur d'un bloc [[user]] sont perdus.
pub fn write_users(path: &str, users: &[UserCfg]) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("lecture de {path} : {e}"))?;
    let mut out = String::new();
    let mut skipping = false;
    for line in text.lines() {
        let t = line.trim();
        if t == "[[user]]" {
            skipping = true;
            continue;
        }
        if t.starts_with('[') {
            skipping = false;
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    for u in users {
        let mounts: Vec<String> = u.mounts.iter().map(|m| quote(m)).collect();
        out.push_str(&format!(
            "\n[[user]]\nname = {}\npassword = {}\nmounts = [{}]\nmax_connections = {}\n",
            quote(&u.name),
            quote(&u.password),
            mounts.join(", "),
            u.max_connections
        ));
    }
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, out).map_err(|e| format!("écriture de {tmp} : {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("remplacement de {path} : {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_only_users() {
        let p = std::env::temp_dir().join(format!("rtkcast-test-{}.toml", std::process::id()));
        std::fs::write(
            &p,
            "# en-tête\n[server]\nhost_name = \"x\"\n\n[[mountpoint]]\nname = \"A\"\nsource_password = \"s\"\n\n[[user]]\nname = \"old\"\npassword = \"p\"\n",
        )
        .unwrap();
        let users = vec![UserCfg { name: "new".into(), password: "$argon2id$x".into(), mounts: vec!["A".into()], max_connections: 2 }];
        write_users(p.to_str().unwrap(), &users).unwrap();
        let cfg: Config = toml::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(cfg.server.host_name, "x");
        assert_eq!(cfg.mountpoints.len(), 1);
        assert_eq!(cfg.users.len(), 1);
        assert_eq!(cfg.users[0].name, "new");
        assert_eq!(cfg.users[0].mounts, vec!["A".to_string()]);
        assert_eq!(cfg.users[0].max_connections, 2);
        std::fs::remove_file(&p).ok();
    }
}
