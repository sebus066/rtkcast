//! Configuration TOML de RTKcast.
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, Clone)]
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

#[derive(Deserialize, Serialize, Clone)]
pub struct MountCfg {
    pub name: String,
    /// Mot de passe que la base doit présenter pour alimenter ce mountpoint.
    #[serde(default, skip_serializing_if = "String::is_empty")]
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
/// Rôles des comptes d'administration.
pub const ROLES: [&str; 2] = ["admin", "lecture"];

#[derive(Deserialize, Serialize, Clone, Default)]
pub struct AdminCfg {
    /// Ancien mot de passe unique (haché) : migré vers le compte `admin` au chargement.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Comptes d'administration.
    #[serde(default, rename = "account")]
    pub accounts: Vec<AdminAccount>,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct AdminAccount {
    pub name: String,
    /// Haché argon2id du mot de passe.
    pub password: String,
    /// `admin` (tout) ou `lecture` (consultation seule).
    #[serde(default = "d_role")]
    pub role: String,
}

fn d_role() -> String {
    "admin".into()
}

#[derive(Deserialize, Serialize, Clone)]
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

#[derive(Deserialize, Serialize, Default, Clone)]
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
    /// Lit le fichier sans le valider (réglages web).
    pub fn read(path: &str) -> Result<Config, String> {
        let txt = std::fs::read_to_string(path).map_err(|e| format!("lecture de {path} : {e}"))?;
        let mut cfg: Config = toml::from_str(&txt).map_err(|e| format!("{path} : {e}"))?;
        cfg.path = path.to_string();
        // Migration : l'ancien mot de passe unique devient le compte `admin`.
        if let Some(a) = cfg.admin.as_mut() {
            let legacy = std::mem::take(&mut a.password);
            if !legacy.is_empty() && a.accounts.is_empty() {
                a.accounts.push(AdminAccount { name: "admin".into(), password: legacy, role: "admin".into() });
            }
        }
        Ok(cfg)
    }

    pub fn load(path: &str) -> Result<Config, String> {
        let cfg = Self::read(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Contrôles de cohérence, au démarrage comme après chaque modification.
    pub fn validate(&self) -> Result<(), String> {
        if self.mountpoints.is_empty() {
            return Err("aucun point de montage : il en faut au moins un".into());
        }
        if self.server.max_rovers == 0 {
            return Err("max_rovers doit être supérieur à 0".into());
        }
        if self.server.near_hysteresis_km < 0.0 {
            return Err("near_hysteresis_km ne peut pas être négatif".into());
        }
        if let Some(a) = &self.admin {
            if a.accounts.is_empty() {
                return Err("réglages activés sans compte administrateur".into());
            }
            let mut seen = std::collections::HashSet::new();
            for acc in &a.accounts {
                if !valid_name(&acc.name) {
                    return Err(format!("nom de compte invalide : {}", acc.name));
                }
                if !seen.insert(acc.name.as_str()) {
                    return Err(format!("compte en double : {}", acc.name));
                }
                if !ROLES.contains(&acc.role.as_str()) {
                    return Err(format!("{} : rôle inconnu (admin ou lecture)", acc.name));
                }
            }
            if !a.accounts.iter().any(|x| x.role == "admin") {
                return Err("il faut au moins un compte avec le rôle admin".into());
            }
        }
        let mut names = std::collections::HashSet::new();
        for m in &self.mountpoints {
            if !valid_name(&m.name) {
                return Err(format!("nom de point de montage invalide : {}", m.name));
            }
            if !names.insert(m.name.as_str()) {
                return Err(format!("point de montage en double : {}", m.name));
            }
            if self.server.near && m.name == self.server.near_name {
                return Err(format!("le nom {} est réservé au mountpoint automatique (server.near_name)", m.name));
            }
            if !(-90.0..=90.0).contains(&m.lat) || !(-180.0..=180.0).contains(&m.lon) {
                return Err(format!("{} : latitude ou longitude hors limites", m.name));
            }
            match &m.upstream {
                Some(u) => {
                    crate::upstream::Upstream::parse(u).map_err(|e| format!("mountpoint {} : upstream : {e}", m.name))?;
                    if m.upstream_send_gga && m.lat == 0.0 && m.lon == 0.0 {
                        return Err(format!("mountpoint {} : upstream_send_gga demande lat et lon", m.name));
                    }
                }
                None if m.source_password.is_empty() => {
                    return Err(format!("mountpoint {} : mot de passe de la base manquant (ou upstream)", m.name));
                }
                None => {}
            }
        }
        let secrets = self
            .mountpoints
            .iter()
            .filter(|m| m.upstream.is_none())
            .map(|m| (format!("mountpoint {}", m.name), m.source_password.as_str()))
            .chain(self.users.iter().map(|u| (format!("utilisateur {}", u.name), u.password.as_str())))
            .chain(self.admin.iter().map(|a| ("administrateur".to_string(), a.password.as_str())));
        for (what, pw) in secrets {
            if crate::secret::is_hash(pw) && !crate::secret::valid_hash(pw) {
                return Err(format!("{what} : haché argon2 invalide (le recopier en entier avec `rtkcast hash-password`)"));
            }
        }
        Ok(())
    }
}

/// Identifiant de rover ou de point de montage : lettres, chiffres, `.`, `_` et `-`, 32 caractères au plus.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Écrit la configuration complète (réglages web). Les commentaires écrits à la main ne sont pas conservés.
pub fn write_config(path: &str, c: &Config) -> Result<(), String> {
    let body = toml::to_string_pretty(c).map_err(|e| format!("écriture de la configuration : {e}"))?;
    let text = format!("# Fichier écrit par les réglages web de RTKcast (les commentaires ne sont pas conservés).\n\n{body}");
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("écriture de {tmp} : {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("remplacement de {path} : {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_keeps_everything() {
        let h = crate::secret::hash("pw1234");
        let src = format!(
            "[server]\nhost_name = \"x\"\nntrip_port = 2101\n\n[[mountpoint]]\nname = \"A\"\nsource_password = \"{h}\"\nlat = 42.5\nlon = 2.0\n\n[[mountpoint]]\nname = \"R\"\nupstream = \"ntrip://u:p@h:2101/A\"\n\n[[user]]\nname = \"rov\"\npassword = \"{h}\"\nmounts = [\"A\"]\n"
        );
        let p = std::env::temp_dir().join(format!("rtkcast-test-{}.toml", std::process::id()));
        let p = p.to_str().unwrap().to_string();
        std::fs::write(&p, src).unwrap();
        let mut c = Config::read(&p).unwrap();
        c.admin = Some(AdminCfg { password: String::new(), accounts: vec![AdminAccount { name: "admin".into(), password: h.clone(), role: "admin".into() }] });
        c.validate().unwrap();
        write_config(&p, &c).unwrap();
        let back = Config::load(&p).unwrap();
        assert_eq!(back.server.host_name, "x");
        assert_eq!(back.mountpoints.len(), 2);
        assert_eq!(back.mountpoints[0].lat, 42.5);
        assert_eq!(back.mountpoints[1].upstream.as_deref(), Some("ntrip://u:p@h:2101/A"));
        assert!(back.mountpoints[1].source_password.is_empty());
        assert_eq!(back.users[0].mounts, vec!["A".to_string()]);
        assert!(back.admin.is_some());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn legacy_admin_password_becomes_admin_account() {
        let h = crate::secret::hash("motdepasse1");
        let p = std::env::temp_dir().join(format!("rtkcast-legacy-{}.toml", std::process::id()));
        let p = p.to_str().unwrap().to_string();
        std::fs::write(&p, format!("[server]\nhttp_port = 8080\n\n[[mountpoint]]\nname = \"A\"\nsource_password = \"{h}\"\nlat = 42.5\nlon = 2.0\n\n[admin]\npassword = \"{h}\"\n")).unwrap();
        let c = Config::read(&p).unwrap();
        let a = c.admin.as_ref().unwrap();
        assert!(a.password.is_empty());
        assert_eq!(a.accounts.len(), 1);
        assert_eq!(a.accounts[0].name, "admin");
        assert_eq!(a.accounts[0].role, "admin");
        assert!(c.validate().is_ok());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn admin_accounts_need_an_admin_role() {
        let h = crate::secret::hash("motdepasse1");
        let src = format!("[[mountpoint]]\nname = \"A\"\nsource_password = \"{h}\"\nlat = 42.5\nlon = 2.0\n");
        let mut c: Config = toml::from_str(&src).unwrap();
        c.admin = Some(AdminCfg { password: String::new(), accounts: vec![AdminAccount { name: "lec".into(), password: h.clone(), role: "lecture".into() }] });
        assert!(c.validate().is_err());
        c.admin.as_mut().unwrap().accounts[0].role = "admin".into();
        assert!(c.validate().is_ok());
        c.admin.as_mut().unwrap().accounts[0].role = "root".into();
        assert!(c.validate().is_err());
    }
}
