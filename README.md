<p align="center">
  <img src="docs/banner.svg" alt="RTKcast : le caster NTRIP léger, écrit de zéro en Rust" width="100%">
</p>

<p align="center">
  <a href="https://github.com/sebus066/rtkcast/actions/workflows/docker.yml"><img alt="Tests et image" src="https://github.com/sebus066/rtkcast/actions/workflows/docker.yml/badge.svg"></a>
  <img alt="Licence MIT" src="https://img.shields.io/badge/licence-MIT-3ecf8e">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-sans%20framework-dea584?logo=rust&logoColor=white">
  <img alt="Image Docker amd64 et arm64" src="https://img.shields.io/badge/docker-amd64%20%7C%20arm64-4aa3ff?logo=docker&logoColor=white">
  <img alt="NTRIP v1 et v2" src="https://img.shields.io/badge/NTRIP-v1%20%7C%20v2-f5a524">
</p>

<p align="center">
  <b>Une base RTK. Tous vos rovers. Un binaire d'environ 1 Mo.</b><br>
  <a href="#démarrage-rapide">Démarrage</a> ·
  <a href="#fonctionnalités">Fonctionnalités</a> ·
  <a href="#image-docker">Docker</a> ·
  <a href="#near">NEAR</a> ·
  <a href="#relais-amont">Relais</a> ·
  <a href="#carte">Carte</a> ·
  <a href="#mots-de-passe">Mots de passe</a>
</p>

---

RTKcast est un caster NTRIP v1 et v2 écrit de zéro en Rust. Il reçoit les corrections RTCM 3 de bases GNSS (par exemple un UM980), les relaie en temps réel à tous les rovers connectés, et affiche l'ensemble sur un tableau de bord web avec carte.

## Démarrage rapide

```bash
docker run -d --name rtkcast -p 2101:2101 -p 127.0.0.1:8080:8080 \
  -v "$PWD/config:/config:ro" ghcr.io/sebus066/rtkcast:latest
```

après avoir copié `config/rtkcast.example.toml` en `config/rtkcast.toml` et changé les mots de passe. Sans Docker : `cargo run --release`. Détails plus bas.

## Installation sur un serveur (une commande)

Sur un serveur Linux avec Docker, en SSH :

```bash
curl -fsSL https://raw.githubusercontent.com/sebus066/rtkcast/main/install.sh -o install.sh
bash install.sh
```

Le script pose trois questions (nom du point de montage, latitude et longitude de la base), trouve des ports libres à partir de 2102 et 8081, génère les mots de passe, les hache en argon2id, écrit la configuration dans `~/my-server/rtkcast` et lance le conteneur. Il ne modifie aucun autre conteneur. Les mots de passe s'affichent à la fin et sont enregistrés dans `mots-de-passe.txt` (droits 600). Variables facultatives : `RTKCAST_DIR`, `MOUNT`, `LAT`, `LON`, `NTRIP_PORT`, `WEB_PORT`, pour une installation sans questions.

Le script refuse de remplacer une configuration existante.

## Fonctionnalités

- binaire statique d'environ 1 Mo (700 Ko sur Mac, 1 Mo en musl pour Docker), aucune base de données
- NTRIP v1 (`SOURCE`) et v2 (`POST`, transfert chunked) côté base ; v1 et v2 côté rover
- sourcetable générée à partir des bases en ligne et des messages réellement reçus
- parseur RTCM 3 avec contrôle CRC-24Q ; le dernier 1005/1006/1033… est rejoué aux nouveaux rovers, qui n'attendent pas 10 s
- un rover lent ne gêne jamais les autres (canal `broadcast`, trames en retard sautées)
- base muette pendant `base_timeout_secs` : mountpoint hors ligne
- mots de passe hachés en argon2id (rovers et bases), vérification limitée à 4 calculs simultanés, délai identique pour un identifiant inconnu
- comptes rovers, droits par mountpoint, limite de connexions par compte, bannissement des IP qui échouent
- mountpoint virtuel `NEAR` : le rover envoie sa position GGA et le caster le branche sur la base en ligne la plus proche, puis le bascule s'il se déplace (avec hystérésis) ou si sa base tombe
- mode relais : un mountpoint peut être alimenté par un autre caster (`upstream = "ntrip://…"`) au lieu d'une base locale ; reconnexion automatique, flux chunked géré, GGA optionnelle
- tableau de bord web avec carte (déplacement, zoom) : bases en ligne ou hors ligne avec leur zone d'environ 20 km, rovers colorés selon la solution (fixe ou flottant) et reliés à leur base ; moteur de carte écrit sans bibliothèque
- API JSON (`/api/status`, `/api/mountpoints`, `/api/rovers`)

## Lancer

```bash
cp config/rtkcast.example.toml config/rtkcast.toml   # puis changer les mots de passe
cargo run --release
```

ou avec Docker (image `scratch`, quelques Mo) :

```bash
docker compose up -d --build
```

### Image Docker

Une image multi-architecture (amd64 et arm64, donc aussi Raspberry Pi 64 bits), construite sur `scratch` : un seul binaire statique d'environ 1 Mo, exécuté sans droits root. GitHub Actions la teste puis la publie à chaque mise à jour de `main` :

```bash
docker pull ghcr.io/sebus066/rtkcast:latest
```

Dans le conteneur, la configuration se lit dans `/config/rtkcast.toml` (dossier `./config` monté en lecture seule par `docker-compose.yml`). Les variables `RTKCAST_BIND` et `RTKCAST_HTTP_BIND` remplacent `bind` et `http_bind` du fichier ; l'image fixe `RTKCAST_HTTP_BIND=0.0.0.0`, et c'est le compose qui limite l'interface web à `127.0.0.1` côté machine. Pour construire soi-même : `docker compose up -d --build`.

### Relais amont

Un mountpoint peut reprendre le flux d'un autre caster, par exemple pour décharger ta box ou pour ouvrir un caster public à côté de ton caster maison : un seul flux sort de chez toi, et le relais le redistribue à tous ses rovers.

```toml
[[mountpoint]]
name = "ERR01"
upstream = "ntrip://relais:motdepasse@maison.exemple.org:2101/ERR01"
lat = 42.44
lon = 2.03
# upstream_send_gga = true   # si le caster amont exige une GGA (utilise lat/lon ci-dessus)
```

RTKcast se connecte comme un rover (NTRIP v2, Basic), rediffuse le flux et se reconnecte seul avec un délai croissant (1 s à 30 s). Le mountpoint n'apparaît « en ligne » (sourcetable, carte) qu'à la première trame reçue, pas dès l'ouverture de la connexion. Un mountpoint relayé n'accepte pas de base locale, et n'a pas de `source_password`. Les caractères spéciaux d'un identifiant ou mot de passe s'écrivent en `%XX` (`@` = `%40`). Sur le tableau de bord, le mountpoint indique « relais de hôte:port/MOUNT », sans les identifiants.

Le mot de passe de l'URL doit rester en clair dans le TOML, puisqu'il sert à s'authentifier chez l'autre caster : limite les droits du fichier (`chmod 600`). Pas de TLS entre les deux casters.

### Carte

Le tableau de bord place les bases avec leurs `lat`/`lon` du TOML et les rovers avec la position GGA qu'ils envoient. Le fond vient par défaut de l'IGN (Plan IGN, sans clé) ; c'est le navigateur qui charge les tuiles, pas le caster. Pour un autre fond, ou aucun, régler `map_tiles` et `map_attribution` dans `[server]` (voir `config/rtkcast.example.toml`). Le fond nécessite un accès internet côté navigateur ; sans lui, les points s'affichent quand même.

### Réglages web

Le tableau de bord contient une section **Réglages**, protégée par le mot de passe administrateur (`[admin]` dans `rtkcast.toml`, haché comme les autres). On y gère :

- **Rovers** : ajouter, supprimer, changer un mot de passe, connexions max, points de montage autorisés. Appliqué tout de suite, sans redémarrage ; les rovers connectés ne sont pas coupés.
- **Points de montage** : ajouter, modifier ou supprimer une base (nom, libellé, position, mot de passe de la base, rovers max) ou un relais (adresse du caster amont, envoi de la position GGA). Pour un relais, le bouton « Lister les points de l'amont » lit la sourcetable de l'amont et propose un menu des points disponibles.
- **Serveur** : nom d'hôte, rovers max, délai de base muette, bannissement, NEAR, fond de carte.
- **Mot de passe administrateur**, au moins 8 caractères.

Ces derniers réglages demandent un redémarrage du caster. Il s'arrête proprement et Docker le relance (`restart: unless-stopped`) ; la page se recharge seule, et la session administrateur est à refaire.

Points à connaître :
- Le fichier est réécrit entièrement à chaque enregistrement depuis le web : les commentaires écrits à la main disparaissent. Garde une copie si tu y tiens.
- Les mots de passe des bases et des rovers ne sont jamais affichés ; le champ reste vide pour les garder.
- Le conteneur doit pouvoir écrire dans le dossier `config` : `docker-compose.yml` ne monte plus ce dossier en lecture seule, et l'utilisateur du conteneur doit être celui qui possède le dossier (`user:` dans le compose, géré par `install.sh`).
- La session administrateur dure 12 h et utilise un cookie `HttpOnly`, `SameSite=Strict`. La page n'est pas exposée sur le réseau et le trafic n'est pas chiffré : passe par le tunnel SSH.
- Sans section `[admin]`, la section Réglages est désactivée et le tableau de bord reste en lecture seule.
- Supprimer le dernier rover désactive l'authentification des rovers. Supprimer le dernier point de montage est refusé.

### Mots de passe

Générer un haché argon2id et le coller à la place du mot de passe, dans `[[user]]` (`password`) ou `[[mountpoint]]` (`source_password`) :

```bash
rtkcast hash-password            # lit le mot de passe sur l'entrée standard (hors historique du shell)
cargo run --release -- hash-password
```

```toml
[[user]]
name = "rover1"
password = "$argon2id$v=19$m=19456,t=2,p=1$..."
```

Un mot de passe en clair fonctionne encore, avec un avertissement au démarrage. Un haché mal recopié empêche le démarrage. Les rovers qui se reconnectent ne refont pas le calcul : les mots de passe déjà validés sont mémorisés en RAM (empreinte à clé aléatoire, vidée à l'arrêt).

Limite du protocole : NTRIP v1 et le Basic Auth envoient le mot de passe tel quel sur le réseau. Le hachage protège le fichier de configuration, pas le trajet ; pour le trajet, il faudrait TLS (un reverse proxy).

Côté base : serveur, port 2101, mountpoint `BASE01`, mot de passe `source_password`.
Côté rover : même serveur, mountpoint `BASE01`, identifiant et mot de passe d'un `[[user]]`.

### NEAR

Le rover se connecte sur le mountpoint `NEAR` (nom réglable) avec un récepteur ou une appli qui envoie sa position GGA (CentipedeMap le fait). Tant qu'aucune GGA n'est reçue, rien n'est envoyé. La distance se calcule avec les `lat`/`lon` de chaque `[[mountpoint]]` ; renseigne-les. Un rover ne quitte sa base que si elle tombe ou si une autre est plus proche d'au moins `near_hysteresis_km`. Avec des comptes, l'utilisateur doit avoir `NEAR` dans sa liste `mounts` (ou une liste vide).

L'interface web écoute sur `127.0.0.1:8080` par défaut, car elle affiche les IP des rovers. Pour l'exposer, passer par un reverse proxy avec authentification.

## Tests

```bash
cargo test            # parseur RTCM, CRC, chunked, GGA, requêtes
python3 tests/e2e.py  # lance RTKcast et simule base v1/v2 et rovers
```

## État et suite prévue

Fait : relais, sourcetable, mountpoints multiples (TOML), parseur RTCM3, NTRIP v2, authentification, API et tableau de bord, mountpoint `NEAR`, mots de passe argon2, réglages complets depuis le tableau de bord (rovers, points de montage, serveur, mot de passe administrateur).

À faire : rien d'obligatoire ; idées : TLS (ou reverse proxy documenté), authentification de l'interface web, historique des connexions.

## Licence

MIT
