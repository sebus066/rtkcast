<p align="center">
  <img src="docs/banner.svg" alt="RTKcast : le caster NTRIP léger, écrit de zéro en Rust" width="100%">
</p>

<p align="center"><b>Trois logiciels libres, une seule chaîne RTK : de la base au point mesuré</b></p>

<p align="center">
  <a href="https://github.com/sebus066/GNSS-base-RTK"><img src="docs/ensemble/base.svg" alt="1 · LA BASE : GNSS-base-RTK, produit les corrections" width="32%"></a>
  <a href="https://github.com/sebus066/rtkcast"><img src="docs/ensemble/caster.svg" alt="2 · LE CASTER : RTKcast, diffuse les corrections" width="32%"></a>
  <a href="https://github.com/sebus066/rtk-terrain"><img src="docs/ensemble/app.svg" alt="3 · LE ROVER : RTK Terrain, mesure au centimètre" width="32%"></a>
</p>

<p align="center">
  <a href="https://github.com/sebus066/rtkcast/actions/workflows/docker.yml"><img alt="Build" src="https://github.com/sebus066/rtkcast/actions/workflows/docker.yml/badge.svg"></a>
  <img alt="Licence MIT" src="https://img.shields.io/badge/licence-MIT-3ecf8e">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-sans%20framework-dea584?logo=rust&logoColor=white">
  <img alt="Docker amd64 et arm64" src="https://img.shields.io/badge/docker-amd64%20%7C%20arm64-4aa3ff?logo=docker&logoColor=white">
  <img alt="NTRIP v1 et v2" src="https://img.shields.io/badge/NTRIP-v1%20%7C%20v2-f5a524">
</p>

<h3 align="center">Une base RTK. Tous vos rovers. Un binaire d'environ 1 Mo.</h3>

<p align="center">
  <a href="#installation-rapide">Installation</a> ·
  <a href="#tableau-de-bord">Tableau de bord</a> ·
  <a href="#utilisation">Utilisation</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#sécurité">Sécurité</a>
</p>

---

**RTKcast** est un caster NTRIP v1 et v2. Il reçoit les corrections RTCM 3 de vos bases GNSS (un UM980 avec RTKBase, par exemple), les relaie en temps réel à tous vos rovers, et affiche l'état du réseau sur un tableau de bord avec carte.

Il est écrit de zéro en Rust, sans base de données, sans framework web et sans dépendance système : une image Docker de quelques Mo suffit, y compris sur un Raspberry Pi.

## Tableau de bord

Le tableau de bord montre en direct les bases, les rovers et le débit. Il se met à jour chaque seconde.

![Tableau de bord RTKcast : carte, bases, rovers et débit](docs/screenshots/tableau-de-bord.png)

La section **Réglages**, protégée par un mot de passe administrateur, permet de tout gérer sans toucher au fichier de configuration :

![Réglages RTKcast : serveur, points de montage, rovers et mot de passe administrateur](docs/screenshots/reglages.png)

## Installation rapide

Il faut un serveur Linux avec Docker, et un accès SSH. Une seule commande :

```bash
curl -fsSL https://raw.githubusercontent.com/sebus066/rtkcast/main/install.sh -o install.sh
bash install.sh
```

Le script ne pose aucune question. Il choisit des ports libres, génère et hache les mots de passe, crée un point de montage `BASE01` par défaut et démarre le conteneur. Il ne touche à aucun autre service.

À la fin, il affiche les informations de connexion. Les mots de passe sont aussi enregistrés dans `mots-de-passe.txt` (droits 600) : note-les, puis supprime ce fichier.

Ensuite, dans **Réglages → Points de montage**, donne à ta base son vrai nom et sa position (la carte et NEAR en dépendent). Pour un autre nom dès l'installation, passe `MOUNT=…` avant la commande ; `LAT`, `LON`, `NTRIP_PORT`, `WEB_PORT` et `RTKCAST_DIR` sont aussi acceptés.

### Avec Docker Compose à la main

```yaml
services:
  rtkcast:
    image: ghcr.io/sebus066/rtkcast:latest
    restart: unless-stopped
    ports:
      - "2101:2101"             # NTRIP : bases et rovers
      - "127.0.0.1:8081:8080"   # tableau de bord, accessible seulement depuis le serveur
    volumes:
      - ./config:/config
```

Copie d'abord `config/rtkcast.example.toml` en `config/rtkcast.toml`, puis lance `docker compose up -d`.

### Sans Docker

```bash
cp config/rtkcast.example.toml config/rtkcast.toml
cargo run --release
```

## Utilisation

### Une base

Dans la configuration NTRIP de ta base (RTKBase, ou un récepteur qui envoie ses corrections) :

| Champ | Valeur |
|---|---|
| Serveur | l'adresse de ton serveur, par exemple `192.168.1.4` |
| Port | `2101` |
| Point de montage | le nom créé dans **Réglages → Points de montage** |
| Mot de passe | celui défini pour ce point de montage |

### Un rover

Dans ton appli (RTKterrain, par exemple) :

| Champ | Valeur |
|---|---|
| Serveur | l'adresse de ton serveur |
| Port | `2101` |
| Point de montage | un point de base, ou `NEAR` pour la base la plus proche |
| Identifiant et mot de passe | ceux d'un rover créé dans **Réglages → Rovers** |

### Le tableau de bord

Il écoute seulement sur le serveur, pour ne pas exposer la page sur le réseau. Depuis ton ordinateur, ouvre un tunnel SSH :

```bash
ssh -L 8081:127.0.0.1:8081 utilisateur@adresse-du-serveur
```

Puis ouvre `http://localhost:8081` dans ton navigateur.

## Fonctionnalités

- **NTRIP v1 et v2**, côté base comme côté rover
- **Relais RTCM 3** : contrôle du CRC, cache de la position de la base (les rovers ont leur fix immédiatement)
- **Un rover lent ne ralentit jamais les autres**
- **Point de montage NEAR** : le rover envoie sa position, le caster le branche sur la base la plus proche, et le bascule s'il se déplace
- **Relais amont** : un point de montage peut reprendre le flux d'un autre caster, avec un menu des points disponibles
- **Carte** avec les bases (zone d'environ 20 km), les rovers et leur solution (fixe ou flottante)
- **Réglages depuis le navigateur** : rovers, points de montage, serveur, mot de passe administrateur
- **Mots de passe hachés** en argon2id, bannissement temporaire des IP qui échouent
- **API JSON** : `/api/status`, `/api/mountpoints`, `/api/rovers`

## Configuration

Les réglages se font depuis **Réglages** dans le tableau de bord. Le fichier `config/rtkcast.toml` reste utilisable à la main :

```toml
[server]
host_name = "mon-caster"

[[mountpoint]]
name = "BASE01"
source_password = "$argon2id$..."   # haché, jamais en clair
lat = 42.44
lon = 2.03

[[user]]
name = "rover1"
password = "$argon2id$..."
```

Pour générer un haché, lance `rtkcast hash-password` : il lit le mot de passe sur l'entrée standard, sans le laisser dans l'historique du shell.

> Une sauvegarde depuis le web réécrit le fichier entièrement : les commentaires écrits à la main disparaissent. Garde une copie si tu y tiens.

### Relais amont

Un point de montage peut reprendre le flux d'un autre caster, pour ne faire sortir qu'un seul flux de chez toi, ou pour redistribuer un caster public. Dans **Réglages**, choisis le type **Relais** et renseigne l'adresse du caster amont :

```toml
[[mountpoint]]
name = "ERR01"
upstream = "ntrip://identifiant:motdepasse@maison.exemple.org:2101/ERR01"
lat = 42.44
lon = 2.03
# upstream_send_gga = true   # si le caster amont exige la position
```

Vérifie avant les conditions d'utilisation du caster amont : certains interdisent de redistribuer leurs corrections.

### NEAR

Le point de montage `NEAR` choisit pour chaque rover la base en ligne la plus proche, d'après la position GGA qu'il envoie. Renseigne `lat` et `lon` pour chaque base. Un rover ne change de base que si une autre est plus proche d'au moins `near_hysteresis_km` (5 km par défaut), ce qui évite les allers-retours.

## Sécurité

- Les mots de passe des bases et des rovers sont **hachés en argon2id**. Ils ne sont jamais affichés, ni dans le tableau de bord, ni dans l'API.
- **Comptes d'administration** : chaque personne a son compte, avec un rôle. `admin` peut tout modifier, y compris les comptes. `lecture` peut consulter les réglages sans rien changer. Le rôle `lecture` ne peut pas non plus modifier les mots de passe des autres. Il reste toujours au moins un administrateur, et personne ne peut supprimer ou rétrograder son propre compte. Les connexions réussies et échouées sont écrites dans le journal.
- Ancienne configuration : un `[admin]` avec un `password` unique est converti automatiquement en compte `admin`. Pour un nouveau compte, ajoute une entrée `[[admin.account]]` avec `name`, `password` (haché avec `rtkcast hash-password`) et `role`.
- Le mot de passe d'un relais amont doit rester **en clair** dans le fichier, puisqu'il sert à se connecter à l'autre caster : limite les droits du fichier (`chmod 600`).
- Le tableau de bord n'est pas chiffré (HTTP). C'est pour ça qu'il n'écoute que sur le serveur : passe par le tunnel SSH. Pour l'exposer, mets devant un reverse proxy avec HTTPS (Caddy, par exemple).
- Derrière un reverse proxy, RTKcast lit l'adresse réelle du client dans `X-Forwarded-For`, mais seulement si la connexion vient d'une adresse privée (réseau Docker, réseau local). Une adresse publique ne peut donc pas usurper cet en-tête, et les bannissements visent bien le vrai client.
- NTRIP envoie les mots de passe sans chiffrement sur le réseau. Le hachage protège le fichier de configuration, pas le trajet.
- La session administrateur dure 12 h (cookie `HttpOnly`, `SameSite=Strict`).

## Développement

```bash
cargo test              # tests unitaires : RTCM, CRC, chunked, GGA, sourcetable
python3 tests/e2e.py    # lance RTKcast et simule bases et rovers
```

## Fait partie de RTK Terrain

RTKcast est le caster d'un ensemble plus large, **[RTK Terrain](https://github.com/sebus066/rtk-terrain)** :

- **[RTK Terrain](https://github.com/sebus066/rtk-terrain)** : le rover, application de levé GNSS RTK au centimètre (Android, Mac, Windows, Linux) avec un récepteur UM980 et le réseau Centipède.
- **[GNSS-base-RTK](https://github.com/sebus066/GNSS-base-RTK)** : la station de base, qui envoie ses corrections à RTKcast.
- **RTKcast** (ce dépôt) : le caster qui les relaie aux rovers.

## Licence

MIT
