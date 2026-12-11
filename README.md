# Caster NTRIP

Caster NTRIP v1 et v2 léger, écrit de zéro en Rust. Il reçoit les corrections RTCM 3 de bases GNSS (par exemple un UM980) et les relaie à tous les rovers connectés.

- binaire statique d'environ 600 Ko, aucune base de données
- NTRIP v1 (`SOURCE`) et v2 (`POST`, transfert chunked) côté base ; v1 et v2 côté rover
- sourcetable générée à partir des bases en ligne et des messages réellement reçus
- parseur RTCM 3 avec contrôle CRC-24Q ; le dernier 1005/1006/1033… est rejoué aux nouveaux rovers, qui n'attendent pas 10 s
- un rover lent ne gêne jamais les autres (canal `broadcast`, trames en retard sautées)
- base muette pendant `base_timeout_secs` : mountpoint hors ligne
- comptes rovers, droits par mountpoint, limite de connexions par compte, bannissement des IP qui échouent
- tableau de bord web et API JSON (`/api/status`, `/api/mountpoints`, `/api/rovers`)

## Lancer

```bash
cp config/caster.example.toml config/caster.toml   # puis changer les mots de passe
cargo run --release
```

ou avec Docker (image `scratch`, quelques Mo) :

```bash
docker compose up -d --build
```

Côté base : serveur, port 2101, mountpoint `BASE01`, mot de passe `source_password`.
Côté rover : même serveur, mountpoint `BASE01`, identifiant et mot de passe d'un `[[user]]`.

L'interface web écoute sur `127.0.0.1:8080` par défaut, car elle affiche les IP des rovers. Pour l'exposer, passer par un reverse proxy avec authentification.

## Tests

```bash
cargo test            # parseur RTCM, CRC, chunked, GGA, requêtes
python3 tests/e2e.py  # lance le caster et simule base v1/v2 et rovers
```

## État et suite prévue

Fait : relais, sourcetable, mountpoints multiples (TOML), parseur RTCM3, NTRIP v2, authentification, API et tableau de bord.

À faire : mots de passe hachés (argon2), mountpoint `NEAR` automatique selon la position GGA, mode relais amont (`upstream`), carte des bases, image multi-architecture (arm64).

Les mots de passe sont pour l'instant en clair dans le fichier TOML : ne pas le publier.

## Licence

MIT
