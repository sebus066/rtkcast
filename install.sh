#!/usr/bin/env bash
# Installe RTKcast avec Docker : ports libres, mots de passe générés (hachés argon2), configuration,
# démarrage. Ne touche à aucun autre conteneur : tout vit dans son propre dossier.
#
#   curl -fsSL https://raw.githubusercontent.com/sebus066/rtkcast/main/install.sh | bash
#
# Variables facultatives : RTKCAST_DIR (dossier), MOUNT, LAT, LON, NTRIP_PORT, WEB_PORT.
set -eu

IMAGE="ghcr.io/sebus066/rtkcast:latest"
DIR="${RTKCAST_DIR:-$HOME/my-server/rtkcast}"

say()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mErreur :\033[0m %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || die "Docker n'est pas installé."
if docker compose version >/dev/null 2>&1; then COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then COMPOSE="docker-compose"
else die "ni « docker compose » ni « docker-compose » n'est disponible."; fi
docker info >/dev/null 2>&1 || die "le démon Docker ne répond pas (droits ? essaie avec sudo)."

# Questions (si un terminal est disponible), sinon valeurs par défaut ou variables d'environnement.
ask() { # ask VARIABLE "question" défaut
  local var="$1" q="$2" def="$3" ans=""
  eval "local cur=\${$var:-}"
  if [ -n "$cur" ]; then return; fi
  if [ -r /dev/tty ] && [ -w /dev/tty ]; then
    printf '%s [%s] : ' "$q" "$def" >/dev/tty
    read -r ans </dev/tty || ans=""
  fi
  eval "$var=\"\${ans:-$def}\""
}
ask MOUNT "Nom du point de montage de ta base" "BASE01"
ask LAT   "Latitude de la base (degrés décimaux, ex. 42.44)" "0"
ask LON   "Longitude de la base (degrés décimaux, ex. 2.03)" "0"
case "$MOUNT" in *[!A-Za-z0-9_-]*|"") die "nom de point de montage invalide (lettres, chiffres, - et _ seulement).";; esac
num() { printf '%s' "$1" | grep -Eq '^-?[0-9]+(\.[0-9]+)?$'; }
num "$LAT" && num "$LON" || die "latitude et longitude doivent être des nombres (ex. 42.44)."

port_used() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
free_port() { local p="$1"; while port_used "$p"; do p=$((p + 1)); done; echo "$p"; }
NTRIP_PORT="${NTRIP_PORT:-$(free_port 2102)}"
WEB_PORT="${WEB_PORT:-$(free_port 8081)}"

[ -e "$DIR/config/rtkcast.toml" ] && die "$DIR/config/rtkcast.toml existe déjà : rien n'a été modifié. Pour mettre à jour : cd $DIR && $COMPOSE pull && $COMPOSE up -d"
mkdir -p "$DIR/config"

say "Téléchargement de l'image ($IMAGE)"
docker pull -q "$IMAGE" >/dev/null || die "impossible de télécharger l'image."

rnd()  { head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20; }
hash() { printf '%s\n' "$1" | docker run --rm -i --entrypoint /rtkcast "$IMAGE" hash-password; }
BASE_PW="$(rnd)"; ROVER_PW="$(rnd)"; ADMIN_PW="$(rnd)"
say "Mots de passe générés et hachés (argon2id)"
BASE_HASH="$(hash "$BASE_PW")"; ROVER_HASH="$(hash "$ROVER_PW")"; ADMIN_HASH="$(hash "$ADMIN_PW")"
case "$BASE_HASH$ROVER_HASH$ADMIN_HASH" in *'$argon2id$'*'$argon2id$'*'$argon2id$'*) ;; *) die "le hachage des mots de passe a échoué.";; esac
RUN_AS="$(id -u):$(id -g)"

cat > "$DIR/config/rtkcast.toml" <<TOML
[server]
host_name = "$(hostname)"

[[mountpoint]]
name = "$MOUNT"
source_password = "$BASE_HASH"
lat = $LAT
lon = $LON

[[user]]
name = "rover1"
password = "$ROVER_HASH"

# Réglages web : connexion administrateur (tableau de bord, section Réglages)
[admin]
password = "$ADMIN_HASH"
TOML

cat > "$DIR/docker-compose.yml" <<YML
services:
  rtkcast:
    image: $IMAGE
    container_name: rtkcast
    user: "$RUN_AS"                  # même utilisateur que ce script : le caster peut écrire sa configuration
    restart: unless-stopped
    ports:
      - "$NTRIP_PORT:2101"             # NTRIP
      - "127.0.0.1:$WEB_PORT:8080"     # tableau de bord, local au serveur
    volumes:
      - ./config:/config
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    ulimits:
      nofile: 65535
YML

( umask 077; cat > "$DIR/mots-de-passe.txt" <<TXT
Base ($MOUNT) : $BASE_PW
Rover (rover1) : $ROVER_PW
Administrateur (réglages web) : $ADMIN_PW
TXT
)
chmod 600 "$DIR/mots-de-passe.txt"

say "Démarrage"
( cd "$DIR" && $COMPOSE up -d )
sleep 3
if ! docker ps --filter name=^rtkcast$ --filter status=running -q | grep -q .; then
  docker logs rtkcast 2>&1 | tail -15 || true
  die "RTKcast ne tourne pas ; voir le journal ci-dessus."
fi
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"; IP="${IP:-<ip-du-serveur>}"

cat <<MSG

RTKcast tourne.

  Dossier          $DIR
  NTRIP            port $NTRIP_PORT
  Tableau de bord  http://127.0.0.1:$WEB_PORT  (sur le serveur ; depuis ton ordinateur :
                   ssh -L $WEB_PORT:127.0.0.1:$WEB_PORT utilisateur@$IP  puis http://localhost:$WEB_PORT)

  Base GNSS :  serveur $IP, port $NTRIP_PORT, point de montage $MOUNT, mot de passe $BASE_PW
  Rover     :  serveur $IP, port $NTRIP_PORT, point de montage $MOUNT (ou NEAR),
               identifiant rover1, mot de passe $ROVER_PW
  Réglages  :  http://localhost:$WEB_PORT (via le tunnel SSH), administrateur, mot de passe $ADMIN_PW

Les mots de passe sont aussi dans $DIR/mots-de-passe.txt (à supprimer une fois notés).
Journal : docker logs -f rtkcast      Arrêt : cd $DIR && $COMPOSE down
Mise à jour : cd $DIR && $COMPOSE pull && $COMPOSE up -d
MSG
[ "$LAT" = "0" ] && [ "$LON" = "0" ] && printf '\nAttention : latitude/longitude à 0. Renseigne-les dans %s/config/rtkcast.toml (carte et NEAR).\n' "$DIR"
exit 0
