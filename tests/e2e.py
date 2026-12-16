import socket
#!/usr/bin/env python3
"""Test de bout en bout : lance RTKcast, simule une base et des rovers (v1 et v2)."""
import base64, json, os, socket, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NT, HT = 22101, 28080

def crc24q(d):
    c = 0
    for b in d:
        c ^= b << 16
        for _ in range(8):
            c <<= 1
            if c & 0x1000000: c ^= 0x1864CFB
    return c & 0xFFFFFF

def frame(t, extra=20):
    n = 2 + extra
    f = bytes([0xD3, (n >> 8) & 3, n & 255, t >> 4, (t & 15) << 4]) + b"\x5a" * extra
    c = crc24q(f)
    return f + bytes([c >> 16, (c >> 8) & 255, c & 255])

def conn(): 
    s = socket.create_connection(("127.0.0.1", NT), timeout=5); return s

def readhead(s):
    b = b""
    while b"\r\n\r\n" not in b:
        d = s.recv(1); 
        if not d: break
        b += d
    return b

def basic(u, p): return "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()

def api(p): return json.load(urllib.request.urlopen(f"http://127.0.0.1:{HT}/api/{p}"))

def req(method, path, data=None, cookie=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    headers = {"Content-Type": "application/x-www-form-urlencoded"} if data is not None else {}
    if cookie: headers["Cookie"] = cookie
    r = urllib.request.Request(f"http://127.0.0.1:{HT}{path}", data=body, method=method, headers=headers)
    try:
        resp = urllib.request.urlopen(r, timeout=5); return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()

def check(name, cond):
    print(("OK   " if cond else "FAIL ") + name)
    if not cond: check.bad += 1
check.bad = 0

subprocess.run(["cargo", "build", "-q"], cwd=ROOT, check=True)
BIN = os.path.join(ROOT, "target/debug/rtkcast")
def argon(pw): return subprocess.run([BIN, "hash-password", pw], capture_output=True, text=True, check=True).stdout.strip()
H_ROVER, H_SRC2, H_ADMIN = argon("pw"), argon("srcpw2"), argon("admin-pw")
assert H_ROVER.startswith("$argon2id$") and H_ROVER != argon("pw")

cfg = f"""
[server]
ntrip_port = {NT}
http_port = {HT}
base_timeout_secs = 2
ban_after = 5
ban_secs = 60
[admin]
password = "{H_ADMIN}"
[[mountpoint]]
name = "ERR01"
source_password = "srcpw"
lat = 42.0
lon = 1.0
[[mountpoint]]
name = "FONT01"
source_password = "{H_SRC2}"
lat = 42.5
lon = 2.0
[[user]]
name = "rov"
password = "{H_ROVER}"
max_connections = 2
"""
tmp = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False); tmp.write(cfg); tmp.close()
proc = subprocess.Popen([BIN, "--config", tmp.name], stderr=subprocess.DEVNULL)
extra, extra_files = [], []
try:
    for _ in range(50):
        try: conn().close(); break
        except OSError: time.sleep(0.1)

    # sourcetable vide tant que la base est absente
    s = conn(); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); t = s.recv(4096)
    check("sourcetable sans base", t.startswith(b"SOURCETABLE 200 OK") and b"ENDSOURCETABLE" in t and b"STR;" not in t)

    # mauvais mot de passe de base
    s = conn(); s.sendall(b"SOURCE nope /ERR01\r\n\r\n"); check("base mauvais mot de passe", b"Bad Password" in s.recv(100))

    # base v1
    base = conn(); base.sendall(b"SOURCE srcpw /ERR01\r\nSource-Agent: test\r\n\r\n")
    check("base v1 acceptée", base.recv(100).startswith(b"ICY 200 OK"))
    base.sendall(frame(1005, 17) + frame(1033, 30))
    time.sleep(0.3)

    s = conn(); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); t = s.recv(4096)
    check("sourcetable avec base", b"STR;ERR01;" in t and b"1005,1033" in t)

    # rover sans identifiants -> 401
    s = conn(); s.sendall(b"GET /ERR01 HTTP/1.0\r\n\r\n"); check("rover sans auth refusé", b"401" in s.recv(200))

    # secrets hachés argon2 : mauvais mot de passe refusé, bon mot de passe accepté
    s = conn(); s.sendall(f"GET /ERR01 HTTP/1.0\r\nAuthorization: {basic('rov','faux')}\r\n\r\n".encode())
    check("rover : mauvais mot de passe (haché) refusé", b"401" in s.recv(200))
    s = conn(); s.sendall(f"GET /ERR01 HTTP/1.0\r\nAuthorization: {basic('inconnu','pw')}\r\n\r\n".encode())
    check("rover : identifiant inconnu refusé", b"401" in s.recv(200))

    # rover v1 : reçoit tout de suite 1005 + 1033 mémorisés, puis le flux
    r1 = conn(); r1.sendall(f"GET /ERR01 HTTP/1.0\r\nAuthorization: {basic('rov','pw')}\r\n\r\n".encode())
    h = readhead(r1); check("rover v1 ICY 200", h.startswith(b"ICY 200 OK"))
    want = frame(1005, 17) + frame(1033, 30)
    got = b""
    while len(got) < len(want): got += r1.recv(4096)
    check("rover reçoit 1005/1033 en cache", got == want)
    r1.sendall(b"$GNGGA,123519,4228.1234,N,00159.5678,E,4,12,0.8,1200.0,M,,,,*47\r\n")
    f = frame(1077, 100); base.sendall(f)
    got = b""
    while len(got) < len(f): got += r1.recv(4096)
    check("rover reçoit le flux en direct", got == f)

    # rover v2
    r2 = conn(); r2.sendall(f"GET /ERR01 HTTP/1.1\r\nNtrip-Version: Ntrip/2.0\r\nAuthorization: {basic('rov','pw')}\r\n\r\n".encode())
    h = readhead(r2); check("rover v2 HTTP 200", h.startswith(b"HTTP/1.1 200 OK") and b"gnss/data" in h)

    # limite de connexions par utilisateur (max 2)
    r3 = conn(); r3.sendall(f"GET /ERR01 HTTP/1.0\r\nAuthorization: {basic('rov','pw')}\r\n\r\n".encode())
    check("3e connexion du même utilisateur refusée", b"503" in r3.recv(200))

    time.sleep(0.3)
    rv = api("rovers"); mt = api("mountpoints")[0]; st = api("status")
    check("api rovers (2, fix RTK)", len(rv) == 2 and any(x["fix"] == 4 for x in rv))
    check("api mountpoints", mt["online"] and mt["frames"] == 3 and 1077 in map(int, mt["messages"]) and mt["rovers"] == 2)
    check("api status", st["mounts_online"] == 1 and st["rovers"] == 2)
    check("api status : fond de carte", api("status")["map_tiles"].startswith("https://") and "{z}" in api("status")["map_tiles"])
    check("page web", b"RTKcast" in urllib.request.urlopen(f"http://127.0.0.1:{HT}/").read())

    # base morte : plus aucune donnée pendant base_timeout_secs
    time.sleep(2.6)
    check("base muette -> hors ligne", api("mountpoints")[0]["online"] is False)
    check("rover coupé = flux continue d'être possible (rover reste connecté)", len(api("rovers")) == 2)

    # base v2 chunked reprend sur le même mountpoint
    b2 = conn()
    b2.sendall(f"POST /ERR01 HTTP/1.1\r\nNtrip-Version: Ntrip/2.0\r\nAuthorization: {basic('x','srcpw')}\r\nTransfer-Encoding: chunked\r\n\r\n".encode())
    check("base v2 acceptée", b"200 OK" in b2.recv(200))
    f = frame(1087, 50)
    b2.sendall(b"%x\r\n" % len(f) + f + b"\r\n")
    r1.settimeout(3); got = b""
    while len(got) < len(f): got += r1.recv(4096)
    check("rover v1 reçoit le flux de la base v2 chunked", got == f)


    # ---- NEAR : le rover suit la base la plus proche de sa position GGA
    r1.close(); r2.close(); time.sleep(0.3)
    x = conn(); x.sendall(b"SOURCE srcpw /FONT01\r\n\r\n"); check("base : mot de passe haché, mauvais refusé", b"Bad Password" in x.recv(100))
    b3 = conn(); b3.sendall(b"SOURCE srcpw2 /FONT01\r\n\r\n"); check("base : mot de passe haché accepté", b3.recv(100).startswith(b"ICY 200"))

    def types(data):
        out, i = set(), 0
        while i + 6 <= len(data):
            if data[i] != 0xD3: i += 1; continue
            n = ((data[i+1] & 3) << 8) | data[i+2]
            if i + n + 6 > len(data): break
            out.add((data[i+3] << 4) | (data[i+4] >> 4)); i += n + 6
        return out

    def pump(rs, secs, a=True, b=True):
        got, end = b"", time.time() + secs
        rs.settimeout(0.05)
        while time.time() < end:
            if a:
                fa = frame(1074, 30); b2.sendall(b"%x\r\n" % len(fa) + fa + b"\r\n")
            if b:
                b3.sendall(frame(1084, 30))
            try: got += rs.recv(65536)
            except socket.timeout: pass
            time.sleep(0.1)
        return got

    s = conn(); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); t = s.recv(4096)
    check("sourcetable annonce NEAR", b"STR;NEAR;" in t)

    rn = conn(); rn.sendall(f"GET /NEAR HTTP/1.0\r\nAuthorization: {basic('rov','pw')}\r\n\r\n".encode())
    check("NEAR accepté", readhead(rn).startswith(b"ICY 200 OK"))
    check("NEAR sans GGA : rien reçu", types(pump(rn, 0.5)) == set())
    rn.sendall(b"$GNGGA,123519,4200.6000,N,00100.6000,E,4,12,0.8,1200.0,M,,,,*47\r\n")
    ty = types(pump(rn, 0.8))
    check("NEAR près de ERR01 : flux de ERR01 seulement", 1074 in ty and 1084 not in ty)
    check("api : rover affiché sur NEAR → ERR01", any("ERR01" in x["mount"] and "NEAR" in x["mount"] for x in api("rovers")))
    check("compteur de rovers de ERR01", api("mountpoints")[0]["rovers"] == 1)
    rn.sendall(b"$GNGGA,123520,4230.0000,N,00200.0000,E,4,12,0.8,1200.0,M,,,,*47\r\n")
    ty = types(pump(rn, 1.0))
    check("NEAR déplacé près de FONT01 : bascule", 1084 in ty)
    ty = types(pump(rn, 0.8))
    check("après bascule : plus que FONT01", 1084 in ty and 1074 not in ty)
    check("compteurs après bascule", [m["rovers"] for m in api("mountpoints")] == [0, 1])
    b3.close()
    ty = types(pump(rn, 3.5, b=False))
    check("FONT01 tombe : retour sur ERR01", 1074 in ty)
    rn.close()

    # ---- relais amont : RTKcast B se connecte à RTKcast A (et à un faux caster chunked)
    import threading
    fake = {"auth": [], "paths": [], "gga": []}
    def fake_server():
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 22150)); srv.listen(5)
        def handle(c):
            try:
                buf = b""
                while b"\r\n\r\n" not in buf: buf += c.recv(1024)
                head = buf.split(b"\r\n\r\n")[0].decode()
                path = head.split("\r\n")[0].split()[1]
                hd = {h.split(":", 1)[0].lower(): h.split(":", 1)[1].strip() for h in head.split("\r\n")[1:] if ":" in h}
                fake["paths"].append(path); fake["auth"].append(hd.get("authorization", ""))
                if path != "/UP":
                    c.sendall(b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n"); return
                c.sendall(b"HTTP/1.1 200 OK\r\nNtrip-Version: Ntrip/2.0\r\nTransfer-Encoding: chunked\r\n\r\n")
                c.settimeout(0.2)
                for _ in range(120):
                    f = frame(1084, 40); w = b"%x\r\n" % len(f) + f + b"\r\n"
                    c.sendall(w[:20]); time.sleep(0.02); c.sendall(w[20:])   # chunk coupé en deux
                    try:
                        d = c.recv(4096)
                        if not d: break
                        fake["gga"] += [l for l in d.decode(errors="ignore").split("\r\n") if l.startswith("$")]
                    except socket.timeout: pass
                    time.sleep(0.2)
            except Exception: pass
            finally: c.close()
        while True:
            c, _ = srv.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=fake_server, daemon=True).start()

    cfgb = f"""
[server]
ntrip_port = 22102
http_port = 28081
base_timeout_secs = 2
[[mountpoint]]
name = "RELAY"
upstream = "ntrip://rov:pw@127.0.0.1:{NT}/ERR01"
lat = 42.0
lon = 1.0
[[mountpoint]]
name = "FAKE"
upstream = "ntrip://u:p%40ss@127.0.0.1:22150/UP"
upstream_send_gga = true
lat = 42.4417
lon = 2.0292
[[mountpoint]]
name = "DENIED"
upstream = "ntrip://u:p@127.0.0.1:22150/NOPE"
[[mountpoint]]
name = "MISS"
upstream = "ntrip://rov:pw@127.0.0.1:{NT}/NOPE"
"""
    tb = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False); tb.write(cfgb); tb.close()
    procb = subprocess.Popen([BIN, "--config", tb.name], stderr=subprocess.DEVNULL); extra.append(procb); extra_files.append(tb.name)
    def apib(p): return json.load(urllib.request.urlopen(f"http://127.0.0.1:28081/api/{p}"))
    def connb():
        return socket.create_connection(("127.0.0.1", 22102), timeout=5)
    def mnt(n): return {m["name"]: m for m in apib("mountpoints")}[n]
    abase = {"s": b2, "chunked": True}
    def feed():
        f = frame(1074, 30)
        abase["s"].sendall((b"%x\r\n" % len(f) + f + b"\r\n") if abase["chunked"] else f)
    def wait(cond, secs):
        end = time.time() + secs
        while time.time() < end:
            feed()
            try:
                if cond(): return True
            except Exception: pass
            time.sleep(0.2)
        return False
    for _ in range(50):
        try: connb().close(); break
        except OSError: time.sleep(0.1)

    check("relais A→B : en ligne dès les premières trames", wait(lambda: mnt("RELAY")["online"], 6))
    check("relais FAKE (chunked) : en ligne", wait(lambda: mnt("FAKE")["online"], 6))
    raw = json.dumps(apib("mountpoints")) + json.dumps(apib("status"))
    check("api : adresse amont sans identifiants", mnt("RELAY")["upstream"] == f"127.0.0.1:{NT}/ERR01" and "pw" not in raw and "p@ss" not in raw and "p%40ss" not in raw)
    check("relais refusé/inconnu : hors ligne", not mnt("DENIED")["online"] and not mnt("MISS")["online"])

    rb = connb(); rb.sendall(b"GET /RELAY HTTP/1.0\r\n\r\n"); check("rover sur le relais", readhead(rb).startswith(b"ICY 200"))
    got = b""; rb.settimeout(0.3); end = time.time() + 4
    while 1074 not in types(got) and time.time() < end:
        feed()
        try: got += rb.recv(65536)
        except socket.timeout: pass
    check("le rover du relais reçoit le flux de la base de A", 1074 in types(got))

    rf = connb(); rf.sendall(b"GET /FAKE HTTP/1.0\r\n\r\n"); readhead(rf); rf.settimeout(0.5)
    time.sleep(0.8); gotf = b""
    try: gotf = rf.recv(65536)
    except socket.timeout: pass
    check("flux chunked découpé du faux caster rediffusé", 1084 in types(gotf))
    check("identifiants décodés (%40) envoyés en Basic", base64.b64encode(b"u:p@ss").decode() in " ".join(fake["auth"]))
    gl = [l for l in fake["gga"] if l.startswith("$GPGGA")]
    ok_cs = bool(gl) and all(int(l.split("*")[1], 16) == __import__("functools").reduce(lambda a, c: a ^ ord(c), l[1:].split("*")[0], 0) for l in gl)
    check("GGA envoyée au caster amont (checksum valide)", ok_cs and "4226.5020" in gl[0])

    x = connb(); x.sendall(b"SOURCE srcpw /RELAY\r\n\r\n"); check("base locale refusée sur un mountpoint relayé", b"relayed" in x.recv(100))

    # perte puis retour de la base chez A : B se remet en ligne tout seul
    abase["s"].close()
    check("base de A tombée : le relais passe hors ligne", wait_off := (lambda: (time.sleep(3.5), not mnt("RELAY")["online"])[1])())
    nb = conn(); nb.sendall(b"SOURCE srcpw /ERR01\r\n\r\n"); nb.recv(100); abase.update(s=nb, chunked=False)
    check("base de A de retour : le relais se reconnecte", wait(lambda: mnt("RELAY")["online"], 12))

    # ---- réglages web : connexion administrateur et mots de passe des rovers
    st, _, _ = req("POST", "/api/admin/login", {"password": "faux"})
    check("admin : mauvais mot de passe refusé", st == 401)
    st, h, _ = req("POST", "/api/admin/login", {"password": "admin-pw"})
    ck = (h.get("Set-Cookie") or "").split(";")[0]
    check("admin : connexion acceptée, cookie de session", st == 200 and ck.startswith("rtk_session=") and len(ck) > 40)
    st, _, b = req("GET", "/api/admin/session", cookie=ck)
    check("admin : session reconnue", '"admin":true' in b)
    st, _, _ = req("GET", "/api/admin/users")
    check("admin : liste refusée sans session", st == 401)
    st, _, b = req("GET", "/api/admin/users", cookie=ck)
    check("admin : liste des rovers sans mots de passe", st == 200 and "rov" in b and "argon2" not in b)
    st, _, _ = req("POST", "/api/admin/users", {"name": "rov", "password": "nouveau-mdp"}, cookie=ck)
    check("admin : mot de passe du rover changé", st == 200)
    cfgtxt = open(tmp.name).read()
    check("admin : fichier réécrit, mot de passe haché", "nouveau-mdp" not in cfgtxt and "$argon2id$" in cfgtxt)
    check("admin : réglages du serveur et points de montage conservés", "[server]" in cfgtxt and 'name = "ERR01"' in cfgtxt and "[[admin.account]]" in cfgtxt)
    r = conn(); r.sendall(f"GET /ERR01 HTTP/1.0\r\nAuthorization: {basic('rov','nouveau-mdp')}\r\n\r\n".encode())
    check("rover : nouveau mot de passe accepté", readhead(r).startswith(b"ICY 200"))
    r.close()
    r = conn(); r.sendall(f"GET /ERR01 HTTP/1.0\r\nAuthorization: {basic('rov','pw')}\r\n\r\n".encode())
    check("rover : ancien mot de passe refusé", b"401" in r.recv(200))
    r.close()
    st, _, _ = req("POST", "/api/admin/users", {"name": "bad name", "password": "xxxxxx"}, cookie=ck)
    check("admin : identifiant invalide refusé", st == 400)
    st, _, _ = req("POST", "/api/admin/users", {"name": "nouveau", "password": "court"}, cookie=ck)
    check("admin : mot de passe trop court refusé", st == 400)
    st, _, _ = req("POST", "/api/admin/users", {"name": "nouveau", "password": "secret123", "mounts": "INCONNU"}, cookie=ck)
    check("admin : point de montage inconnu refusé", st == 400)
    st, _, _ = req("POST", "/api/admin/users", {"name": "terrain", "password": "secret123", "mounts": "ERR01", "max_connections": "2"}, cookie=ck)
    check("admin : nouveau rover créé", st == 200 and 'name = "terrain"' in open(tmp.name).read())
    st, _, _ = req("POST", "/api/admin/users/delete", {"name": "terrain"}, cookie=ck)
    check("admin : rover supprimé", st == 200 and 'name = "terrain"' not in open(tmp.name).read())
    st, _, b = req("GET", "/api/admin/config", cookie=ck)
    check("admin : réglages lus sans mots de passe", st == 200 and '"mountpoints"' in b and "argon2" not in b and "srcpw" not in b)
    st, _, _ = req("POST", "/api/admin/server", {"max_rovers": "beaucoup"}, cookie=ck)
    check("admin : réglage numérique invalide refusé", st == 400)
    st, _, _ = req("POST", "/api/admin/mount", {"name": "MAUVAIS NOM", "lat": "1", "lon": "1", "source_password": "secret123"}, cookie=ck)
    check("admin : nom de point de montage invalide refusé", st == 400)
    st, _, _ = req("POST", "/api/admin/mount", {"name": "NEUF", "lat": "1", "lon": "1"}, cookie=ck)
    check("admin : base sans mot de passe refusée", st == 400)
    st, _, _ = req("POST", "/api/admin/mount", {"name": "NEUF", "mode": "relais", "upstream": "pas-une-url"}, cookie=ck)
    check("admin : adresse de relais invalide refusée", st == 400)
    st, _, _ = req("POST", "/api/admin/mount/delete", {"name": "INCONNU"}, cookie=ck)
    check("admin : suppression d'un point inconnu refusée", st == 404)
    st, _, _ = req("POST", "/api/admin/admin-password", {"password": "court"}, cookie=ck)
    check("admin : mot de passe administrateur trop court refusé", st == 400)
    check("admin : fichier inchangé après les refus", "NEUF" not in open(tmp.name).read() and "INCONNU" not in open(tmp.name).read())
    # ---- comptes et rôles
    st, _, _ = req("POST", "/api/admin/accounts", {"name": "lecteur", "role": "lecture", "password": "lecture-pw"}, cookie=ck)
    check("comptes : compte lecture créé", st == 200)
    st, _, _ = req("POST", "/api/admin/accounts", {"name": "lecteur2", "role": "lecture", "password": "court"}, cookie=ck)
    check("comptes : mot de passe trop court refusé", st == 400)
    st, _, _ = req("POST", "/api/admin/accounts", {"name": "admin", "role": "lecture"}, cookie=ck)
    check("comptes : impossible de retirer son propre rôle admin", st == 400)
    st, _, _ = req("POST", "/api/admin/accounts/delete", {"name": "admin"}, cookie=ck)
    check("comptes : impossible de supprimer son propre compte", st == 400)
    st, h, _ = req("POST", "/api/admin/login", {"name": "lecteur", "password": "lecture-pw"})
    ckl = (h.get("Set-Cookie") or "").split(";")[0]
    check("comptes : connexion au compte lecture", st == 200 and ckl.startswith("rtk_session="))
    st, _, b = req("GET", "/api/admin/session", cookie=ckl)
    check("comptes : rôle lecture reconnu", '"role":"lecture"' in b)
    st, _, _ = req("GET", "/api/admin/users", cookie=ckl)
    check("comptes : lecture autorisée en consultation", st == 200)
    st, _, _ = req("POST", "/api/admin/users", {"name": "rov", "password": "autre-mdp"}, cookie=ckl)
    check("comptes : lecture refusée en écriture", st == 403)
    st, _, b = req("GET", "/api/admin/accounts", cookie=ck)
    check("comptes : liste sans mots de passe", st == 200 and "lecteur" in b and "argon2" not in b)
    st, _, _ = req("POST", "/api/admin/accounts/delete", {"name": "lecteur"}, cookie=ck)
    check("comptes : compte lecture supprimé", st == 200)
    st, _, _ = req("GET", "/api/admin/users", cookie=ckl)
    check("comptes : session du compte supprimé fermée", st == 401)
    st, _, _ = req("POST", "/api/admin/login", {"name": "lecteur", "password": "lecture-pw"})
    check("comptes : compte supprimé ne peut plus se connecter", st == 401)
    st, _, _ = req("GET", "/api/admin/users", cookie=ck)
    check("comptes : la session admin reste ouverte", st == 200)
    st, _, _ = req("POST", "/api/admin/logout", cookie=ck)
    st, _, _ = req("GET", "/api/admin/users", cookie=ck)
    check("admin : déconnexion effective", st == 401)

    # bannissement après 5 échecs
    for _ in range(5):
        s = conn(); s.sendall(b"GET /ERR01 HTTP/1.0\r\nAuthorization: " + basic("a", "b").encode() + b"\r\n\r\n"); s.recv(100)
    s = conn(); s.sendall(b"GET /ERR01 HTTP/1.0\r\n\r\n"); check("IP bannie après 5 échecs", b"403" in s.recv(100))
    # ---- redémarrage : un second caster, seul, pour ne pas dépendre du bannissement ci-dessus
    import urllib.request, urllib.parse, urllib.error
    rp, rh = 22103, 28082
    rc = f"""[server]
ntrip_port = {rp}
http_port = {rh}
[admin]
password = "{H_ADMIN}"
[[mountpoint]]
name = "ERR01"
source_password = "srcpw"
lat = 42.0
lon = 1.0
"""
    tr = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False); tr.write(rc); tr.close(); extra_files.append(tr.name)
    procr = subprocess.Popen([BIN, "--config", tr.name], stderr=subprocess.DEVNULL); extra.append(procr)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", rh), timeout=0.2).close(); break
        except OSError: time.sleep(0.1)

    def web(method, path, data=None, cookie=None):
        rq = urllib.request.Request(f"http://127.0.0.1:{rh}{path}", data=urllib.parse.urlencode(data or {}).encode() if method == "POST" else None, method=method)
        if method == "POST": rq.add_header("Content-Type", "application/x-www-form-urlencoded")
        if cookie: rq.add_header("Cookie", cookie)
        try:
            with urllib.request.urlopen(rq, timeout=5) as r: return r.status, r.headers, r.read().decode()
        except urllib.error.HTTPError as e: return e.code, e.headers, e.read().decode()

    st, h, _ = web("POST", "/api/admin/login", {"password": "admin-pw"})
    ck2 = h.get("Set-Cookie", "").split(";")[0]
    st, _, b = web("POST", "/api/admin/mount", {"name": "NEUF", "mode": "base", "lat": "42.1", "lon": "1.1", "source_password": "motdepasse2"}, cookie=ck2)
    check("redémarrage : nouveau point de montage accepté", st == 200 and '"restart":true' in b)
    try:
        procr.wait(timeout=5); code = procr.returncode
    except subprocess.TimeoutExpired:
        code = None
    check("redémarrage : le caster s'arrête proprement (Docker le relance)", code == 0)
    check("redémarrage : point de montage écrit dans le fichier", 'name = "NEUF"' in open(tr.name).read())

finally:
    for p_ in [proc] + extra: p_.terminate(); p_.wait()
    for f_ in [tmp.name] + extra_files: os.unlink(f_)
print("\nÉCHEC" if check.bad else "\nTout est OK"); sys.exit(1 if check.bad else 0)
