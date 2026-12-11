#!/usr/bin/env python3
"""Test de bout en bout : lance RTKcast, simule une base et des rovers (v1 et v2)."""
import base64, json, os, socket, subprocess, sys, tempfile, time, urllib.request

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

def check(name, cond):
    print(("OK   " if cond else "FAIL ") + name)
    if not cond: check.bad += 1
check.bad = 0

subprocess.run(["cargo", "build", "-q"], cwd=ROOT, check=True)
BIN = os.path.join(ROOT, "target/debug/rtkcast")
def argon(pw): return subprocess.run([BIN, "hash-password", pw], capture_output=True, text=True, check=True).stdout.strip()
H_ROVER, H_SRC2 = argon("pw"), argon("srcpw2")
assert H_ROVER.startswith("$argon2id$") and H_ROVER != argon("pw")

cfg = f"""
[server]
ntrip_port = {NT}
http_port = {HT}
base_timeout_secs = 2
ban_after = 5
ban_secs = 60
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

    # bannissement après 5 échecs
    for _ in range(5):
        s = conn(); s.sendall(b"GET /ERR01 HTTP/1.0\r\nAuthorization: " + basic("a", "b").encode() + b"\r\n\r\n"); s.recv(100)
    s = conn(); s.sendall(b"GET /ERR01 HTTP/1.0\r\n\r\n"); check("IP bannie après 5 échecs", b"403" in s.recv(100))
finally:
    proc.terminate(); proc.wait(); os.unlink(tmp.name)
print("\nÉCHEC" if check.bad else "\nTout est OK"); sys.exit(1 if check.bad else 0)
