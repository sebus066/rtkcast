//! Petits utilitaires : base64, décodage "chunked", échappement JSON, journal.

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.trim().bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub fn base64_encode(d: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(d.len().div_ceil(3) * 4);
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                o.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

/// Comparaison en temps constant (mots de passe).
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut d = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        d |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    d == 0
}

/// Décode les %XX d'un identifiant ou mot de passe placé dans une URL.
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn log(msg: &str) {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    eprintln!("{:02}:{:02}:{:02} {}", (t / 3600) % 24, (t / 60) % 60, t % 60, msg);
}

/// Décodeur du transfert "chunked" (NTRIP v2 : la source envoie en POST).
#[derive(Default)]
pub struct Dechunk {
    buf: Vec<u8>,
    remaining: usize,
    trail: usize,
    pub done: bool,
}

impl Dechunk {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
        if self.done {
            return Ok(());
        }
        self.buf.extend_from_slice(data);
        loop {
            if self.remaining > 0 {
                let n = self.remaining.min(self.buf.len());
                if n == 0 {
                    return Ok(());
                }
                out.extend(self.buf.drain(..n));
                self.remaining -= n;
                if self.remaining == 0 {
                    self.trail = 2;
                }
                continue;
            }
            if self.trail > 0 {
                let n = self.trail.min(self.buf.len());
                if n == 0 {
                    return Ok(());
                }
                self.buf.drain(..n);
                self.trail -= n;
                continue;
            }
            let Some(p) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                return if self.buf.len() > 64 { Err(()) } else { Ok(()) };
            };
            let line = std::str::from_utf8(&self.buf[..p]).map_err(|_| ())?;
            let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| ())?;
            self.buf.drain(..p + 2);
            if size == 0 {
                self.done = true;
                self.buf.clear();
                return Ok(());
            }
            self.remaining = size;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64() {
        assert_eq!(base64_decode("dXNlcjpwYXNz").unwrap(), b"user:pass");
        assert_eq!(base64_decode("YTpi").unwrap(), b"a:b");
        assert_eq!(base64_decode("YQ==").unwrap(), b"a");
        for t in ["", "a", "ab", "abc", "abcd", "user:p@ss"] {
            assert_eq!(base64_decode(&base64_encode(t.as_bytes())).unwrap(), t.as_bytes());
        }
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(b"a"), "YQ==");
    }

    #[test]
    fn chunks_split_anywhere() {
        let wire = b"5\r\nhello\r\n3;x=1\r\nabc\r\n0\r\n\r\n";
        for step in 1..8 {
            let mut d = Dechunk::new();
            let mut out = vec![];
            for c in wire.chunks(step) {
                d.push(c, &mut out).unwrap();
            }
            assert_eq!(out, b"helloabc");
            assert!(d.done);
        }
    }
}
