//! Découpage des trames RTCM 3 et contrôle CRC-24Q.
//!
//! Une trame : 0xD3, 6 bits réservés à 0, 10 bits de longueur, charge utile,
//! puis 3 octets de CRC-24Q calculé sur tout ce qui précède.

use bytes::Bytes;

const fn make_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = (i as u32) << 16;
        let mut k = 0;
        while k < 8 {
            crc <<= 1;
            if crc & 0x100_0000 != 0 {
                crc ^= 0x186_4CFB;
            }
            k += 1;
        }
        t[i] = crc & 0xFF_FFFF;
        i += 1;
    }
    t
}

static TABLE: [u32; 256] = make_table();

pub fn crc24q(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc = ((crc << 8) & 0xFF_FFFF) ^ TABLE[(((crc >> 16) as u8) ^ b) as usize];
    }
    crc
}

pub struct Frame {
    pub msg_type: u16,
    pub data: Bytes,
}

#[derive(Default)]
pub struct Parser {
    buf: Vec<u8>,
    pub crc_errors: u64,
}

impl Parser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ajoute des octets et renvoie les trames complètes et valides.
    /// Une trame au CRC faux est abandonnée : on se recale sur le 0xD3 suivant.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<Frame>) {
        self.buf.extend_from_slice(data);
        let mut pos = 0;
        loop {
            match self.buf[pos..].iter().position(|&b| b == 0xD3) {
                None => {
                    pos = self.buf.len();
                    break;
                }
                Some(i) => pos += i,
            }
            let rest = &self.buf[pos..];
            if rest.len() < 3 {
                break;
            }
            if rest[1] & 0xFC != 0 {
                pos += 1;
                continue;
            }
            let len = (((rest[1] & 0x03) as usize) << 8) | rest[2] as usize;
            let total = len + 6;
            if rest.len() < total {
                break;
            }
            let frame = &rest[..total];
            let got = ((frame[total - 3] as u32) << 16) | ((frame[total - 2] as u32) << 8) | frame[total - 1] as u32;
            if crc24q(&frame[..total - 3]) == got {
                let msg_type = if len >= 2 { ((frame[3] as u16) << 4) | (frame[4] as u16 >> 4) } else { 0 };
                out.push(Frame { msg_type, data: Bytes::copy_from_slice(frame) });
                pos += total;
            } else {
                self.crc_errors += 1;
                pos += 1;
            }
        }
        self.buf.drain(..pos);
    }
}

/// Construit une trame valide (utilisé par les tests).
#[cfg(test)]
pub fn build(msg_type: u16, extra: usize) -> Vec<u8> {
    let len = 2 + extra;
    let mut f = vec![0xD3, (len >> 8) as u8 & 0x03, len as u8, (msg_type >> 4) as u8, ((msg_type & 0xF) << 4) as u8];
    f.extend(std::iter::repeat(0x5A).take(extra));
    let c = crc24q(&f);
    f.extend_from_slice(&[(c >> 16) as u8, (c >> 8) as u8, c as u8]);
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_check_value() {
        // Valeur de contrôle classique du CRC-24Q sur "123456789".
        assert_eq!(crc24q(b"123456789"), 0xCDE703);
    }

    #[test]
    fn parses_and_types() {
        let mut p = Parser::new();
        let mut out = vec![];
        let mut stream = build(1005, 17);
        stream.extend(build(1077, 100));
        p.push(&stream, &mut out);
        assert_eq!(out.iter().map(|f| f.msg_type).collect::<Vec<_>>(), vec![1005, 1077]);
    }

    #[test]
    fn resyncs_after_garbage_and_split() {
        let mut p = Parser::new();
        let mut out = vec![];
        let mut s = vec![0x00, 0xD3, 0xFF, 0x12];
        s.extend(build(1074, 30));
        let mut bad = build(1084, 20);
        bad[6] ^= 0xFF;
        s.extend(bad);
        s.extend(build(1094, 8));
        for chunk in s.chunks(7) {
            p.push(chunk, &mut out);
        }
        assert_eq!(out.iter().map(|f| f.msg_type).collect::<Vec<_>>(), vec![1074, 1094]);
        assert!(p.crc_errors >= 1);
    }
}
