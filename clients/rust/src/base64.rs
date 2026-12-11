//! Base64 decoding exactly as the Go readers a daemon's answer was written for decode it,
//! never more leniently.
//!
//! - A bytes field of a JSON answer is read as protojson reads it ([`decode`]): the URL-safe
//!   alphabet when the text holds a `-` or `_`, else the standard one; padding required when
//!   the text's length (line breaks included) is a multiple of 4, and refused otherwise.
//! - An error detail's value is read as Connect reads it ([`decode_detail`],
//!   `connect.DecodeBinaryHeader`): the standard alphabet only, the same rule for padding.
//!
//! In both, Go's decoder skips a carriage return or a line feed anywhere, but the choice of
//! padding is made on the length with them, so "Mgo=\n" (five characters, so no padding
//! allowed) is refused, as Go refuses it. Bits left over after the last byte are ignored,
//! as Go's decoder (not in its strict mode) ignores them.

/// Encodes bytes as a request's bytes field: the standard alphabet, padded, as protojson
/// writes it and every reader of one accepts it.
pub fn encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for group in data.chunks(3) {
        let n = group.iter().enumerate().fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= group.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes a bytes field of a JSON answer as protojson does, or says why it is not one.
pub fn decode(text: &str) -> Result<Vec<u8>, &'static str> {
    decode_go(text.as_bytes(), text.contains(['-', '_']), text.len().is_multiple_of(4))
}

/// Decodes an error detail's value as Connect does (standard alphabet only).
pub fn decode_detail(text: &str) -> Result<Vec<u8>, &'static str> {
    decode_go(text.as_bytes(), false, text.len().is_multiple_of(4))
}

fn decode_go(raw: &[u8], url: bool, padded: bool) -> Result<Vec<u8>, &'static str> {
    let body: Vec<u8> = raw.iter().copied().filter(|&c| c != b'\r' && c != b'\n').collect();
    let mut data = body.as_slice();
    if padded {
        // Whole groups of four, the last of which may end in one or two '='.
        if !body.len().is_multiple_of(4) {
            return Err("padding required, and the text is not whole groups of four");
        }
        let pads = data.iter().rev().take_while(|&&c| c == b'=').count();
        if pads > 2 {
            return Err("more than two padding characters");
        }
        data = &data[..data.len() - pads];
    } else if data.len() % 4 == 1 {
        return Err("a length no base64 text has");
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 2);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in data {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' if !url => 62,
            b'/' if !url => 63,
            b'-' if url => 62,
            b'_' if url => 63,
            b'=' if padded => return Err("padding before the end"),
            b'=' => return Err("padding where the length allows none"),
            _ => return Err("a character outside the alphabet"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits).expect("acc holds fewer than 14 bits"));
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{decode, decode_detail, encode};

    #[test]
    fn encodes_what_it_decodes() {
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"A"), "QQ==");
        assert_eq!(encode(b"AB"), "QUI=");
        assert_eq!(encode(b"ABC"), "QUJD");
        assert_eq!(encode(&[0xff, 0x78]), "/3g=");
        let all: Vec<u8> = (0..=255).collect();
        for n in 0..all.len() {
            assert_eq!(decode(&encode(&all[..n])).unwrap(), &all[..n], "{n} bytes");
        }
    }

    #[test]
    fn decodes_as_protojson_does() {
        assert_eq!(decode("").unwrap(), b"");
        assert_eq!(decode("Mgo=").unwrap(), b"2\n");
        assert_eq!(decode("Mgo").unwrap(), b"2\n");
        assert_eq!(decode("/3g=").unwrap(), [0xff, 0x78]);
        assert_eq!(decode("_3g").unwrap(), [0xff, 0x78]);
        assert_eq!(decode("CAY").unwrap(), [0x08, 0x06]);
        // Line breaks are skipped once the length (with them) has chosen the padding.
        assert_eq!(decode("QUJD\n").unwrap(), b"ABC");
        assert_eq!(decode("QQ==\n\n\n\n").unwrap(), b"A");
        // The crate's earlier test read "cm93cz0y\nCg==" as "rows=2\n"; protojson refuses it:
        // thirteen characters allow no padding, and the text ends in two.
        for bad in [
            "Q",
            "Q===",
            "QQ=Q",
            "QQ!=",
            "/3g-",
            "QQQQ=",
            "Q=Q=",
            "cm93cz0y\nCg==",
            "Mgo=\n",
            "Mgo\n",
            "Mg\no=",
            "====",
        ] {
            assert!(decode(bad).is_err(), "{bad:?} was read");
        }
        assert!(decode_detail("_3g").is_err(), "Connect reads details in the standard alphabet only");
        assert_eq!(decode_detail("CAE").unwrap(), [0x08, 0x01]);
    }
}
