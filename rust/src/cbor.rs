//! Minimal strict CBOR (RFC 8949) for attestation objects, COSE keys and extension maps.
//!
//! Supported: integers in i64 range, byte/text strings, arrays, maps with integer or text
//! keys, false/true/null. Rejected: floats, tags, indefinite lengths, non-shortest integer
//! encodings, duplicate map keys, invalid UTF-8, nesting deeper than 16.
//! The encoder emits deterministic encoding (§4.2.1): shortest lengths, sorted map keys.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Map entries in the order they were decoded (or will be sorted when encoded).
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CborError {
    Truncated,
    NonCanonical,
    Unsupported,
    DuplicateKey,
    BadUtf8,
    TooDeep,
    TrailingBytes,
    IntegerRange,
}

impl Value {
    /// Look up an integer or text key in a map.
    pub fn get(&self, key: &Value) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn get_int(&self, key: i64) -> Option<&Value> {
        self.get(&Value::Int(key))
    }

    pub fn get_text(&self, key: &str) -> Option<&Value> {
        self.get(&Value::Text(key.into()))
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[m | 24, n as u8]);
    } else if n < 0x10000 {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n < 0x1_0000_0000 {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, v);
    out
}

fn encode_into(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Int(i) if *i >= 0 => head(out, 0, *i as u64),
        Value::Int(i) => head(out, 1, !(*i) as u64),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(a) => {
            head(out, 4, a.len() as u64);
            a.iter().for_each(|x| encode_into(out, x));
        }
        Value::Map(m) => {
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> =
                m.iter().map(|(k, v)| (encode(k), encode(v))).collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                out.extend_from_slice(&k);
                out.extend_from_slice(&v);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
}

const MAX_DEPTH: usize = 16;

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], CborError> {
        if n > self.buf.len() - self.pos {
            return Err(CborError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn arg(&mut self, info: u8) -> Result<u64, CborError> {
        let (n, min) = match info {
            0..=23 => return Ok(info as u64),
            24 => (self.take(1)?[0] as u64, 24),
            25 => (
                u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64,
                0x100,
            ),
            26 => (
                u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64,
                0x10000,
            ),
            27 => (
                u64::from_be_bytes(self.take(8)?.try_into().unwrap()),
                0x1_0000_0000,
            ),
            _ => return Err(CborError::Unsupported),
        };
        if n < min {
            return Err(CborError::NonCanonical);
        }
        Ok(n)
    }

    fn len(&mut self, info: u8) -> Result<usize, CborError> {
        let n = self.arg(info)?;
        if n > (self.buf.len() - self.pos) as u64 {
            return Err(CborError::Truncated); // also stops huge pre-allocations
        }
        Ok(n as usize)
    }

    fn value(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let ib = self.take(1)?[0];
        let (major, info) = (ib >> 5, ib & 0x1f);
        Ok(match major {
            0 => Value::Int(i64::try_from(self.arg(info)?).map_err(|_| CborError::IntegerRange)?),
            1 => {
                let n = i64::try_from(self.arg(info)?).map_err(|_| CborError::IntegerRange)?;
                Value::Int(-1 - n)
            }
            2 => {
                let n = self.len(info)?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            3 => {
                let n = self.len(info)?;
                let s = core::str::from_utf8(self.take(n)?).map_err(|_| CborError::BadUtf8)?;
                Value::Text(s.into())
            }
            4 => {
                let n = self.len(info)?;
                let mut a = Vec::with_capacity(n);
                for _ in 0..n {
                    a.push(self.value(depth + 1)?);
                }
                Value::Array(a)
            }
            5 => {
                let n = self.len(info)?;
                let mut m: Vec<(Value, Value)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = self.value(depth + 1)?;
                    if !matches!(k, Value::Int(_) | Value::Text(_)) {
                        return Err(CborError::Unsupported);
                    }
                    if m.iter().any(|(e, _)| *e == k) {
                        return Err(CborError::DuplicateKey);
                    }
                    let v = self.value(depth + 1)?;
                    m.push((k, v));
                }
                Value::Map(m)
            }
            7 => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 => Value::Null,
                _ => return Err(CborError::Unsupported),
            },
            _ => return Err(CborError::Unsupported),
        })
    }
}

/// Decode one item from the front of `buf`; returns it and the number of bytes used.
pub fn decode_first(buf: &[u8]) -> Result<(Value, usize), CborError> {
    let mut r = Reader { buf, pos: 0 };
    let v = r.value(0)?;
    Ok((v, r.pos))
}

/// Decode exactly one item.
pub fn decode(buf: &[u8]) -> Result<Value, CborError> {
    let (v, n) = decode_first(buf)?;
    if n != buf.len() {
        return Err(CborError::TrailingBytes);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8949_appendix_a() {
        let cases = [
            (Value::Int(0), "00"),
            (Value::Int(23), "17"),
            (Value::Int(24), "1818"),
            (Value::Int(1000), "1903e8"),
            (Value::Int(1_000_000), "1a000f4240"),
            (Value::Int(1_000_000_000_000), "1b000000e8d4a51000"),
            (Value::Int(-1), "20"),
            (Value::Int(-1000), "3903e7"),
            (Value::Text("IETF".into()), "6449455446"),
            (Value::Bytes(vec![1, 2, 3, 4]), "4401020304"),
            (
                Value::Array(vec![
                    Value::Int(1),
                    Value::Array(vec![Value::Int(2), Value::Int(3)]),
                ]),
                "8201820203",
            ),
            (Value::Bool(false), "f4"),
            (Value::Bool(true), "f5"),
            (Value::Null, "f6"),
        ];
        for (v, hex) in cases {
            assert_eq!(encode(&v), h(hex));
            assert_eq!(decode(&h(hex)).unwrap(), v);
        }
    }

    #[test]
    fn map_keys_sorted_by_encoding() {
        let m = Value::Map(vec![
            (Value::Int(-1), Value::Int(1)),
            (Value::Int(3), Value::Int(2)),
            (Value::Int(1), Value::Int(3)),
            (Value::Text("a".into()), Value::Int(4)),
        ]);
        assert_eq!(encode(&m), h("a4010303022001616104"));
    }

    #[test]
    fn rejects_malformed() {
        use CborError::*;
        for (hex, err) in [
            ("1817", NonCanonical),
            ("5f", Unsupported),
            ("f93c00", Unsupported),
            ("c100", Unsupported),
            ("a20101", Truncated),
            ("a201010102", DuplicateKey),
            ("0000", TrailingBytes),
            ("62c328", BadUtf8),
            ("5a7fffffff", Truncated),
            ("1bffffffffffffffff", IntegerRange),
            ("a1f600", Unsupported),
        ] {
            assert_eq!(decode(&h(hex)), Err(err), "{hex}");
        }
        assert_eq!(decode(&h(&("81".repeat(40) + "00"))), Err(TooDeep));
    }
}
