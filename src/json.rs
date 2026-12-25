use std::fmt::Write;

use crate::error::{Error, Result};

/// Minimal RFC 8259 JSON DOM replacing `serde` + `serde_json` in pure `std`.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

const MAX_JSON_DEPTH: usize = 128;

impl JsonValue {
    pub fn parse(input: &str) -> Result<Self> {
        let mut p = Parser {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        p.skip_ws();
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(Error::msg(format!(
                "unexpected trailing JSON data at byte {}",
                p.pos
            )));
        }
        Ok(val)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(n) if n.is_finite() => Some(*n as i64),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Self::as_str)
    }

    pub fn to_string_compact(&self) -> String {
        let mut out = String::new();
        self.write_fmt(&mut out, false, 0);
        out
    }

    pub fn to_string_pretty(&self) -> String {
        let mut out = String::new();
        self.write_fmt(&mut out, true, 0);
        out
    }

    fn write_fmt(&self, out: &mut String, pretty: bool, indent: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Number(n) => {
                if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                    let _ = write!(out, "{}", *n as i64);
                } else {
                    let _ = write!(out, "{n}");
                }
            }
            Self::String(s) => write_escaped_str(out, s),
            Self::Array(arr) => {
                if arr.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        push_indent(out, indent + 2);
                    }
                    item.write_fmt(out, pretty, indent + 2);
                }
                if pretty {
                    out.push('\n');
                    push_indent(out, indent);
                }
                out.push(']');
            }
            Self::Object(fields) => {
                if fields.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        push_indent(out, indent + 2);
                    }
                    write_escaped_str(out, k);
                    out.push(':');
                    if pretty {
                        out.push(' ');
                    }
                    v.write_fmt(out, pretty, indent + 2);
                }
                if pretty {
                    out.push('\n');
                    push_indent(out, indent);
                }
                out.push('}');
            }
        }
    }
}

fn push_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Result<u8> {
        let b = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| Error::msg("unexpected end of JSON"))?;
        self.pos += 1;
        Ok(b)
    }

    fn expect(&mut self, expected: &[u8]) -> Result<()> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(Error::msg(format!(
                "expected '{}' at byte {}",
                String::from_utf8_lossy(expected),
                self.pos
            )))
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue> {
        self.skip_ws();
        match self.peek().ok_or_else(|| Error::msg("unexpected end of JSON"))? {
            b'n' => {
                self.expect(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(Error::msg(format!(
                "unexpected JSON byte '{}' at {}",
                other as char, self.pos
            ))),
        }
    }

    fn parse_string(&mut self) -> Result<String> {
        if self.next_byte()? != b'"' {
            return Err(Error::msg("expected '\"'"));
        }
        let mut out = String::new();
        loop {
            let b = self.next_byte()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next_byte()?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                self.expect(b"\\u")?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(Error::msg("invalid UTF-16 surrogate pair"));
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| Error::msg("invalid unicode scalar"))?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| Error::msg("invalid unicode scalar"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(Error::msg(format!("invalid escape '\\{}'", esc as char))),
                    }
                }
                c if c < 0x80 => out.push(c as char),
                first => {
                    let start = self.pos - 1;
                    let width = if first & 0xE0 == 0xC0 {
                        2
                    } else if first & 0xF0 == 0xE0 {
                        3
                    } else if first & 0xF8 == 0xF0 {
                        4
                    } else {
                        return Err(Error::msg("invalid UTF-8 byte in JSON string"));
                    };
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err(Error::msg("truncated UTF-8 sequence in JSON string"));
                    }
                    let s = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| Error::msg("invalid UTF-8 in JSON string"))?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| Error::msg("truncated \\uXXXX escape"))?;
        let s = std::str::from_utf8(slice).map_err(|_| Error::msg("invalid \\uXXXX escape"))?;
        self.pos += 4;
        u16::from_str_radix(s, 16)
            .map_err(|_| Error::msg(format!("invalid hex in \\u{s}")))
    }

    fn parse_number(&mut self) -> Result<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(
            self.peek(),
            Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        ) {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| Error::msg("invalid number bytes"))?;
        let num: f64 = s
            .parse()
            .map_err(|_| Error::msg(format!("invalid JSON number '{s}'")))?;
        Ok(JsonValue::Number(num))
    }

    fn parse_array(&mut self) -> Result<JsonValue> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(Error::msg("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b']' => {
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                other => {
                    return Err(Error::msg(format!(
                        "expected ',' or ']' in JSON array, got '{}'",
                        other as char
                    )));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(Error::msg("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '{'
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte()? != b':' {
                return Err(Error::msg("expected ':' in JSON object"));
            }
            let val = self.parse_value()?;
            fields.push((key, val));
            self.skip_ws();
            match self.next_byte()? {
                b',' => continue,
                b'}' => {
                    self.depth -= 1;
                    return Ok(JsonValue::Object(fields));
                }
                other => {
                    return Err(Error::msg(format!(
                        "expected ',' or '}}' in JSON object, got '{}'",
                        other as char
                    )));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_roundtrip_and_escapes() {
        let src = r#"{"id":"abc","num":42,"ok":true,"arr":["a\nb",null],"obj":{"k":"v"}}"#;
        let v = JsonValue::parse(src).unwrap();
        assert_eq!(v.get_str("id"), Some("abc"));
        assert_eq!(v.get("num").and_then(JsonValue::as_i64), Some(42));
        let compact = v.to_string_compact();
        assert_eq!(JsonValue::parse(&compact).unwrap(), v);
        let pretty = v.to_string_pretty();
        assert_eq!(JsonValue::parse(&pretty).unwrap(), v);
    }

    #[test]
    fn json_unicode_surrogate_and_strict_rejections() {
        let emoji = JsonValue::parse(r#"{"e":"\uD83D\uDE80","neg":-12.5}"#).unwrap();
        assert_eq!(emoji.get_str("e"), Some("🚀"));
        assert!(matches!(emoji.get("neg"), Some(JsonValue::Number(n)) if (*n + 12.5).abs() < 1e-9));

        assert!(JsonValue::parse(r#"{"a":1,}"#).is_err());
        assert!(JsonValue::parse(r#"[1,2,]"#).is_err());
        assert!(JsonValue::parse(r#"{"a":1} trailing"#).is_err());
        assert!(JsonValue::parse(r#""\uD800""#).is_err());
        assert!(JsonValue::parse(r#""unterminated"#).is_err());
    }

    #[test]
    fn json_depth_limit_duplicate_keys_and_fuzz() {
        let deep = format!("{}{}", "[".repeat(512), "]".repeat(512));
        assert!(JsonValue::parse(&deep).is_err());

        let dup = JsonValue::parse(r#"{"a":1,"a":2}"#).unwrap();
        assert_eq!(dup.get("a").and_then(JsonValue::as_i64), Some(1));

        let mut buf = [0u8; 64];
        for len in 0..=64 {
            for _ in 0..8 {
                crate::util::rand_bytes(&mut buf[..len]);
                let lossy = String::from_utf8_lossy(&buf[..len]);
                let _ = JsonValue::parse(&lossy);
            }
        }
    }

    #[test]
    fn json_seeded_adversarial_fuzz_deterministic() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u8 = || {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) as u8
        };
        let alphabet: &[u8] = b"\"\\{}[],:0123456789-tfnulae\\uD800\x00\xFF";
        for iter in 0..1000 {
            let len = iter % 96;
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                raw.push(alphabet[(next_u8() as usize) % alphabet.len()]);
            }
            let s = String::from_utf8_lossy(&raw);
            let _ = JsonValue::parse(&s);
        }
    }
}
