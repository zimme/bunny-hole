//! Minimal bounded CBOR decoder for WebAuthn attestation objects and COSE keys.
//! Definite lengths only; no tags, floats or indefinite items; bounded depth and
//! item count; duplicate map keys rejected. Lengths are checked against the
//! remaining input before any allocation.

const MAX_DEPTH: usize = 6;
const MAX_ITEMS: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Value<'a> {
    Unsigned(u64),
    /// The CBOR negative integer `-1 - n`.
    Negative(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Value<'a>>),
    Map(Vec<(Value<'a>, Value<'a>)>),
    Bool(bool),
    Null,
}

impl<'a> Value<'a> {
    /// Map entry with an integer key; `None` if absent.
    pub(crate) fn int_key(&self, key: i64) -> Option<&Value<'a>> {
        let Value::Map(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(k, _)| k.as_int() == Some(key))
            .map(|(_, v)| v)
    }

    pub(crate) fn text_key(&self, key: &str) -> Option<&Value<'a>> {
        let Value::Map(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if *t == key))
            .map(|(_, v)| v)
    }

    pub(crate) fn as_int(&self) -> Option<i64> {
        match *self {
            Value::Unsigned(n) => i64::try_from(n).ok(),
            Value::Negative(n) => i64::try_from(n).ok().map(|n| -1 - n),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CborError;

/// Decode one item from the start of `input`; returns it and the bytes consumed.
pub(crate) fn decode(input: &[u8]) -> Result<(Value<'_>, usize), CborError> {
    let mut d = Decoder {
        input,
        pos: 0,
        items: 0,
    };
    let value = d.item(0)?;
    Ok((value, d.pos))
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
    items: usize,
}

impl<'a> Decoder<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], CborError> {
        let n = usize::try_from(n).map_err(|_| CborError)?;
        let end = self.pos.checked_add(n).ok_or(CborError)?;
        let bytes = self.input.get(self.pos..end).ok_or(CborError)?;
        self.pos = end;
        Ok(bytes)
    }

    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        let width = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return Err(CborError),
        };
        let bytes = self.take(width)?;
        Ok(bytes.iter().fold(0, |acc, b| (acc << 8) | u64::from(*b)))
    }

    /// A container announcing more members than bytes remain is malformed; checking
    /// first bounds allocation by the input size.
    fn count(&self, n: u64) -> Result<usize, CborError> {
        let n = usize::try_from(n).map_err(|_| CborError)?;
        if n > self.input.len() - self.pos || n > MAX_ITEMS {
            return Err(CborError);
        }
        Ok(n)
    }

    fn item(&mut self, depth: usize) -> Result<Value<'a>, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError);
        }
        self.items += 1;
        if self.items > MAX_ITEMS {
            return Err(CborError);
        }
        let initial = *self.take(1)?.first().ok_or(CborError)?;
        let (major, info) = (initial >> 5, initial & 0x1f);
        if major == 7 {
            return match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                _ => Err(CborError),
            };
        }
        let arg = self.argument(info)?;
        match major {
            0 => Ok(Value::Unsigned(arg)),
            1 => Ok(Value::Negative(arg)),
            2 => Ok(Value::Bytes(self.take(arg)?)),
            3 => std::str::from_utf8(self.take(arg)?)
                .map(Value::Text)
                .map_err(|_| CborError),
            4 => {
                let n = self.count(arg)?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let n = self.count(arg)?;
                let mut entries: Vec<(Value<'a>, Value<'a>)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let key = self.item(depth + 1)?;
                    if entries.iter().any(|(k, _)| *k == key) {
                        return Err(CborError);
                    }
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            _ => Err(CborError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_bounded_definite_items_and_rejects_the_rest() {
        let (v, used) = decode(&[0xa2, 0x01, 0x02, 0x20, 0x43, 1, 2, 3, 0xff]).unwrap();
        assert_eq!(used, 8);
        assert_eq!(v.int_key(1), Some(&Value::Unsigned(2)));
        assert_eq!(v.int_key(-1), Some(&Value::Bytes(&[1, 2, 3])));
        for bad in [
            &[0xa2, 0x01, 0x02, 0x01, 0x03][..], // duplicate key
            &[0x5f, 0x41, 0x00, 0xff],           // indefinite bytes
            &[0xc0, 0x00],                       // tag
            &[0xf9, 0x00, 0x00],                 // half float
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge array
            &[0x5a, 0x00, 0x01, 0x00, 0x00, 0x00], // truncated bytes
            &[0x62, 0xff, 0xfe],                 // invalid UTF-8
            &[0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x00], // too deep
        ] {
            assert_eq!(decode(bad), Err(CborError), "{bad:x?}");
        }
    }
}
