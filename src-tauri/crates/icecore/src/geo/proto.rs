use crate::error::Result;

use super::invalid;

pub(super) enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Unknown,
}

impl<'a> Value<'a> {
    pub(super) fn bytes(self) -> Result<&'a [u8]> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            _ => Err(invalid("expected a length-delimited field")),
        }
    }

    pub(super) fn string(self) -> Result<&'a str> {
        std::str::from_utf8(self.bytes()?).map_err(|_| invalid("invalid UTF-8 field"))
    }

    pub(super) fn varint(self) -> Result<u64> {
        match self {
            Self::Varint(value) => Ok(value),
            _ => Err(invalid("expected a varint field")),
        }
    }
}

pub(super) struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut value = 0_u64;
        for shift in (0..64).step_by(7) {
            let &[byte, ref remaining @ ..] = self.0 else {
                return Err(invalid("truncated protobuf varint"));
            };
            self.0 = remaining;
            if shift == 63 && byte > 1 {
                return Err(invalid("protobuf varint overflow"));
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("invalid protobuf varint"))
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let (bytes, remaining) = self
            .0
            .split_at_checked(size)
            .ok_or_else(|| invalid("truncated protobuf field"))?;
        self.0 = remaining;
        Ok(bytes)
    }

    fn read_field(&mut self) -> Result<(u32, Value<'a>)> {
        let key = self.read_varint()?;
        let field = key >> 3;
        if field == 0 || field > 0x1fff_ffff {
            return Err(invalid("invalid protobuf field number"));
        }
        let value = match key & 7 {
            0 => Value::Varint(self.read_varint()?),
            1 => {
                self.take(8)?;
                Value::Unknown
            }
            2 => {
                let size = usize::try_from(self.read_varint()?)
                    .map_err(|_| invalid("protobuf field length overflow"))?;
                Value::Bytes(self.take(size)?)
            }
            5 => {
                self.take(4)?;
                Value::Unknown
            }
            _ => return Err(invalid("unsupported protobuf wire type")),
        };
        Ok((field as u32, value))
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u32, Value<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let field = self.read_field();
        if field.is_err() {
            self.0 = &[];
        }
        Some(field)
    }
}
