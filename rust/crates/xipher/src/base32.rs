use crate::error::{Error, Result};
use std::io::{self, Read, Write};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'2'..=b'7' => Some(26 + (c - b'2')),
        _ => None,
    }
}

fn encode_group(data: &[u8], out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut bits = 0u8;
    for &b in data {
        acc = (acc << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 0x1f) as usize]);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 0x1f) as usize]);
    }
}

fn decode_group(
    chars: &[u8],
    out_len: usize,
    out: &mut Vec<u8>,
) -> std::result::Result<(), String> {
    if chars.len() != 8 && !matches!(chars.len(), 2 | 4 | 5 | 7) {
        return Err("invalid length".into());
    }
    let mut acc: u64 = 0;
    for &c in chars {
        let v = value(c).ok_or_else(|| format!("invalid character {:?}", c as char))?;
        acc = (acc << 5) | v as u64;
    }
    let bits = chars.len() * 5;
    let extra = bits - out_len * 8;
    if extra > 0 && (acc & ((1u64 << extra) - 1)) != 0 {
        return Err("non-zero trailing bits".into());
    }
    let acc = acc >> extra;
    for i in (0..out_len).rev() {
        out.push(((acc >> (i * 8)) & 0xff) as u8);
    }
    Ok(())
}

pub fn encode(data: &[u8]) -> String {
    let mut encoder = StreamEncoder::new();
    let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
    encoder.push(data, &mut out);
    encoder.finish(&mut out);
    String::from_utf8(out).expect("base32 output is ASCII")
}

pub fn decode(s: &str) -> Result<Vec<u8>> {
    let mut decoder = StreamDecoder::new_strict();
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    decoder
        .push(s.as_bytes(), &mut out)
        .map_err(|e| Error::Message(format!("invalid base32 input: {e}")))?;
    decoder
        .finish(&mut out)
        .map_err(|e| Error::Message(format!("invalid base32 input: {e}")))?;
    Ok(out)
}

/// Incremental base32 encoder shared by all streaming writers.
pub struct StreamEncoder {
    pending: Vec<u8>,
}

impl Default for StreamEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamEncoder {
    pub fn new() -> Self {
        Self {
            pending: Vec::with_capacity(5),
        }
    }

    pub fn push(&mut self, mut data: &[u8], out: &mut Vec<u8>) {
        if !self.pending.is_empty() {
            let need = 5 - self.pending.len();
            let take = need.min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() == 5 {
                encode_group(&self.pending, out);
                self.pending.clear();
            }
        }
        while data.len() >= 5 {
            encode_group(&data[..5], out);
            data = &data[5..];
        }
        if !data.is_empty() {
            self.pending.extend_from_slice(data);
        }
    }

    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if !self.pending.is_empty() {
            encode_group(&self.pending, out);
            self.pending.clear();
        }
    }
}

/// Incremental base32 decoder shared by readers and the push-based decryptor.
/// Mirror Go's streaming base32 decoder: decode complete 8-char groups and
/// leniently decode a trailing partial group (ignoring unused trailing bits).
pub struct StreamDecoder {
    pending: Vec<u8>,
    offset: usize,
    strict: bool,
}

impl Default for StreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self {
            pending: Vec::with_capacity(8),
            offset: 0,
            strict: false,
        }
    }

    pub fn new_strict() -> Self {
        Self {
            pending: Vec::with_capacity(8),
            offset: 0,
            strict: true,
        }
    }

    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> std::result::Result<(), String> {
        for &c in data {
            if value(c).is_none() {
                return Err(format!("illegal base32 data at input byte {}", self.offset));
            }
            self.offset += 1;
            self.pending.push(c);
            if self.pending.len() == 8 {
                decode_group(&self.pending, 5, out)?;
                self.pending.clear();
            }
        }
        Ok(())
    }

    pub fn finish(&mut self, out: &mut Vec<u8>) -> std::result::Result<(), String> {
        let rem = std::mem::take(&mut self.pending);
        if rem.is_empty() {
            return Ok(());
        }
        if self.strict {
            let out_len = match rem.len() {
                2 => 1,
                4 => 2,
                5 => 3,
                7 => 4,
                _ => return Err(format!("illegal base32 data at input byte {}", self.offset)),
            };
            decode_group(&rem, out_len, out)?;
            return Ok(());
        }
        let bits = rem.len() * 5;
        let out_len = bits / 8;
        if out_len == 0 {
            return Ok(());
        }
        let mut acc: u64 = 0;
        for &c in &rem {
            let v = value(c)
                .ok_or_else(|| format!("illegal base32 data at input byte {}", self.offset))?;
            acc = (acc << 5) | v as u64;
        }
        let shift = bits - out_len * 8;
        let acc = acc >> shift;
        for i in (0..out_len).rev() {
            out.push(((acc >> (i * 8)) & 0xff) as u8);
        }
        Ok(())
    }
}

/// Streaming base32 writer.
pub struct Base32Writer<W: Write> {
    inner: W,
    encoder: StreamEncoder,
}

impl<W: Write> Base32Writer<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            encoder: StreamEncoder::new(),
        }
    }
    pub fn finish(mut self) -> io::Result<W> {
        let mut out = Vec::new();
        self.encoder.finish(&mut out);
        if !out.is_empty() {
            self.inner.write_all(&out)?;
        }
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for Base32Writer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut out = Vec::with_capacity((data.len() * 8).div_ceil(5));
        self.encoder.push(data, &mut out);
        if !out.is_empty() {
            self.inner.write_all(&out)?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming base32 reader.
pub struct Base32Reader<R: Read> {
    inner: R,
    decoder: StreamDecoder,
    out: Vec<u8>,
    pos: usize,
    eof: bool,
    done: bool,
}

impl<R: Read> Base32Reader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            decoder: StreamDecoder::new(),
            out: Vec::new(),
            pos: 0,
            eof: false,
            done: false,
        }
    }
}

impl<R: Read> Read for Base32Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.out.len() {
                let n = (self.out.len() - self.pos).min(buf.len());
                buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos == self.out.len() {
                    self.out.clear();
                    self.pos = 0;
                }
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            if self.eof {
                self.decoder
                    .finish(&mut self.out)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                self.done = true;
                if self.out.is_empty() {
                    return Ok(0);
                }
                continue;
            }
            let mut chunk = [0u8; 4096];
            let n = self.inner.read(&mut chunk)?;
            if n == 0 {
                self.eof = true;
            } else {
                self.decoder
                    .push(&chunk[..n], &mut self.out)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
        }
    }
}
