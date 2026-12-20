use crate::base32::StreamDecoder;
use crate::buffer::ByteBuffer;
use crate::crypto::xcp::{BlockState, CT_BLOCK_SIZE, KEY_LENGTH, NONCE_LENGTH, ReadFormat};
use crate::decrypt::{HeaderProgress, parse_decrypt_header};
use crate::error::{Error, Result};
use crate::keys::SecretKey;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use flate2::{Decompress, FlushDecompress, Status};
use std::io;

/// Incremental, push-based decryptor. Feed ciphertext chunks with `push` and
/// call `finish` at end-of-stream; plaintext is emitted as soon as complete
/// blocks are authenticated and (when compressed) decompressed.
pub struct Decryptor {
    sk: SecretKey,
    prefix_buf: Vec<u8>,
    mode_known: bool,
    use_base32: bool,
    base32: Option<StreamDecoder>,
    header_buf: Vec<u8>,
    xcp: Option<XcpDecryptor>,
}

impl SecretKey {
    /// Create an incremental push-based decryptor for this secret key.
    pub fn decryptor(&self) -> Decryptor {
        Decryptor::new(self.clone())
    }
}

impl Decryptor {
    pub fn new(sk: SecretKey) -> Self {
        Self {
            sk,
            prefix_buf: Vec::with_capacity(4),
            mode_known: false,
            use_base32: false,
            base32: None,
            header_buf: Vec::new(),
            xcp: None,
        }
    }

    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if !self.mode_known {
            if data.is_empty() {
                return Ok(out);
            }
            let need = 4 - self.prefix_buf.len();
            let take = need.min(data.len());
            self.prefix_buf.extend_from_slice(&data[..take]);
            let remaining = &data[take..];
            if self.prefix_buf.len() < 4 {
                return Ok(out);
            }
            self.mode_known = true;
            if self.prefix_buf == b"XCT_" {
                self.use_base32 = true;
                self.base32 = Some(StreamDecoder::new());
                self.prefix_buf.clear();
                if !remaining.is_empty() {
                    let mut decoded = Vec::new();
                    self.base32
                        .as_mut()
                        .unwrap()
                        .push(remaining, &mut decoded)
                        .map_err(|e| Error::Message(format!("invalid base32 input: {e}")))?;
                    self.feed_outer(&decoded, &mut out)?;
                }
            } else {
                let head = std::mem::take(&mut self.prefix_buf);
                self.feed_outer(&head, &mut out)?;
                if !remaining.is_empty() {
                    self.feed_outer(remaining, &mut out)?;
                }
            }
            return Ok(out);
        }
        if self.use_base32 {
            let mut decoded = Vec::new();
            self.base32
                .as_mut()
                .unwrap()
                .push(data, &mut decoded)
                .map_err(|e| Error::Message(format!("invalid base32 input: {e}")))?;
            self.feed_outer(&decoded, &mut out)?;
        } else {
            self.feed_outer(data, &mut out)?;
        }
        Ok(out)
    }

    fn feed_outer(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if let Some(xcp) = self.xcp.as_mut() {
            return xcp.feed(data, out);
        }
        self.header_buf.extend_from_slice(data);
        match parse_decrypt_header(&self.sk, &self.header_buf)? {
            HeaderProgress::Need(_) => Ok(()),
            HeaderProgress::Ready { consumed, key } => {
                let leftover = self.header_buf.split_off(consumed);
                self.header_buf.clear();
                self.xcp = Some(XcpDecryptor::new(&key)?);
                if !leftover.is_empty() {
                    return self.xcp.as_mut().unwrap().feed(&leftover, out);
                }
                Ok(())
            }
        }
    }

    pub fn finish(mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if !self.mode_known {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            )));
        }
        if self.use_base32 {
            let mut decoded = Vec::new();
            self.base32
                .as_mut()
                .unwrap()
                .finish(&mut decoded)
                .map_err(|e| Error::Message(format!("invalid base32 input: {e}")))?;
            if !decoded.is_empty() {
                self.feed_outer(&decoded, &mut out)?;
            }
        }
        if self.xcp.is_none() {
            self.feed_outer(&[], &mut out)?;
        }
        let Some(xcp) = self.xcp.as_mut() else {
            return Err(Error::Message(
                "decryption failed: unexpected end of ciphertext".into(),
            ));
        };
        xcp.finish(&mut out)?;
        Ok(out)
    }
}

struct XcpDecryptor {
    cipher: XChaCha20Poly1305,
    state: Option<BlockState>,
    header_buf: Vec<u8>,
    zlib: Option<ZlibDecompressor>,
    buf: ByteBuffer,
    finished: bool,
}

impl XcpDecryptor {
    fn new(key: &[u8; KEY_LENGTH]) -> Result<Self> {
        let cipher = XChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::Message("invalid symmetric key".into()))?;
        Ok(Self {
            cipher,
            state: None,
            header_buf: Vec::with_capacity(NONCE_LENGTH + 1),
            zlib: None,
            buf: ByteBuffer::new(),
            finished: false,
        })
    }

    fn emit(&mut self, pt: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if let Some(z) = &mut self.zlib {
            z.feed(pt, out)
        } else {
            out.extend_from_slice(pt);
            Ok(())
        }
    }

    fn feed(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.finished {
            if !data.is_empty() {
                return Err(Error::Message(
                    "decryption failed: unexpected trailing data".into(),
                ));
            }
            return Ok(());
        }
        if self.state.is_none() {
            let need = NONCE_LENGTH + 1 - self.header_buf.len();
            let take = need.min(data.len());
            self.header_buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.header_buf.len() < NONCE_LENGTH + 1 {
                return Ok(());
            }
            let mut nonce = [0u8; NONCE_LENGTH];
            nonce.copy_from_slice(&self.header_buf[..NONCE_LENGTH]);
            let compress = self.header_buf[NONCE_LENGTH] != 0;
            self.state = Some(BlockState::new(nonce));
            self.header_buf.clear();
            if compress {
                self.zlib = Some(ZlibDecompressor::new());
            }
        }
        if !data.is_empty() {
            self.buf.extend_from_slice(data);
        }
        self.process_full(out)
    }

    fn process_full(&mut self, out: &mut Vec<u8>) -> Result<()> {
        while !self.finished && self.buf.len() >= CT_BLOCK_SIZE {
            let block = self.buf.drain_front(CT_BLOCK_SIZE);
            let (pt, last) = {
                let state = self.state.as_mut().unwrap();
                state.decrypt_block(&self.cipher, &block, false)?
            };
            self.emit(&pt, out)?;
            if last {
                if !self.buf.is_empty() {
                    return Err(Error::Message(
                        "decryption failed: unexpected trailing data".into(),
                    ));
                }
                self.finished = true;
            }
        }
        Ok(())
    }

    fn finish(&mut self, out: &mut Vec<u8>) -> Result<()> {
        if self.state.is_none() {
            return Err(Error::Message(
                "decryption failed: unexpected end of ciphertext".into(),
            ));
        }
        if !self.finished && !self.buf.is_empty() {
            let block = self.buf.take();
            let (pt, last) = {
                let state = self.state.as_mut().unwrap();
                state.decrypt_block(&self.cipher, &block, true)?
            };
            self.emit(&pt, out)?;
            if !last {
                return Err(Error::Message(
                    "decryption failed: unexpected end of ciphertext".into(),
                ));
            }
            self.finished = true;
        }
        let format = self.state.as_ref().unwrap().format;
        if format == ReadFormat::CounterNonce && !self.finished {
            return Err(Error::Message(
                "decryption failed: unexpected end of ciphertext".into(),
            ));
        }
        if let Some(z) = &mut self.zlib {
            z.finish(out)?;
        }
        Ok(())
    }
}

struct ZlibDecompressor {
    decomp: Decompress,
    pending: Vec<u8>,
    pending_start: usize,
    stream_end: bool,
}

impl ZlibDecompressor {
    fn new() -> Self {
        Self {
            decomp: Decompress::new(true),
            pending: Vec::new(),
            pending_start: 0,
            stream_end: false,
        }
    }

    fn drain(&mut self, out: &mut Vec<u8>, flush: FlushDecompress) -> Result<()> {
        loop {
            let before_in = self.decomp.total_in();
            let before_out = self.decomp.total_out();
            let mut chunk = [0u8; 16 * 1024];
            let status = self
                .decomp
                .decompress(&self.pending[self.pending_start..], &mut chunk, flush)
                .map_err(|e| Error::Message(format!("decryption failed: {e}")))?;
            let consumed = (self.decomp.total_in() - before_in) as usize;
            let produced = (self.decomp.total_out() - before_out) as usize;
            out.extend_from_slice(&chunk[..produced]);
            self.pending_start += consumed;
            if self.pending_start == self.pending.len() {
                self.pending.clear();
                self.pending_start = 0;
            } else if self.pending_start >= 64 * 1024
                && self.pending_start * 2 >= self.pending.len()
            {
                self.pending.drain(..self.pending_start);
                self.pending_start = 0;
            }
            let pending_empty = self.pending_start == self.pending.len();
            match status {
                Status::StreamEnd => {
                    self.stream_end = true;
                    if !pending_empty {
                        return Err(Error::Message(
                            "decryption failed: unexpected trailing data".into(),
                        ));
                    }
                    break;
                }
                Status::Ok => {
                    if produced == 0 && consumed == 0 {
                        break;
                    }
                    if pending_empty && produced < chunk.len() {
                        break;
                    }
                }
                Status::BufError => {
                    if produced == 0 && consumed == 0 {
                        break;
                    }
                    if pending_empty && produced < chunk.len() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if self.stream_end {
            if data.is_empty() {
                return Ok(());
            }
            return Err(Error::Message(
                "decryption failed: unexpected trailing data".into(),
            ));
        }
        self.pending.extend_from_slice(data);
        self.drain(out, FlushDecompress::None)
    }

    fn finish(&mut self, out: &mut Vec<u8>) -> Result<()> {
        if !self.stream_end {
            self.drain(out, FlushDecompress::Finish)?;
        }
        if !self.stream_end {
            return Err(Error::Message(
                "decryption failed: unexpected end of compressed data".into(),
            ));
        }
        Ok(())
    }
}
