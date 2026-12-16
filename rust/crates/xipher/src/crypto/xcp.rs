use crate::base32::StreamEncoder;
use crate::buffer::ByteBuffer;
use crate::error::{Error, Result};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::io::{self, Read, Write};
use zeroize::Zeroize;

pub const KEY_LENGTH: usize = 32;
pub const NONCE_LENGTH: usize = 24;
pub const PT_BLOCK_SIZE: usize = 64 * 1024;
pub const CT_BLOCK_SIZE: usize = PT_BLOCK_SIZE + 16;
pub const NONCE_PREFIX_LENGTH: usize = 16;
pub const BLOCK_COUNTER_LENGTH: usize = NONCE_LENGTH - NONCE_PREFIX_LENGTH - 1;

const NOT_LAST: u8 = 0x00;
const LAST: u8 = 0x01;

pub struct SymmetricCipher {
    key: [u8; KEY_LENGTH],
}

impl Drop for SymmetricCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl SymmetricCipher {
    pub fn new(key: &[u8]) -> Result<Self> {
        if key.len() != KEY_LENGTH {
            return Err(Error::Message(format!(
                "chacha20poly1305: bad key length: expected {KEY_LENGTH}, got {}",
                key.len()
            )));
        }
        let mut k = [0u8; KEY_LENGTH];
        k.copy_from_slice(key);
        Ok(Self { key: k })
    }

    pub fn encrypting_writer<'a, W: Write + 'a>(
        &self,
        dst: W,
        compress: bool,
        encode: bool,
    ) -> Result<EncryptingWriter<'a>> {
        encrypt_with_prefix(&self.key, dst, &[], compress, encode)
    }

    pub fn decrypting_reader<'a>(&self, src: Box<dyn Read + 'a>) -> Result<Box<dyn Read + 'a>> {
        decrypt_reader_with_key(&self.key, src)
    }
}

pub trait Sink: Write {
    fn finish_sink(&mut self) -> Result<()>;
}

pub struct RawSink<W: Write> {
    inner: W,
}

impl<W: Write> RawSink<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }
}

impl<W: Write> Write for RawSink<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<W: Write> Sink for RawSink<W> {
    fn finish_sink(&mut self) -> Result<()> {
        self.inner.flush()?;
        Ok(())
    }
}

pub struct Base32Sink<'a> {
    inner: Box<dyn Sink + 'a>,
    encoder: StreamEncoder,
    scratch: Vec<u8>,
}

impl<'a> Base32Sink<'a> {
    pub fn new(inner: Box<dyn Sink + 'a>) -> Self {
        Self {
            inner,
            encoder: StreamEncoder::new(),
            scratch: Vec::with_capacity(1024),
        }
    }
}

impl<'a> Write for Base32Sink<'a> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.scratch.clear();
        self.encoder.push(data, &mut self.scratch);
        if !self.scratch.is_empty() {
            self.inner.write_all(&self.scratch)?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<'a> Sink for Base32Sink<'a> {
    fn finish_sink(&mut self) -> Result<()> {
        self.scratch.clear();
        self.encoder.finish(&mut self.scratch);
        if !self.scratch.is_empty() {
            self.inner.write_all(&self.scratch)?;
        }
        self.inner.flush()?;
        self.inner.finish_sink()
    }
}

pub struct ChunkSink<'a> {
    dst: Box<dyn Sink + 'a>,
    cipher: XChaCha20Poly1305,
    nonce: [u8; NONCE_LENGTH],
    counter: u64,
    buf: ByteBuffer,
}

impl<'a> ChunkSink<'a> {
    fn new(mut dst: Box<dyn Sink + 'a>, key: &[u8; KEY_LENGTH], compress: bool) -> Result<Self> {
        let mut nonce = [0u8; NONCE_LENGTH];
        getrandom::fill(&mut nonce).map_err(|e| Error::Message(format!("random: {e}")))?;
        // Go's xcp.NewEncryptingWriter writes the nonce first, then newWriter
        // writes the compress flag.
        dst.write_all(&nonce)?;
        dst.write_all(&[if compress { 1 } else { 0 }])?;
        let cipher = XChaCha20Poly1305::new_from_slice(key).expect("valid key length");
        Ok(Self {
            dst,
            cipher,
            nonce,
            counter: 0,
            buf: ByteBuffer::new(),
        })
    }

    fn flush_full(&mut self) -> Result<()> {
        while self.buf.len() > PT_BLOCK_SIZE {
            let block = self.buf.drain_front(PT_BLOCK_SIZE);
            let nonce = build_nonce(&self.nonce[..NONCE_PREFIX_LENGTH], self.counter, false)?;
            self.seal_and_write(&nonce, &block)?;
            self.counter += 1;
        }
        Ok(())
    }

    fn seal_and_write(&mut self, nonce: &[u8; NONCE_LENGTH], block: &[u8]) -> Result<()> {
        let ct = self
            .cipher
            .encrypt(&XNonce::from(*nonce), block)
            .map_err(|_| Error::Message("encryption failed".into()))?;
        self.dst.write_all(&ct)?;
        Ok(())
    }

    fn finish_plain(mut self) -> Result<()> {
        self.flush_full()?;
        let block = self.buf.take();
        let nonce = if self.counter > 0 || block.len() == PT_BLOCK_SIZE {
            build_nonce(&self.nonce[..NONCE_PREFIX_LENGTH], self.counter, true)?
        } else {
            self.nonce
        };
        self.seal_and_write(&nonce, &block)?;
        self.dst.finish_sink()
    }
}

impl<'a> Write for ChunkSink<'a> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        self.flush_full()
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.dst.flush()
    }
}

pub enum InnerWriter<'a> {
    Plain(ChunkSink<'a>),
    Zlib(ZlibEncoder<ChunkSink<'a>>),
}

pub struct EncryptingWriter<'a> {
    inner: InnerWriter<'a>,
    finished: bool,
}

impl<'a> EncryptingWriter<'a> {
    pub fn finish(mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        match self.inner {
            InnerWriter::Plain(chunk) => chunk.finish_plain(),
            InnerWriter::Zlib(enc) => {
                let chunk = enc
                    .finish()
                    .map_err(|e| Error::Message(format!("encryption failed: {e}")))?;
                chunk.finish_plain()
            }
        }
    }
}

impl<'a> Write for EncryptingWriter<'a> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.inner {
            InnerWriter::Plain(c) => c.write(buf),
            InnerWriter::Zlib(z) => z.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            InnerWriter::Plain(c) => c.flush(),
            InnerWriter::Zlib(z) => z.flush(),
        }
    }
}

/// Create an xcp encrypting writer. `prefix` is written through the optional
/// base32 encoder before the xcp nonce; `encode` adds the literal `XCT_`
/// prefix outside the base32 stream.
pub fn encrypt_with_prefix<'a, W: Write + 'a>(
    key: &[u8],
    dst: W,
    prefix: &[u8],
    compress: bool,
    encode: bool,
) -> Result<EncryptingWriter<'a>> {
    let key = SymmetricCipher::new(key)?;
    let mut sink: Box<dyn Sink + 'a> = Box::new(RawSink::new(dst));
    if encode {
        sink.write_all(b"XCT_")?;
        sink = Box::new(Base32Sink::new(sink));
    }
    if !prefix.is_empty() {
        sink.write_all(prefix)?;
    }
    let chunk = ChunkSink::new(sink, &key.key, compress)?;
    let inner = if compress {
        InnerWriter::Zlib(ZlibEncoder::new(chunk, Compression::best()))
    } else {
        InnerWriter::Plain(chunk)
    };
    Ok(EncryptingWriter {
        inner,
        finished: false,
    })
}

pub fn new_encrypting_writer<'a, W: Write + 'a>(
    key: &[u8],
    dst: W,
    compress: bool,
    encode: bool,
) -> Result<EncryptingWriter<'a>> {
    encrypt_with_prefix(key, dst, &[], compress, encode)
}

pub fn build_nonce(prefix: &[u8], counter: u64, last: bool) -> Result<[u8; NONCE_LENGTH]> {
    if counter >= (1u64 << (8 * BLOCK_COUNTER_LENGTH)) {
        return Err(Error::Message("xcp: block counter overflow".into()));
    }
    let mut nonce = [0u8; NONCE_LENGTH];
    let plen = prefix.len().min(NONCE_PREFIX_LENGTH);
    nonce[..plen].copy_from_slice(&prefix[..plen]);
    let cb = counter.to_be_bytes();
    nonce[NONCE_PREFIX_LENGTH..NONCE_PREFIX_LENGTH + BLOCK_COUNTER_LENGTH]
        .copy_from_slice(&cb[8 - BLOCK_COUNTER_LENGTH..]);
    nonce[NONCE_LENGTH - 1] = if last { LAST } else { NOT_LAST };
    Ok(nonce)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadFormat {
    Unknown,
    StoredNonce,
    CounterNonce,
}

/// Shared block-decryption state used by both the `Read` adapter and the
/// push-based incremental decryptor.
pub(crate) struct BlockState {
    pub(crate) nonce_prefix: [u8; NONCE_PREFIX_LENGTH],
    pub(crate) stored_nonce: [u8; NONCE_LENGTH],
    pub(crate) counter: u64,
    pub(crate) format: ReadFormat,
}

#[derive(Clone, Copy)]
enum CandidateKind {
    Middle,
    Last,
    Stored,
    CounterMiddle0,
    CounterLast0,
}

impl BlockState {
    pub(crate) fn new(stored_nonce: [u8; NONCE_LENGTH]) -> Self {
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LENGTH];
        nonce_prefix.copy_from_slice(&stored_nonce[..NONCE_PREFIX_LENGTH]);
        Self {
            nonce_prefix,
            stored_nonce,
            counter: 0,
            format: ReadFormat::Unknown,
        }
    }

    fn candidates_for(
        &self,
        short_read: bool,
    ) -> ([([u8; NONCE_LENGTH], CandidateKind); 3], usize) {
        use CandidateKind::*;
        let mut result = [([0u8; NONCE_LENGTH], Stored); 3];
        let mut count = 0usize;
        let mut push = |nonce, kind| {
            result[count] = (nonce, kind);
            count += 1;
        };
        match self.format {
            ReadFormat::CounterNonce => {
                if !short_read && let Ok(n) = build_nonce(&self.nonce_prefix, self.counter, false) {
                    push(n, Middle);
                }
                if let Ok(n) = build_nonce(&self.nonce_prefix, self.counter, true) {
                    push(n, Last);
                }
            }
            ReadFormat::StoredNonce => push(self.stored_nonce, Stored),
            ReadFormat::Unknown => {
                if !short_read && let Ok(n) = build_nonce(&self.nonce_prefix, 0, false) {
                    push(n, CounterMiddle0);
                }
                if let Ok(n) = build_nonce(&self.nonce_prefix, 0, true) {
                    push(n, CounterLast0);
                }
                push(self.stored_nonce, Stored);
            }
        }
        (result, count)
    }

    pub(crate) fn decrypt_block(
        &mut self,
        cipher: &XChaCha20Poly1305,
        ct: &[u8],
        short_read: bool,
    ) -> Result<(Vec<u8>, bool)> {
        let (candidates, candidate_count) = self.candidates_for(short_read);
        for (nonce, kind) in candidates.iter().take(candidate_count) {
            if let Ok(pt) = cipher.decrypt(&XNonce::from(*nonce), ct) {
                let last = match *kind {
                    CandidateKind::Middle => {
                        self.counter += 1;
                        false
                    }
                    CandidateKind::Last => {
                        self.counter += 1;
                        true
                    }
                    CandidateKind::Stored => {
                        if self.format == ReadFormat::Unknown {
                            self.format = ReadFormat::StoredNonce;
                        }
                        short_read
                    }
                    CandidateKind::CounterMiddle0 => {
                        self.format = ReadFormat::CounterNonce;
                        self.counter = 1;
                        false
                    }
                    CandidateKind::CounterLast0 => {
                        self.format = ReadFormat::CounterNonce;
                        self.counter = 1;
                        true
                    }
                };
                return Ok((pt, last));
            }
        }
        Err(Error::Io(io::Error::other(
            "decryption failed: authentication failed",
        )))
    }
}

struct BlockReader<'a> {
    cipher: XChaCha20Poly1305,
    src: Box<dyn Read + 'a>,
    state: BlockState,
    finished: bool,
    pending: Vec<u8>,
    pending_pos: usize,
}

fn decrypt_reader_with_key<'a>(
    key: &[u8; KEY_LENGTH],
    mut src: Box<dyn Read + 'a>,
) -> Result<Box<dyn Read + 'a>> {
    let mut nonce = [0u8; NONCE_LENGTH];
    read_exact_map(&mut src, &mut nonce)?;
    let mut flag = [0u8; 1];
    read_exact_map(&mut src, &mut flag)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("valid key length");
    let reader = BlockReader {
        cipher,
        src,
        state: BlockState::new(nonce),
        finished: false,
        pending: Vec::new(),
        pending_pos: 0,
    };
    if flag[0] == 0 {
        Ok(Box::new(reader))
    } else {
        Ok(Box::new(flate2::read::ZlibDecoder::new(reader)))
    }
}

pub fn read_exact_map(r: &mut dyn Read, buf: &mut [u8]) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = r.read(&mut buf[off..])?;
        if n == 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            )));
        }
        off += n;
    }
    Ok(())
}

impl<'a> BlockReader<'a> {
    fn read_next_block(&mut self) -> Result<Option<(Vec<u8>, bool)>> {
        let mut block = [0u8; CT_BLOCK_SIZE];
        let mut n = 0usize;
        let short_read;
        loop {
            if n == CT_BLOCK_SIZE {
                short_read = false;
                break;
            }
            match self.src.read(&mut block[n..]) {
                Ok(0) => {
                    if n == 0 {
                        return Ok(None);
                    }
                    short_read = true;
                    break;
                }
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(Error::Io(io::Error::new(
                        e.kind(),
                        format!("decryption failed: {e}"),
                    )));
                }
            }
        }
        let (pt, last) = self
            .state
            .decrypt_block(&self.cipher, &block[..n], short_read)?;
        Ok(Some((pt, last)))
    }
}

impl<'a> Read for BlockReader<'a> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pending_pos < self.pending.len() {
            let n = (self.pending.len() - self.pending_pos).min(out.len());
            out[..n].copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
            self.pending_pos += n;
            if self.pending_pos == self.pending.len() {
                self.pending.clear();
                self.pending_pos = 0;
            }
            return Ok(n);
        }
        match self.read_next_block() {
            Ok(Some((pt, last))) => {
                if last {
                    self.finished = true;
                    if self.state.format == ReadFormat::CounterNonce {
                        let mut extra = [0u8; 1];
                        match self.src.read(&mut extra) {
                            Ok(0) => {}
                            Ok(_) => {
                                return Err(io::Error::other(
                                    "decryption failed: unexpected trailing data",
                                ));
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                            Err(e) => {
                                return Err(io::Error::other(format!("decryption failed: {e}")));
                            }
                        }
                    }
                }
                let n = pt.len().min(out.len());
                out[..n].copy_from_slice(&pt[..n]);
                if n < pt.len() {
                    self.pending = pt;
                    self.pending_pos = n;
                }
                Ok(n)
            }
            Ok(None) => {
                if self.state.format == ReadFormat::CounterNonce && !self.finished {
                    return Err(io::Error::other(
                        "decryption failed: unexpected end of ciphertext",
                    ));
                }
                Ok(0)
            }
            Err(e) => match e {
                Error::Io(ioe) => Err(ioe),
                other => Err(io::Error::other(other.to_string())),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{CT_KEY_SYMMETRIC, SecretKey, symmetric_key_for};
    use std::io::Cursor;

    fn test_key() -> (SecretKey, [u8; KEY_LENGTH]) {
        let sk = SecretKey::from_seed([7u8; 64]).unwrap();
        let key = symmetric_key_for(&sk.key).unwrap();
        (sk, key)
    }

    fn payload(size: usize) -> Vec<u8> {
        (0..size).map(|i| (i * 31 + 17) as u8).collect()
    }

    fn compressible_payload(size: usize) -> Vec<u8> {
        let pattern = b"xipher ";
        (0..size).map(|i| pattern[i % pattern.len()]).collect()
    }

    fn wrap_symmetric(raw_xcp: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + raw_xcp.len());
        out.push(CT_KEY_SYMMETRIC);
        out.extend_from_slice(raw_xcp);
        out
    }

    fn decrypt_push(sk: &SecretKey, ct: &[u8], chunks: &[usize]) -> Result<Vec<u8>> {
        let mut dec = sk.decryptor();
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut idx = 0usize;
        while pos < ct.len() {
            let size = chunks[idx % chunks.len()].max(1);
            idx += 1;
            let end = (pos + size).min(ct.len());
            out.extend_from_slice(&dec.push(&ct[pos..end])?);
            pos = end;
        }
        out.extend_from_slice(&dec.finish()?);
        Ok(out)
    }

    fn assert_both_decrypt(sk: &SecretKey, ct: &[u8], expected: &[u8], label: &str) {
        assert_eq!(
            sk.decrypt(ct)
                .unwrap_or_else(|e| panic!("{label} adapter: {e}")),
            expected,
            "{label} adapter"
        );
        assert_eq!(
            decrypt_push(sk, ct, &[4093, 777]).unwrap_or_else(|e| panic!("{label} push: {e}")),
            expected,
            "{label} push"
        );
    }

    fn encrypt_raw(key: &[u8], data: &[u8], compress: bool) -> Vec<u8> {
        let cipher = SymmetricCipher::new(key).unwrap();
        let mut out = Vec::new();
        {
            let mut writer = cipher.encrypting_writer(&mut out, compress, false).unwrap();
            writer.write_all(data).unwrap();
            writer.finish().unwrap();
        }
        out
    }

    fn decrypt_raw(key: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        let cipher = SymmetricCipher::new(key)?;
        let mut reader = cipher.decrypting_reader(Box::new(Cursor::new(ct)))?;
        let mut out = Vec::new();
        reader.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Reproduces how releases before v1.32.3 read xcp ciphertext: every block
    /// is opened with the stored nonce.
    fn legacy_decrypt(key: &[u8], ct: &[u8]) -> Vec<u8> {
        assert!(ct.len() > NONCE_LENGTH);
        let nonce: [u8; NONCE_LENGTH] = ct[..NONCE_LENGTH].try_into().expect("nonce length");
        let compressed = ct[NONCE_LENGTH] == 1;
        let body = &ct[NONCE_LENGTH + 1..];
        let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let mut plain = Vec::new();
        for block in body.chunks(CT_BLOCK_SIZE) {
            let pt = cipher
                .decrypt(&XNonce::from(nonce), block)
                .expect("pre-v1.32.3 reader failed to decrypt");
            plain.extend_from_slice(&pt);
        }
        if compressed {
            let mut out = Vec::new();
            flate2::read::ZlibDecoder::new(&plain[..])
                .read_to_end(&mut out)
                .unwrap();
            out
        } else {
            plain
        }
    }

    /// Reproduces the pre-v1.32.3 layout: one stored nonce reused for every
    /// block, with the last block short.
    fn stored_nonce_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let nonce = [0x5au8; NONCE_LENGTH];
        let mut out = Vec::new();
        out.extend_from_slice(&nonce);
        out.push(0);
        for block in data.chunks(PT_BLOCK_SIZE) {
            let ct = cipher.encrypt(&XNonce::from(nonce), block).unwrap();
            out.extend_from_slice(&ct);
        }
        out
    }

    /// Reproduces the v1.32.3 layout: every block, including a lone partial or
    /// full block, is sealed with a counter nonce.
    fn counter_nonce_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let stored = [0xa5u8; NONCE_LENGTH];
        let mut out = Vec::new();
        out.extend_from_slice(&stored);
        out.push(0);
        let mut offset = 0usize;
        let mut counter = 0u64;
        loop {
            let end = (offset + PT_BLOCK_SIZE).min(data.len());
            let block = &data[offset..end];
            let last = end == data.len();
            let nonce = build_nonce(&stored[..NONCE_PREFIX_LENGTH], counter, last).unwrap();
            let ct = cipher.encrypt(&XNonce::from(nonce), block).unwrap();
            out.extend_from_slice(&ct);
            counter += 1;
            offset = end;
            if last {
                break;
            }
        }
        out
    }

    #[test]
    fn sub_block_ciphertext_readable_by_pre_v1_32_3_reader() {
        let (sk, key) = test_key();
        for compress in [false, true] {
            for size in [0usize, 1, 100, 4096, PT_BLOCK_SIZE - 1] {
                let data = if compress {
                    compressible_payload(size)
                } else {
                    payload(size)
                };
                let raw = encrypt_raw(&key, &data, compress);
                let body_len = raw.len() - NONCE_LENGTH - 1;
                assert!(
                    body_len <= CT_BLOCK_SIZE,
                    "size={size} compress={compress}: expected a single block, got {body_len} bytes"
                );
                assert_eq!(
                    legacy_decrypt(&key, &raw),
                    data,
                    "size={size} compress={compress}"
                );
                let full = wrap_symmetric(&raw);
                assert_both_decrypt(
                    &sk,
                    &full,
                    &data,
                    &format!("sub-block size={size} compress={compress}"),
                );
            }
        }
    }

    #[test]
    fn multi_block_truncated_to_first_block_fails() {
        let (sk, key) = test_key();
        let data = payload(3 * PT_BLOCK_SIZE);
        let raw = encrypt_raw(&key, &data, false);
        let truncated = &raw[..NONCE_LENGTH + 1 + CT_BLOCK_SIZE];
        let full = wrap_symmetric(truncated);
        assert!(sk.decrypt(&full).is_err());
        assert!(decrypt_push(&sk, &full, &[4093, 777]).is_err());
    }

    #[test]
    fn counter_nonce_ciphertexts_still_decrypt() {
        let (sk, key) = test_key();
        for size in [
            0usize,
            1,
            100,
            PT_BLOCK_SIZE - 1,
            PT_BLOCK_SIZE,
            PT_BLOCK_SIZE + 1,
            2 * PT_BLOCK_SIZE,
            3 * PT_BLOCK_SIZE + 123,
        ] {
            let data = payload(size);
            let raw = counter_nonce_encrypt(&key, &data);
            let full = wrap_symmetric(&raw);
            assert_both_decrypt(&sk, &full, &data, &format!("counter-nonce size={size}"));
        }
    }

    #[test]
    fn legacy_stored_nonce_ciphertexts_still_decrypt() {
        let (sk, key) = test_key();
        for size in [
            0usize,
            1,
            100,
            PT_BLOCK_SIZE,
            PT_BLOCK_SIZE + 1,
            2 * PT_BLOCK_SIZE,
            3 * PT_BLOCK_SIZE + 123,
        ] {
            let data = payload(size);
            let raw = stored_nonce_encrypt(&key, &data);
            let full = wrap_symmetric(&raw);
            assert_both_decrypt(&sk, &full, &data, &format!("stored-nonce size={size}"));
            // Also check the core reader directly on raw xcp.
            assert_eq!(decrypt_raw(&key, &raw).unwrap(), data);
        }
    }
}
