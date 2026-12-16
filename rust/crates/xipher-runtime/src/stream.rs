use crate::error::{Error, Result};
use crate::keys::{new_encrypting_writer, secret_key_from_secret};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use xipher::xcp::EncryptingWriter;

#[derive(Clone)]
pub struct SharedBuffer {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl Default for SharedBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedBuffer {
    pub fn new() -> Self {
        Self {
            buf: Arc::new(Mutex::new(Vec::new())),
        }
    }
    pub fn take(&self) -> Vec<u8> {
        let mut b = self.buf.lock().unwrap();
        std::mem::take(&mut *b)
    }
}

impl Write for SharedBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct StreamEncryptor {
    writer: Option<EncryptingWriter<'static>>,
    out: SharedBuffer,
}

impl StreamEncryptor {
    pub fn new(key_or_pwd: &str, compress: bool, encode: bool) -> Result<Self> {
        let out = SharedBuffer::new();
        let writer: EncryptingWriter<'static> =
            new_encrypting_writer(key_or_pwd, out.clone(), compress, encode)?;
        Ok(Self {
            writer: Some(writer),
            out,
        })
    }

    pub fn transform(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| Error::Message("writer closed".into()))?;
        writer.write_all(data)?;
        Ok(self.out.take())
    }

    pub fn close(mut self) -> Result<Vec<u8>> {
        let writer = self
            .writer
            .take()
            .ok_or_else(|| Error::Message("writer closed".into()))?;
        writer.finish()?;
        Ok(self.out.take())
    }
}

pub struct StreamDecryptor {
    key: String,
    inner: Option<xipher::Decryptor>,
}

impl StreamDecryptor {
    pub fn new(key_or_pwd: &str) -> Self {
        Self {
            key: key_or_pwd.to_string(),
            inner: None,
        }
    }

    fn ensure_inner(&mut self) -> Result<&mut xipher::Decryptor> {
        if self.inner.is_none() {
            let sk = secret_key_from_secret(&self.key)?;
            self.inner = Some(sk.decryptor());
        }
        Ok(self.inner.as_mut().unwrap())
    }

    pub fn transform(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        Ok(self.ensure_inner()?.push(data)?)
    }

    pub fn close(mut self) -> Result<Vec<u8>> {
        if self.inner.is_none() {
            let sk = secret_key_from_secret(&self.key)?;
            self.inner = Some(sk.decryptor());
        }
        Ok(self.inner.take().unwrap().finish()?)
    }
}
