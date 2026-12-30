use std::fs::{File, OpenOptions};
use std::io::{self, Write};

pub(crate) fn go_io_reason(err: &io::Error) -> String {
    match err.kind() {
        io::ErrorKind::NotFound => "no such file or directory".into(),
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        io::ErrorKind::AlreadyExists => "file exists".into(),
        io::ErrorKind::IsADirectory => "is a directory".into(),
        io::ErrorKind::NotADirectory => "not a directory".into(),
        _ => err.to_string(),
    }
}

pub(crate) fn go_open_error(path: &str, err: io::Error) -> String {
    format!("open {path}: {}", go_io_reason(&err))
}

pub(crate) fn write_file_0600(path: &str, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    f.write_all(data).map_err(|e| e.to_string())
}

pub(crate) struct ThresholdFileWriter {
    file_path: String,
    file: Option<File>,
    buf: Vec<u8>,
    threshold: usize,
    flushed: bool,
    discarded: bool,
}

impl ThresholdFileWriter {
    pub(crate) fn new(file_path: &str, threshold: usize) -> Self {
        Self {
            file_path: file_path.to_string(),
            file: None,
            buf: Vec::with_capacity(threshold),
            threshold,
            flushed: false,
            discarded: false,
        }
    }
    fn open_file(&mut self) -> Result<(), String> {
        let f = File::create(&self.file_path).map_err(|e| {
            format!(
                "failed to create file {}: {}",
                self.file_path,
                go_open_error(&self.file_path, e)
            )
        })?;
        self.file = Some(f);
        Ok(())
    }
    pub(crate) fn flush_writer(&mut self) -> Result<(), String> {
        if self.discarded {
            return Err("writer has been discarded".into());
        }
        // Without any content there still has to be a file, and it has to be empty.
        if !self.flushed {
            self.open_file()?;
            self.flushed = true;
            let buf = std::mem::take(&mut self.buf);
            self.file
                .as_mut()
                .unwrap()
                .write_all(&buf)
                .map_err(|e| e.to_string())?;
        }
        if let Some(f) = self.file.as_mut() {
            f.sync_all().map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    pub(crate) fn close(&mut self) -> Result<(), String> {
        if self.discarded {
            return Ok(());
        }
        self.flush_writer()?;
        if let Some(mut f) = self.file.take() {
            f.flush().map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    pub(crate) fn discard(&mut self) -> Result<(), String> {
        self.discarded = true;
        self.buf.clear();
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
            drop(f);
            return std::fs::remove_file(&self.file_path).map_err(|e| e.to_string());
        }
        Ok(())
    }
}

impl Write for ThresholdFileWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.discarded {
            return Err(io::Error::other("writer has been discarded"));
        }
        if self.flushed {
            return self.file.as_mut().unwrap().write(data);
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() >= self.threshold {
            self.open_file().map_err(io::Error::other)?;
            self.flushed = true;
            let buf = std::mem::take(&mut self.buf);
            self.file.as_mut().unwrap().write_all(&buf)?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if let Some(f) = self.file.as_mut() {
            f.flush()
        } else {
            Ok(())
        }
    }
}
