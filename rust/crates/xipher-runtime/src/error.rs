use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Xipher(#[from] xipher::Error),
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn msg<T>(s: impl Into<String>) -> Result<T> {
    Err(Error::Message(s.into()))
}
