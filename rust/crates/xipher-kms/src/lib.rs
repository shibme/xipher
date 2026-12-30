pub mod assets;
pub mod config;
pub mod credential;
mod keys;
mod memory;
pub mod oidc;
pub(crate) mod pages;
pub(crate) mod routes;
pub mod security;
pub mod seed;
pub mod server;
mod sign_ins;
mod token;

pub use config::{Config, OIDCProviderConfig};
pub use server::{Server, run};

#[cfg(test)]
mod sign_in_tests;
#[cfg(test)]
mod tests;
