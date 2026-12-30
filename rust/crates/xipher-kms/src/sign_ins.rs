//! The sign-ins that people have started and not finished yet. They only exist in the memory of XKMS.

use crate::security::{lock, random_token};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TIME_TO_FINISH: Duration = Duration::from_secs(15 * 60);
/// Everybody can start a sign-in, so without a limit they could fill the memory. Together with the limit for an address
/// (see [`crate::server`]), they never need more than about 100 MB.
const MOST: usize = 10_000;

pub struct SignIn {
    /// The number of the identity provider.
    pub provider: usize,
    /// Only the app that has started the sign-in can read what is encrypted for this public key.
    pub xpk: String,
    /// The app recognizes its own sign-in by this. XKMS only gives it back.
    pub state: String,
    /// Where the app waits for the key.
    pub xcb: String,
    /// The secret of XKMS for this sign-in (PKCE). The provider only gives a token to whoever has started the sign-in, so
    /// nobody else can do anything with the code from the address.
    pub verifier: String,
}

pub struct SignIns {
    open: Mutex<HashMap<String, (SignIn, Instant)>>,
    most: usize,
}

impl Default for SignIns {
    fn default() -> Self {
        Self::with_limit(MOST)
    }
}

impl SignIns {
    fn with_limit(most: usize) -> Self {
        let open = Mutex::default();
        Self { open, most }
    }

    /// Remembers a sign-in. Whoever comes back with the result goes on with it.
    pub fn add(&self, sign_in: SignIn) -> Result<String, String> {
        let id = random_token(16)?;
        let now = Instant::now();
        let mut open = lock(&self.open);
        open.retain(|_, (_, end)| *end > now);
        if open.len() >= self.most {
            // Most people need less than a minute, so the oldest sign-in is the one that nobody waits for any more.
            let oldest = open.iter().min_by_key(|(_, (_, end))| *end);
            if let Some(id) = oldest.map(|(id, _)| id.clone()) {
                open.remove(&id);
            }
        }
        open.insert(id.clone(), (sign_in, now + TIME_TO_FINISH));
        Ok(id)
    }

    /// Every sign-in goes on only once.
    pub fn take(&self, id: &str) -> Option<SignIn> {
        let (sign_in, end) = lock(&self.open).remove(id)?;
        (end > Instant::now()).then_some(sign_in)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_in(state: &str) -> SignIn {
        SignIn {
            provider: 0,
            xpk: String::new(),
            state: state.into(),
            xcb: String::new(),
            verifier: String::new(),
        }
    }

    #[test]
    fn a_new_sign_in_takes_the_place_of_the_oldest() {
        let sign_ins = SignIns::with_limit(3);
        let ids: Vec<String> = ["a", "b", "c", "d"]
            .into_iter()
            .map(|state| sign_ins.add(sign_in(state)).unwrap())
            .collect();
        assert!(sign_ins.take(&ids[0]).is_none());
        for (id, state) in ids[1..].iter().zip(["b", "c", "d"]) {
            assert_eq!(sign_ins.take(id).unwrap().state, state);
            assert!(sign_ins.take(id).is_none(), "only once");
        }
    }

    #[test]
    fn nobody_can_take_forever() {
        let sign_ins = SignIns::default();
        let id = sign_ins.add(sign_in("late")).unwrap();
        for (_, end) in lock(&sign_ins.open).values_mut() {
            *end = Instant::now();
        }
        assert!(sign_ins.take(&id).is_none());
    }
}
