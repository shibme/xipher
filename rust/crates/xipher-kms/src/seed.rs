use crate::credential::derive;
use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD, PAD, STANDARD, STANDARD_NO_PAD};
use std::fs::File;
use std::io::{self, Read};
use zeroize::Zeroizing;

pub const MIN_SEED_LENGTH: usize = 64;
pub const MIN_SEED_ENTROPY_BITS: f64 = 4.5;

/// Reads and checks the master seed. The file stays where it is until `Config::delete_secret_files`.
///
/// Another seed would give everybody other keys. If a fingerprint is expected, no other seed is accepted.
pub fn read_seed(path: &str, expected: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let raw = read_file(path).map_err(|e| {
        let hint = match e.kind() {
            io::ErrorKind::NotFound => {
                ". Something has to drop the seed in before every start, because XKMS deletes the file afterwards"
            }
            _ => "",
        };
        format!("reading seed file {path:?}: {e}{hint}")
    })?;
    let mut seeds = Vec::new();
    let mut fingerprints = Vec::new();
    let mut problem = String::new();
    for seed in decode_seed(&raw) {
        match check_seed(&seed) {
            Ok(()) => {
                fingerprints.push(fingerprint(&seed)?);
                seeds.push(seed);
            }
            Err(e) => problem = e,
        }
    }
    if seeds.is_empty() {
        return Err(problem);
    }
    if !expected.is_empty() {
        let plain = |text: &str| text.replace('-', "").to_lowercase();
        return match fingerprints
            .iter()
            .position(|found| plain(found) == plain(expected))
        {
            Some(i) => Ok(seeds.swap_remove(i)),
            None => Err(format!(
                "seed_fingerprint is {expected}, but this seed has the fingerprint {}; it would give everybody other keys",
                fingerprints.join(" or ")
            )),
        };
    }
    if let [before, since] = fingerprints.as_slice() {
        return Err(format!(
            "the seed file can be read in two ways, which lead to different keys. For the keys of versions before 1.34.0, \
             set seed_fingerprint to {before}. For those of 1.34.0 to 2.0.0, set it to {since}. If nobody has a key yet, \
             better make a new seed, for example with: openssl rand -hex 96"
        ));
    }
    Ok(seeds.swap_remove(0))
}

/// Reads a file into memory that is wiped afterwards.
fn read_file(path: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path)?;
    // There has to be enough room from the start, because memory that grows leaves copies behind. A pipe doesn't tell its
    // size, but this is plenty for a seed.
    let room = file.metadata()?.len().max(4096) as usize;
    let mut content = Zeroizing::new(Vec::with_capacity(room));
    file.read_to_end(&mut content)?;
    Ok(content)
}

/// Tells seeds apart, but gives nothing away about them.
pub fn fingerprint(seed: &[u8]) -> Result<String, String> {
    let mut id = [0u8; 16];
    derive(seed, "xkms:seed-fingerprint", &mut id)?;
    let groups: Vec<String> = id.chunks(2).map(hex::encode).collect();
    Ok(groups.join("-"))
}

/// Everything that the content of a seed file can mean. Usually, that is one seed.
fn decode_seed(raw: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(raw).unwrap_or_default().trim();
    let seed = from_hex(text).or_else(|| from_base64(text, [STANDARD, STANDARD_NO_PAD]));
    if let Some(seed) = seed {
        return vec![seed];
    }
    // Before 1.34.0, line breaks in Base64 and surplus bits at its end didn't matter. From 1.34.0 to 2.0.0, such a text
    // was the seed itself.
    let relaxed = [PAD, NO_PAD].map(|config| {
        GeneralPurpose::new(
            &alphabet::STANDARD,
            config.with_decode_allow_trailing_bits(true),
        )
    });
    let mut line = Zeroizing::new(String::with_capacity(text.len()));
    line.extend(text.split(['\r', '\n']));
    let seed = from_base64(&line, relaxed);
    seed.into_iter()
        .chain([Zeroizing::new(raw.to_vec())])
        .collect()
}

fn from_hex(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    decode(text, |seed| {
        let length = text.len() / 2;
        hex::decode_to_slice(text, &mut seed[..length]).ok()?;
        Some(length)
    })
}

fn from_base64(text: &str, engines: [GeneralPurpose; 2]) -> Option<Zeroizing<Vec<u8>>> {
    engines
        .iter()
        .find_map(|engine| decode(text, |seed| engine.decode_slice(text, seed).ok()))
}

/// Decodes into memory that is wiped afterwards, also if the text turns out to be something else.
fn decode(
    text: &str,
    decoder: impl FnOnce(&mut [u8]) -> Option<usize>,
) -> Option<Zeroizing<Vec<u8>>> {
    // Every text is longer than what it stands for.
    let mut seed = Zeroizing::new(vec![0; text.len()]);
    let length = decoder(&mut seed).filter(|&length| length >= MIN_SEED_LENGTH)?;
    seed.truncate(length);
    Some(seed)
}

fn check_seed(seed: &[u8]) -> Result<(), String> {
    if seed.len() < MIN_SEED_LENGTH {
        return Err(format!(
            "seed too short: need at least {MIN_SEED_LENGTH} bytes, got {}",
            seed.len()
        ));
    }
    let e = shannon_entropy(seed);
    if e < MIN_SEED_ENTROPY_BITS {
        return Err(format!(
            "seed entropy too low: {e:.2} bits/byte (need >= {MIN_SEED_ENTROPY_BITS:.1}); seed must be high-entropy random data"
        ));
    }
    Ok(())
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut entropy = 0.0;
    for c in counts {
        if c == 0 {
            continue;
        }
        let p = c as f64 / n;
        entropy -= p * p.log2();
    }
    entropy
}
