pub const MIN_SEED_LENGTH: usize = 64;
pub const MIN_SEED_ENTROPY_BITS: f64 = 4.5;

/// Reads and checks the master seed. The file stays where it is until `Config::delete_secret_files`.
pub fn read_seed(path: &str) -> Result<Vec<u8>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("reading seed file {:?}: {e}", path))?;
    let seed = decode_seed(&raw);
    if seed.len() < MIN_SEED_LENGTH {
        return Err(format!(
            "seed too short: need at least {MIN_SEED_LENGTH} bytes, got {}",
            seed.len()
        ));
    }
    let e = shannon_entropy(&seed);
    if e < MIN_SEED_ENTROPY_BITS {
        return Err(format!(
            "seed entropy too low: {:.2} bits/byte (need >= {:.1}); seed must be high-entropy random data",
            e, MIN_SEED_ENTROPY_BITS
        ));
    }
    Ok(seed)
}

pub fn decode_seed(raw: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(raw).trim().to_string();
    if s.is_empty() {
        return raw.to_vec();
    }
    if let Ok(b) = hex::decode(&s)
        && b.len() >= MIN_SEED_LENGTH
    {
        return b;
    }
    use base64::Engine;
    if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(&s)
        && b.len() >= MIN_SEED_LENGTH
    {
        return b;
    }
    if let Ok(b) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(&s)
        && b.len() >= MIN_SEED_LENGTH
    {
        return b;
    }
    raw.to_vec()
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
