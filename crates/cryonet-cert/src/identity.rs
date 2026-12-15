use sha2::{Digest, Sha256};

use crate::{Error, Result};

pub fn derive_node_id(name: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(b"cryonet-node-id-v1\0");
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    u64::from_be_bytes(digest[..8].try_into().expect("SHA-256 has 32 bytes")).max(1)
}

pub fn format_node_id(id: u64) -> String {
    format!("{id:016x}")
}

fn lowercase_alphanumeric(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

pub fn validate_interface_prefix(prefix: &str) -> Result<()> {
    if (1..=11).contains(&prefix.len()) && prefix.bytes().all(lowercase_alphanumeric) {
        Ok(())
    } else {
        Err(Error::InterfacePrefix)
    }
}

pub(crate) fn validate_node_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if let (Some(first), Some(last)) = (bytes.first(), bytes.last())
        && bytes.len() <= 63
        && lowercase_alphanumeric(*first)
        && lowercase_alphanumeric(*last)
        && bytes
            .iter()
            .all(|&byte| lowercase_alphanumeric(byte) || b"._-".contains(&byte))
    {
        Ok(())
    } else {
        Err(Error::NodeName)
    }
}

pub fn derive_interface_name(prefix: &str, name: &str) -> Result<String> {
    const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

    validate_interface_prefix(prefix)?;
    validate_node_name(name)?;
    // Reserve two prefix bytes even for legacy one-byte prefixes to keep names stable.
    let available = 15 - prefix.len().max(2) - 1;
    if name.len() <= available
        && name
            .bytes()
            .all(|byte| lowercase_alphanumeric(byte) || byte == b'-')
    {
        return Ok(format!("{prefix}-{name}"));
    }

    let suffix_len = available.min(7);
    let stem: String = name
        .bytes()
        .filter(|&byte| lowercase_alphanumeric(byte))
        .take(available.saturating_sub(suffix_len + 1))
        .map(char::from)
        .collect();
    let id = derive_node_id(name);
    let suffix: String = (0..suffix_len)
        .map(|index| {
            let digit = (id >> (59 - 5 * index)) & 31;
            char::from(CROCKFORD[digit as usize])
        })
        .collect();
    if stem.is_empty() {
        Ok(format!("{prefix}_{suffix}"))
    } else {
        Ok(format!("{prefix}_{stem}_{suffix}"))
    }
}
