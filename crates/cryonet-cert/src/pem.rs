use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{SigningKey, VerifyingKey};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::Zeroizing;

use crate::{Error, Result};

const CONTRIBUTORY_CHECK_SECRET: [u8; 32] = [0x42; 32];

pub(super) const CERTIFICATE: &str = "CRYONET CERTIFICATE";
const CA_PRIVATE_KEY: &str = "CRYONET CA PRIVATE KEY";
const NODE_PRIVATE_KEY: &str = "CRYONET PRIVATE KEY";
const NODE_PUBLIC_KEY: &str = "CRYONET PUBLIC KEY";

pub struct CaPrivateKey(SigningKey);

impl CaPrivateKey {
    pub fn generate() -> Result<Self> {
        let seed = generate_secret()?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    pub fn from_pem(text: &str) -> Result<Self> {
        let seed = decode_secret(text, CA_PRIVATE_KEY)?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    pub fn to_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(encode(CA_PRIVATE_KEY, self.0.as_bytes()))
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.0.verifying_key()
    }

    pub(super) fn signing_key(&self) -> &SigningKey {
        &self.0
    }
}

#[derive(Clone)]
pub struct NodePrivateKey(Zeroizing<[u8; 32]>);

impl NodePrivateKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(generate_secret()?))
    }

    pub fn from_pem(text: &str) -> Result<Self> {
        Ok(Self(decode_secret(text, NODE_PRIVATE_KEY)?))
    }

    pub fn to_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(encode(NODE_PRIVATE_KEY, self.as_bytes()))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn public_key(&self) -> NodePublicKey {
        NodePublicKey(x25519(*self.as_bytes(), X25519_BASEPOINT_BYTES))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodePublicKey([u8; 32]);

impl NodePublicKey {
    pub fn from_pem(text: &str) -> Result<Self> {
        let bytes = decode_one(text, NODE_PUBLIC_KEY)?
            .try_into()
            .map_err(|_| Error::Pem("public key must contain exactly 32 bytes"))?;
        if !is_contributory_public_key(&bytes) {
            return Err(Error::Pem("non-contributory X25519 public key"));
        }
        Ok(Self(bytes))
    }

    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    pub fn to_pem(self) -> String {
        encode(NODE_PUBLIC_KEY, &self.0)
    }
}

pub(crate) fn is_contributory_public_key(public_key: &[u8; 32]) -> bool {
    x25519(CONTRIBUTORY_CHECK_SECRET, *public_key) != [0; 32]
}

fn generate_secret() -> Result<Zeroizing<[u8; 32]>> {
    let mut secret = Zeroizing::new([0; 32]);
    getrandom::fill(secret.as_mut()).map_err(Error::Random)?;
    Ok(secret)
}

fn decode_secret(text: &str, label: &'static str) -> Result<Zeroizing<[u8; 32]>> {
    let decoded = Zeroizing::new(decode_one(text, label)?);
    let mut secret = Zeroizing::new([0; 32]);
    if decoded.len() != secret.len() {
        return Err(Error::Pem("private key must contain exactly 32 bytes"));
    }
    secret.copy_from_slice(&decoded);
    Ok(secret)
}

pub(super) fn encode(label: &str, bytes: &[u8]) -> String {
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in bytes.chunks(48) {
        STANDARD.encode_string(chunk, &mut pem);
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

pub(super) fn decode_one(text: &str, label: &'static str) -> Result<Vec<u8>> {
    let mut blocks = Blocks::new(text);
    let decoded = blocks.next(label)?.ok_or(Error::Pem("missing PEM block"))?;
    if blocks.lines.any(|line| !line.trim().is_empty()) {
        return Err(Error::Pem("unexpected content after PEM block"));
    }
    Ok(decoded)
}

pub(super) struct Blocks<'a> {
    lines: std::str::Lines<'a>,
}

impl<'a> Blocks<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self {
            lines: text.lines(),
        }
    }

    pub(super) fn next(&mut self, wanted: &'static str) -> Result<Option<Vec<u8>>> {
        let Some(begin) = self
            .lines
            .by_ref()
            .map(str::trim)
            .find(|line| !line.is_empty())
        else {
            return Ok(None);
        };
        let label = begin
            .strip_prefix("-----BEGIN ")
            .and_then(|line| line.strip_suffix("-----"))
            .ok_or(Error::Pem("missing BEGIN header"))?;
        if label != wanted {
            return Err(Error::PemLabel {
                expected: wanted,
                actual: label.to_owned(),
            });
        }

        let mut encoded = Zeroizing::new(String::new());
        for line in self.lines.by_ref().map(str::trim) {
            if let Some(end) = line.strip_prefix("-----END ") {
                if end.strip_suffix("-----") != Some(wanted) {
                    return Err(Error::Pem("END label does not match BEGIN label"));
                }
                return STANDARD
                    .decode(encoded.as_bytes())
                    .map(Some)
                    .map_err(|_| Error::Pem("invalid base64 payload"));
            }
            if line.starts_with("-----") {
                return Err(Error::Pem("unexpected header inside PEM block"));
            }
            encoded.push_str(line);
        }
        Err(Error::Pem("missing END footer"))
    }
}
