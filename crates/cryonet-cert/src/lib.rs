mod codec;
mod identity;
mod pem;
#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use sha2::{Digest, Sha256};

pub use identity::{
    derive_interface_name, derive_node_id, format_node_id, validate_interface_prefix,
};
pub use ipnet::IpNet;
pub use pem::{CaPrivateKey, NodePrivateKey, NodePublicKey};

pub type Fingerprint = [u8; 32];

pub const CAP_RELAY: u64 = 1;
pub const KNOWN_CAPS_V1: u64 = CAP_RELAY;

const SIGNING_DOMAIN: &[u8] = b"cryonet-cert-v1\0";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid CRYO v1 certificate: {0}")]
    Encoding(&'static str),
    #[error("invalid PEM: {0}")]
    Pem(&'static str),
    #[error("expected PEM label {expected}, found {actual}")]
    PemLabel {
        expected: &'static str,
        actual: String,
    },
    #[error("expected a {0} certificate")]
    Kind(Kind),
    #[error("invalid Ed25519 CA public key")]
    CaPublicKey,
    #[error("invalid certificate signature")]
    Signature,
    #[error("certificate is not valid at UTC Unix second {0}")]
    Time(u64),
    #[error("node validity extends outside the issuing CA's validity")]
    IssuerTime,
    #[error("certificate or issuing CA is blocklisted")]
    Blocklisted,
    #[error("untrusted issuer {0}")]
    UnknownIssuer(String),
    #[error("duplicate CA fingerprint {0}")]
    DuplicateCa(String),
    #[error("CA trust pool is empty")]
    EmptyPool,
    #[error("node route {0} is outside the issuing CA's allowed subnets")]
    Subnet(IpNet),
    #[error("node capabilities exceed the issuing CA grant")]
    Capabilities,
    #[error("private key does not match the certificate public key")]
    KeyMismatch,
    #[error("invalid blocklist fingerprint on line {0}")]
    Blocklist(usize),
    #[error("interface prefix must be 1 to 11 lowercase ASCII letters or digits")]
    InterfacePrefix,
    #[error("invalid node name")]
    NodeName,
    #[error("system time is before the Unix epoch")]
    Clock,
    #[error("failed to generate a private key: {0}")]
    Random(getrandom::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Ca = 1,
    Node = 2,
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ca => f.write_str("CA"),
            Self::Node => f.write_str("node"),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Body {
    Ca {
        allowed_subnets: Vec<IpNet>,
        allowed_capabilities: u64,
    },
    Node {
        issuer: Fingerprint,
        routes: Vec<IpNet>,
        capabilities: u64,
    },
}

impl Body {
    fn kind(&self) -> Kind {
        match self {
            Self::Ca { .. } => Kind::Ca,
            Self::Node { .. } => Kind::Node,
        }
    }
}

#[derive(Clone, Debug)]
pub struct NodeClaims {
    pub name: String,
    pub not_before: u64,
    pub not_after: u64,
    pub public_key: [u8; 32],
    pub routes: Vec<IpNet>,
    pub capabilities: u64,
}

#[derive(Clone, Debug)]
pub struct Certificate {
    name: String,
    not_before: u64,
    not_after: u64,
    public_key: [u8; 32],
    body: Body,
    bytes: Vec<u8>,
    fingerprint: Fingerprint,
}

impl Certificate {
    pub fn new_ca(
        name: String,
        not_before: u64,
        not_after: u64,
        mut allowed_subnets: Vec<IpNet>,
        allowed_capabilities: u64,
        key: &CaPrivateKey,
    ) -> Result<Self> {
        allowed_subnets.sort_unstable();
        Self::sign(
            name,
            not_before,
            not_after,
            key.verifying_key().to_bytes(),
            Body::Ca {
                allowed_subnets,
                allowed_capabilities,
            },
            key,
        )
    }

    pub fn sign_node(mut claims: NodeClaims, ca: &Self, key: &CaPrivateKey) -> Result<Self> {
        ca.validate_ca()?;
        if ca.public_key != key.verifying_key().to_bytes() {
            return Err(Error::KeyMismatch);
        }
        claims.routes.sort_unstable();
        let node = Self::sign(
            claims.name,
            claims.not_before,
            claims.not_after,
            claims.public_key,
            Body::Node {
                issuer: ca.fingerprint,
                routes: claims.routes,
                capabilities: claims.capabilities,
            },
            key,
        )?;
        node.validate_issuer_constraints(ca)?;
        Ok(node)
    }

    fn sign(
        name: String,
        not_before: u64,
        not_after: u64,
        public_key: [u8; 32],
        body: Body,
        key: &CaPrivateKey,
    ) -> Result<Self> {
        let mut bytes = codec::encode_tbs(&name, not_before, not_after, &public_key, &body)?;
        let signature = key.signing_key().sign(&signing_input(&bytes));
        bytes.extend_from_slice(&signature.to_bytes());
        let fingerprint = Sha256::digest(&bytes).into();
        Ok(Self {
            name,
            not_before,
            not_after,
            public_key,
            body,
            bytes,
            fingerprint,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        codec::decode(bytes)
    }

    pub fn from_pem(text: &str) -> Result<Self> {
        Self::decode(&pem::decode_one(text, pem::CERTIFICATE)?)
    }

    pub fn to_pem(&self) -> String {
        pem::encode(pem::CERTIFICATE, &self.bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub fn kind(&self) -> Kind {
        self.body.kind()
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    pub fn body(&self) -> &Body {
        &self.body
    }

    pub fn issuer(&self) -> Option<&Fingerprint> {
        match &self.body {
            Body::Node { issuer, .. } => Some(issuer),
            Body::Ca { .. } => None,
        }
    }

    pub fn routes(&self) -> &[IpNet] {
        match &self.body {
            Body::Node { routes, .. } => routes,
            Body::Ca { .. } => &[],
        }
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        let routes = self.routes();
        let end = routes.partition_point(|route| route.addr() <= ip);
        routes[..end]
            .last()
            .is_some_and(|route| route.contains(&ip))
    }

    pub fn capabilities(&self) -> u64 {
        match self.body {
            Body::Node { capabilities, .. } => capabilities,
            Body::Ca { .. } => 0,
        }
    }

    pub fn node_id(&self) -> u64 {
        derive_node_id(&self.name)
    }

    pub fn validate_time(&self, now: u64) -> Result<()> {
        if (self.not_before..=self.not_after).contains(&now) {
            Ok(())
        } else {
            Err(Error::Time(now))
        }
    }

    pub fn validate_local_key(&self, key: &NodePrivateKey, now: u64) -> Result<()> {
        if self.kind() != Kind::Node {
            return Err(Error::Kind(Kind::Node));
        }
        if self.public_key != key.public_key().to_bytes() {
            return Err(Error::KeyMismatch);
        }
        self.validate_time(now)
    }

    pub fn validate_ca(&self) -> Result<()> {
        self.verified_ca_key().map(|_| ())
    }

    fn verified_ca_key(&self) -> Result<VerifyingKey> {
        if self.kind() != Kind::Ca {
            return Err(Error::Kind(Kind::Ca));
        }
        let key = VerifyingKey::from_bytes(&self.public_key).map_err(|_| Error::CaPublicKey)?;
        self.verify_signature(&key)?;
        Ok(key)
    }

    fn verify_signature(&self, key: &VerifyingKey) -> Result<()> {
        let (tbs, signature) = self.bytes.split_at(self.bytes.len() - Signature::BYTE_SIZE);
        let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
        key.verify_strict(&signing_input(tbs), &signature)
            .map_err(|_| Error::Signature)
    }

    fn validate_issuer_constraints(&self, ca: &Self) -> Result<()> {
        if self.not_before < ca.not_before || self.not_after > ca.not_after {
            return Err(Error::IssuerTime);
        }
        let Body::Ca {
            allowed_subnets,
            allowed_capabilities,
        } = &ca.body
        else {
            return Err(Error::Kind(Kind::Ca));
        };
        if let Some(route) = self
            .routes()
            .iter()
            .find(|route| !allowed_subnets.iter().any(|subnet| subnet.contains(*route)))
        {
            return Err(Error::Subnet(*route));
        }
        if self.capabilities() & !allowed_capabilities != 0 {
            return Err(Error::Capabilities);
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct CAPool {
    authorities: HashMap<Fingerprint, (Certificate, VerifyingKey)>,
}

impl CAPool {
    pub fn from_pem(text: &str) -> Result<Self> {
        let mut authorities = HashMap::new();
        let mut blocks = pem::Blocks::new(text);
        while let Some(bytes) = blocks.next(pem::CERTIFICATE)? {
            let ca = Certificate::decode(&bytes)?;
            let key = ca.verified_ca_key()?;
            let fingerprint = ca.fingerprint();
            if authorities.insert(fingerprint, (ca, key)).is_some() {
                return Err(Error::DuplicateCa(format_fingerprint(&fingerprint)));
            }
        }
        if authorities.is_empty() {
            return Err(Error::EmptyPool);
        }
        Ok(Self { authorities })
    }

    pub fn earliest_not_after(&self) -> u64 {
        self.authorities
            .values()
            .map(|(ca, _)| ca.not_after)
            .min()
            .expect("CA pool always contains at least one authority")
    }

    pub fn verify_node_cert(
        &self,
        bytes: &[u8],
        blocklist: &Blocklist,
        now: u64,
    ) -> Result<Certificate> {
        let cert = Certificate::decode(bytes)?;
        self.verify_node(&cert, blocklist, now)?;
        Ok(cert)
    }

    pub fn verify_node(&self, cert: &Certificate, blocklist: &Blocklist, now: u64) -> Result<()> {
        let issuer = cert.issuer().ok_or(Error::Kind(Kind::Node))?;
        if blocklist.contains(&cert.fingerprint) || blocklist.contains(issuer) {
            return Err(Error::Blocklisted);
        }
        let (ca, key) = self
            .authorities
            .get(issuer)
            .ok_or_else(|| Error::UnknownIssuer(format_fingerprint(issuer)))?;
        ca.validate_time(now)?;
        cert.verify_signature(key)?;
        cert.validate_time(now)?;
        cert.validate_issuer_constraints(ca)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Blocklist(HashSet<Fingerprint>);

impl Blocklist {
    pub fn parse(text: &str) -> Result<Self> {
        let mut fingerprints = HashSet::new();
        for (index, line) in text.lines().enumerate() {
            let entry = line.split_once('#').map_or(line, |(value, _)| value).trim();
            if entry.is_empty() {
                continue;
            }
            let fail = || Error::Blocklist(index + 1);
            if entry.len() != 64
                || !entry
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(fail());
            }
            let mut fingerprint = [0; 32];
            for (index, byte) in fingerprint.iter_mut().enumerate() {
                *byte =
                    u8::from_str_radix(&entry[index * 2..index * 2 + 2], 16).map_err(|_| fail())?;
            }
            fingerprints.insert(fingerprint);
        }
        Ok(Self(fingerprints))
    }

    pub fn contains(&self, fingerprint: &Fingerprint) -> bool {
        self.0.contains(fingerprint)
    }
}

/// Overlay prefixes use canonical unicast ranges. CA grants may be broader.
pub fn valid_route(route: &IpNet) -> bool {
    const RESERVED: &[IpNet] = &[
        IpNet::new_assert(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8),
        IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
        IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
        IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)), 4),
        IpNet::new_assert(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 0)), 4),
        IpNet::new_assert(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 127),
        IpNet::new_assert(IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()), 96),
        IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
        IpNet::new_assert(IpAddr::V6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0)), 8),
    ];
    route.addr() == route.network()
        && !RESERVED
            .iter()
            .any(|net| net.contains(route) || route.contains(net))
}

pub fn format_fingerprint(fingerprint: &Fingerprint) -> String {
    use std::fmt::Write;

    let mut hex = String::with_capacity(64);
    for byte in fingerprint {
        write!(hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    hex
}

pub fn unix_time() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)?
        .as_secs())
}

fn signing_input(tbs: &[u8]) -> Vec<u8> {
    [SIGNING_DOMAIN, tbs].concat()
}
