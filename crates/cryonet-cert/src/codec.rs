use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::{
    Body, Certificate, Error, IpNet, Kind, Result, identity::validate_node_name,
    pem::is_contributory_public_key,
};

const HEADER: &[u8; 5] = b"CRYO\x01";
const MAX_SUBNETS: usize = 64;
const MAX_ROUTES: usize = u8::MAX as usize;

pub(super) fn encode_tbs(
    name: &str,
    not_before: u64,
    not_after: u64,
    public_key: &[u8; 32],
    body: &Body,
) -> Result<Vec<u8>> {
    validate_fields(name, not_before, not_after, public_key, body)?;
    let mut bytes = HEADER.to_vec();
    bytes.push(body.kind() as u8);
    bytes.extend_from_slice(&not_before.to_be_bytes());
    bytes.extend_from_slice(&not_after.to_be_bytes());
    write_string(&mut bytes, name);
    bytes.extend_from_slice(public_key);

    let (networks, capabilities) = match body {
        Body::Ca {
            allowed_subnets,
            allowed_capabilities,
        } => (allowed_subnets, allowed_capabilities),
        Body::Node {
            issuer,
            routes,
            capabilities,
        } => {
            bytes.extend_from_slice(issuer);
            (routes, capabilities)
        }
    };
    bytes.push(networks.len() as u8);
    for net in networks {
        write_ip(&mut bytes, net.addr());
        bytes.push(net.prefix_len());
    }
    bytes.extend_from_slice(&capabilities.to_be_bytes());
    Ok(bytes)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Certificate> {
    let mut reader = Reader(bytes);
    if reader.read_array::<5>()? != *HEADER {
        return Err(Error::Encoding("unknown magic or version"));
    }
    let kind = match reader.read_byte()? {
        1 => Kind::Ca,
        2 => Kind::Node,
        _ => return Err(Error::Encoding("unknown certificate kind")),
    };
    let not_before = u64::from_be_bytes(reader.read_array()?);
    let not_after = u64::from_be_bytes(reader.read_array()?);
    let name = reader.read_string(63)?.to_owned();
    let public_key = reader.read_array()?;
    let body = match kind {
        Kind::Ca => Body::Ca {
            allowed_subnets: reader.read_networks(0, MAX_SUBNETS)?,
            allowed_capabilities: u64::from_be_bytes(reader.read_array()?),
        },
        Kind::Node => Body::Node {
            issuer: reader.read_array()?,
            routes: reader.read_networks(1, MAX_ROUTES)?,
            capabilities: u64::from_be_bytes(reader.read_array()?),
        },
    };
    reader.read_array::<{ Signature::BYTE_SIZE }>()?;
    if !reader.0.is_empty() {
        return Err(Error::Encoding(
            "trailing bytes after certificate signature",
        ));
    }
    validate_fields(&name, not_before, not_after, &public_key, &body)?;
    Ok(Certificate {
        name,
        not_before,
        not_after,
        public_key,
        body,
        bytes: bytes.to_vec(),
        fingerprint: Sha256::digest(bytes).into(),
    })
}

fn validate_fields(
    name: &str,
    not_before: u64,
    not_after: u64,
    public_key: &[u8; 32],
    body: &Body,
) -> Result<()> {
    if not_after <= not_before {
        return Err(Error::Encoding("invalid validity interval"));
    }
    match body {
        Body::Ca {
            allowed_subnets, ..
        } => {
            if name.is_empty() || name.len() > 63 || name.chars().any(char::is_control) {
                return Err(Error::Encoding("invalid CA name"));
            }
            VerifyingKey::from_bytes(public_key).map_err(|_| Error::CaPublicKey)?;
            if allowed_subnets.len() > MAX_SUBNETS
                || allowed_subnets
                    .iter()
                    .any(|subnet| subnet.addr() != subnet.network())
                || allowed_subnets.windows(2).any(|pair| pair[0] >= pair[1])
            {
                return Err(Error::Encoding(
                    "subnets must be canonical and strictly sorted",
                ));
            }
            Ok(())
        }
        Body::Node {
            routes,
            capabilities,
            ..
        } => {
            validate_node_name(name)?;
            if !is_contributory_public_key(public_key) {
                return Err(Error::Encoding("non-contributory X25519 public key"));
            }
            if !(1..=MAX_ROUTES).contains(&routes.len()) {
                return Err(Error::Encoding("node requires 1 to 255 routes"));
            }
            if !routes.iter().all(crate::valid_route) {
                return Err(Error::Encoding("routes must be canonical unicast prefixes"));
            }
            if routes
                .windows(2)
                .any(|pair| pair[0].broadcast() >= pair[1].addr())
            {
                return Err(Error::Encoding(
                    "routes must be disjoint and strictly sorted",
                ));
            }
            if capabilities & !crate::KNOWN_CAPS_V1 != 0 {
                return Err(Error::Encoding("unknown v1 node capability"));
            }
            Ok(())
        }
    }
}

fn write_string(bytes: &mut Vec<u8>, string: &str) {
    bytes.push(string.len() as u8);
    bytes.extend_from_slice(string.as_bytes());
}

fn write_ip(bytes: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => {
            bytes.push(4);
            bytes.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes.push(6);
            bytes.extend_from_slice(&ip.octets());
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn read(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .0
            .split_at_checked(len)
            .ok_or(Error::Encoding("truncated certificate"))?;
        self.0 = tail;
        Ok(head)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self
            .read(N)?
            .try_into()
            .expect("read returns exactly N bytes"))
    }

    fn read_byte(&mut self) -> Result<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_count(&mut self, min: usize, max: usize) -> Result<usize> {
        let count = usize::from(self.read_byte()?);
        if (min..=max).contains(&count) {
            Ok(count)
        } else {
            Err(Error::Encoding("field length is out of range"))
        }
    }

    fn read_string(&mut self, max_len: usize) -> Result<&'a str> {
        let len = self.read_count(1, max_len)?;
        std::str::from_utf8(self.read(len)?).map_err(|_| Error::Encoding("invalid UTF-8"))
    }

    fn read_networks(&mut self, min: usize, max: usize) -> Result<Vec<IpNet>> {
        (0..self.read_count(min, max)?)
            .map(|_| {
                IpNet::new(self.read_ip()?, self.read_byte()?)
                    .map_err(|_| Error::Encoding("invalid subnet prefix length"))
            })
            .collect()
    }

    fn read_ip(&mut self) -> Result<IpAddr> {
        match self.read_byte()? {
            4 => Ok(Ipv4Addr::from(self.read_array::<4>()?).into()),
            6 => Ok(Ipv6Addr::from(self.read_array::<16>()?).into()),
            _ => Err(Error::Encoding("unknown IP address family")),
        }
    }
}
