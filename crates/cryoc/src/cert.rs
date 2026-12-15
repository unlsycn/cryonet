use std::{
    fs::{self, Permissions},
    io::{self, Write},
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use clap::{ArgGroup, Subcommand, ValueEnum};
use cryonet_cert::{
    Blocklist, Body, CAPool, CaPrivateKey, Certificate, IpNet, NodeClaims, NodePrivateKey,
    NodePublicKey, derive_interface_name, format_fingerprint, format_node_id, unix_time,
    validate_interface_prefix,
};
use serde_json::{Value, json};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, ValueEnum)]
#[repr(u64)]
pub(super) enum Capabilities {
    None = 0,
    Relay = cryonet_cert::CAP_RELAY,
}

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Create a self-signed root CA.
    Ca {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "8760h", value_parser = humantime::parse_duration)]
        duration: Duration,
        #[arg(long, value_delimiter = ',', default_value = "0.0.0.0/0,::/0")]
        subnets: Vec<IpNet>,
        #[arg(long, value_enum, default_value = "relay")]
        caps: Capabilities,
        #[arg(long)]
        out_crt: PathBuf,
        #[arg(long)]
        out_key: PathBuf,
    },
    /// Generate a node keypair for offline signing.
    Keygen {
        #[arg(long)]
        out_key: PathBuf,
        #[arg(long)]
        out_pub: PathBuf,
    },
    /// Issue a node certificate with a CA.
    #[command(group(ArgGroup::new("node-key").required(true).args(["in_pub", "out_key"])))]
    Sign {
        #[arg(long)]
        ca_crt: PathBuf,
        #[arg(long)]
        ca_key: PathBuf,
        #[arg(long)]
        name: String,
        /// Authorized IPv4 or IPv6 address or CIDR. Repeat for each route.
        #[arg(long = "ip", required = true, value_parser = route, value_name = "IP_OR_CIDR")]
        routes: Vec<IpNet>,
        #[arg(long, value_enum, default_value = "none")]
        caps: Capabilities,
        #[arg(long, default_value = "4320h", value_parser = humantime::parse_duration)]
        duration: Duration,
        #[arg(long)]
        in_pub: Option<PathBuf>,
        #[arg(long)]
        out_key: Option<PathBuf>,
        #[arg(long)]
        out_crt: PathBuf,
    },
    /// Display the details of a certificate.
    Inspect {
        #[arg(value_name = "CERT_PATH")]
        cert: PathBuf,
        #[arg(long)]
        json: bool,
        /// Prefix for per-peer TUN interfaces (1 to 11 lowercase ASCII letters or digits).
        #[arg(long, default_value = "cn")]
        interface_prefix: String,
    },
    /// Verify a node certificate against a CA bundle.
    Verify {
        #[arg(long)]
        ca: PathBuf,
        #[arg(long)]
        cert: PathBuf,
    },
}

pub(super) fn run(command: Command) -> Result<()> {
    match command {
        Command::Ca {
            name,
            duration,
            subnets,
            caps,
            out_crt,
            out_key,
        } => {
            let (not_before, not_after) = validity(duration)?;
            let key = CaPrivateKey::generate()?;
            let cert =
                Certificate::new_ca(name, not_before, not_after, subnets, caps as u64, &key)?;
            write_outputs(&[
                (&out_key, key.to_pem().as_bytes(), 0o600),
                (&out_crt, cert.to_pem().as_bytes(), 0o644),
            ])
        }
        Command::Keygen { out_key, out_pub } => {
            let key = NodePrivateKey::generate()?;
            write_outputs(&[
                (&out_key, key.to_pem().as_bytes(), 0o600),
                (&out_pub, key.public_key().to_pem().as_bytes(), 0o644),
            ])
        }
        Command::Sign {
            ca_crt,
            ca_key,
            name,
            routes,
            caps,
            duration,
            in_pub,
            out_key,
            out_crt,
        } => {
            let ca = read_cert(&ca_crt)?;
            let pem = Zeroizing::new(read(&ca_key)?);
            let ca_key = CaPrivateKey::from_pem(&pem)
                .with_context(|| format!("reading CA private key {}", ca_key.display()))?;
            let (not_before, not_after) = validity(duration)?;
            ca.validate_time(not_before)?;
            let generated = out_key
                .as_ref()
                .map(|_| NodePrivateKey::generate())
                .transpose()?;
            let public_key = if let Some(path) = in_pub {
                NodePublicKey::from_pem(&read(&path)?)
                    .with_context(|| format!("reading node public key {}", path.display()))?
            } else {
                generated.as_ref().context("missing node key")?.public_key()
            };
            let cert = Certificate::sign_node(
                NodeClaims {
                    name,
                    not_before,
                    not_after,
                    public_key: public_key.to_bytes(),
                    routes,
                    capabilities: caps as u64,
                },
                &ca,
                &ca_key,
            )?;
            let cert = cert.to_pem();
            if let (Some(path), Some(key)) = (out_key, generated) {
                write_outputs(&[
                    (&path, key.to_pem().as_bytes(), 0o600),
                    (&out_crt, cert.as_bytes(), 0o644),
                ])
            } else {
                write_outputs(&[(&out_crt, cert.as_bytes(), 0o644)])
            }
        }
        Command::Inspect {
            cert,
            json,
            interface_prefix,
        } => {
            validate_interface_prefix(&interface_prefix)?;
            inspect(&read_cert(&cert)?, json, &interface_prefix)
        }
        Command::Verify { ca, cert } => {
            let pool = CAPool::from_pem(&read(&ca)?)
                .with_context(|| format!("reading CA bundle {}", ca.display()))?;
            let node = read_cert(&cert)?;
            pool.verify_node(&node, &Blocklist::default(), unix_time()?)?;
            println!(
                "Verified {} ({})",
                node.name(),
                format_fingerprint(&node.fingerprint())
            );
            Ok(())
        }
    }
}

fn route(value: &str) -> Result<IpNet> {
    Ok(value
        .parse::<IpAddr>()
        .map(IpNet::from)
        .or_else(|_| value.parse())?)
}

fn validity(duration: Duration) -> Result<(u64, u64)> {
    ensure!(
        duration.as_secs() > 0 && duration.subsec_nanos() == 0,
        "certificate duration must be a positive whole number of seconds"
    );
    let now = unix_time()?;
    let expiration = now
        .checked_add(duration.as_secs())
        .context("certificate duration overflows")?;
    Ok((now, expiration))
}

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

fn read_cert(path: &Path) -> Result<Certificate> {
    Certificate::from_pem(&read(path)?)
        .with_context(|| format!("decoding certificate {}", path.display()))
}

fn write_outputs(outputs: &[(&Path, &[u8], u32)]) -> Result<()> {
    let mut staged = Vec::with_capacity(outputs.len());
    for &(path, contents, mode) in outputs {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let directory = parent
            .canonicalize()
            .with_context(|| format!("opening output directory {}", parent.display()))?;
        let name = path
            .file_name()
            .with_context(|| format!("invalid output path {}", path.display()))?;
        let destination = directory.join(name);
        ensure!(
            !staged.iter().any(|(_, path)| path == &destination),
            "output path {} is specified more than once",
            path.display()
        );
        match fs::symlink_metadata(&destination) {
            Ok(_) => bail!("output {} already exists", path.display()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("checking output {}", path.display()));
            }
        }
        let mut temporary = NamedTempFile::new_in(&directory)
            .with_context(|| format!("creating temporary file for {}", path.display()))?;
        temporary
            .write_all(contents)
            .with_context(|| format!("writing {}", path.display()))?;
        temporary
            .as_file()
            .set_permissions(Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions for {}", path.display()))?;
        staged.push((temporary, destination));
    }

    // Publish generated private keys before their dependent public outputs.
    for (temporary, destination) in staged {
        temporary
            .persist_noclobber(&destination)
            .with_context(|| format!("publishing {}", destination.display()))?;
    }
    Ok(())
}

fn inspect(cert: &Certificate, as_json: bool, prefix: &str) -> Result<()> {
    let mut fields = json!({
        "version": 1,
        "kind": match cert.body() { Body::Ca { .. } => "ca", Body::Node { .. } => "node" },
        "name": cert.name(),
        "not_before": cert.not_before(),
        "not_after": cert.not_after(),
        "public_key": format_fingerprint(cert.public_key()),
        "fingerprint": format_fingerprint(&cert.fingerprint()),
    });
    match cert.body() {
        Body::Ca {
            allowed_subnets,
            allowed_capabilities,
        } => {
            fields["allowed_subnets"] = json!(
                allowed_subnets
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            );
            fields["allowed_capabilities"] = json!(allowed_capabilities);
        }
        Body::Node {
            issuer,
            routes,
            capabilities,
        } => {
            fields["issuer"] = json!(format_fingerprint(issuer));
            fields["routes"] = json!(routes.iter().map(ToString::to_string).collect::<Vec<_>>());
            fields["capabilities"] = json!(capabilities);
            fields["node_id"] = json!(format_node_id(cert.node_id()));
            fields["interface_name"] = json!(derive_interface_name(prefix, cert.name())?);
        }
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&fields)?);
    } else if let Value::Object(fields) = fields {
        for (key, value) in fields {
            let label = key.replace('_', " ").to_uppercase();
            let display = match value {
                Value::String(text) => text,
                Value::Array(items) => super::join_or_dash(
                    &items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_owned))
                        .collect::<Vec<_>>(),
                ),
                value => value.to_string(),
            };
            println!("{label:<24}{display}");
        }
    }
    Ok(())
}
