use std::{
    fs,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use cryonet_cert::{Blocklist, CAPool, Certificate, IpNet, NodePrivateKey, unix_time};
use tokio::sync::watch;

#[derive(Clone)]
pub(crate) struct IdentityFiles {
    pub(crate) ca: PathBuf,
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) blocklist: Option<PathBuf>,
}

pub(crate) struct Identity {
    pub(crate) cert: Certificate,
    pub(crate) key: NodePrivateKey,
    pub(crate) pool: CAPool,
    pub(crate) blocklist: Blocklist,
}

impl Identity {
    fn load(files: &IdentityFiles, networks: &[IpNet]) -> Result<Self> {
        let pool = CAPool::from_pem(&read(&files.ca)?)
            .with_context(|| format!("invalid CA pool {}", files.ca.display()))?;
        let cert = Certificate::from_pem(&read(&files.cert)?)
            .with_context(|| format!("invalid certificate {}", files.cert.display()))?;
        let key = NodePrivateKey::from_pem(&read(&files.key)?)
            .with_context(|| format!("invalid private key {}", files.key.display()))?;
        let blocklist = match &files.blocklist {
            Some(path) => Blocklist::parse(&read(path)?)
                .with_context(|| format!("invalid blocklist {}", path.display()))?,
            None => Blocklist::default(),
        };
        let now = unix_time()?;
        cert.validate_local_key(&key, now)?;
        pool.verify_node(&cert, &blocklist, now)
            .context("local certificate is not trusted by the configured CA pool")?;
        ensure!(
            cert.routes().iter().any(|route| networks
                .iter()
                .any(|net| net.contains(route) || route.contains(net))),
            "no certified route intersects --network-cidr"
        );
        Ok(Self {
            cert,
            key,
            pool,
            blocklist,
        })
    }

    pub(crate) fn verify_peer_bytes(&self, bytes: &[u8]) -> Result<Certificate> {
        Ok(self
            .pool
            .verify_node_cert(bytes, &self.blocklist, unix_time()?)?)
    }

    pub(crate) fn verify_peer(&self, cert: &Certificate) -> Result<()> {
        Ok(self.pool.verify_node(cert, &self.blocklist, unix_time()?)?)
    }
}

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))
}

#[derive(Clone)]
pub(crate) struct IdentityStore {
    files: Arc<IdentityFiles>,
    networks: Arc<[IpNet]>,
    current: watch::Sender<Arc<Identity>>,
    pub(crate) network_id: Arc<str>,
    pub(crate) process_boot_id: NonZeroU64,
}

impl IdentityStore {
    pub(crate) fn load(
        files: IdentityFiles,
        network_id: String,
        networks: Arc<[IpNet]>,
    ) -> Result<Self> {
        ensure!(
            u16::try_from(network_id.len()).is_ok(),
            "--network-id exceeds 65535 bytes"
        );
        let identity = Identity::load(&files, &networks)?;
        Ok(Self {
            networks,
            files: Arc::new(files),
            current: watch::Sender::new(Arc::new(identity)),
            network_id: network_id.into(),
            process_boot_id: rand::random(),
        })
    }

    pub(crate) fn snapshot(&self) -> Arc<Identity> {
        self.current.borrow().clone()
    }

    /// Every successful reload publishes one complete credential and trust snapshot.
    /// FullMesh revalidates pending and active peers on change, then compares the
    /// local certificate fingerprint to decide whether to initiate rekey or
    /// send an authenticated SessionRequest to the designated initiator.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<Identity>> {
        self.current.subscribe()
    }

    pub(crate) async fn reload(&self) -> Result<()> {
        let files = self.files.clone();
        let networks = self.networks.clone();
        let next = tokio::task::spawn_blocking(move || Identity::load(&files, &networks)).await??;
        let old = self.snapshot();
        ensure!(
            next.cert.name() == old.cert.name(),
            "certificate name changed"
        );
        self.current.send_replace(Arc::new(next));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryonet_cert::{CaPrivateKey, NodeClaims};

    #[tokio::test]
    async fn reload_accepts_new_prefixes_and_families_but_keeps_name_and_network_scope()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let files = IdentityFiles {
            ca: dir.path().join("ca"),
            cert: dir.path().join("cert"),
            key: dir.path().join("key"),
            blocklist: None,
        };
        let now = unix_time()?;
        let signer = CaPrivateKey::generate()?;
        let ca = Certificate::new_ca(
            "ca".into(),
            now,
            now + 3600,
            vec!["10.0.0.0/8".parse()?, "fd00::/8".parse()?],
            0,
            &signer,
        )?;
        let key = NodePrivateKey::generate()?;
        fs::write(&files.ca, ca.to_pem())?;
        fs::write(&files.key, key.to_pem().as_bytes())?;
        let issue = |name: &str, routes: &[&str]| -> Result<()> {
            let cert = Certificate::sign_node(
                NodeClaims {
                    name: name.into(),
                    not_before: now,
                    not_after: now + 1800,
                    public_key: key.public_key().to_bytes(),
                    routes: routes.iter().map(|s| s.parse()).collect::<Result<_, _>>()?,
                    capabilities: 0,
                },
                &ca,
                &signer,
            )?;
            fs::write(&files.cert, cert.to_pem())?;
            Ok(())
        };

        issue("host", &["fd00::/48"])?;
        let v4 = "10.0.0.0/24".parse()?;
        let v6 = "fd00:0:0:1::/64".parse()?;
        let load = |nets| IdentityStore::load(files.clone(), "test".into(), nets);
        assert!(load([v4].into()).is_err());
        load([v6].into())?;
        let store = load([v4, v6].into())?;
        issue("host", &["10.0.0.33/32"])?;
        store.reload().await?;
        issue("host", &["10.0.0.33/32", "10.0.0.12/32"])?;
        store.reload().await?;
        let current = store.snapshot();
        assert!(current.cert.allows("10.0.0.12".parse()?));
        for (name, route) in [("other", "10.0.0.12/32"), ("host", "fd01::/48")] {
            issue(name, &[route])?;
            assert!(store.reload().await.is_err());
            assert_eq!(
                current.cert.fingerprint(),
                store.snapshot().cert.fingerprint()
            );
        }
        Ok(())
    }
}
