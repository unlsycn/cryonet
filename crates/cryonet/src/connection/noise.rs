use snow::{
    Builder, Error,
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::{CryptoResolver, DefaultResolver, RingResolver},
    types::{Cipher, Dh, Hash, Random},
};

pub(crate) fn noise_builder() -> anyhow::Result<Builder<'static>> {
    Ok(Builder::with_resolver(
        "Noise_XX_25519_ChaChaPoly_BLAKE2s".parse()?,
        Box::new(Resolver),
    ))
}

struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        RingResolver.resolve_cipher(choice)
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        Some(Box::new(Contributory(DefaultResolver.resolve_dh(choice)?)))
    }
}

// snow's default 25519 implementation returns all-zero shared secrets as
// successful exchanges. Check every DH token, including ephemeral keys.
struct Contributory(Box<dyn Dh>);

impl Dh for Contributory {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn pub_len(&self) -> usize {
        self.0.pub_len()
    }
    fn priv_len(&self) -> usize {
        self.0.priv_len()
    }
    fn set(&mut self, key: &[u8]) {
        self.0.set(key);
    }
    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), Error> {
        self.0.generate(rng)
    }
    fn pubkey(&self) -> &[u8] {
        self.0.pubkey()
    }
    fn privkey(&self) -> &[u8] {
        self.0.privkey()
    }

    fn dh(&self, public: &[u8], out: &mut [u8]) -> Result<(), Error> {
        self.0.dh(public, out)?;
        if out[..self.dh_len()].iter().fold(0, |acc, byte| acc | byte) == 0 {
            return Err(Error::Dh);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_contributory_ephemeral_keys() {
        let mut responder = noise_builder()
            .unwrap()
            .local_private_key(&[7; 32])
            .unwrap()
            .build_responder()
            .unwrap();
        responder.read_message(&[0; 32], &mut []).unwrap();
        assert!(responder.write_message(&[], &mut [0; 256]).is_err());
    }
}
