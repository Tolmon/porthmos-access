use anyhow::{Result, anyhow};
use ssh_key::private::RsaKeypair;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Ed25519,
    Rsa3072,
    Rsa4096,
}

pub struct GeneratedKey {
    pub private_openssh: Zeroizing<String>,
    pub public_line: String,
    pub fingerprint: String,
}

impl std::fmt::Debug for GeneratedKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("GeneratedKey").field("fingerprint", &self.fingerprint).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicInfo {
    pub algorithm: String,
    pub fingerprint: String,
    pub comment: String,
}

pub fn generate(kind: KeyKind, comment: &str, passphrase: Option<&str>) -> Result<GeneratedKey> {
    let mut rng = rand::rng();
    let mut key = match kind {
        KeyKind::Ed25519 => PrivateKey::random(&mut rng, Algorithm::Ed25519)?,
        KeyKind::Rsa3072 => PrivateKey::from(RsaKeypair::random(&mut rng, 3072)?),
        KeyKind::Rsa4096 => PrivateKey::from(RsaKeypair::random(&mut rng, 4096)?),
    };
    key.set_comment(comment);
    let public = key.public_key().clone();
    let stored = match passphrase.filter(|phrase| !phrase.is_empty()) {
        Some(phrase) => key.encrypt(&mut rng, phrase)?,
        None => key,
    };
    Ok(GeneratedKey {
        private_openssh: stored.to_openssh(LineEnding::LF)?,
        public_line: public.to_openssh()?,
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
    })
}

pub fn parse_public(line: &str) -> Result<PublicKey> {
    let line = line.trim();
    if line.chars().any(char::is_control) {
        return Err(anyhow!("not a public key: it must be a single line"));
    }
    PublicKey::from_openssh(line).map_err(|err| anyhow!("not a public key: {err}"))
}

pub fn describe(key: &PublicKey) -> PublicInfo {
    PublicInfo {
        algorithm: key.algorithm().to_string(),
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        comment: key.comment().to_string(),
    }
}

#[cfg(test)]
mod tests;
