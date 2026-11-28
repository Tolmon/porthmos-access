use rand::rng;
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use zeroize::Zeroizing;

pub const MAX_IMPORT_BYTES: usize = 64 * 1024;

const PPK_MARKER: &str = "PuTTY-User-Key-File-";
const PPK_NO_ENCRYPTION: &str = "Encryption: none";
const FOREIGN_PEM_MARKERS: [&str; 3] = ["BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY", "BEGIN PRIVATE KEY"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportError {
    TooLarge,
    NotAKey,
    UnsupportedFormat,
    NeedsPassphrase,
    WrongPassphrase,
}

pub struct Imported {
    pub private_openssh: Zeroizing<String>,
    pub public_line: String,
    pub fingerprint: String,
    pub from_putty: bool,
}

impl std::fmt::Debug for Imported {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Imported")
            .field("fingerprint", &self.fingerprint)
            .field("from_putty", &self.from_putty)
            .finish_non_exhaustive()
    }
}

fn finish(key: PrivateKey, from_putty: bool) -> Result<Imported, ImportError> {
    let public = key.public_key();
    Ok(Imported {
        public_line: public.to_openssh().map_err(|_| ImportError::NotAKey)?,
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        private_openssh: key.to_openssh(LineEnding::LF).map_err(|_| ImportError::NotAKey)?,
        from_putty,
    })
}

fn from_putty(text: &str, passphrase: &str) -> Result<Imported, ImportError> {
    let encrypted = !text.lines().any(|line| line.trim() == PPK_NO_ENCRYPTION);
    if encrypted && passphrase.is_empty() {
        return Err(ImportError::NeedsPassphrase);
    }
    let supplied = (!passphrase.is_empty()).then(|| passphrase.to_string());
    let key = PrivateKey::from_ppk(text, supplied)
        .map_err(|_| if encrypted { ImportError::WrongPassphrase } else { ImportError::NotAKey })?;
    let stored = if encrypted { key.encrypt(&mut rng(), passphrase).map_err(|_| ImportError::NotAKey)? } else { key };
    finish(stored, true)
}

pub fn convert(bytes: &[u8], passphrase: &str) -> Result<Imported, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::NotAKey)?;
    if text.trim_start().starts_with(PPK_MARKER) {
        return from_putty(text, passphrase);
    }
    if FOREIGN_PEM_MARKERS.iter().any(|marker| text.contains(marker)) {
        return Err(ImportError::UnsupportedFormat);
    }
    finish(PrivateKey::from_openssh(text).map_err(|_| ImportError::NotAKey)?, false)
}

#[cfg(test)]
mod tests;
