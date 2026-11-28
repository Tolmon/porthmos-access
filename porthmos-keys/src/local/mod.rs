use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use ssh_key::PrivateKey;
use zeroize::Zeroizing;

use crate::{GeneratedKey, NameProblem, PublicInfo, describe, name_problem, parse_public};

const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;
const MAX_LISTED: usize = 200;
const PUBLIC_EXTENSION: &str = "pub";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateState {
    Missing,
    Plain,
    Encrypted,
    OtherFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalKey {
    pub name: String,
    pub private_path: PathBuf,
    pub public_line: String,
    pub info: PublicInfo,
    pub private: PrivateState,
}

#[derive(Debug)]
pub enum SaveError {
    Name(NameProblem),
    Exists(PathBuf),
    Io(io::Error),
}

impl std::fmt::Display for SaveError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SaveError::Name(problem) => write!(formatter, "invalid key file name: {problem:?}"),
            SaveError::Exists(path) => write!(formatter, "{} already exists", path.display()),
            SaveError::Io(err) => write!(formatter, "{err}"),
        }
    }
}

impl std::error::Error for SaveError {}

impl From<io::Error> for SaveError {
    fn from(err: io::Error) -> Self {
        SaveError::Io(err)
    }
}

fn read_capped(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    let file = fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= MAX_KEY_FILE_BYTES).then_some(bytes)
}

fn private_state(path: &Path) -> PrivateState {
    if !path.exists() {
        return PrivateState::Missing;
    }
    let Some(bytes) = read_capped(path) else {
        return PrivateState::OtherFormat;
    };
    match PrivateKey::from_openssh(&bytes[..]) {
        Ok(key) if key.is_encrypted() => PrivateState::Encrypted,
        Ok(_) => PrivateState::Plain,
        Err(_) => PrivateState::OtherFormat,
    }
}

pub fn scan(directory: &Path) -> Vec<LocalKey> {
    let Ok(read) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<LocalKey> = read
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == PUBLIC_EXTENSION))
        .filter_map(|public_path| {
            let name = public_path.file_stem()?.to_str()?.to_string();
            let text = String::from_utf8(read_capped(&public_path)?.to_vec()).ok()?;
            let line = text.lines().next()?.trim().to_string();
            let key = parse_public(&line).ok()?;
            let private_path = public_path.with_extension("");
            Some(LocalKey {
                name,
                private: private_state(&private_path),
                private_path,
                public_line: key.to_openssh().ok()?,
                info: describe(&key),
            })
        })
        .collect();
    found.sort_by(|left, right| left.name.cmp(&right.name));
    found.truncate(MAX_LISTED);
    found
}

fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn create_public(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
    options.open(path)
}

fn make_directory(directory: &Path) -> io::Result<()> {
    if directory.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(directory)
}

pub fn save(directory: &Path, name: &str, key: &GeneratedKey) -> Result<PathBuf, SaveError> {
    save_pair(directory, name, &key.private_openssh, &key.public_line)
}

pub fn save_pair(directory: &Path, name: &str, private_text: &str, public_line: &str) -> Result<PathBuf, SaveError> {
    if let Some(problem) = name_problem(name) {
        return Err(SaveError::Name(problem));
    }
    make_directory(directory)?;
    let private_path = directory.join(name);
    let public_path = directory.join(format!("{name}.{PUBLIC_EXTENSION}"));
    for path in [&private_path, &public_path] {
        if path.symlink_metadata().is_ok() {
            return Err(SaveError::Exists(path.clone()));
        }
    }
    let mut private = create_private(&private_path).map_err(|err| exists_or(err, &private_path))?;
    let written = private.write_all(private_text.as_bytes()).and_then(|()| private.sync_all());
    let public = written.and_then(|()| {
        let mut public = create_public(&public_path)?;
        public.write_all(public_line.as_bytes())?;
        public.write_all(b"\n")
    });
    if let Err(err) = public {
        let _ = fs::remove_file(&private_path);
        let _ = fs::remove_file(&public_path);
        return Err(SaveError::Io(err));
    }
    Ok(private_path)
}

fn exists_or(err: io::Error, path: &Path) -> SaveError {
    if err.kind() == io::ErrorKind::AlreadyExists { SaveError::Exists(path.to_path_buf()) } else { SaveError::Io(err) }
}

#[cfg(test)]
mod tests;
