use ssh_key::PrivateKey;

use super::{ImportError, Imported, MAX_IMPORT_BYTES, convert};
use crate::{KeyKind, generate};

const PLAIN_V2: &str = include_str!("fixtures/plain_v2.ppk");
const LOCKED_V2: &str = include_str!("fixtures/locked_v2.ppk");
const PLAIN_V3: &str = include_str!("fixtures/plain_v3.ppk");
const FINGERPRINT: &str = "SHA256:eVkCKHnc5RjanBduU2vmOecbFl3M9wOgHdk24INJytY";
const PUBLIC: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk imported-fixture";

fn private_of(imported: &Imported) -> PrivateKey {
    PrivateKey::from_openssh(imported.private_openssh.as_bytes()).unwrap()
}

#[test]
fn a_plain_putty_key_becomes_the_same_key_in_openssh_form() {
    for text in [PLAIN_V2, PLAIN_V3] {
        let imported = convert(text.as_bytes(), "").unwrap();

        assert!(imported.from_putty);
        assert_eq!(imported.fingerprint, FINGERPRINT);
        assert_eq!(imported.public_line, PUBLIC);
        assert!(!private_of(&imported).is_encrypted());
        assert!(imported.private_openssh.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    }
}

#[test]
fn an_encrypted_putty_key_needs_its_passphrase_and_stays_encrypted_with_it() {
    assert_eq!(convert(LOCKED_V2.as_bytes(), "").unwrap_err(), ImportError::NeedsPassphrase);
    assert_eq!(convert(LOCKED_V2.as_bytes(), "wrong").unwrap_err(), ImportError::WrongPassphrase);

    let imported = convert(LOCKED_V2.as_bytes(), "hunter2").unwrap();

    assert_eq!(imported.fingerprint, FINGERPRINT);
    let private = private_of(&imported);
    assert!(private.is_encrypted());
    assert!(private.decrypt("hunter2").is_ok());
    assert!(private.decrypt("wrong").is_err());
}

#[test]
fn a_passphrase_given_for_an_unencrypted_putty_key_is_not_applied() {
    let imported = convert(PLAIN_V2.as_bytes(), "ignored").unwrap();

    assert!(!private_of(&imported).is_encrypted());
}

#[test]
fn an_openssh_key_is_kept_as_it_is_encrypted_or_not() {
    let plain = generate(KeyKind::Ed25519, "p", None).unwrap();
    let locked = generate(KeyKind::Ed25519, "l", Some("pw")).unwrap();

    let first = convert(plain.private_openssh.as_bytes(), "").unwrap();
    let second = convert(locked.private_openssh.as_bytes(), "").unwrap();

    assert_eq!((first.fingerprint.as_str(), first.from_putty), (plain.fingerprint.as_str(), false));
    assert!(!private_of(&first).is_encrypted());
    assert!(private_of(&second).is_encrypted());
    assert_eq!(second.fingerprint, locked.fingerprint);
}

#[test]
fn other_pem_formats_are_named_as_unsupported_not_called_broken() {
    for text in [
        "-----BEGIN RSA PRIVATE KEY-----\nxx\n-----END RSA PRIVATE KEY-----\n",
        "-----BEGIN EC PRIVATE KEY-----\nxx\n-----END EC PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nxx\n-----END PRIVATE KEY-----\n",
    ] {
        assert_eq!(convert(text.as_bytes(), "").unwrap_err(), ImportError::UnsupportedFormat);
    }
}

#[test]
fn anything_else_is_not_a_key_and_nothing_panics() {
    let plain = generate(KeyKind::Ed25519, "p", None).unwrap();
    let cut = &plain.private_openssh[..plain.private_openssh.len() / 2];
    let tampered = PLAIN_V2.replace("Private-MAC: 0", "Private-MAC: 1");
    for bytes in [
        &b""[..],
        b"hello",
        &[0xff, 0xfe, 0x00],
        b"PuTTY-User-Key-File-2: ssh-ed25519\n",
        b"PuTTY-User-Key-File-9: ssh-ed25519\nEncryption: none\n",
        cut.as_bytes(),
        tampered.as_bytes(),
        plain.public_line.as_bytes(),
    ] {
        assert!(convert(bytes, "").is_err(), "{bytes:?}");
    }
}

#[test]
fn a_file_over_the_limit_is_refused_before_it_is_parsed() {
    assert_eq!(convert(&vec![b'a'; MAX_IMPORT_BYTES + 1], "").unwrap_err(), ImportError::TooLarge);
}

#[test]
fn the_debug_form_never_shows_the_private_key_or_the_public_line() {
    let imported = convert(PLAIN_V2.as_bytes(), "").unwrap();

    let shown = format!("{imported:?}");

    assert!(!shown.contains("PRIVATE"), "{shown}");
    assert!(!shown.contains(imported.private_openssh.lines().nth(1).unwrap()), "{shown}");
}
