use ssh_key::{HashAlg, PrivateKey};

use super::{GeneratedKey, KeyKind, describe, generate, parse_public};

#[test]
fn an_ed25519_key_round_trips_and_carries_its_comment() {
    let made = generate(KeyKind::Ed25519, "me@laptop", None).unwrap();

    let private = PrivateKey::from_openssh(made.private_openssh.as_bytes()).unwrap();
    assert!(!private.is_encrypted());
    assert_eq!(private.comment().to_string(), "me@laptop");
    assert!(made.public_line.starts_with("ssh-ed25519 "));
    assert!(made.public_line.ends_with(" me@laptop"));
    assert!(made.fingerprint.starts_with("SHA256:"));
    assert_eq!(parse_public(&made.public_line).unwrap().key_data(), private.public_key().key_data());
}

#[test]
fn a_passphrase_encrypts_the_private_key_and_only_it_opens_it() {
    let made = generate(KeyKind::Ed25519, "c", Some("correct horse")).unwrap();

    let private = PrivateKey::from_openssh(made.private_openssh.as_bytes()).unwrap();
    assert!(private.is_encrypted());
    assert!(private.decrypt("wrong").is_err());
    let opened = private.decrypt("correct horse").unwrap();
    assert_eq!(opened.fingerprint(HashAlg::Sha256).to_string(), made.fingerprint);
}

#[test]
fn an_empty_passphrase_means_no_encryption() {
    let made = generate(KeyKind::Ed25519, "c", Some("")).unwrap();

    assert!(!PrivateKey::from_openssh(made.private_openssh.as_bytes()).unwrap().is_encrypted());
}

#[test]
fn an_rsa_key_of_the_requested_size_is_made() {
    let made = generate(KeyKind::Rsa3072, "c", None).unwrap();

    assert!(made.public_line.starts_with("ssh-rsa "));
    let private = PrivateKey::from_openssh(made.private_openssh.as_bytes()).unwrap();
    let bits = private.key_data().rsa().unwrap().public().n().as_bytes().len() * 8;
    assert!((3072..=3080).contains(&bits), "{bits}");
}

#[test]
fn text_that_is_not_a_public_key_is_refused() {
    assert!(parse_public("hello").is_err());
    assert!(parse_public("").is_err());
}

#[test]
fn the_debug_form_never_shows_the_private_key() {
    let made: GeneratedKey = generate(KeyKind::Ed25519, "c", None).unwrap();

    let shown = format!("{made:?}");
    assert!(!shown.contains("PRIVATE"), "{shown}");
    assert!(!shown.contains(made.private_openssh.lines().nth(1).unwrap()), "{shown}");
    assert!(shown.contains(&made.fingerprint));
}

#[test]
fn a_description_gives_algorithm_fingerprint_and_comment() {
    let made = generate(KeyKind::Ed25519, "note", None).unwrap();

    let info = describe(&parse_public(&made.public_line).unwrap());

    assert_eq!(info.algorithm, "ssh-ed25519");
    assert_eq!(info.fingerprint, made.fingerprint);
    assert_eq!(info.comment, "note");
}
