use std::fs;

use super::{PrivateState, SaveError, save, scan};
use crate::{KeyKind, NameProblem, generate};

#[test]
fn saving_writes_a_private_key_only_the_owner_can_read_and_a_matching_public_file() {
    let dir = tempfile::tempdir().unwrap();
    let made = generate(KeyKind::Ed25519, "me", None).unwrap();

    let path = save(dir.path(), "work", &made).unwrap();

    assert_eq!(path, dir.path().join("work"));
    assert_eq!(fs::read_to_string(&path).unwrap(), *made.private_openssh);
    assert_eq!(fs::read_to_string(dir.path().join("work.pub")).unwrap(), format!("{}\n", made.public_line));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn saving_creates_a_missing_folder_private_to_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let made = generate(KeyKind::Ed25519, "me", None).unwrap();

    save(&dir.path().join(".ssh"), "id", &made).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(dir.path().join(".ssh")).unwrap().permissions().mode() & 0o777, 0o700);
    }
}

#[test]
fn saving_never_overwrites_either_file_and_leaves_the_existing_one_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let made = generate(KeyKind::Ed25519, "me", None).unwrap();
    fs::write(dir.path().join("a"), "mine").unwrap();
    fs::write(dir.path().join("b.pub"), "mine too").unwrap();

    assert!(matches!(save(dir.path(), "a", &made), Err(SaveError::Exists(_))));
    assert!(matches!(save(dir.path(), "b", &made), Err(SaveError::Exists(_))));

    assert_eq!(fs::read_to_string(dir.path().join("a")).unwrap(), "mine");
    assert_eq!(fs::read_to_string(dir.path().join("b.pub")).unwrap(), "mine too");
    assert!(!dir.path().join("a.pub").exists());
    assert!(!dir.path().join("b").exists());
}

#[cfg(unix)]
#[test]
fn saving_does_not_follow_a_symlink_planted_at_the_name() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("victim");
    fs::write(&target, "precious").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("link")).unwrap();
    let made = generate(KeyKind::Ed25519, "me", None).unwrap();

    assert!(matches!(save(dir.path(), "link", &made), Err(SaveError::Exists(_))));

    assert_eq!(fs::read_to_string(&target).unwrap(), "precious");
}

#[test]
fn a_bad_name_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let made = generate(KeyKind::Ed25519, "me", None).unwrap();

    assert!(matches!(save(dir.path(), "../escape", &made), Err(SaveError::Name(NameProblem::BadCharacter))));

    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn a_failed_public_write_removes_the_private_file_it_just_made() {
    let dir = tempfile::tempdir().unwrap();
    let made = generate(KeyKind::Ed25519, "me", None).unwrap();
    fs::create_dir(dir.path().join("x.pub")).unwrap();

    assert!(save(dir.path(), "x", &made).is_err());

    assert!(!dir.path().join("x").exists());
}

#[test]
fn scan_lists_keys_sorted_with_the_state_of_their_private_half() {
    let dir = tempfile::tempdir().unwrap();
    let plain = generate(KeyKind::Ed25519, "plain", None).unwrap();
    let locked = generate(KeyKind::Ed25519, "locked", Some("pw")).unwrap();
    let lone = generate(KeyKind::Ed25519, "lone", None).unwrap();
    save(dir.path(), "b_plain", &plain).unwrap();
    save(dir.path(), "a_locked", &locked).unwrap();
    fs::write(dir.path().join("c_lone.pub"), format!("{}\n", lone.public_line)).unwrap();

    let found = scan(dir.path());

    let summary: Vec<_> = found.iter().map(|key| (key.name.as_str(), key.private, key.info.comment.as_str())).collect();
    assert_eq!(
        summary,
        [
            ("a_locked", PrivateState::Encrypted, "locked"),
            ("b_plain", PrivateState::Plain, "plain"),
            ("c_lone", PrivateState::Missing, "lone"),
        ]
    );
    assert_eq!(found[1].info.fingerprint, plain.fingerprint);
    assert_eq!(found[1].private_path, dir.path().join("b_plain"));
}

#[test]
fn scan_marks_a_private_file_in_another_format_and_skips_junk_without_failing() {
    let dir = tempfile::tempdir().unwrap();
    let made = generate(KeyKind::Ed25519, "k", None).unwrap();
    fs::write(dir.path().join("old.pub"), format!("{}\n", made.public_line)).unwrap();
    fs::write(dir.path().join("old"), "-----BEGIN RSA PRIVATE KEY-----\nxx\n-----END RSA PRIVATE KEY-----\n").unwrap();
    fs::write(dir.path().join("junk.pub"), "not a key").unwrap();
    fs::write(dir.path().join("binary.pub"), [0xff, 0xfe, 0x00]).unwrap();
    fs::write(dir.path().join("known_hosts"), "host ssh-ed25519 AAAA").unwrap();
    fs::create_dir(dir.path().join("dir.pub")).unwrap();

    let found = scan(dir.path());

    assert_eq!(found.len(), 1);
    assert_eq!(found[0].private, PrivateState::OtherFormat);
}

#[test]
fn scan_of_a_missing_folder_is_empty_and_a_huge_file_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    assert!(scan(&dir.path().join("nope")).is_empty());
    fs::write(dir.path().join("big.pub"), vec![b'a'; 200_000]).unwrap();

    assert!(scan(dir.path()).is_empty());
}
