use super::{add, entries, remove};
use crate::{KeyKind, generate};

fn key(comment: &str) -> (String, String) {
    let made = generate(KeyKind::Ed25519, comment, None).unwrap();
    (made.public_line, made.fingerprint)
}

#[test]
fn entries_list_every_key_with_its_options_and_skip_comments_and_blanks() {
    let (one, one_print) = key("one");
    let (two, _) = key("two words");
    let text = format!("# a note\n\n{one}\ncommand=\"echo hi there\",no-pty {two}\nnot a key at all\n");

    let found = entries(&text);

    assert_eq!(found.len(), 2);
    assert_eq!((found[0].comment.as_str(), found[0].options.as_str()), ("one", ""));
    assert_eq!(found[0].fingerprint, one_print);
    assert_eq!(found[0].algorithm, "ssh-ed25519");
    assert_eq!(found[1].options, "command=\"echo hi there\",no-pty");
    assert_eq!(found[1].comment, "two words");
}

#[test]
fn adding_appends_one_line_and_keeps_everything_else() {
    let (existing, _) = key("old");
    let (new, _) = key("new");
    let text = format!("# keep me\n{existing}");

    let next = add(&text, &new).unwrap().unwrap();

    assert_eq!(next, format!("# keep me\n{existing}\n{new}\n"));
}

#[test]
fn adding_to_an_empty_file_makes_a_one_line_file() {
    let (new, _) = key("new");

    assert_eq!(add("", &new).unwrap().unwrap(), format!("{new}\n"));
}

#[test]
fn adding_a_key_already_there_changes_nothing_even_with_options_or_another_comment() {
    let made = generate(KeyKind::Ed25519, "first", None).unwrap();
    let blob = made.public_line.split(' ').nth(1).unwrap().to_string();
    let text = format!("no-pty ssh-ed25519 {blob} renamed\n");

    assert_eq!(add(&text, &made.public_line).unwrap(), None);
}

#[test]
fn a_line_that_is_not_a_key_is_refused_and_a_newline_cannot_smuggle_a_second_entry() {
    assert!(add("", "hello").is_err());
    let (good, _) = key("good");
    let (other, _) = key("other");

    assert!(add("", &format!("{good}\n{other}")).is_err());
    assert!(add("", &format!("{good}\r{other}")).is_err());
    assert!(add("", &format!("{good}\0")).is_err());
}

#[test]
fn removing_drops_only_the_matching_lines_and_leaves_the_rest_byte_for_byte() {
    let (one, one_print) = key("one");
    let (two, _) = key("two");
    let text = format!("# top\n{one}\n  {two}  \r\nodd line\n");

    let (kept, removed) = remove(&text, &one_print);

    assert_eq!(removed, 1);
    assert_eq!(kept, format!("# top\n  {two}  \r\nodd line\n"));
}

#[test]
fn removing_an_unknown_fingerprint_changes_nothing() {
    let (one, _) = key("one");
    let text = format!("{one}\n");

    assert_eq!(remove(&text, "SHA256:nope"), (text, 0));
}

#[test]
fn a_file_without_a_final_newline_stays_that_way_when_a_line_is_removed() {
    let (one, one_print) = key("one");
    let (two, _) = key("two");
    let text = format!("{one}\n{two}");

    assert_eq!(remove(&text, &one_print), (two, 1));
}
