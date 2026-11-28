use super::{MAX_NAME_CHARS, NameProblem, name_problem};

#[test]
fn ordinary_file_names_are_accepted() {
    for name in ["id_ed25519", "work-2026", "a.b", "K", "id_rsa_github"] {
        assert_eq!(name_problem(name), None, "{name}");
    }
}

#[test]
fn anything_that_could_leave_the_ssh_folder_or_hide_is_refused() {
    for (name, problem) in [
        ("", NameProblem::Empty),
        ("../x", NameProblem::BadCharacter),
        ("a/b", NameProblem::BadCharacter),
        ("a\\b", NameProblem::BadCharacter),
        ("a b", NameProblem::BadCharacter),
        ("a\u{0}b", NameProblem::BadCharacter),
        ("\u{3b1}", NameProblem::BadCharacter),
        (".hidden", NameProblem::BadStart),
        ("..", NameProblem::BadStart),
        ("-flag", NameProblem::BadStart),
        ("key.pub", NameProblem::EndsInPub),
    ] {
        assert_eq!(name_problem(name), Some(problem), "{name:?}");
    }
}

#[test]
fn the_length_limit_counts_characters() {
    assert_eq!(name_problem(&"a".repeat(MAX_NAME_CHARS)), None);
    assert_eq!(name_problem(&"a".repeat(MAX_NAME_CHARS + 1)), Some(NameProblem::TooLong));
}
