pub const MAX_NAME_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameProblem {
    Empty,
    TooLong,
    BadCharacter,
    BadStart,
    EndsInPub,
}

pub fn name_problem(name: &str) -> Option<NameProblem> {
    if name.is_empty() {
        return Some(NameProblem::Empty);
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Some(NameProblem::TooLong);
    }
    if !name.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')) {
        return Some(NameProblem::BadCharacter);
    }
    if name.starts_with(['.', '-']) {
        return Some(NameProblem::BadStart);
    }
    name.ends_with(".pub").then_some(NameProblem::EndsInPub)
}

#[cfg(test)]
mod tests;
