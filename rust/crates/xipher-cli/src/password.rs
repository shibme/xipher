//! Says what is wrong with a new password. Whoever has a public key can try passwords, as many as they want.
//!
//! The app has the same rule in `web/app/password.ts`. The examples in `testdata/passwords.json` have to mean the same
//! in both.

use std::collections::HashSet;

/// Too common to be the only words in a password.
const WORDS: &str = "access account admin administrator america andrew android angel apple april arsenal ashley august autumn baby backup banana barcelona baseball basketball batman berlin black blue buster butterfly change changeme charlie cheese chelsea chocolate company computer cookie daniel database december default demo diamond dragon eagle example facebook family father february ferrari flower football freedom friday george germany ginger golden google green guest happy heaven hello hockey hunter iloveyou india instagram internet iphone january jennifer jessica jesus jordan july june killer letmein liverpool login london love lucky madrid manager march master matrix mercedes michael michelle microsoft monday money monkey motdepasse mother mustang my new ninja november october office orange paris parola pass passwd password passwort pepper phoenix pokemon porsche prince princess private purple robert root samsung saturday secret secure security senha september server shadow silver soccer spiderman spring star starwars summer sunday sunshine superman support system team temp test testing texas the thomas thursday tiger trustno tuesday user wednesday welcome whatever white william windows winter xipher yellow you your";

/// Letters that lie next to each other, on the keyboards of several countries or in the alphabet.
const ROWS: &str = "abcdefghijklmnopqrstuvwxyz qwertyuiop asdfghjkl zxcvbnm qwertzuiop yxcvbnm azertyuiop qsdfghjklm wxcvbn 1q2w3e4r5t6y7u8i9o0p 1q2w3e4r5t6z7u8i9o0p qaz wsx edc rfv tgb yhn ujm";
/// Shorter parts of a row are also in ordinary words.
const SHORTEST_ROW: usize = 3;

#[derive(Debug, PartialEq)]
enum Problem {
    Short,
    Few,
    Numbers,
    Common,
}

impl Problem {
    fn explain(&self) -> &'static str {
        match self {
            Self::Short => {
                "the password is too short. Take at least 15 characters, or at least 10 with a capital letter, a small letter, a number and something else"
            }
            Self::Few => "the password has fewer than 5 different characters",
            Self::Numbers => "the password only has numbers and signs",
            Self::Common => {
                "the password is easy to guess, because it only has common words or rows of the keyboard, and numbers or signs"
            }
        }
    }
}

/// Refuses a weak password, unless somebody has said that it is fine.
pub(crate) fn check(password: &str, ignore_policy: bool) -> Result<(), String> {
    // For `encrypt`, spaces around a password don't count, but for `decrypt` they do.
    if password.trim() != password {
        return Err("the password starts or ends with a space".into());
    }
    match find_problem(password) {
        Some(problem) if !ignore_policy => Err(format!(
            "{}. To use it anyway, add --ignore-password-policy",
            problem.explain()
        )),
        _ => Ok(()),
    }
}

fn find_problem(password: &str) -> Option<Problem> {
    let letters: Vec<char> = password.chars().collect();
    let has = |is_one: fn(char) -> bool| letters.iter().any(|letter| is_one(*letter));
    let is_mixed = has(char::is_uppercase)
        && has(char::is_lowercase)
        && has(char::is_numeric)
        && has(|c| !c.is_uppercase() && !c.is_lowercase() && !c.is_numeric());
    if letters.len() < if is_mixed { 10 } else { 15 } {
        Some(Problem::Short)
    } else if letters.iter().collect::<HashSet<_>>().len() < 5 {
        Some(Problem::Few)
    } else if !has(char::is_alphabetic) {
        Some(Problem::Numbers)
    } else if is_common(&letters) {
        Some(Problem::Common)
    } else {
        None
    }
}

/// Whether every letter belongs to a common word or to a row.
fn is_common(letters: &[char]) -> bool {
    let words: Vec<Vec<char>> = WORDS
        .split(' ')
        .map(|word| word.chars().collect())
        .collect();
    let rows: Vec<Vec<char>> = ROWS
        .split(' ')
        .flat_map(|row| [row.chars().collect(), row.chars().rev().collect()])
        .collect();
    let mut is_known = vec![false; letters.len()];
    for start in 0..letters.len() {
        let same = |known: &[char]| {
            let pairs = letters[start..].iter().zip(known);
            pairs
                .take_while(|(c, letter)| stands_for(**c, **letter))
                .count()
        };
        let longest_word = words.iter().filter(|word| same(word) == word.len());
        let longest_word = longest_word.map(Vec::len).max().unwrap_or(0);
        let parts = rows
            .iter()
            .flat_map(|row| (0..row.len()).map(|from| &row[from..]));
        let longest_row = parts.map(same).max().unwrap_or(0);
        let length = if longest_row < SHORTEST_ROW {
            longest_word
        } else {
            longest_word.max(longest_row)
        };
        is_known[start..start + length].fill(true);
    }
    let mut all = letters.iter().zip(is_known);
    all.all(|(letter, is_known)| is_known || !letter.is_alphabetic())
}

/// Many people write a number or a sign in place of a letter.
fn stands_for(c: char, letter: char) -> bool {
    c.to_ascii_lowercase() == letter
        || match letter {
            'a' => "4@",
            'b' => "8",
            'e' => "3",
            'g' => "69",
            'i' | 'l' => "1!|",
            'o' => "0",
            's' => "5$",
            't' => "7+",
            'z' => "2",
            _ => "",
        }
        .contains(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn the_examples_mean_the_same_as_in_the_app() {
        let examples = include_str!("../../../../testdata/passwords.json");
        let examples: Value = serde_json::from_str(examples).unwrap();
        for password in examples["good"].as_array().unwrap() {
            let password = password.as_str().unwrap();
            assert_eq!(find_problem(password), None, "{password}");
        }
        for (password, problem) in examples["bad"].as_object().unwrap() {
            let found = find_problem(password).map(|found| format!("{found:?}").to_lowercase());
            assert_eq!(found.as_deref(), problem.as_str(), "{password}");
        }
    }
}
