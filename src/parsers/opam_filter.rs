// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

//! Derives dependency flags from the `{...}` filter of an opam `depends:` entry.
//!
//! Reference: <https://opam.ocaml.org/doc/Manual.html#Filtered-package-formulas>

/// Variables that decide why a dependency is needed, rather than on which system.
const INTENT_VARIABLES: [&str; 4] = ["with-test", "with-doc", "with-dev-setup", "dev"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Not,
    Defined,
    And,
    Or,
    Open,
    Close,
    Relation(&'a str),
    Quoted(&'a str),
    Word(&'a str),
}

/// Ordered so that a conjunction takes the minimum and a disjunction the maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Truth {
    False,
    Unknown,
    True,
}

/// Whether a term keeps the dependency, both as written and under a negation.
#[derive(Debug, Clone, Copy)]
struct Term {
    holds: Truth,
    negation_holds: Truth,
}

impl Term {
    const UNKNOWN: Self = Self {
        holds: Truth::Unknown,
        negation_holds: Truth::Unknown,
    };

    /// A version constraint narrows the version, negated or not, and never drops the dependency.
    const CONSTRAINT: Self = Self {
        holds: Truth::True,
        negation_holds: Truth::True,
    };

    fn from_bool(value: bool) -> Self {
        let truth = |value| if value { Truth::True } else { Truth::False };
        Self {
            holds: truth(value),
            negation_holds: truth(!value),
        }
    }

    fn not(self) -> Self {
        Self {
            holds: self.negation_holds,
            negation_holds: self.holds,
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            holds: self.holds.min(other.holds),
            negation_holds: self.negation_holds.max(other.negation_holds),
        }
    }

    fn or(self, other: Self) -> Self {
        Self {
            holds: self.holds.max(other.holds),
            negation_holds: self.negation_holds.min(other.negation_holds),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Operator {
    Open,
    Or,
    And,
    Not,
    Defined,
}

/// `(is_runtime, is_optional)` of a dependency in a default install, without tests or docs.
pub(super) fn dependency_flags(filter: Option<&str>) -> (Option<bool>, Option<bool>) {
    const UNCONDITIONAL: (Option<bool>, Option<bool>) = (Some(true), Some(false));
    let Some(filter) = filter else {
        return UNCONDITIONAL;
    };
    let Some(tokens) = tokenize(filter) else {
        return (None, None);
    };
    if tokens.is_empty() {
        return UNCONDITIONAL;
    }
    let (Some(building), Some(running)) = (evaluate(&tokens, true), evaluate(&tokens, false))
    else {
        return (None, None);
    };
    let conditional = tokens
        .iter()
        .any(|token| matches!(token, Token::Word(word) if INTENT_VARIABLES.contains(word)));
    // An undecided result keeps the defaults unless it hinges on the reason for the dependency.
    let decide = |truth, hinges| match truth {
        Truth::False => Some(false),
        Truth::Unknown if hinges => None,
        _ => Some(true),
    };
    let is_runtime = decide(running, conditional || building != running);
    let is_required = decide(building.max(running), conditional);

    (is_runtime, is_required.map(|required| !required))
}

fn tokenize(filter: &str) -> Option<Vec<Token<'_>>> {
    let mut rest = filter.trim().strip_prefix('{')?.strip_suffix('}')?;
    let mut tokens = Vec::new();

    loop {
        rest = rest.trim_start();
        let Some(ch) = rest.chars().next() else {
            return Some(tokens);
        };
        let (token, width) = match ch {
            '"' => {
                let mut escaped = false;
                let end = rest[1..].find(|c| {
                    let closes = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    closes
                })?;
                (Token::Quoted(&rest[1..=end]), end + 2)
            }
            '!' | '<' | '>' if rest[1..].starts_with('=') => (Token::Relation(&rest[..2]), 2),
            '=' | '<' | '>' => (Token::Relation(&rest[..1]), 1),
            '!' => (Token::Not, 1),
            '?' => (Token::Defined, 1),
            '&' => (Token::And, 1),
            '|' => (Token::Or, 1),
            '(' => (Token::Open, 1),
            ')' => (Token::Close, 1),
            '{' | '}' => return None,
            _ => {
                let end = rest
                    .find(|c: char| c.is_whitespace() || "\"!?&|()=<>{}".contains(c))
                    .unwrap_or(rest.len());
                (Token::Word(&rest[..end]), end)
            }
        };
        tokens.push(token);
        rest = &rest[width..];
    }
}

/// Evaluate with explicit stacks, so nesting depth cannot exhaust the call stack.
fn evaluate(tokens: &[Token<'_>], build: bool) -> Option<Truth> {
    let mut values = Vec::new();
    let mut operators = Vec::new();
    let mut tokens = tokens.iter().copied().peekable();
    let mut expects_operand = true;

    while let Some(token) = tokens.next() {
        // opam also reads juxtaposed terms, such as `>= "1" < "2"`, as a conjunction.
        if !expects_operand && !matches!(token, Token::And | Token::Or | Token::Close) {
            reduce(&mut values, &mut operators, Operator::And)?;
            operators.push(Operator::And);
            expects_operand = true;
        }
        if expects_operand {
            let value = match token {
                Token::Not => {
                    operators.push(Operator::Not);
                    continue;
                }
                Token::Defined => {
                    operators.push(Operator::Defined);
                    continue;
                }
                Token::Open => {
                    operators.push(Operator::Open);
                    continue;
                }
                Token::Relation(_) => {
                    operand_text(tokens.next()?)?;
                    Term::CONSTRAINT
                }
                Token::Quoted(_) | Token::Word(_) => {
                    match tokens.next_if(|next| matches!(next, Token::Relation(_))) {
                        Some(Token::Relation(relation)) => {
                            compare(token, relation, operand_text(tokens.next()?)?, build)
                        }
                        _ => variable(token, build),
                    }
                }
                Token::And | Token::Or | Token::Close => return None,
            };
            push_value(&mut values, &mut operators, value);
            expects_operand = false;
        } else {
            match token {
                Token::And | Token::Or => {
                    let operator = if token == Token::And {
                        Operator::And
                    } else {
                        Operator::Or
                    };
                    reduce(&mut values, &mut operators, operator)?;
                    operators.push(operator);
                    expects_operand = true;
                }
                Token::Close => {
                    reduce(&mut values, &mut operators, Operator::Or)?;
                    if operators.pop() != Some(Operator::Open) {
                        return None;
                    }
                    let value = values.pop()?;
                    push_value(&mut values, &mut operators, value);
                }
                _ => return None,
            }
        }
    }

    reduce(&mut values, &mut operators, Operator::Or)?;
    (!expects_operand && operators.is_empty())
        .then(|| values.pop())
        .flatten()
        .map(|term| term.holds)
}

/// Push an operand, applying any prefix operators waiting for it.
fn push_value(values: &mut Vec<Term>, operators: &mut Vec<Operator>, mut value: Term) {
    while let Some(operator @ (Operator::Not | Operator::Defined)) = operators.last() {
        value = if *operator == Operator::Not {
            value.not()
        } else {
            Term::UNKNOWN
        };
        operators.pop();
    }
    values.push(value);
}

/// Apply the pending binary operators binding at least as tightly as `incoming`.
fn reduce(values: &mut Vec<Term>, operators: &mut Vec<Operator>, incoming: Operator) -> Option<()> {
    while let Some(&operator @ (Operator::And | Operator::Or)) = operators.last() {
        if operator < incoming {
            break;
        }
        operators.pop();
        let right = values.pop()?;
        let left: Term = values.pop()?;
        values.push(if operator == Operator::And {
            left.and(right)
        } else {
            left.or(right)
        });
    }
    Some(())
}

fn operand_text(token: Token<'_>) -> Option<&str> {
    match token {
        Token::Quoted(text) | Token::Word(text) => Some(text),
        _ => None,
    }
}

/// The value a variable has in a default install; `None` when it depends on the system.
fn known_variable(name: &str, build: bool) -> Option<bool> {
    match name {
        "build" => Some(build),
        // `post` only relaxes the build order; the dependency is still installed.
        "post" => Some(true),
        "with-test" | "with-doc" | "with-dev-setup" => Some(false),
        _ => None,
    }
}

fn variable(token: Token<'_>, build: bool) -> Term {
    match token {
        Token::Word("true") => Term::from_bool(true),
        Token::Word("false") => Term::from_bool(false),
        Token::Word(name) => known_variable(name, build).map_or(Term::UNKNOWN, Term::from_bool),
        _ => Term::UNKNOWN,
    }
}

fn compare(left: Token<'_>, relation: &str, right: &str, build: bool) -> Term {
    let Token::Word(name) = left else {
        return Term::UNKNOWN;
    };
    match (known_variable(name, build), right.parse::<bool>(), relation) {
        (Some(value), Ok(expected), "=") => Term::from_bool(value == expected),
        (Some(value), Ok(expected), "!=") => Term::from_bool(value != expected),
        _ => Term::UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: (Option<bool>, Option<bool>) = (Some(true), Some(false));
    const BUILD_ONLY: (Option<bool>, Option<bool>) = (Some(false), Some(false));
    const OPT_IN: (Option<bool>, Option<bool>) = (Some(false), Some(true));
    const UNKNOWN: (Option<bool>, Option<bool>) = (None, None);

    #[test]
    fn test_dependency_flags_follow_filter_variables() {
        for (filter, expected) in [
            (r#"{>= "1.0" & < "2.0"}"#, REQUIRED),
            (r#"{os = "linux"}"#, REQUIRED),
            ("{post}", REQUIRED),
            ("{build}", BUILD_ONLY),
            (r#"{build & >= "1.0"}"#, BUILD_ONLY),
            (r#"{build & os != "win32"}"#, BUILD_ONLY),
            ("{build | with-test}", BUILD_ONLY),
            ("{with-test}", OPT_IN),
            ("{with-doc}", OPT_IN),
            ("{with-dev-setup}", OPT_IN),
            (r#"{with-test & >= "1.0"}"#, OPT_IN),
            (r#"{>= "1.0" & with-test}"#, OPT_IN),
            ("{build & with-test}", OPT_IN),
            ("{with-test | with-doc}", OPT_IN),
            (r#"{with-test & os = "linux"}"#, OPT_IN),
            ("{with-test & post}", OPT_IN),
            ("{!with-test}", REQUIRED),
            (r#"{>= "1" & (< "2" | !with-test)}"#, REQUIRED),
            (r#"{with-test & >= "2" | >= "1"}"#, REQUIRED),
            (
                r#"{with-test = "false" & >= "1.0" | with-test & >= "1.1"}"#,
                REQUIRED,
            ),
            (r#"{!(< "2.0") & with-doc}"#, OPT_IN),
            (r#"{!(< "2.0")}"#, REQUIRED),
            (r#"{!(!with-test & >= "2.0")}"#, REQUIRED),
            (r#"{!(with-test | >= "2.0")}"#, REQUIRED),
            (r#"{!(with-test & >= "2.0")}"#, REQUIRED),
            (r#"{!(!with-test | >= "2.0")}"#, OPT_IN),
            (r#"{!!(!with-test & >= "2.0")}"#, REQUIRED),
            (r#"{!(dev & >= "2.0")}"#, REQUIRED),
            (r#"{!(dev | >= "2.0")}"#, UNKNOWN),
            ("{?cross & cross}", REQUIRED),
            (r#"{os = "with-test | x"}"#, REQUIRED),
            ("{}", REQUIRED),
            (r#"{>= "8.18" < "8.19"}"#, REQUIRED),
            (r#"{with-test >= "1.0" < "2.0"}"#, UNKNOWN),
            (r#"{build >= "1.0"}"#, REQUIRED),
            (r#"{>= "1.0" with-test}"#, OPT_IN),
            ("{dev}", UNKNOWN),
            ("{!dev}", UNKNOWN),
            (r#"{with-test | os = "linux"}"#, UNKNOWN),
            ("{dev & with-test}", OPT_IN),
            ("{dev & build}", (Some(false), None)),
            ("{build | dev}", (None, Some(false))),
            (r#"{build | os = "linux"}"#, (None, Some(false))),
        ] {
            assert_eq!(dependency_flags(Some(filter)), expected, "{filter}");
        }
        assert_eq!(dependency_flags(None), REQUIRED);
    }

    #[test]
    fn test_dependency_flags_are_unknown_for_malformed_filters() {
        for filter in [
            "{",
            "{with-test",
            "{with-test &}",
            "{(with-test}",
            "{with-test)}",
            r#"{= }"#,
            r#"{os = "linux}"#,
        ] {
            assert_eq!(dependency_flags(Some(filter)), UNKNOWN, "{filter}");
        }
    }

    #[test]
    fn test_dependency_flags_handle_deeply_nested_filters() {
        let filter = format!(
            "{{{}with-test{}}}",
            "!(".repeat(100_000),
            ")".repeat(100_000)
        );
        assert_eq!(dependency_flags(Some(&filter)), OPT_IN);
    }
}
