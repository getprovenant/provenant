// SPDX-FileCopyrightText: Provenant contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, HashSet};

use crate::license_detection::expression::{
    LicenseExpression, expression_to_string, parse_expression, simplify_expression,
    simplify_expression_preserving_structure,
};

#[derive(Clone, Copy)]
pub(crate) enum ExpressionRelation {
    And,
    Or,
}

#[derive(Clone, Copy)]
enum BooleanOperator {
    And,
    Or,
}

pub fn combine_license_expressions(
    expressions: impl IntoIterator<Item = String>,
) -> Option<String> {
    combine_license_expressions_with_relation(expressions, ExpressionRelation::And)
}

pub fn combine_license_expressions_preserving_structure(
    expressions: impl IntoIterator<Item = String>,
) -> Option<String> {
    combine_license_expressions_with_relation_and_mode(expressions, ExpressionRelation::And, true)
}

pub(crate) fn combine_license_expressions_preserving_structure_strict(
    expressions: impl IntoIterator<Item = String>,
) -> Option<String> {
    combine_license_expressions_with_relation_and_mode_strict(
        expressions,
        ExpressionRelation::And,
        true,
    )
}

/// Rewrites `(A OR B) WITH x` as `A WITH x OR B WITH x`: SPDX 2.x only allows
/// `WITH` on a single license. Unparseable input and expressions without `WITH`
/// pass through unchanged; `None` when an exception is itself a group.
pub(crate) fn distribute_with_over_groups(expression: &str) -> Option<String> {
    if !is_joined_with(expression) {
        return Some(expression.to_string());
    }
    let Ok(parsed) = parse_expression(expression) else {
        return Some(expression.to_string());
    };
    let mut case_map = HashMap::new();
    collect_term_case(expression, &mut case_map);
    let distributed = distribute_with(&parsed)?;
    Some(render_expression_with_case_map(&distributed, &case_map))
}

fn is_joined_with(expression: &str) -> bool {
    expression.to_ascii_uppercase().contains(" WITH ")
}

fn distribute_with(expression: &LicenseExpression) -> Option<LicenseExpression> {
    Some(match expression {
        LicenseExpression::And { left, right } => LicenseExpression::And {
            left: Box::new(distribute_with(left)?),
            right: Box::new(distribute_with(right)?),
        },
        LicenseExpression::Or { left, right } => LicenseExpression::Or {
            left: Box::new(distribute_with(left)?),
            right: Box::new(distribute_with(right)?),
        },
        LicenseExpression::With { left, right } => {
            if matches!(
                **right,
                LicenseExpression::And { .. } | LicenseExpression::Or { .. }
            ) {
                return None;
            }
            attach_exception(distribute_with(left)?, right)?
        }
        leaf => leaf.clone(),
    })
}

fn attach_exception(
    license: LicenseExpression,
    exception: &LicenseExpression,
) -> Option<LicenseExpression> {
    Some(match license {
        LicenseExpression::And { left, right } => LicenseExpression::And {
            left: Box::new(attach_exception(*left, exception)?),
            right: Box::new(attach_exception(*right, exception)?),
        },
        LicenseExpression::Or { left, right } => LicenseExpression::Or {
            left: Box::new(attach_exception(*left, exception)?),
            right: Box::new(attach_exception(*right, exception)?),
        },
        LicenseExpression::With { .. } => return None,
        leaf => LicenseExpression::With {
            left: Box::new(leaf),
            right: Box::new(exception.clone()),
        },
    })
}

pub fn select_primary_license_expression(
    expressions: impl IntoIterator<Item = String>,
) -> Option<String> {
    let mut unique = Vec::new();

    for expression in expressions {
        let trimmed = expression.trim();
        if trimmed.is_empty() {
            continue;
        }

        if !unique.iter().any(|existing: &String| existing == trimmed) {
            unique.push(trimmed.to_string());
        }
    }

    if unique.is_empty() {
        return None;
    }

    if unique.len() == 1 {
        return unique.into_iter().next();
    }

    let joined: Vec<String> = unique
        .iter()
        .filter(|expression| is_joined_expression(expression))
        .cloned()
        .collect();

    if joined.len() != 1 {
        return None;
    }

    let candidate = &joined[0];
    unique
        .iter()
        .filter(|expression| *expression != candidate)
        .all(|expression| expression_covers(candidate, expression))
        .then(|| candidate.clone())
}

pub(crate) fn select_primary_license_expression_strict(
    expressions: impl IntoIterator<Item = String>,
) -> Option<String> {
    let expressions: Vec<String> = expressions.into_iter().collect();
    select_primary_license_expression(expressions).and_then(|expression| {
        combine_license_expressions_preserving_structure_strict([expression])
    })
}

pub(crate) fn combine_license_expressions_with_relation_preserving_structure_strict(
    expressions: impl IntoIterator<Item = String>,
    relation: ExpressionRelation,
) -> Option<String> {
    combine_license_expressions_with_relation_and_mode_strict(expressions, relation, true)
}

pub(crate) fn combine_license_expressions_with_relation(
    expressions: impl IntoIterator<Item = String>,
    relation: ExpressionRelation,
) -> Option<String> {
    combine_license_expressions_with_relation_and_mode(expressions, relation, false)
}

fn combine_license_expressions_with_relation_and_mode(
    expressions: impl IntoIterator<Item = String>,
    relation: ExpressionRelation,
    preserve_structure: bool,
) -> Option<String> {
    let expressions: Vec<String> = expressions
        .into_iter()
        .map(|expression| expression.trim().to_string())
        .filter(|expression| !expression.is_empty())
        .collect();

    if expressions.is_empty() {
        return None;
    }

    combine_parsed_expressions(&expressions, relation, preserve_structure)
        .or_else(|| combine_license_expressions_fallback(&expressions, relation))
}

fn combine_license_expressions_with_relation_and_mode_strict(
    expressions: impl IntoIterator<Item = String>,
    relation: ExpressionRelation,
    preserve_structure: bool,
) -> Option<String> {
    let expressions: Vec<String> = expressions
        .into_iter()
        .map(|expression| expression.trim().to_string())
        .filter(|expression| !expression.is_empty())
        .collect();

    if expressions.is_empty() {
        return None;
    }

    combine_parsed_expressions(&expressions, relation, preserve_structure)
}

fn combine_parsed_expressions(
    expressions: &[String],
    relation: ExpressionRelation,
    preserve_structure: bool,
) -> Option<String> {
    let mut case_map = HashMap::new();
    let parsed_expressions: Vec<LicenseExpression> = expressions
        .iter()
        .map(|expression| {
            collect_term_case(expression, &mut case_map);
            parse_expression(expression).ok()
        })
        .collect::<Option<Vec<_>>>()?;

    let combined = match relation {
        ExpressionRelation::And => LicenseExpression::and(parsed_expressions),
        ExpressionRelation::Or => LicenseExpression::or(parsed_expressions),
    }?;

    let combined = if preserve_structure {
        simplify_expression_preserving_structure(&combined)
    } else {
        simplify_expression(&combined)
    };
    Some(render_expression_with_case_map(&combined, &case_map))
}

fn combine_license_expressions_fallback(
    expressions: &[String],
    relation: ExpressionRelation,
) -> Option<String> {
    let unique_expressions: HashSet<String> = expressions.iter().cloned().collect();
    if unique_expressions.is_empty() {
        return None;
    }

    let mut sorted_expressions: Vec<String> = unique_expressions.into_iter().collect();
    sorted_expressions.sort();

    let separator = match relation {
        ExpressionRelation::And => " AND ",
        ExpressionRelation::Or => " OR ",
    };

    Some(
        sorted_expressions
            .iter()
            .map(|expr| wrap_compound_expression(expr))
            .collect::<Vec<_>>()
            .join(separator),
    )
}

fn collect_term_case(expression: &str, case_map: &mut HashMap<String, String>) {
    let chars: Vec<char> = expression.chars().collect();
    let mut pos = 0;

    while pos < chars.len() {
        let ch = chars[pos];
        if !(ch.is_alphanumeric() || ch == '-' || ch == '.' || ch == '_' || ch == '+') {
            pos += 1;
            continue;
        }

        let start = pos;
        while pos < chars.len()
            && (chars[pos].is_alphanumeric()
                || chars[pos] == '-'
                || chars[pos] == '.'
                || chars[pos] == '_'
                || chars[pos] == '+')
        {
            pos += 1;
        }

        let term: String = chars[start..pos].iter().collect();
        let upper = term.to_ascii_uppercase();
        if matches!(upper.as_str(), "AND" | "OR" | "WITH") {
            continue;
        }

        case_map.entry(term.to_ascii_lowercase()).or_insert(term);
    }
}

fn render_expression_with_case_map(
    expression: &LicenseExpression,
    case_map: &HashMap<String, String>,
) -> String {
    match expression {
        LicenseExpression::License(key) | LicenseExpression::LicenseRef(key) => {
            case_map.get(key).cloned().unwrap_or_else(|| key.clone())
        }
        LicenseExpression::And { .. } => {
            render_flat_boolean_chain(expression, BooleanOperator::And, case_map)
        }
        LicenseExpression::Or { .. } => {
            render_flat_boolean_chain(expression, BooleanOperator::Or, case_map)
        }
        LicenseExpression::With { left, right } => format!(
            "{} WITH {}",
            render_with_operand(left, case_map),
            render_with_operand(right, case_map)
        ),
    }
}

/// `WITH` binds tighter than `AND`/`OR`, so a boolean operand needs parentheses.
fn render_with_operand(
    expression: &LicenseExpression,
    case_map: &HashMap<String, String>,
) -> String {
    let rendered = render_expression_with_case_map(expression, case_map);
    match expression {
        LicenseExpression::And { .. } | LicenseExpression::Or { .. } => format!("({rendered})"),
        _ => rendered,
    }
}

fn render_flat_boolean_chain(
    expression: &LicenseExpression,
    operator: BooleanOperator,
    case_map: &HashMap<String, String>,
) -> String {
    let mut parts = Vec::new();
    collect_boolean_chain(expression, operator, &mut parts);

    let separator = match operator {
        BooleanOperator::And => " AND ",
        BooleanOperator::Or => " OR ",
    };

    parts
        .into_iter()
        .map(|part| render_boolean_operand(part, operator, case_map))
        .collect::<Vec<_>>()
        .join(separator)
}

fn collect_boolean_chain<'a>(
    expression: &'a LicenseExpression,
    operator: BooleanOperator,
    parts: &mut Vec<&'a LicenseExpression>,
) {
    match (operator, expression) {
        (BooleanOperator::And, LicenseExpression::And { left, right })
        | (BooleanOperator::Or, LicenseExpression::Or { left, right }) => {
            collect_boolean_chain(left, operator, parts);
            collect_boolean_chain(right, operator, parts);
        }
        _ => parts.push(expression),
    }
}

fn render_boolean_operand(
    expression: &LicenseExpression,
    parent_operator: BooleanOperator,
    case_map: &HashMap<String, String>,
) -> String {
    match expression {
        LicenseExpression::And { .. } => match parent_operator {
            BooleanOperator::And => render_expression_with_case_map(expression, case_map),
            BooleanOperator::Or => format!(
                "({})",
                render_expression_with_case_map(expression, case_map)
            ),
        },
        LicenseExpression::Or { .. } => match parent_operator {
            BooleanOperator::Or => render_expression_with_case_map(expression, case_map),
            BooleanOperator::And => format!(
                "({})",
                render_expression_with_case_map(expression, case_map)
            ),
        },
        _ => render_expression_with_case_map(expression, case_map),
    }
}

fn wrap_compound_expression(expression: &str) -> String {
    if expression.contains(' ') && !(expression.starts_with('(') && expression.ends_with(')')) {
        format!("({})", expression)
    } else {
        expression.to_string()
    }
}

fn is_joined_expression(expression: &str) -> bool {
    let upper = expression.to_ascii_uppercase();
    upper.contains(" AND ") || upper.contains(" OR ") || upper.contains(" WITH ")
}

fn expression_covers(container: &str, contained: &str) -> bool {
    let Ok(parsed_container) = parse_expression(container) else {
        return false;
    };
    let Ok(parsed_contained) = parse_expression(contained) else {
        return false;
    };

    let simplified_container = simplify_expression(&parsed_container);
    let simplified_contained = simplify_expression(&parsed_contained);

    expression_covers_ast(&simplified_container, &simplified_contained)
}

fn expression_covers_ast(container: &LicenseExpression, contained: &LicenseExpression) -> bool {
    if expression_to_string(container) == expression_to_string(contained) {
        return true;
    }

    match (container, contained) {
        (LicenseExpression::And { .. }, LicenseExpression::And { .. }) => {
            let container_args = flat_and_args(container);
            let contained_args = flat_and_args(contained);
            contained_args.iter().all(|contained_arg| {
                container_args.iter().any(|container_arg| {
                    expression_to_string(container_arg) == expression_to_string(contained_arg)
                })
            })
        }
        (LicenseExpression::Or { .. }, LicenseExpression::Or { .. }) => {
            let container_args = flat_or_args(container);
            let contained_args = flat_or_args(contained);
            contained_args.iter().all(|contained_arg| {
                container_args.iter().any(|container_arg| {
                    expression_to_string(container_arg) == expression_to_string(contained_arg)
                })
            })
        }
        (LicenseExpression::And { .. }, _) => {
            flat_and_args(container).iter().any(|container_arg| {
                expression_to_string(container_arg) == expression_to_string(contained)
            })
        }
        (LicenseExpression::Or { .. }, _) => flat_or_args(container).iter().any(|container_arg| {
            expression_to_string(container_arg) == expression_to_string(contained)
        }),
        _ => false,
    }
}

fn flat_and_args(expr: &LicenseExpression) -> Vec<&LicenseExpression> {
    let mut args = Vec::new();
    collect_flat_args(expr, true, &mut args);
    args
}

fn flat_or_args(expr: &LicenseExpression) -> Vec<&LicenseExpression> {
    let mut args = Vec::new();
    collect_flat_args(expr, false, &mut args);
    args
}

fn collect_flat_args<'a>(
    expr: &'a LicenseExpression,
    and_operator: bool,
    args: &mut Vec<&'a LicenseExpression>,
) {
    match expr {
        LicenseExpression::And { left, right } if and_operator => {
            collect_flat_args(left, and_operator, args);
            collect_flat_args(right, and_operator, args);
        }
        LicenseExpression::Or { left, right } if !and_operator => {
            collect_flat_args(left, and_operator, args);
            collect_flat_args(right, and_operator, args);
        }
        _ => args.push(expr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combine_license_expressions_preserves_spdx_case() {
        let result = combine_license_expressions(vec!["MIT".to_string(), "Apache-2.0".to_string()]);

        assert_eq!(result.as_deref(), Some("Apache-2.0 AND MIT"));
    }

    #[test]
    fn combine_license_expressions_flattens_same_operator_parentheses() {
        let result = combine_license_expressions(vec![
            "MIT".to_string(),
            "ICU".to_string(),
            "Unicode-TOU".to_string(),
        ]);

        assert_eq!(result.as_deref(), Some("ICU AND MIT AND Unicode-TOU"));
    }

    #[test]
    fn combine_license_expressions_keeps_parentheses_around_a_with_operand() {
        for expression in [
            "(Apache-2.0 OR MIT) WITH LLVM-exception",
            "(Apache-2.0 AND MIT) WITH LLVM-exception",
        ] {
            assert_eq!(
                combine_license_expressions_preserving_structure_strict([expression.to_string()])
                    .as_deref(),
                Some(expression)
            );
        }
        assert_eq!(
            combine_license_expressions(vec![
                "(Apache-2.0 OR MIT) WITH LLVM-exception".to_string(),
                "BSD-3-Clause".to_string(),
            ])
            .as_deref(),
            Some("(Apache-2.0 OR MIT) WITH LLVM-exception AND BSD-3-Clause")
        );
    }

    #[test]
    fn distribute_with_over_groups_yields_single_license_with_terms() {
        for (input, expected) in [
            (
                "(Apache-2.0 OR MIT) WITH LLVM-exception",
                "Apache-2.0 WITH LLVM-exception OR MIT WITH LLVM-exception",
            ),
            (
                "(GPL-2.0-only AND (MIT OR BSD-3-Clause)) WITH Classpath-exception-2.0",
                "GPL-2.0-only WITH Classpath-exception-2.0 AND (MIT WITH Classpath-exception-2.0 OR BSD-3-Clause WITH Classpath-exception-2.0)",
            ),
            (
                "(MIT OR Apache-2.0) WITH LLVM-exception AND BSD-3-Clause",
                "(MIT WITH LLVM-exception OR Apache-2.0 WITH LLVM-exception) AND BSD-3-Clause",
            ),
            (
                "GPL-2.0-only WITH Classpath-exception-2.0",
                "GPL-2.0-only WITH Classpath-exception-2.0",
            ),
            ("MIT OR Apache-2.0", "MIT OR Apache-2.0"),
        ] {
            assert_eq!(
                distribute_with_over_groups(input).as_deref(),
                Some(expected)
            );
        }
    }

    #[test]
    fn distribute_with_over_groups_rejects_group_exceptions() {
        assert_eq!(
            distribute_with_over_groups(
                "GPL-2.0-only WITH (Classpath-exception-2.0 OR GCC-exception-3.1)"
            ),
            None
        );
    }

    #[test]
    fn combine_license_expressions_does_not_absorb_with_expressions() {
        let result = combine_license_expressions(vec![
            "GPL-2.0 WITH Classpath-exception-2.0".to_string(),
            "GPL-2.0".to_string(),
        ]);

        assert_eq!(
            result.as_deref(),
            Some("GPL-2.0 AND GPL-2.0 WITH Classpath-exception-2.0")
        );
    }

    #[test]
    fn combine_license_expressions_simplifies_absorbed_and_expression() {
        let result = combine_license_expressions(vec![
            "Apache-2.0 OR MIT".to_string(),
            "Apache-2.0".to_string(),
        ]);

        assert_eq!(result.as_deref(), Some("Apache-2.0"));
    }

    #[test]
    fn combine_license_expressions_preserving_structure_keeps_distinct_nested_operands() {
        let result = combine_license_expressions_preserving_structure(vec![
            "MIT".to_string(),
            "Apache-2.0 OR MIT".to_string(),
        ]);

        assert_eq!(result.as_deref(), Some("MIT AND (Apache-2.0 OR MIT)"));
    }

    #[test]
    fn combine_license_expressions_with_relation_simplifies_absorbed_or_expression() {
        let result = combine_license_expressions_with_relation(
            vec!["MIT AND Apache-2.0".to_string(), "MIT".to_string()],
            ExpressionRelation::Or,
        );

        assert_eq!(result.as_deref(), Some("MIT"));
    }

    #[test]
    fn select_primary_license_expression_prefers_joined_expression_covering_fragment() {
        let result = select_primary_license_expression(vec![
            "Apache-2.0 OR MIT".to_string(),
            "Apache-2.0".to_string(),
        ]);

        assert_eq!(result.as_deref(), Some("Apache-2.0 OR MIT"));
    }

    #[test]
    fn select_primary_license_expression_prefers_joined_expression_covering_all_singles() {
        let result = select_primary_license_expression(vec![
            "MIT".to_string(),
            "Apache-2.0 OR MIT".to_string(),
            "Apache-2.0".to_string(),
        ]);

        assert_eq!(result.as_deref(), Some("Apache-2.0 OR MIT"));
    }

    #[test]
    fn select_primary_license_expression_returns_none_when_joined_expression_does_not_cover_rest() {
        let result = select_primary_license_expression(vec![
            "Apache-2.0 OR MIT".to_string(),
            "GPL-2.0-only".to_string(),
        ]);

        assert_eq!(result, None);
    }

    #[test]
    fn combine_license_expressions_preserving_structure_strict_rejects_invalid_expression() {
        let result = combine_license_expressions_preserving_structure_strict(vec![
            "Apache-2.0".to_string(),
            "MIT\" or malformed".to_string(),
        ]);

        assert_eq!(result, None);
    }

    #[test]
    fn select_primary_license_expression_strict_rejects_invalid_primary_expression() {
        let result =
            select_primary_license_expression_strict(vec!["MIT\" or malformed".to_string()]);

        assert_eq!(result, None);
    }
}
