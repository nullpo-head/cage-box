/**
 * Copyright 2025 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 **/

use crate::rules::{PATH_CONSTANTS, PathResolver, Permissions, Rule, RuleSet};
use anyhow::{Context, Result, anyhow};
use std::fs;
use std::path::Path;
use std::str::FromStr;
use winnow::ascii::{escaped, line_ending, space0, space1, till_line_ending};
use winnow::combinator::{alt, cut_err, eof, fail, opt, peek, repeat};
use winnow::error::{ContextError, ErrMode, StrContext, StrContextValue};
use winnow::prelude::*;
use winnow::token::{none_of, one_of};

type ParseResult<T> = Result<T, ErrMode<ContextError>>;

pub fn load_rule_file(path: &Path, resolver: &dyn PathResolver) -> Result<RuleSet> {
    let contents = fs::read_to_string(path)
        .map_err(anyhow::Error::from)
        .with_context(|| format!("Failed to read rule file {}", path.display()))?;
    load_rule_from_str(path, &contents, resolver)
}

pub fn load_rule_from_str(
    path: &Path,
    contents: &str,
    resolver: &dyn PathResolver,
) -> Result<RuleSet> {
    let mut pointer = contents;
    let statements = parse_statements.parse(&mut pointer).map_err(|e| {
        anyhow!(
            "Failed to load a rule file ({}): {}",
            path.display(),
            e.to_string()
        )
    })?;
    let mut rules = RuleSet::default();

    for (line_no, tokens) in statements {
        let perms = Permissions::from_str(&tokens.perm_token).with_context(|| {
            format!(
                "{}:{}: invalid permissions '{}'",
                path.display(),
                line_no,
                tokens.perm_token,
            )
        })?;

        let spec = match tokens.spec {
            ParsedSpec::Path(s) => s,
            ParsedSpec::Constant(g) => {
                if !PATH_CONSTANTS.contains(&g.as_str()) {
                    return Err(anyhow!(
                        "{}:{}: unknown path constant '%{}'",
                        path.display(),
                        line_no,
                        g
                    ));
                }
                format!("%{}", g)
            }
        };

        match Rule::allow_from_path(perms, &spec, resolver) {
            Ok(path_rules) => {
                rules.rules.extend(path_rules);
            }
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(e) => {
                return Err(e.context(format!(
                    "{}:{}: failed to expand spec '{}'",
                    path.display(),
                    line_no,
                    spec
                )));
            }
        };
    }

    Ok(rules)
}

#[derive(Debug)]
struct AllowTokens {
    perm_token: String,
    spec: ParsedSpec,
}

#[derive(Debug)]
enum ParsedSpec {
    Path(String),
    Constant(String),
}

fn parse_statements(input: &mut &str) -> ParseResult<Vec<(usize, AllowTokens)>> {
    let mut statements = Vec::new();
    let mut line_no = 1;

    while !input.is_empty() {
        line_no += empty_lines.parse_next(input)?;
        space0.parse_next(input)?;
        let tokens = parse_allow_stmt.parse_next(input)?;
        statements.push((line_no, tokens));
        line_separator.parse_next(input)?;
        line_no += 1;
    }

    Ok(statements)
}

fn empty_lines(input: &mut &str) -> ParseResult<usize> {
    let mut skipped_lines = 0;
    while peek(line_separator).parse_next(input).is_ok() {
        line_separator.parse_next(input)?;
        skipped_lines += 1;
    }
    Ok(skipped_lines)
}

fn line_separator(input: &mut &str) -> ParseResult<()> {
    (
        space0,
        opt(("#", till_line_ending)),
        alt((eof, line_ending)),
    )
        .parse_next(input)?;
    Ok(())
}

fn parse_allow_stmt(input: &mut &str) -> ParseResult<AllowTokens> {
    "allow".parse_next(input)?;
    space1.parse_next(input)?;
    let perm_token = cut_err(parse_perm_token).parse_next(input)?;
    space1.parse_next(input)?;
    let spec = parse_spec(input)?;
    space0.parse_next(input)?;
    Ok(AllowTokens { perm_token, spec })
}

fn parse_perm_token(input: &mut &str) -> ParseResult<String> {
    let token: String = repeat(1.., one_of(['r', 'w', 'x'])).parse_next(input)?;
    Ok(token.to_string())
}

fn parse_spec(input: &mut &str) -> ParseResult<ParsedSpec> {
    alt((
        parse_string_literal.map(ParsedSpec::Path),
        parse_path_constants.map(ParsedSpec::Constant),
    ))
    .parse_next(input)
}

fn parse_path_constants(input: &mut &str) -> ParseResult<String> {
    "%".parse_next(input)?;
    assert!(PATH_CONSTANTS.len() == 3);
    let id = alt((
        PATH_CONSTANTS[0],
        PATH_CONSTANTS[1],
        PATH_CONSTANTS[2],
        fail.context(StrContext::Label("path constant"))
            .context_with(|| {
                PATH_CONSTANTS
                    .iter()
                    .map(|p| StrContext::Expected(StrContextValue::StringLiteral(p)))
            }),
    ))
    .parse_next(input)?;
    Ok(id.to_owned())
}

fn parse_string_literal(input: &mut &str) -> ParseResult<String> {
    "\"".parse_next(input)?;

    let str: String = cut_err(escaped(
        none_of(['\\', '"']),
        '\\',
        alt(("\"".value("\""), "\\".value("\\")))
            .context(StrContext::Label("escape sequence"))
            .context(StrContext::Expected(StrContextValue::StringLiteral("\"")))
            .context(StrContext::Expected(StrContextValue::StringLiteral("\\"))),
    ))
    .parse_next(input)?;

    cut_err("\"")
        .context(StrContext::Label("string literal"))
        .context(StrContext::Expected(StrContextValue::Description(
            "closing '\"'",
        )))
        .parse_next(input)?;
    Ok(str)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::rules::SystemResolver;
    #[test]
    fn parse_simple_allow() {
        let resolver = SystemResolver;
        let ruleset =
            load_rule_from_str(Path::new("memory.cbx"), "allow rw \"/etc\"\n", &resolver).unwrap();
        assert_eq!(
            ruleset,
            RuleSet {
                rules: vec![Rule::Allow(
                    Permissions::READ | Permissions::WRITE,
                    PathBuf::from("/etc")
                ),]
            }
        );
    }

    #[test]
    fn parse_multiple_lines() {
        let resolver = SystemResolver;
        let ruleset = load_rule_from_str(
            Path::new("memory.cbx"),
            r#"allow rw "/etc"

# a line comment
allow r "/tmp" # end with comment"#,
            &resolver,
        )
        .unwrap();
        assert_eq!(
            ruleset,
            RuleSet {
                rules: vec![
                    Rule::Allow(
                        Permissions::READ | Permissions::WRITE,
                        PathBuf::from("/etc")
                    ),
                    Rule::Allow(Permissions::READ, PathBuf::from("/tmp"))
                ]
            }
        );
    }

    #[test]
    fn parse_path_constants_allow() {
        let resolver = SystemResolver;
        let ruleset =
            load_rule_from_str(Path::new("memory.cbx"), "allow r %system_bins\n", &resolver)
                .unwrap();
        assert!(!ruleset.rules.is_empty());
    }

    #[test]
    fn detect_invalid_path_constants() {
        let err = parse_statements.parse("allow r %unknown\n").unwrap_err();
        eprintln!("{}", err.to_string());
        assert!(err.to_string().contains("invalid path constant"));
    }

    #[test]
    fn inline_comment_supported() {
        let resolver = SystemResolver;
        let ruleset = load_rule_from_str(
            Path::new("memory.cbx"),
            "allow r \"/tmp\" # comment\n",
            &resolver,
        )
        .unwrap();
        assert_eq!(
            ruleset,
            RuleSet {
                rules: vec![Rule::Allow(Permissions::READ, PathBuf::from("/tmp")),]
            }
        );
    }

    #[test]
    fn invalid_escape_sequence_rejected() {
        let err = parse_statements.parse("allow r \"foobar\\\"\n");
        assert!(err.is_err());
    }
}
