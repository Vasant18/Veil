//! Rules on MCP tool calls, written in CEL.
//!
//! ```toml
//! [[mcp.rules]]
//! name = "writes stay in src"
//! when = 'tool == "write_file" && (!args.path.startsWith("src/") || args.path.contains(".."))'
//! action = "deny"
//! ```
//!
//! A rule sees `server` (the server's name in VEIL), `tool` (the tool's
//! name) and `args` (the call's arguments). Rules run in order and the first
//! that matches with deny or allow decides; log rules are noted and the next
//! rule runs. Nothing matching means `default`, which is allow.
//!
//! A rule that fails to evaluate (a missing field, a type mismatch) fails
//! closed: a deny rule counts as matched, an allow rule as not.

use std::collections::HashMap;
use std::sync::Arc;

use cel_interpreter::{Context, Program, Value as Cel};
use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Deny,
    Allow,
    Log,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    pub name: String,
    pub when: String,
    pub action: Action,
}

#[derive(Clone)]
pub struct Rule {
    pub name: String,
    pub action: Action,
    program: Arc<Program>,
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("name", &self.name)
            .field("action", &self.action)
            .finish()
    }
}

/// Decision is what the rules made of one call.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decision {
    /// The deny rule that matched, if any.
    pub denied_by: Option<String>,
    /// Log rules that matched, and rules that failed to evaluate.
    pub noted: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Rules {
    rules: Vec<Rule>,
    deny_by_default: bool,
}

impl Rules {
    /// compile checks every rule now, so a typo fails at start, not on the
    /// first call it would have stopped.
    pub fn compile(files: Vec<RuleFile>, default: Action) -> Result<Rules, String> {
        let mut rules = Vec::new();
        for f in files {
            if f.name.trim().is_empty() {
                return Err("an mcp rule needs a name".into());
            }
            // The CEL parser can panic on some malformed input rather than
            // return an error; either way the rule is reported, not run.
            let program = std::panic::catch_unwind(|| Program::compile(&f.when))
                .map_err(|_| format!("mcp rule {:?}: cannot parse {:?}", f.name, f.when))?
                .map_err(|e| format!("mcp rule {:?}: {e}", f.name))?;
            rules.push(Rule {
                name: f.name,
                action: f.action,
                program: Arc::new(program),
            });
        }
        if default == Action::Log {
            return Err("mcp default must be allow or deny".into());
        }
        Ok(Rules {
            rules,
            deny_by_default: default == Action::Deny,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && !self.deny_by_default
    }

    pub fn decide(&self, server: &str, tool: &str, args: &Value) -> Decision {
        let mut d = Decision::default();
        if self.is_empty() {
            return d;
        }
        let mut ctx = Context::default();
        ctx.add_variable_from_value("server", server.to_string());
        ctx.add_variable_from_value("tool", tool.to_string());
        ctx.add_variable_from_value("args", to_cel(args));
        for r in &self.rules {
            // Arguments come from a model or a server: a panic in the
            // evaluator is a failure, and fails closed like one.
            let run =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| r.program.execute(&ctx)));
            let Ok(run) = run else {
                d.noted
                    .push(format!("{} failed: the evaluator panicked", r.name));
                if r.action == Action::Deny {
                    d.denied_by = Some(r.name.clone());
                    return d;
                }
                continue;
            };
            let matched = match run {
                Ok(Cel::Bool(b)) => b,
                Ok(other) => {
                    d.noted
                        .push(format!("{} did not give true or false ({other:?})", r.name));
                    r.action == Action::Deny
                }
                Err(e) => {
                    d.noted.push(format!("{} failed: {e}", r.name));
                    r.action == Action::Deny
                }
            };
            if !matched {
                continue;
            }
            match r.action {
                Action::Deny => {
                    d.denied_by = Some(r.name.clone());
                    return d;
                }
                Action::Allow => return d,
                Action::Log => d.noted.push(r.name.clone()),
            }
        }
        if self.deny_by_default {
            d.denied_by = Some("default".into());
        }
        d
    }
}

/// evaluate compiles and runs one rule, as decide does: for checking that
/// the control plane's CEL and this one agree.
#[cfg(test)]
fn evaluate(rule: &str, server: &str, tool: &str, args: &Value) -> Result<bool, String> {
    let program = std::panic::catch_unwind(|| Program::compile(rule))
        .map_err(|_| "parser panicked".to_string())?
        .map_err(|e| e.to_string())?;
    let mut ctx = Context::default();
    ctx.add_variable_from_value("server", server.to_string());
    ctx.add_variable_from_value("tool", tool.to_string());
    ctx.add_variable_from_value("args", to_cel(args));
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| program.execute(&ctx))) {
        Ok(Ok(Cel::Bool(b))) => Ok(b),
        Ok(Ok(other)) => Err(format!("not a bool: {other:?}")),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("evaluator panicked".into()),
    }
}

/// to_cel converts JSON by hand: exact-precision numbers do not go through
/// serde into CEL cleanly.
fn to_cel(v: &Value) -> Cel {
    match v {
        Value::Null => Cel::Null,
        Value::Bool(b) => Cel::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Cel::Int(i)
            } else if let Some(u) = n.as_u64() {
                Cel::UInt(u)
            } else {
                Cel::Float(n.as_f64().unwrap_or(f64::NAN))
            }
        }
        Value::String(s) => Cel::String(Arc::new(s.clone())),
        Value::Array(items) => Cel::List(Arc::new(items.iter().map(to_cel).collect())),
        Value::Object(map) => {
            let m: HashMap<String, Cel> = map.iter().map(|(k, v)| (k.clone(), to_cel(v))).collect();
            m.into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(list: &[(&str, &str, Action)], default: Action) -> Rules {
        Rules::compile(
            list.iter()
                .map(|(n, w, a)| RuleFile {
                    name: n.to_string(),
                    when: w.to_string(),
                    action: *a,
                })
                .collect(),
            default,
        )
        .unwrap()
    }

    #[test]
    fn first_deny_or_allow_decides_and_logs_are_noted() {
        let r = rules(
            &[
                (
                    "note big writes",
                    r#"tool == "write_file" && size(args.content) > 10"#,
                    Action::Log,
                ),
                (
                    "writes stay in src",
                    r#"tool == "write_file" && !args.path.startsWith("src/")"#,
                    Action::Deny,
                ),
                (
                    "reads are fine",
                    r#"tool.startsWith("read")"#,
                    Action::Allow,
                ),
            ],
            Action::Allow,
        );
        let d = r.decide(
            "fs",
            "write_file",
            &serde_json::json!({"path": "/etc/passwd", "content": "a long enough body"}),
        );
        assert_eq!(d.denied_by.as_deref(), Some("writes stay in src"));
        assert_eq!(d.noted, ["note big writes"]);
        assert_eq!(
            r.decide(
                "fs",
                "write_file",
                &serde_json::json!({"path": "src/a.rs", "content": "x"})
            ),
            Decision::default()
        );
        assert!(
            r.decide("fs", "read_file", &serde_json::json!({}))
                .denied_by
                .is_none()
        );
    }

    #[test]
    fn a_rule_that_fails_fails_closed() {
        // args.path is missing: the deny rule counts as matched.
        let r = rules(
            &[(
                "needs a path",
                r#"!args.path.startsWith("src/")"#,
                Action::Deny,
            )],
            Action::Allow,
        );
        let d = r.decide("fs", "write_file", &serde_json::json!({}));
        assert_eq!(d.denied_by.as_deref(), Some("needs a path"));
        assert!(d.noted[0].contains("failed"));
        // An allow rule that fails does not allow: the default deny stands.
        let r = rules(
            &[("trusted", r#"args.trusted == true"#, Action::Allow)],
            Action::Deny,
        );
        assert_eq!(
            r.decide("fs", "x", &serde_json::json!({}))
                .denied_by
                .as_deref(),
            Some("default")
        );
    }

    #[test]
    fn numbers_and_lists_reach_cel() {
        let r = rules(
            &[(
                "too many",
                r#"args.n > 3 || "rm" in args.cmd"#,
                Action::Deny,
            )],
            Action::Allow,
        );
        let args: Value = serde_json::from_str(r#"{"n": 5, "cmd": ["ls"]}"#).unwrap();
        assert!(r.decide("sh", "run", &args).denied_by.is_some());
        let args: Value = serde_json::from_str(r#"{"n": 1, "cmd": ["rm", "-rf"]}"#).unwrap();
        assert!(r.decide("sh", "run", &args).denied_by.is_some());
        let args: Value = serde_json::from_str(r#"{"n": 1, "cmd": ["ls"]}"#).unwrap();
        assert!(r.decide("sh", "run", &args).denied_by.is_none());
    }

    /// The corpus the control plane's tests run too: both must give the same
    /// answer for every rule, or a policy checked there acts differently here.
    #[test]
    fn the_shared_corpus_gives_the_expected_answers() {
        let corpus: Vec<Value> = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/cel-corpus.json"
        )))
        .unwrap();
        let mut wrong = Vec::new();
        for case in &corpus {
            let rule = case["rule"].as_str().unwrap();
            let got = evaluate(
                rule,
                case["server"].as_str().unwrap_or("fs"),
                case["tool"].as_str().unwrap_or("t"),
                case.get("args").unwrap_or(&serde_json::json!({})),
            );
            let ok = match (&case["want"], &got) {
                (Value::Bool(w), Ok(g)) => w == g,
                (Value::String(e), Err(_)) => e == "error",
                _ => false,
            };
            if !ok {
                wrong.push(format!("{rule}: want {}, got {got:?}", case["want"]));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn mistakes_fail_at_start() {
        let bad = |w: &str| {
            Rules::compile(
                vec![RuleFile {
                    name: "x".into(),
                    when: w.into(),
                    action: Action::Deny,
                }],
                Action::Allow,
            )
        };
        assert!(bad("tool ==").is_err());
        assert!(Rules::compile(vec![], Action::Log).is_err());
        assert!(
            Rules::compile(
                vec![RuleFile {
                    name: " ".into(),
                    when: "true".into(),
                    action: Action::Deny
                }],
                Action::Allow
            )
            .is_err()
        );
    }
}
