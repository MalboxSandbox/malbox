//! Package event rules: which rules an event triggers.

use globset::{GlobBuilder, GlobMatcher};
use malbox_plugin_transport::session::SessionEvent;

use super::bus;
use crate::package::{Action, Rule, scalar_text};

struct Armed {
    rule: Rule,
    /// Compiled `where` entries: event field and the glob its text must match.
    filters: Vec<(String, GlobMatcher)>,
    /// A `once` rule that already fired.
    spent: bool,
}

/// The rules of one session, with their `once` state.
#[derive(Default)]
pub(crate) struct Rules {
    rules: Vec<Armed>,
}

impl Rules {
    /// Arm `rules`. Globs were validated when the package was loaded; a
    /// rule whose glob still fails to compile is left out.
    pub(crate) fn new(rules: &[Rule]) -> Self {
        let rules = rules
            .iter()
            .filter_map(|rule| {
                let filters = rule
                    .where_
                    .iter()
                    .map(|(field, pattern)| {
                        GlobBuilder::new(pattern)
                            .case_insensitive(true)
                            .build()
                            .map(|glob| (field.clone(), glob.compile_matcher()))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .ok()?;
                Some(Armed {
                    rule: rule.clone(),
                    filters,
                    spent: false,
                })
            })
            .collect();
        Self { rules }
    }

    /// The actions of every rule `event` triggers, in rule order. A rule
    /// matches when the kind is equal, the source (if set) is equal, and
    /// every `where` glob matches the text of its top-level data field
    /// (strings as they are, numbers and booleans as text; a missing field,
    /// an object or an array never matches).
    pub(crate) fn triggered(&mut self, event: &SessionEvent) -> Vec<Vec<Action>> {
        let mut triggered = Vec::new();
        for armed in &mut self.rules {
            let rule = &armed.rule;
            let matches = !armed.spent
                && rule.event == event.kind
                && rule.source.as_ref().is_none_or(|s| *s == event.source)
                && armed.filters.iter().all(|(field, glob)| {
                    event
                        .data
                        .get(field)
                        .and_then(scalar_text)
                        .is_some_and(|text| glob.is_match(text))
                });
            if matches {
                armed.spent = rule.once;
                triggered.push(rule.actions.clone());
            }
        }
        triggered
    }

    /// Whether a rule could still react to something once the sample is
    /// gone: it has not fired for good, and its event may still come.
    pub(crate) fn waiting(&self, root: RootExit) -> bool {
        self.rules.iter().any(|armed| {
            let rule = &armed.rule;
            let from_session = rule
                .source
                .as_deref()
                .is_none_or(|source| source == bus::SESSION_SOURCE);
            // What the session itself publishes only once, or never while
            // the rules still apply.
            let over = from_session
                && match rule.event.as_str() {
                    bus::SAMPLE_CREATED | bus::STOP => true,
                    bus::PROCESS_EXIT => root == RootExit::Published,
                    _ => false,
                };
            !armed.spent && !over
        })
    }
}

/// Whether the session published the exit of the sample's root process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootExit {
    Pending,
    Published,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    fn rule(event: &str, source: Option<&str>, filters: &[(&str, &str)]) -> Rule {
        Rule {
            event: event.into(),
            source: source.map(str::to_string),
            where_: filters
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect::<BTreeMap<_, _>>(),
            once: true,
            actions: vec![Action::Stop],
        }
    }

    fn event(kind: &str, source: &str, data: Value) -> SessionEvent {
        SessionEvent::new(1, kind, source, data)
    }

    fn fires(rule: Rule, event: &SessionEvent) -> bool {
        !Rules::new(&[rule]).triggered(event).is_empty()
    }

    #[test]
    fn kind_and_source_must_match() {
        let e = event("window.opened", "gui", Value::Null);
        assert!(fires(rule("window.opened", None, &[]), &e));
        assert!(fires(rule("window.opened", Some("gui"), &[]), &e));
        assert!(!fires(rule("window.opened", Some("other"), &[]), &e));
        assert!(!fires(rule("window.closed", None, &[]), &e));
    }

    #[test]
    fn where_globs_match_strings_numbers_and_booleans() {
        let e = event(
            "window.opened",
            "gui",
            json!({"title": "Acme SETUP wizard", "pid": 4120, "modal": true, "rect": {"w": 1}}),
        );
        let with = |filters: &[(&str, &str)]| fires(rule("window.opened", None, filters), &e);
        assert!(with(&[("title", "*setup*")]), "case-insensitive string");
        assert!(
            !with(&[("title", "setup")]),
            "the glob covers the whole value"
        );
        assert!(with(&[("pid", "41*")]), "number as text");
        assert!(with(&[("modal", "true")]), "boolean as text");
        assert!(
            with(&[("title", "*wizard"), ("pid", "4120")]),
            "all entries"
        );
        assert!(
            !with(&[("title", "*wizard"), ("pid", "1")]),
            "one entry fails"
        );
        assert!(!with(&[("missing", "*")]), "missing field");
        assert!(!with(&[("rect", "*")]), "object field");
    }

    #[test]
    fn once_rules_fire_a_single_time() {
        let e = event("tick", "t", Value::Null);
        let mut once = Rules::new(&[rule("tick", None, &[])]);
        assert_eq!(once.triggered(&e).len(), 1);
        assert_eq!(once.triggered(&e), Vec::<Vec<Action>>::new());

        let mut repeat = Rules::new(&[Rule {
            once: false,
            ..rule("tick", None, &[])
        }]);
        assert_eq!(repeat.triggered(&e).len(), 1);
        assert_eq!(repeat.triggered(&e).len(), 1);
    }

    #[test]
    fn rules_wait_while_their_event_can_come() {
        use RootExit::{Pending, Published};
        let waiting = |rule: Rule, root| Rules::new(&[rule]).waiting(root);
        assert!(!Rules::default().waiting(Pending));
        assert!(waiting(rule("window.opened", None, &[]), Published));
        assert!(!waiting(rule("sample.created", None, &[]), Pending));
        assert!(waiting(rule("process.exit", None, &[]), Pending));
        assert!(!waiting(rule("process.exit", None, &[]), Published));
        // A plugin's own event of that name can come at any time.
        assert!(waiting(rule("process.exit", Some("mon"), &[]), Published));

        let tick = event("tick", "t", Value::Null);
        let mut once = Rules::new(&[rule("tick", None, &[])]);
        once.triggered(&tick);
        assert!(!once.waiting(Published), "it fired for good");
        let mut repeat = Rules::new(&[Rule {
            once: false,
            ..rule("tick", None, &[])
        }]);
        repeat.triggered(&tick);
        assert!(repeat.waiting(Published));
    }

    #[test]
    fn rules_trigger_in_package_order() {
        let first = Rule {
            actions: vec![Action::Note("first".into())],
            ..rule("tick", None, &[])
        };
        let second = rule("tick", None, &[]);
        let mut rules = Rules::new(&[first, second]);
        assert_eq!(
            rules.triggered(&event("tick", "t", Value::Null)),
            [vec![Action::Note("first".into())], vec![Action::Stop]]
        );
    }
}
