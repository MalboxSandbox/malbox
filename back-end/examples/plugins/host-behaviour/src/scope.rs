//! The sample's process set: which events belong to the sample.

use crate::event::{Bundle, Event, Kind, Source, basename, value_u32};
use std::collections::{HashMap, HashSet};

/// One process of the sample's set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub pid: u32,
    pub image: Option<String>,
    pub parent: Option<u32>,
    /// Joined through a remote thread from a member.
    pub injected: bool,
}

/// Which events are in scope.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// Per event, by position in [`Bundle::events`].
    pub in_scope: Vec<bool>,
    /// Nothing identified the sample's processes: no event is attributable.
    pub fallback: bool,
    /// Members in the order they joined.
    pub members: Vec<Member>,
}

impl Scope {
    pub fn contains(&self, index: usize) -> bool {
        self.in_scope.get(index).copied().unwrap_or(false)
    }

    pub fn out_of_scope(&self) -> usize {
        self.in_scope.iter().filter(|s| !**s).count()
    }
}

pub fn compute(bundle: &Bundle) -> Scope {
    match bundle.source {
        Source::Capemon => capemon(&bundle.events),
        Source::Rustinel => rustinel(bundle),
    }
}

/// capemon follows the sample's children and injections itself: every
/// monitored process is in the set.
fn capemon(events: &[Event]) -> Scope {
    let mut members: Vec<Member> = Vec::new();
    let mut index = HashMap::new();
    for event in events {
        let Some(pid) = event.pid else { continue };
        let creation = event.kind == Kind::ProcessCreation;
        let slot = *index.entry(pid).or_insert_with(|| {
            members.push(Member {
                pid,
                image: None,
                parent: None,
                injected: false,
            });
            members.len() - 1
        });
        let member = &mut members[slot];
        if member.image.is_none() {
            member.image = event.text("Image");
        }
        if creation && member.parent.is_none() {
            member.parent = event.pid_field("ParentProcessId");
        }
    }
    Scope {
        in_scope: vec![true; events.len()],
        fallback: false,
        members,
    }
}

fn rustinel(bundle: &Bundle) -> Scope {
    let events = &bundle.events;
    let excluded: HashSet<u32> = bundle.meta.plugin_pids.iter().copied().collect();
    let roots: Vec<_> = bundle
        .meta
        .roots
        .iter()
        .filter(|r| !excluded.contains(&r.pid))
        .collect();
    let sample_name = bundle.meta.sample_name.as_deref().filter(|n| !n.is_empty());
    let named = |event: &Event| {
        sample_name.is_some_and(|name| {
            event
                .text("Image")
                .is_some_and(|image| basename(&image).eq_ignore_ascii_case(name))
        })
    };
    let by_name = roots.is_empty();
    if by_name
        && !events
            .iter()
            .any(|e| e.kind == Kind::ProcessCreation && named(e))
    {
        return Scope {
            in_scope: vec![false; events.len()],
            fallback: true,
            members: Vec::new(),
        };
    }

    let mut members = Vec::new();
    // Active members, and the pids whose current membership came from a
    // creation event the recording holds.
    let mut active: HashMap<u32, usize> = HashMap::new();
    let mut created: HashSet<u32> = HashSet::new();
    for root in &roots {
        active.insert(root.pid, members.len());
        members.push(Member {
            pid: root.pid,
            image: root.image.clone(),
            parent: None,
            injected: false,
        });
    }

    let mut in_scope = Vec::with_capacity(events.len());
    for event in events {
        match event.kind {
            Kind::ProcessCreation => {
                if let Some(child) = event.pid.filter(|pid| !excluded.contains(pid)) {
                    let parent = event.pid_field("ParentProcessId");
                    let joins = parent.is_some_and(|p| active.contains_key(&p))
                        || (by_name && named(event));
                    if joins {
                        active.insert(child, members.len());
                        created.insert(child);
                        members.push(Member {
                            pid: child,
                            image: event.text("Image"),
                            parent,
                            injected: false,
                        });
                    } else if let Some(&slot) = active.get(&child) {
                        if created.contains(&child) {
                            // A new process reusing a member's pid.
                            active.remove(&child);
                            created.remove(&child);
                        } else {
                            // The root's own creation: learn its image and parent.
                            created.insert(child);
                            let member = &mut members[slot];
                            member.parent = parent;
                            if member.image.is_none() {
                                member.image = event.text("Image");
                            }
                        }
                    }
                }
            }
            Kind::CreateRemoteThread => {
                let source = event.pid_field("SourceProcessId").or(event.pid);
                let target = event.fields.get("TargetProcessId").and_then(value_u32);
                if let (Some(source), Some(target)) = (source, target)
                    && active.contains_key(&source)
                    && !active.contains_key(&target)
                    && !excluded.contains(&target)
                {
                    active.insert(target, members.len());
                    created.insert(target);
                    members.push(Member {
                        pid: target,
                        image: event.text("TargetImage"),
                        parent: Some(source),
                        injected: true,
                    });
                }
            }
            _ => {}
        }
        let member = event.pid.is_some_and(|pid| active.contains_key(&pid));
        in_scope.push(member);
        if member
            && event.kind == Kind::ProcessExit
            && let Some(pid) = event.pid
        {
            active.remove(&pid);
            created.remove(&pid);
        }
    }
    Scope {
        in_scope,
        fallback: false,
        members,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::event::{Meta, Root, Stats};
    use serde_json::{Map, Value, json};

    pub(crate) fn event(seq: u64, kind: Kind, pid: u32, fields: Value) -> Event {
        assert!(fields.is_object());
        Event {
            seq,
            ts_ms: i64::try_from(seq).unwrap() * 1000,
            source: Source::Rustinel,
            kind,
            product: "windows",
            routes: vec![],
            pid: Some(pid),
            tid: None,
            fields,
        }
    }

    pub(crate) fn bundle(meta: Meta, events: Vec<Event>) -> Bundle {
        Bundle {
            source: Source::Rustinel,
            meta,
            events,
            notes: vec![],
            stats: Stats::default(),
        }
    }

    fn creation(seq: u64, pid: u32, parent: u32, image: &str) -> Event {
        event(
            seq,
            Kind::ProcessCreation,
            pid,
            json!({"Image": image, "ProcessId": pid.to_string(), "ParentProcessId": parent.to_string()}),
        )
    }

    fn other(seq: u64, pid: u32) -> Event {
        event(seq, Kind::FileEvent, pid, Value::Object(Map::new()))
    }

    #[test]
    fn children_join_from_their_creation() {
        let meta = Meta {
            roots: vec![Root {
                pid: 100,
                image: Some("C:\\s.exe".into()),
            }],
            plugin_pids: vec![900],
            ..Meta::default()
        };
        let events = vec![
            other(0, 300), // 300 before its creation
            creation(1, 200, 100, "C:\\a.exe"),
            creation(2, 300, 200, "C:\\b.exe"),
            other(3, 300),
            creation(4, 400, 999, "C:\\c.exe"), // started by a non-member
            other(5, 400),
            other(6, 900), // the collector itself
            other(7, 100),
        ];
        let scope = compute(&bundle(meta, events));
        assert!(!scope.fallback);
        assert_eq!(
            scope.in_scope,
            [false, true, true, true, false, false, false, true]
        );
        let pids: Vec<_> = scope.members.iter().map(|m| m.pid).collect();
        assert_eq!(pids, [100, 200, 300]);
        assert_eq!(scope.members[2].parent, Some(200));
    }

    #[test]
    fn remote_threads_add_injected_targets() {
        let meta = Meta {
            roots: vec![Root {
                pid: 100,
                image: None,
            }],
            ..Meta::default()
        };
        let events = vec![
            event(
                0,
                Kind::CreateRemoteThread,
                100,
                json!({"SourceProcessId": "100", "TargetProcessId": "500", "TargetImage": "C:\\explorer.exe"}),
            ),
            other(1, 500),
        ];
        let scope = compute(&bundle(meta, events));
        assert_eq!(scope.in_scope, [true, true]);
        assert!(scope.members[1].injected);
    }

    #[test]
    fn reused_pid_leaves_the_set() {
        let meta = Meta {
            roots: vec![Root {
                pid: 100,
                image: None,
            }],
            ..Meta::default()
        };
        let events = vec![
            creation(0, 100, 4, "C:\\s.exe"), // the root's own creation
            creation(1, 200, 100, "C:\\a.exe"),
            event(2, Kind::ProcessExit, 200, json!({})),
            creation(3, 200, 4, "C:\\other.exe"),
            other(4, 200),
        ];
        let scope = compute(&bundle(meta, events));
        assert_eq!(scope.in_scope, [true, true, true, false, false]);
        assert_eq!(scope.members[0].parent, Some(4));
    }

    #[test]
    fn sample_name_identifies_roots_without_roots() {
        let meta = Meta {
            sample_name: Some("SAMPLE.exe".into()),
            ..Meta::default()
        };
        let events = vec![
            other(0, 700),
            creation(1, 700, 4, "C:\\Users\\u\\sample.exe"),
            other(2, 700),
        ];
        let scope = compute(&bundle(meta, events));
        assert!(!scope.fallback);
        assert_eq!(scope.in_scope, [false, true, true]);
    }

    #[test]
    fn no_roots_and_no_name_match_leaves_every_event_out_of_scope() {
        let meta = Meta {
            sample_name: Some("sample.exe".into()),
            ..Meta::default()
        };
        let scope = compute(&bundle(meta, vec![other(0, 1), other(1, 2)]));
        assert!(scope.fallback);
        assert_eq!(scope.out_of_scope(), 2);
    }
}
