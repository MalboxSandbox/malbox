//! Archive siblings staged next to a detonated member.

use std::collections::HashSet;

use malbox_database::repositories::artifacts::{ArtifactEdge, TaskArtifact};

use crate::jobctx::earliest_parent_edge;

/// Caps on the siblings staged for one detonation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompanionLimits {
    pub(crate) max_files: usize,
    pub(crate) max_bytes: u64,
}

/// Stored siblings extracted from the same parent as `target`, each with
/// its member name, oldest edge first, within `limits`. Empty unless
/// `target` itself was extracted from its earliest parent.
pub(crate) fn select<'a>(
    target: &TaskArtifact,
    artifacts: &'a [TaskArtifact],
    edges: &'a [ArtifactEdge],
    limits: &CompanionLimits,
) -> Vec<(&'a str, &'a TaskArtifact)> {
    let Some(parent_edge) = earliest_parent_edge(edges, target.id) else {
        return Vec::new();
    };
    if parent_edge.relation != "extracted" {
        return Vec::new();
    }
    let parent = parent_edge.parent_artifact_id;

    let mut siblings: Vec<(&'a str, &'a ArtifactEdge)> = edges
        .iter()
        .filter(|e| {
            e.parent_artifact_id == parent
                && e.relation == "extracted"
                && e.child_artifact_id != target.id
                && e.child_artifact_id != parent
        })
        .filter_map(|e| e.name.as_deref().filter(|n| !n.is_empty()).map(|n| (n, e)))
        .collect();
    siblings.sort_by_key(|(_, e)| (e.created_on, e.child_artifact_id));

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut total: u64 = 0;
    for (name, edge) in siblings {
        if out.len() >= limits.max_files {
            break;
        }
        if !seen.insert(edge.child_artifact_id) {
            continue;
        }
        let Some(artifact) = artifacts
            .iter()
            .find(|a| a.id == edge.child_artifact_id && a.storage_path.is_some())
        else {
            continue;
        };
        let size = u64::try_from(artifact.size_bytes).unwrap_or(0);
        let Some(next) = total.checked_add(size).filter(|n| *n <= limits.max_bytes) else {
            continue;
        };
        total = next;
        out.push((name, artifact));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    fn artifact(id: i64, storage_path: Option<&str>, state: &str) -> TaskArtifact {
        TaskArtifact {
            id,
            task_id: 1,
            sha256: format!("{id:064}"),
            size_bytes: 10,
            storage_path: storage_path.map(str::to_string),
            analyze: true,
            sample_id: None,
            depth: i32::from(id != 1),
            artifact_type: "application/octet-stream".into(),
            mime: "application/octet-stream".into(),
            state: state.into(),
            drop_reason: None,
            priority: 0,
            deadline: None,
            canceled_by: None,
            promoted_task_id: None,
            dynamic_recursion_bypass: false,
            analyze_requested: false,
            artifact_rule: None,
            created_on: OffsetDateTime::UNIX_EPOCH,
            identification: None,
        }
    }

    fn edge(parent: i64, child: i64, relation: &str, name: &str, secs: i64) -> ArtifactEdge {
        ArtifactEdge {
            task_id: 1,
            parent_artifact_id: parent,
            child_artifact_id: child,
            relation: relation.into(),
            source_job_id: None,
            source_plugin: None,
            name: Some(name.into()),
            created_on: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(secs),
            plugin_analyze: false,
        }
    }

    fn fixture() -> (Vec<TaskArtifact>, Vec<ArtifactEdge>) {
        let artifacts = vec![
            artifact(1, Some("blobs/1"), "done"),
            artifact(2, Some("blobs/2"), "running"),
            artifact(3, Some("blobs/3"), "done"),
            artifact(4, None, "stored"),
            artifact(5, Some("blobs/5"), "dropped"),
        ];
        let edges = vec![
            edge(1, 2, "extracted", "a.exe", 1),
            edge(1, 3, "extracted", "lib.dll", 2),
            edge(1, 4, "extracted", "big.bin", 3),
            edge(1, 5, "extracted", "x.txt", 4),
        ];
        (artifacts, edges)
    }

    const LIMITS: CompanionLimits = CompanionLimits {
        max_files: 64,
        max_bytes: 1 << 20,
    };

    #[test]
    fn selects_stored_extracted_siblings() {
        let (artifacts, edges) = fixture();
        let picked: Vec<&str> = select(&artifacts[1], &artifacts, &edges, &LIMITS)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(picked, vec!["lib.dll", "x.txt"]);
    }

    #[test]
    fn target_from_dropped_edge_has_no_companions() {
        let (artifacts, mut edges) = fixture();
        edges[0].relation = "dropped".into();
        assert_eq!(select(&artifacts[1], &artifacts, &edges, &LIMITS).len(), 0);
    }

    #[test]
    fn max_files_caps_selection() {
        let (artifacts, edges) = fixture();
        let limits = CompanionLimits {
            max_files: 1,
            ..LIMITS
        };
        let picked = select(&artifacts[1], &artifacts, &edges, &limits);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].0, "lib.dll");
    }

    #[test]
    fn max_bytes_skips_oversized_siblings() {
        let (artifacts, edges) = fixture();
        let limits = CompanionLimits {
            max_bytes: 15,
            ..LIMITS
        };
        let picked = select(&artifacts[1], &artifacts, &edges, &limits);
        assert_eq!(picked.len(), 1);
    }
}
