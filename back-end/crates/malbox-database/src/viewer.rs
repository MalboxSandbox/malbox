//! Task visibility as a query predicate.

use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

use crate::repositories::tasks::TaskVisibility;

/// Whose eyes a read runs with.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Viewer {
    /// Every task: the orchestrator, background work, principals holding `task:all`.
    All,
    /// Instance-visible tasks plus the user's own.
    User(Uuid),
}

impl Viewer {
    /// Pushes a boolean SQL expression that is true when the `tasks` row aliased
    /// `task` is visible to this viewer.
    ///
    /// `task` is spliced into the SQL text: pass a compile-time alias from the call
    /// site, never user input.
    pub fn push_task_predicate(&self, qb: &mut QueryBuilder<Postgres>, task: &str) {
        match self {
            Self::All => {
                qb.push("TRUE");
            }
            Self::User(id) => {
                qb.push(format_args!(
                    "({task}.visibility = 'instance' OR {task}.owner_id = "
                ));
                qb.push_bind(*id);
                qb.push(")");
            }
        }
    }

    /// Whether this viewer sees a task with this visibility and owner; the
    /// in-memory twin of [`Self::push_task_predicate`].
    pub fn sees_task(&self, visibility: TaskVisibility, owner_id: Option<Uuid>) -> bool {
        match self {
            Self::All => true,
            Self::User(id) => visibility == TaskVisibility::Instance || owner_id == Some(*id),
        }
    }

    /// Pushes a boolean SQL expression that is true when some task visible to this
    /// viewer contains the sample whose id is the SQL expression `sample_id`.
    ///
    /// `sample_id` is spliced into the SQL text: pass a compile-time fragment from
    /// the call site, never user input.
    pub fn push_sample_predicate(&self, qb: &mut QueryBuilder<Postgres>, sample_id: &str) {
        match self {
            Self::All => {
                qb.push("TRUE");
            }
            Self::User(_) => {
                qb.push(format_args!(
                    "EXISTS (SELECT 1 FROM task_artifacts va JOIN tasks vt ON vt.id = va.task_id \
                     WHERE va.sample_id = {sample_id} AND "
                ));
                self.push_task_predicate(qb, "vt");
                qb.push(")");
            }
        }
    }

    /// Pushes a boolean SQL expression that is true when some task visible to this
    /// viewer has a sighting of the indicator whose id is the SQL expression
    /// `indicator_id`.
    ///
    /// `indicator_id` is spliced into the SQL text: pass a compile-time fragment from
    /// the call site, never user input.
    pub fn push_indicator_predicate(&self, qb: &mut QueryBuilder<Postgres>, indicator_id: &str) {
        match self {
            Self::All => {
                qb.push("TRUE");
            }
            Self::User(_) => {
                qb.push(format_args!(
                    "EXISTS (SELECT 1 FROM indicator_sightings vs JOIN tasks vt ON vt.id = vs.task_id \
                     WHERE vs.indicator_id = {indicator_id} AND "
                ));
                self.push_task_predicate(qb, "vt");
                qb.push(")");
            }
        }
    }

    /// Audience tokens a search document must carry one of to be visible, matching
    /// the SQL function `task_acl`. `None` means every document is visible.
    #[must_use]
    pub fn audience(&self) -> Option<Vec<String>> {
        match self {
            Self::All => None,
            Self::User(id) => Some(vec!["instance".to_string(), format!("u:{id}")]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task_sql(viewer: &Viewer) -> String {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("");
        viewer.push_task_predicate(&mut qb, "t");
        qb.into_string()
    }

    fn sample_sql(viewer: &Viewer) -> String {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("");
        viewer.push_sample_predicate(&mut qb, "s.id");
        qb.into_string()
    }

    fn indicator_sql(viewer: &Viewer) -> String {
        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new("");
        viewer.push_indicator_predicate(&mut qb, "i.id");
        qb.into_string()
    }

    #[test]
    fn all_sees_everything() {
        assert_eq!(task_sql(&Viewer::All), "TRUE");
        assert_eq!(sample_sql(&Viewer::All), "TRUE");
        assert_eq!(indicator_sql(&Viewer::All), "TRUE");
        assert_eq!(Viewer::All.audience(), None);
    }

    #[test]
    fn user_sees_instance_and_own_tasks() {
        let viewer = Viewer::User(Uuid::nil());
        assert_eq!(
            task_sql(&viewer),
            "(t.visibility = 'instance' OR t.owner_id = $1)"
        );
        assert_eq!(
            sample_sql(&viewer),
            "EXISTS (SELECT 1 FROM task_artifacts va JOIN tasks vt ON vt.id = va.task_id \
             WHERE va.sample_id = s.id AND (vt.visibility = 'instance' OR vt.owner_id = $1))"
        );
        assert_eq!(
            indicator_sql(&viewer),
            "EXISTS (SELECT 1 FROM indicator_sightings vs JOIN tasks vt ON vt.id = vs.task_id \
             WHERE vs.indicator_id = i.id AND (vt.visibility = 'instance' OR vt.owner_id = $1))"
        );
    }

    #[test]
    fn sees_task_agrees_with_the_task_predicate() {
        let (me, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let viewer = Viewer::User(me);
        assert!(viewer.sees_task(TaskVisibility::Private, Some(me)));
        assert!(!viewer.sees_task(TaskVisibility::Private, Some(other)));
        assert!(viewer.sees_task(TaskVisibility::Instance, Some(other)));
        assert!(viewer.sees_task(TaskVisibility::Instance, None));
        assert!(Viewer::All.sees_task(TaskVisibility::Private, Some(other)));
    }

    #[test]
    fn user_audience_matches_task_acl_tokens() {
        let id = Uuid::nil();
        assert_eq!(
            Viewer::User(id).audience(),
            Some(vec![
                "instance".to_string(),
                "u:00000000-0000-0000-0000-000000000000".to_string()
            ])
        );
    }
}
