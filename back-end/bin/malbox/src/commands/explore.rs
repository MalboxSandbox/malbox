//! Opening the interactive lists.

use super::indicator::explore::Indicators;
use super::plugin::explore::Plugins;
use super::sample::explore::Samples;
use super::task::artifacts::Artifacts;
use super::task::explore::Tasks;
use super::task::logs::Logs;
use crate::context::Context;
use crate::error::{CliError, Result};
use crate::tui::{self, Exit, Next, Screen, Session, View};
use std::future::Future;
use std::pin::Pin;

/// An interactive list.
#[derive(Debug)]
pub(crate) enum Place {
    Plugins,
    Samples,
    Tasks {
        /// Only the tasks this SHA-256 was submitted or found in.
        sample: Option<String>,
        enter: Opens,
    },
    Artifacts {
        task: i32,
    },
    Logs {
        task: i32,
    },
    Indicators,
}

/// What Enter opens on a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Opens {
    Report,
    Artifacts,
}

/// Shows `place`, and the lists opened from it, until the user leaves.
///
/// # Errors
///
/// Returns [`CliError::InvalidArgument`] without a terminal and with
/// `--json`, where a subcommand has to be named.
pub(super) async fn explore(ctx: &Context, place: Place) -> Result<()> {
    if ctx.json() || !tui::interactive() {
        return Err(CliError::InvalidArgument(
            "the interactive list needs a terminal and no --json; name a subcommand (see --help)"
                .into(),
        ));
    }
    let mut session = Session::new(ctx)?;
    let result = visit(&mut session, place).await;
    session.finish()?;
    result.map(drop)
}

/// Boxed, because lists open each other.
fn visit(
    session: &mut Session,
    place: Place,
) -> Pin<Box<dyn Future<Output = Result<Exit>> + Send + '_>> {
    Box::pin(async move {
        let api = session.api.clone();
        match place {
            Place::Plugins => {
                let view = session
                    .wait("Loading the marketplace", Plugins::load(&api))
                    .await?;
                show(session, view).await
            }
            Place::Samples => {
                let view = session.wait("Loading samples", Samples::load(&api)).await?;
                show(session, view).await
            }
            Place::Tasks { sample, enter } => {
                let view = session
                    .wait("Loading tasks", Tasks::load(&api, sample, enter))
                    .await?;
                show(session, view).await
            }
            Place::Artifacts { task } => {
                let view = session
                    .wait("Loading artifacts", Artifacts::load(&api, task))
                    .await?;
                show(session, view).await
            }
            Place::Logs { task } => {
                let view = session.wait("Loading logs", Logs::load(&api, task)).await?;
                show(session, view).await
            }
            Place::Indicators => {
                let view = session
                    .wait("Loading indicators", Indicators::load(&api))
                    .await?;
                show(session, view).await
            }
        }
    })
}

async fn show<V: View>(session: &mut Session, view: V) -> Result<Exit> {
    let mut screen = Screen::open(session, view);
    loop {
        match screen.run(session).await? {
            Next::Leave(exit) => return Ok(exit),
            Next::Open(place) => match visit(session, place).await {
                Ok(Exit::Back) => {}
                Ok(Exit::Quit) => {
                    screen.close(session).await?;
                    return Ok(Exit::Quit);
                }
                // What did not load is reported by the list it was opened from.
                Err(e) => screen.fail(&e),
            },
        }
    }
}
