//! Cancellation tokens of running jobs.

use std::collections::HashMap;
use std::sync::Mutex;

use malbox_database::outcome::CancelCause;
use tokio_util::sync::CancellationToken;

/// A request to cancel a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CancelRequest {
    pub(crate) cause: CancelCause,
    /// The canceled job's error message.
    pub(crate) message: &'static str,
}

#[derive(Default)]
struct RunningInner {
    tokens: HashMap<i64, CancellationToken>,
    /// Jobs asked to cancel, kept until the job is removed. A job here
    /// without a token was canceled between its claim and its registration.
    requests: HashMap<i64, CancelRequest>,
}

pub(crate) struct RunningJobs {
    parent: CancellationToken,
    inner: Mutex<RunningInner>,
}

impl RunningJobs {
    pub(crate) fn new(parent: CancellationToken) -> Self {
        Self {
            parent,
            inner: Mutex::new(RunningInner::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RunningInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Token for a job that is about to run. Already cancelled when a cancel
    /// for it arrived first.
    pub(crate) fn register(&self, job_id: i64) -> CancellationToken {
        let token = self.parent.child_token();
        let mut inner = self.lock();
        if inner.requests.contains_key(&job_id) {
            token.cancel();
        }
        inner.tokens.insert(job_id, token.clone());
        token
    }

    /// Cancel a job's token for `request`, or remember the cancel until it
    /// registers. The first request sticks. Returns `true` when a
    /// registered token was cancelled.
    pub(crate) fn cancel(&self, job_id: i64, request: CancelRequest) -> bool {
        let mut inner = self.lock();
        inner.requests.entry(job_id).or_insert(request);
        match inner.tokens.get(&job_id) {
            Some(token) => {
                token.cancel();
                true
            }
            None => false,
        }
    }

    /// The request to cancel the job, if there was one: a shutdown cancels
    /// without.
    pub(crate) fn cancel_request(&self, job_id: i64) -> Option<CancelRequest> {
        self.lock().requests.get(&job_id).copied()
    }

    pub(crate) fn remove(&self, job_id: i64) {
        let mut inner = self.lock();
        inner.tokens.remove(&job_id);
        inner.requests.remove(&job_id);
    }

    pub(crate) fn cancel_all(&self) {
        for token in self.lock().tokens.values() {
            token.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: CancelRequest = CancelRequest {
        cause: CancelCause::User,
        message: "stop",
    };
    const DEADLINE: CancelRequest = CancelRequest {
        cause: CancelCause::TaskDeadline,
        message: "late",
    };

    #[test]
    fn cancel_before_register_is_remembered() {
        let r = RunningJobs::new(CancellationToken::new());
        assert!(!r.cancel(7, USER));
        assert!(r.register(7).is_cancelled());
        assert_eq!(r.cancel_request(7), Some(USER));
        r.remove(7);
        assert!(!r.register(7).is_cancelled());
        assert_eq!(r.cancel_request(7), None);
    }

    #[test]
    fn cancel_registered_token() {
        let r = RunningJobs::new(CancellationToken::new());
        let t = r.register(1);
        assert!(r.cancel(1, USER));
        assert!(r.cancel(1, DEADLINE));
        assert!(t.is_cancelled());
        assert_eq!(r.cancel_request(1), Some(USER));
    }

    #[test]
    fn parent_cancels_children() {
        let parent = CancellationToken::new();
        let r = RunningJobs::new(parent.clone());
        let t = r.register(1);
        parent.cancel();
        assert!(t.is_cancelled());
        assert_eq!(r.cancel_request(1), None);
    }
}
