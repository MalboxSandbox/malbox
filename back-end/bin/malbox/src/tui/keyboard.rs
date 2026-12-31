//! Reading single keys while the event loop keeps running.

use crate::error::Result;
use console::{Key, Term};
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcsetattr};
use std::io;
use std::sync::mpsc;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

/// The terminal in raw mode with a hidden cursor, restored when dropped.
///
/// Raw mode is held here and not only while a key is read, so keys typed in
/// between are not echoed and a failure never leaves the shell without echo.
#[derive(Debug)]
pub(super) struct Keyboard {
    original: Termios,
    requests: mpsc::Sender<()>,
    keys: UnboundedReceiver<io::Result<Key>>,
    /// Whether a requested key has not arrived yet.
    waiting: bool,
}

impl Keyboard {
    pub(super) fn open() -> Result<Self> {
        let stdin = rustix::stdio::stdin();
        let original = tcgetattr(stdin).map_err(io::Error::from)?;
        let mut raw = original.clone();
        raw.make_raw();
        // Line breaks printed by the views still return the carriage.
        raw.output_modes = original.output_modes;
        tcsetattr(stdin, OptionalActions::Drain, &raw).map_err(io::Error::from)?;

        let (requests, requested) = mpsc::channel();
        let (sender, keys) = unbounded_channel();
        // Reading blocks, so it gets a thread, which only reads on request:
        // once a view closed, nothing takes keys from what runs next.
        std::thread::spawn(move || {
            let term = Term::stderr();
            while requested.recv().is_ok() && sender.send(term.read_key_raw()).is_ok() {}
        });
        let keyboard = Self {
            original,
            requests,
            keys,
            waiting: false,
        };
        Term::stderr().hide_cursor()?;
        Ok(keyboard)
    }

    /// The next key. Cancel safe: a key arriving later is returned next time.
    pub(super) async fn next(&mut self) -> Result<Key> {
        let closed = || io::Error::from(io::ErrorKind::UnexpectedEof);
        if !self.waiting {
            self.requests.send(()).map_err(|_| closed())?;
            self.waiting = true;
        }
        let key = self.keys.recv().await.ok_or_else(closed)?;
        self.waiting = false;
        Ok(key?)
    }
}

impl Drop for Keyboard {
    fn drop(&mut self) {
        // Nothing more can be done for a terminal that is gone.
        let _ = tcsetattr(
            rustix::stdio::stdin(),
            OptionalActions::Drain,
            &self.original,
        );
        let _ = Term::stderr().show_cursor();
    }
}
