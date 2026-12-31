//! Reader for the daemon's server-sent event streams.

use crate::error::Result;
use reqwest::Response;
use std::collections::VecDeque;

/// One server-sent event.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ServerEvent {
    /// The event's name.
    pub name: String,
    /// Its data, JSON for every stream of the daemon.
    pub data: String,
}

/// An open event stream.
#[derive(Debug)]
pub(crate) struct EventStream {
    response: Response,
    parser: Parser,
}

impl EventStream {
    pub(super) fn new(response: Response) -> Self {
        Self {
            response,
            parser: Parser::default(),
        }
    }

    /// The next event, or `None` once the daemon ended the stream.
    ///
    /// Cancel safe: received bytes are kept until their event is complete.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::CliError::Http`] when the connection breaks.
    pub(crate) async fn next(&mut self) -> Result<Option<ServerEvent>> {
        loop {
            if let Some(event) = self.parser.ready.pop_front() {
                return Ok(Some(event));
            }
            match self.response.chunk().await? {
                Some(chunk) => self.parser.push(&chunk),
                None => return Ok(None),
            }
        }
    }
}

/// Splits bytes into events, however the network cut them.
#[derive(Debug, Default)]
struct Parser {
    /// Bytes of the line not finished yet.
    line: Vec<u8>,
    name: String,
    data: String,
    ready: VecDeque<ServerEvent>,
}

impl Parser {
    fn push(&mut self, bytes: &[u8]) {
        for part in bytes.split_inclusive(|&b| b == b'\n') {
            self.line.extend_from_slice(part);
            if part.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line);
                self.finish_line(String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']));
            }
        }
    }

    fn finish_line(&mut self, line: &str) {
        if line.is_empty() {
            let name = std::mem::take(&mut self.name);
            let data = std::mem::take(&mut self.data);
            if !data.is_empty() {
                self.ready.push_back(ServerEvent { name, data });
            }
            return;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => value.clone_into(&mut self.name),
            "data" => {
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(value);
            }
            // Comments (an empty field name) keep idle streams open.
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_survive_any_chunking() {
        let stream = ": keep-alive\n\nevent: task\r\ndata: {\"a\":\"é\"}\r\n\r\nevent: resync\ndata: {}\n\nevent: cut\ndata: x";
        let want = [("task", "{\"a\":\"é\"}"), ("resync", "{}")];
        for size in 1..stream.len() {
            let mut parser = Parser::default();
            for chunk in stream.as_bytes().chunks(size) {
                parser.push(chunk);
            }
            let got: Vec<(&str, &str)> = parser
                .ready
                .iter()
                .map(|e| (e.name.as_str(), e.data.as_str()))
                .collect();
            assert_eq!(got, want, "chunks of {size} bytes");
        }
    }
}
