//! A line of text being typed.

use console::{Key, Style};

/// Text with a cursor.
#[derive(Debug, Default)]
pub(super) struct Input {
    text: String,
    /// Byte offset of the character the cursor is on.
    cursor: usize,
}

impl From<String> for Input {
    fn from(text: String) -> Self {
        Self {
            cursor: text.len(),
            text,
        }
    }
}

impl Input {
    pub(super) fn text(&self) -> &str {
        &self.text
    }

    pub(super) fn into_text(self) -> String {
        self.text
    }

    /// Applies an editing key; `false` if it is not one.
    pub(super) fn key(&mut self, key: &Key) -> bool {
        match key {
            Key::Char('\u{15}') => {
                self.text.drain(..self.cursor);
                self.cursor = 0;
            }
            Key::Char('\u{17}') => {
                let before = self.text[..self.cursor].trim_end();
                let start = before.rfind(' ').map_or(0, |space| space + 1);
                self.text.drain(start..self.cursor);
                self.cursor = start;
            }
            Key::Char('\u{1}') | Key::Home => self.cursor = 0,
            Key::Char('\u{5}') | Key::End => self.cursor = self.text.len(),
            Key::Char(c) if !c.is_control() => {
                self.text.insert(self.cursor, *c);
                self.cursor += c.len_utf8();
            }
            Key::Backspace => {
                let start = self.before();
                self.text.drain(start..self.cursor);
                self.cursor = start;
            }
            Key::Del => {
                self.text.drain(self.cursor..self.after());
            }
            Key::ArrowLeft => self.cursor = self.before(),
            Key::ArrowRight => self.cursor = self.after(),
            _ => return false,
        }
        true
    }

    /// Start of the character before the cursor.
    fn before(&self) -> usize {
        self.text[..self.cursor]
            .chars()
            .next_back()
            .map_or(0, |c| self.cursor - c.len_utf8())
    }

    /// End of the character the cursor is on.
    fn after(&self) -> usize {
        self.text[self.cursor..]
            .chars()
            .next()
            .map_or(self.cursor, |c| self.cursor + c.len_utf8())
    }

    /// The text with a block cursor; its beginning is left out when the
    /// cursor would not fit into `width` columns.
    pub(super) fn render(&self, width: usize) -> String {
        let cursor = Style::new().reverse();
        let mut before = &self.text[..self.cursor];
        let mut cut = "";
        while console::measure_text_width(before) + 2 > width.max(8) {
            let mut rest = before.chars();
            rest.next();
            before = rest.as_str();
            cut = "\u{2026}";
        }
        let end = self.after();
        let on = match &self.text[self.cursor..end] {
            "" => " ",
            c => c,
        };
        format!("{cut}{before}{}{}", cursor.apply_to(on), &self.text[end..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(keys: impl IntoIterator<Item = Key>) -> Input {
        let mut input = Input::default();
        for key in keys {
            input.key(&key);
        }
        input
    }

    #[test]
    fn edits_around_multibyte_characters() {
        let mut input = typed("aé漢b".chars().map(Key::Char));
        for key in [Key::ArrowLeft, Key::ArrowLeft, Key::Backspace, Key::Del] {
            input.key(&key);
        }
        assert_eq!(input.text(), "ab");
        input.key(&Key::Char('x'));
        assert_eq!(input.text(), "axb");
        for key in [Key::Home, Key::Backspace, Key::ArrowLeft] {
            input.key(&key);
        }
        input.key(&Key::End);
        input.key(&Key::Del);
        assert_eq!(input.text(), "axb");
    }

    #[test]
    fn deletes_words_and_lines_before_the_cursor() {
        let mut input = typed("one two  ".chars().map(Key::Char));
        input.key(&Key::Char('\u{17}'));
        assert_eq!(input.text(), "one ");
        input.key(&Key::Char('\u{15}'));
        assert_eq!(input.text(), "");
    }

    #[test]
    fn keeps_the_cursor_visible() {
        let input = typed(std::iter::repeat_n(Key::Char('x'), 60));
        assert!(console::measure_text_width(&input.render(20)) <= 20);
    }
}
