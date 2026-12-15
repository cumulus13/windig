//! Tiny ANSI styling helper (no dependencies).

use std::fmt::Display;

/// Controls colors and emoji in the output.
#[derive(Clone, Copy, Debug)]
pub struct Style {
    /// Emit ANSI escape sequences.
    pub color: bool,
    /// Emit emoji decorations.
    pub emoji: bool,
}

impl Style {
    /// No colors, no emoji.
    pub const PLAIN: Style = Style {
        color: false,
        emoji: false,
    };

    /// Wrap `s` in the SGR `code` (e.g. `"1;36"`).
    pub fn paint(&self, code: &str, s: impl Display) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    /// An emoji followed by a space, or nothing when emoji are disabled.
    pub fn em(&self, e: &str) -> String {
        if self.emoji {
            format!("{e} ")
        } else {
            String::new()
        }
    }

    /// Bold.
    pub fn bold(&self, s: impl Display) -> String {
        self.paint("1", s)
    }
    /// Dim / gray.
    pub fn dim(&self, s: impl Display) -> String {
        self.paint("90", s)
    }
    /// Red.
    pub fn red(&self, s: impl Display) -> String {
        self.paint("31", s)
    }
    /// Green.
    pub fn green(&self, s: impl Display) -> String {
        self.paint("32", s)
    }
    /// Yellow.
    pub fn yellow(&self, s: impl Display) -> String {
        self.paint("33", s)
    }
    /// Blue.
    pub fn blue(&self, s: impl Display) -> String {
        self.paint("34", s)
    }
    /// Magenta.
    pub fn magenta(&self, s: impl Display) -> String {
        self.paint("35", s)
    }
    /// Cyan.
    pub fn cyan(&self, s: impl Display) -> String {
        self.paint("36", s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_is_untouched() {
        assert_eq!(Style::PLAIN.red("x"), "x");
        assert_eq!(Style::PLAIN.em("🔎"), "");
    }

    #[test]
    fn colored() {
        let s = Style {
            color: true,
            emoji: true,
        };
        assert_eq!(s.green("ok"), "\x1b[32mok\x1b[0m");
        assert_eq!(s.em("🔎"), "🔎 ");
    }
}
