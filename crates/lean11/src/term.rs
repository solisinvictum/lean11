//! Terminal backend for the TUI.
//!
//! ratatui's `CrosstermBackend` (ratatui-crossterm 0.1.2) sends `SetUnderlineColor(Reset)` at the
//! end of every `draw()` because ratatui enables the `underline-color` feature by default. The
//! Windows legacy console ("Use legacy console", no VT support) runs crossterm commands through
//! WinAPI, where `SetUnderlineColor` is an error: the TUI drew one frame and quit with
//! "SetUnderlineColor not supported by winapi." (issue #27).
//!
//! `SafeBackend` wraps `CrosstermBackend` and only replaces `draw()` with a copy that never sets
//! an underline color. lean11 does not use underline colors, so nothing is lost.

use std::io::{self, Stdout, Write, stdout};

use ratatui::Terminal;
use ratatui::backend::{Backend, ClearType, CrosstermBackend, IntoCrossterm, WindowSize};
use ratatui::buffer::Cell;
use ratatui::crossterm::cursor::MoveTo;
use ratatui::crossterm::style::{
    Attribute, Color as CtColor, Colors, Print, SetAttribute, SetBackgroundColor, SetColors,
    SetForegroundColor,
};
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::crossterm::{execute, queue};
use ratatui::layout::{Position, Size};
use ratatui::style::{Color, Modifier};

pub type Term = Terminal<SafeBackend<Stdout>>;

pub struct SafeBackend<W: Write> {
    inner: CrosstermBackend<W>,
}

impl<W: Write> SafeBackend<W> {
    pub fn new(writer: W) -> Self {
        Self { inner: CrosstermBackend::new(writer) }
    }
}

impl<W: Write> Backend for SafeBackend<W> {
    type Error = io::Error;

    fn draw<'a, I>(&mut self, content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        // CrosstermBackend implements Write and forwards to its writer
        let w = &mut self.inner;
        let mut fg = Color::Reset;
        let mut bg = Color::Reset;
        let mut modifier = Modifier::empty();
        let mut last_pos: Option<Position> = None;
        for (x, y, cell) in content {
            if !matches!(last_pos, Some(p) if x == p.x + 1 && y == p.y) {
                queue!(w, MoveTo(x, y))?;
            }
            last_pos = Some(Position { x, y });
            if cell.modifier != modifier {
                queue_modifier_diff(&mut *w, modifier, cell.modifier)?;
                modifier = cell.modifier;
            }
            if cell.fg != fg || cell.bg != bg {
                queue!(w, SetColors(Colors::new(cell.fg.into_crossterm(), cell.bg.into_crossterm())))?;
                fg = cell.fg;
                bg = cell.bg;
            }
            // underline color deliberately ignored (not supported by the legacy console)
            queue!(w, Print(cell.symbol()))?;
        }
        queue!(
            w,
            SetForegroundColor(CtColor::Reset),
            SetBackgroundColor(CtColor::Reset),
            SetAttribute(Attribute::Reset),
        )
    }

    fn append_lines(&mut self, n: u16) -> io::Result<()> {
        self.inner.append_lines(n)
    }
    fn hide_cursor(&mut self) -> io::Result<()> {
        self.inner.hide_cursor()
    }
    fn show_cursor(&mut self) -> io::Result<()> {
        self.inner.show_cursor()
    }
    fn get_cursor_position(&mut self) -> io::Result<Position> {
        self.inner.get_cursor_position()
    }
    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        self.inner.set_cursor_position(position)
    }
    fn clear(&mut self) -> io::Result<()> {
        self.inner.clear()
    }
    fn clear_region(&mut self, clear_type: ClearType) -> io::Result<()> {
        self.inner.clear_region(clear_type)
    }
    fn size(&self) -> io::Result<Size> {
        self.inner.size()
    }
    fn window_size(&mut self) -> io::Result<WindowSize> {
        self.inner.window_size()
    }
    fn flush(&mut self) -> io::Result<()> {
        Backend::flush(&mut self.inner)
    }
}

/// Same attribute switching as ratatui-crossterm's private `ModifierDiff`.
fn queue_modifier_diff<W: Write>(mut w: W, from: Modifier, to: Modifier) -> io::Result<()> {
    let removed = from - to;
    if removed.contains(Modifier::REVERSED) {
        queue!(w, SetAttribute(Attribute::NoReverse))?;
    }
    let reset_intensity = removed.contains(Modifier::BOLD) || removed.contains(Modifier::DIM);
    if reset_intensity {
        // Bold and Dim share one reset; reapply the one that stays
        queue!(w, SetAttribute(Attribute::NormalIntensity))?;
        if to.contains(Modifier::DIM) {
            queue!(w, SetAttribute(Attribute::Dim))?;
        }
        if to.contains(Modifier::BOLD) {
            queue!(w, SetAttribute(Attribute::Bold))?;
        }
    }
    if removed.contains(Modifier::ITALIC) {
        queue!(w, SetAttribute(Attribute::NoItalic))?;
    }
    if removed.contains(Modifier::UNDERLINED) {
        queue!(w, SetAttribute(Attribute::NoUnderline))?;
    }
    if removed.contains(Modifier::CROSSED_OUT) {
        queue!(w, SetAttribute(Attribute::NotCrossedOut))?;
    }
    if removed.contains(Modifier::HIDDEN) {
        queue!(w, SetAttribute(Attribute::NoHidden))?;
    }
    if removed.contains(Modifier::SLOW_BLINK) || removed.contains(Modifier::RAPID_BLINK) {
        queue!(w, SetAttribute(Attribute::NoBlink))?;
    }

    let added = to - from;
    if added.contains(Modifier::REVERSED) {
        queue!(w, SetAttribute(Attribute::Reverse))?;
    }
    if added.contains(Modifier::BOLD) && !reset_intensity {
        queue!(w, SetAttribute(Attribute::Bold))?;
    }
    if added.contains(Modifier::ITALIC) {
        queue!(w, SetAttribute(Attribute::Italic))?;
    }
    if added.contains(Modifier::UNDERLINED) {
        queue!(w, SetAttribute(Attribute::Underlined))?;
    }
    if added.contains(Modifier::DIM) && !reset_intensity {
        queue!(w, SetAttribute(Attribute::Dim))?;
    }
    if added.contains(Modifier::CROSSED_OUT) {
        queue!(w, SetAttribute(Attribute::CrossedOut))?;
    }
    if added.contains(Modifier::HIDDEN) {
        queue!(w, SetAttribute(Attribute::Hidden))?;
    }
    if added.contains(Modifier::SLOW_BLINK) {
        queue!(w, SetAttribute(Attribute::SlowBlink))?;
    }
    if added.contains(Modifier::RAPID_BLINK) {
        queue!(w, SetAttribute(Attribute::RapidBlink))?;
    }
    Ok(())
}

/// Install a panic hook that restores the terminal before the panic message (call it once: hooks stack).
pub fn set_panic_hook() {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore();
        hook(info);
    }));
}

/// Raw mode + alternate screen, like `ratatui::init()` but with `SafeBackend` and without the panic hook.
pub fn init() -> io::Result<Term> {
    enable_raw_mode()?;
    let t = enter_alternate_screen().and_then(|()| Terminal::new(SafeBackend::new(stdout())));
    if t.is_err() {
        restore();
    }
    t
}

/// Leave raw mode and the alternate screen (errors are only printed, like `ratatui::restore()`).
pub fn restore() {
    let r = disable_raw_mode().and_then(|()| leave_alternate_screen());
    if let Err(e) = r {
        // never panic here: this also runs inside the panic hook
        let _ = writeln!(io::stderr(), "Failed to restore terminal: {e}");
    }
}

fn enter_alternate_screen() -> io::Result<()> {
    #[cfg(windows)]
    if !ratatui::crossterm::ansi_support::supports_ansi() {
        return legacy::enter();
    }
    execute!(stdout(), EnterAlternateScreen)
}

fn leave_alternate_screen() -> io::Result<()> {
    #[cfg(windows)]
    if legacy::leave()? {
        return Ok(());
    }
    execute!(stdout(), LeaveAlternateScreen)
}

/// Alternate screen for the Windows legacy console (no VT support).
///
/// crossterm's WinAPI `EnterAlternateScreen` only makes a new screen buffer active. Text still goes
/// through `stdout()`, i.e. the standard output handle and with it the original buffer, while cursor
/// and colour commands go to `CONOUT$`; its `LeaveAlternateScreen` re-shows `CONOUT$`, which is
/// still the new buffer. The TUI ended up in the user's console and stayed there after quitting
/// (issue #27). Here the standard output handle is pointed at the new buffer as well (Rust's
/// `stdout()` looks it up on every write), and both are switched back on exit.
#[cfg(windows)]
mod legacy {
    use std::io;
    use std::ptr::null;
    use std::sync::Mutex;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
    use windows_sys::Win32::System::Console::{
        CONSOLE_TEXTMODE_BUFFER, CreateConsoleScreenBuffer, GetStdHandle, STD_OUTPUT_HANDLE,
        SetConsoleActiveScreenBuffer, SetStdHandle,
    };

    /// (original standard output, alternate buffer), as addresses: HANDLE is not Send.
    static SAVED: Mutex<Option<(usize, usize)>> = Mutex::new(None);

    fn check(ok: i32) -> io::Result<()> {
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub fn enter() -> io::Result<()> {
        let mut saved = SAVED.lock().unwrap_or_else(|e| e.into_inner());
        if saved.is_some() {
            return Ok(());
        }
        // SAFETY: Win32 console calls on handles owned by this process; every failure path undoes
        // what was done before it.
        unsafe {
            let original = GetStdHandle(STD_OUTPUT_HANDLE);
            if original.is_null() || original == INVALID_HANDLE_VALUE {
                return Err(io::Error::other("standard output is no console"));
            }
            let alternate = CreateConsoleScreenBuffer(
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                CONSOLE_TEXTMODE_BUFFER,
                null(),
            );
            if alternate == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            if let Err(e) = check(SetConsoleActiveScreenBuffer(alternate)) {
                CloseHandle(alternate);
                return Err(e);
            }
            if let Err(e) = check(SetStdHandle(STD_OUTPUT_HANDLE, alternate)) {
                SetConsoleActiveScreenBuffer(original);
                CloseHandle(alternate);
                return Err(e);
            }
            *saved = Some((original as usize, alternate as usize));
        }
        Ok(())
    }

    /// Restores the original buffer; false when `enter` was not used (or already undone).
    pub fn leave() -> io::Result<bool> {
        let Some((original, alternate)) = SAVED.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return Ok(false);
        };
        let (original, alternate) = (original as HANDLE, alternate as HANDLE);
        // SAFETY: handles saved by `enter`; the alternate buffer is closed only after nothing
        // points at it any more.
        unsafe {
            let std = check(SetStdHandle(STD_OUTPUT_HANDLE, original));
            let active = check(SetConsoleActiveScreenBuffer(original));
            CloseHandle(alternate);
            std.and(active)?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::buffer::Buffer;
    use ratatui::layout::Rect;
    use ratatui::style::Style;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct Shared(Rc<RefCell<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn draw_never_emits_underline_color() {
        let out = Shared::default();
        let mut b = SafeBackend::new(out.clone());
        let mut buf = Buffer::empty(Rect::new(0, 0, 4, 1));
        buf.set_string(0, 0, "ab", Style::new().underline_color(Color::Red).fg(Color::Green).bold());
        buf.set_string(2, 0, "cd", Style::new().italic());
        let cells: Vec<_> = buf.content.iter().enumerate().map(|(i, c)| (i as u16, 0u16, c)).collect();
        b.draw(cells.into_iter()).unwrap();
        let out = String::from_utf8(out.0.borrow().clone()).unwrap();
        assert!(out.contains("ab") && out.contains("cd"));
        // SGR 58/59 = set/reset underline color
        assert!(!out.contains("[58;") && !out.contains("[59m"), "{out:?}");
        assert!(out.contains("\x1b[1m") && out.contains("\x1b[3m"), "{out:?}");
    }

    /// Byte for byte what ratatui's CrosstermBackend writes, minus the underline color sequences.
    #[test]
    fn draw_matches_crossterm_backend_without_underline_color() {
        let styles = [
            Style::new().bold(),
            Style::new().dim(),
            Style::new().bold().dim().reversed(),
            Style::new().underlined().crossed_out().fg(Color::Red),
            Style::new().hidden().slow_blink().bg(Color::Blue),
            Style::new().rapid_blink().italic().underline_color(Color::Yellow),
            Style::new(),
            Style::new().dim().fg(Color::Rgb(1, 2, 3)),
            Style::new().bold(),
        ];
        let mut buf = Buffer::empty(Rect::new(0, 0, styles.len() as u16, 2));
        for (i, st) in styles.iter().enumerate() {
            buf.set_string(i as u16, 0, "x", *st);
            buf.set_string(i as u16, 1, "y", styles[styles.len() - 1 - i]);
        }
        let w = buf.area.width;
        let cells = || buf.content.iter().enumerate().map(move |(i, c)| (i as u16 % w, i as u16 / w, c));
        let ours = Shared::default();
        SafeBackend::new(ours.clone()).draw(cells()).unwrap();
        let theirs = Shared::default();
        CrosstermBackend::new(theirs.clone()).draw(cells()).unwrap();
        let mut want = String::from_utf8(theirs.0.borrow().clone()).unwrap();
        // SGR 58 (set underline color) and 59 (reset it)
        while let Some(i) = want.find("\x1b[58") {
            let end = i + want[i..].find('m').unwrap() + 1;
            want.replace_range(i..end, "");
        }
        want = want.replace("\x1b[59m", "");
        assert_eq!(String::from_utf8(ours.0.borrow().clone()).unwrap(), want);
    }
}
