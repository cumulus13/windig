//! Platform glue: enabling ANSI colors and UTF-8 output on Windows consoles.

/// Prepare the terminal. Returns `true` when ANSI escape sequences can be used.
#[cfg(windows)]
pub fn enable_ansi() -> bool {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, SetConsoleOutputCP,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
    };
    // SAFETY: plain Win32 console calls with valid arguments.
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode = 0u32;
        if GetConsoleMode(h, &mut mode) == 0 {
            return false; // not a console (redirected)
        }
        SetConsoleOutputCP(65_001); // UTF-8 so emoji survive
        if mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
            return true;
        }
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

/// Prepare the terminal. Returns `true` when ANSI escape sequences can be used.
#[cfg(not(windows))]
pub fn enable_ansi() -> bool {
    true
}
