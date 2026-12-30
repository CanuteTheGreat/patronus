//! Reading a secret for a command: never as an argument (it would show in `ps` and the shell
//! history). From a file (`--password-file`), from one line of stdin, or, when stdin is a
//! terminal, from a prompt that does not echo.

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

/// One line without its line end.
fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("")
}

/// Read a line from the terminal with the echo off; the echo is back on afterwards.
fn prompt_hidden(prompt: &str) -> anyhow::Result<String> {
    let fd = libc::STDIN_FILENO;
    // SAFETY: tcgetattr/tcsetattr only read and write the terminal settings of stdin into a
    // zeroed termios struct that we own; no pointer outlives the call.
    let saved = unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        (libc::tcgetattr(fd, &mut t) == 0).then_some(t)
    };
    if let Some(mut t) = saved {
        t.c_lflag &= !libc::ECHO;
        // SAFETY: as above.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &t) };
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let r = std::io::stdin().lock().read_line(&mut line);
    if let Some(t) = saved {
        // SAFETY: as above.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &t) };
        eprintln!();
    }
    r?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// The secret: `file`'s first line, else the prompt (twice, when `confirm`) on a terminal, else
/// one line of stdin.
pub fn read_secret(what: &str, file: Option<&Path>, confirm: bool) -> anyhow::Result<String> {
    let pw = if let Some(f) = file {
        let text = std::fs::read_to_string(f)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", f.display()))?;
        first_line(&text).trim_end_matches('\r').to_string()
    } else if std::io::stdin().is_terminal() {
        let a = prompt_hidden(&format!("{what}: "))?;
        if confirm && prompt_hidden(&format!("{what} again: "))? != a {
            anyhow::bail!("the two entries differ: nothing was changed, run the command again");
        }
        a
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\n', '\r']).to_string()
    };
    if pw.is_empty() {
        anyhow::bail!(
            "no {what} given: pipe it in (echo ... | patronus ...), use --password-file FILE, \
             or run the command in a terminal to be asked"
        );
    }
    Ok(pw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_gives_its_first_line_only() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("pw");
        std::fs::write(&f, "first-line-secret\r\nsecond\n").unwrap();
        assert_eq!(
            read_secret("password", Some(&f), true).unwrap(),
            "first-line-secret"
        );
        std::fs::write(&f, "\n").unwrap();
        let e = read_secret("password", Some(&f), true)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("no password given") && e.contains("--password-file"),
            "{e}"
        );
        let e = read_secret("password", Some(&d.path().join("absent")), false)
            .unwrap_err()
            .to_string();
        assert!(e.contains("cannot read"), "{e}");
    }
}
