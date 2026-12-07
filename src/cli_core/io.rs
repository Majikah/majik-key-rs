//! Filesystem + stdin helpers.
//!
//! Every file this CLI writes can contain key material, so writes are created with
//! owner-only permissions (0600 on Unix) and never replace an existing file unless the
//! caller explicitly opts in.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

use super::errors::{CliError, CliOutcome};
use crate::core::crypto::crypto_provider::generate_random_bytes;

pub const MAX_CLI_INPUT_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_STDIN_LINE_BYTES: usize = 16 * 1024;

pub fn resolve_cli_path(path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    }
}

pub fn read_bytes(path: &Path) -> CliOutcome<Vec<u8>> {
    read_bytes_with_limit(path, MAX_CLI_INPUT_BYTES)
}

pub fn read_bytes_with_limit(path: &Path, maximum: u64) -> CliOutcome<Vec<u8>> {
    if maximum == 0 || maximum > MAX_CLI_INPUT_BYTES {
        return Err(CliError::new("Invalid CLI input size limit"));
    }

    let mut file = File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CliError::new(format!(
                "Cannot read \"{}\": file not found",
                path.display()
            ))
        } else {
            CliError::new(format!("Cannot read \"{}\": {e}", path.display()))
        }
    })?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(CliError::new(format!(
            "Cannot read \"{}\": expected a regular file",
            path.display()
        )));
    }
    if metadata.len() > maximum {
        return Err(CliError::new(format!(
            "Cannot read \"{}\": file exceeds the {}-byte input limit",
            path.display(),
            maximum
        )));
    }

    let length: usize = metadata
        .len()
        .try_into()
        .map_err(|_| CliError::new("File size cannot be represented on this platform"))?;
    let mut bytes = vec![0u8; length];
    file.read_exact(&mut bytes)
        .map_err(|e| CliError::new(format!("Cannot read \"{}\": {e}", path.display())))?;
    Ok(bytes)
}

pub fn read_text(path: &Path) -> CliOutcome<String> {
    read_text_with_limit(path, MAX_CLI_INPUT_BYTES)
}

pub fn read_text_with_limit(path: &Path, maximum: u64) -> CliOutcome<String> {
    let bytes = read_bytes_with_limit(path, maximum)?;
    String::from_utf8(bytes)
        .map_err(|_| CliError::new(format!("\"{}\" is not valid UTF-8 text", path.display())))
}

pub fn read_json(path: &Path) -> CliOutcome<serde_json::Value> {
    let text = read_text(path)?;
    serde_json::from_str(&text)
        .map_err(|e| CliError::new(format!("Invalid JSON in \"{}\": {e}", path.display())))
}

/// Write a file with owner-only permissions.
///
/// * `overwrite == false` uses exclusive creation, so an existing file is never touched
///   (and there is no check-then-write race).
/// * `overwrite == true` writes a sibling temp file and renames it into place, so a crash
///   mid-write cannot leave a truncated key file behind.
pub fn write_secure_file(path: &Path, data: &[u8], overwrite: bool) -> CliOutcome<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    if !overwrite {
        let mut file = match secure_options().create_new(true).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(CliError::new(format!(
                    "Output already exists: \"{}\". Use --overwrite to replace it.",
                    path.display()
                )))
            }
            Err(e) => return Err(e.into()),
        };
        let result = (|| -> CliOutcome<()> {
            file.write_all(data)?;
            file.flush()?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        return result;
    }

    // Random, exclusive sibling temp file: never follow or truncate a
    // pre-created symlink and never reuse a predictable temporary name.
    let random = generate_random_bytes(16);
    let suffix = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let file_name = path
        .file_name()
        .ok_or_else(|| CliError::new("Output path must name a file"))?;
    let mut temp_name = file_name.to_os_string();
    temp_name.push(format!(".{suffix}.tmp"));
    let temp = path.with_file_name(temp_name);

    let result = (|| -> CliOutcome<()> {
        let mut file = secure_options().create_new(true).open(&temp)?;
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn secure_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

pub fn write_json_secure(
    path: &Path,
    value: &serde_json::Value,
    overwrite: bool,
) -> CliOutcome<()> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    write_secure_file(path, text.as_bytes(), overwrite)
}

/// Turn `--output` into a concrete file path.
///
/// - not provided                    → `<cwd>/<default_name>`
/// - existing directory, or ends "/" → `<that dir>/<default_name>`
/// - anything else                   → treated as a file path
///   (`default_ext` appended if it has no extension)
pub fn resolve_output_path(output: Option<&str>, default_name: &str, default_ext: &str) -> PathBuf {
    let Some(output) = output else {
        return resolve_cli_path(default_name);
    };

    let resolved = resolve_cli_path(output);
    let ends_with_separator = output.ends_with('/') || output.ends_with(std::path::MAIN_SEPARATOR);

    if ends_with_separator || resolved.is_dir() {
        return resolved.join(default_name);
    }

    if resolved.extension().is_none() {
        let mut with_ext = resolved.into_os_string();
        with_ext.push(default_ext);
        return PathBuf::from(with_ext);
    }

    resolved
}

/// Filesystem-safe fragment: letters, digits, dash, underscore.
pub fn slugify(value: &str, max: usize) -> String {
    let mut out = String::new();
    let mut last_dash = true;

    for c in value.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }

    out.trim_matches('-').chars().take(max).collect()
}

/// Short filename-safe piece of a base64 fingerprint.
pub fn short_fingerprint(fingerprint: &str, length: usize) -> String {
    fingerprint
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(length)
        .collect()
}

/// First line of stdin, without the line terminator. Used by `--passphrase-stdin`.
pub fn read_stdin_line() -> CliOutcome<zeroize::Zeroizing<String>> {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(128));
    let mut byte = [0u8; 1];
    loop {
        if input.read(&mut byte)? == 0 || byte[0] == b'\n' {
            break;
        }
        if line.len() >= MAX_STDIN_LINE_BYTES {
            line.zeroize();
            return Err(CliError::new(format!(
                "Stdin input exceeds the {MAX_STDIN_LINE_BYTES}-byte line limit"
            )));
        }
        if byte[0] != b'\r' {
            line.push(byte[0]);
        }
    }
    String::from_utf8(line.to_vec())
        .map(zeroize::Zeroizing::new)
        .map_err(|error| {
            let mut invalid_bytes = error.into_bytes();
            invalid_bytes.zeroize();
            CliError::new("Stdin input is not valid UTF-8")
        })
}
