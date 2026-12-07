//! Extended CLI workflows aligned with the TypeScript CLI:
//! native MJKKEY account handling, standalone keypairs, validation/status,
//! and an interactive in-memory lock/unlock session.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::errors::{CliError, CliOutcome};
use super::io::{
    read_bytes, resolve_cli_path, resolve_output_path, short_fingerprint, slugify,
    write_json_secure, write_secure_file,
};
use super::key::{
    describe_key, load_key_file, lock_key, parse_key_ids, serialize_key, unlock_key, LoadedKey,
};
use super::operations::read_mnemonic_input;
use super::output::CliResult;
use super::prompt::{
    get_passphrase, is_interactive, read_hidden, read_line, PassphraseSource, ENV_PASSPHRASE,
};
use super::types::{
    KeyFileArgs, KeypairExportArgs, KeypairFileArgs, KeypairImportArgs, SessionArgs, WriteArgs,
};
use crate::{algorithm, KeyId, KeyKind, MajikKey, MajikKeypair};

fn is_mjkkey_path(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("mjkkey"))
}

fn account_output_path(loaded: &LoadedKey, write: &WriteArgs) -> PathBuf {
    let file_name = loaded
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("majik-key.json")
        .to_string();
    let default_extension = if is_mjkkey_path(&loaded.path) {
        ".mjkkey"
    } else {
        ".json"
    };

    match write.output.as_deref() {
        Some(output) => resolve_output_path(Some(output), &file_name, default_extension),
        None => loaded.path.clone(),
    }
}

/// Persist a modified account while preserving its native file format by default.
/// An explicit .json or .mjkkey output path can convert between formats.
pub fn save_account(loaded: &mut LoadedKey, write: &WriteArgs) -> CliOutcome<PathBuf> {
    let target = account_output_path(loaded, write);
    let overwrite = write.overwrite || target == loaded.path;

    if is_mjkkey_path(&target) {
        if loaded.dangerous {
            return Err(CliError::usage(
                "Cannot convert a dangerous plaintext export into an encrypted MJKKEY account.",
            ));
        }
        let mut bytes = loaded.key.to_mjkkey()?;
        let result = write_secure_file(&target, &bytes, overwrite);
        bytes.fill(0);
        result?;
    } else {
        let value = serialize_key(&loaded.key, loaded.dangerous, false)?;
        write_json_secure(&target, &value, overwrite)?;
    }

    Ok(target)
}

fn parse_standalone_keypair(
    input: &str,
    format: Option<&str>,
) -> CliOutcome<MajikKeypair<'static>> {
    let path = resolve_cli_path(input);
    let bytes = Zeroizing::new(read_bytes(&path)?);
    let inferred = if path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("cbor"))
    {
        "cbor"
    } else {
        "json"
    };
    let format = format.unwrap_or(inferred);

    match format {
        "cbor" => MajikKeypair::from_cbor(&bytes).map_err(CliError::from),
        "json" => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| CliError::new("Standalone keypair JSON is not valid UTF-8."))?;
            MajikKeypair::from_json_str(text).map_err(CliError::from)
        }
        _ => Err(CliError::usage(
            "Standalone keypair format must be json or cbor.",
        )),
    }
}

fn keypair_details(pair: &MajikKeypair<'_>) -> CliOutcome<Vec<(&'static str, Value)>> {
    let public = pair.public()?;
    let private = pair.private()?;
    Ok(vec![
        ("id", pair.algorithm().as_str().into()),
        ("family", serde_json::to_value(pair.family())?),
        ("purpose", serde_json::to_value(pair.purpose())?),
        ("kind", serde_json::to_value(pair.kind())?),
        ("status", serde_json::to_value(pair.status())?),
        ("publicKeyBytes", public.len().into()),
        ("privateKeyBytes", private.len().into()),
        ("validated", true.into()),
    ])
}

pub fn run_validate(args: &KeyFileArgs) -> CliOutcome<CliResult> {
    let mut loaded = load_key_file(&args.key)?;
    let is_mjkkey = is_mjkkey_path(&loaded.path);
    let result = CliResult::ok("validate", "Majik Key account structure is valid.")
        .with("file", loaded.path.display().to_string())
        .with("format", if is_mjkkey { "mjkkey" } else { "json" })
        .with("fingerprint", loaded.key.fingerprint())
        .with("coreComplete", loaded.key.is_core_complete())
        .with("locked", loaded.key.is_locked())
        .with("containsRawPrivateKeys", loaded.dangerous);
    lock_key(&mut loaded.key);
    Ok(result)
}

pub fn run_status(args: &KeyFileArgs) -> CliOutcome<CliResult> {
    let mut loaded = load_key_file(&args.key)?;
    let was_locked = loaded.key.is_locked();
    let result = CliResult::ok(
        "status",
        if was_locked {
            "Account is locked."
        } else {
            "Account is currently unlocked in this process."
        },
    )
    .with("file", loaded.path.display().to_string())
    .with("fingerprint", loaded.key.fingerprint())
    .with("locked", was_locked)
    .with(
        "kdf",
        if loaded.key.is_argon2id() {
            "argon2id"
        } else {
            "pbkdf2"
        },
    )
    .with("coreComplete", loaded.key.is_core_complete())
    .with(
        "keys",
        serde_json::to_value(
            loaded
                .key
                .available_keys(None)
                .iter()
                .map(|id| id.as_str())
                .collect::<Vec<_>>(),
        )?,
    )
    .with("containsRawPrivateKeys", loaded.dangerous);
    lock_key(&mut loaded.key);
    Ok(result)
}

fn confirm_private_key_export(fingerprint: &str, acknowledged: bool, yes: bool) -> CliOutcome<()> {
    if !acknowledged {
        return Err(CliError::usage(
            "Standalone keypair exports contain PLAINTEXT private keys. \
             Add --i-understand-the-risk to acknowledge this.",
        ));
    }
    if yes {
        return Ok(());
    }
    if !is_interactive() {
        return Err(CliError::usage(
            "Keypair export needs interactive confirmation or --yes for non-interactive use.",
        ));
    }

    let chars: Vec<char> = fingerprint.chars().collect();
    let suffix: String = chars[chars.len().saturating_sub(8)..].iter().collect();
    eprintln!(
        "\nWARNING: this export contains an unencrypted private key.\n\
         Anyone who obtains it can use that keypair.\n\
         Fingerprint: {fingerprint}"
    );
    let typed = read_hidden(&format!(
        "Type the last 8 fingerprint characters ({suffix}) to confirm: "
    ))?;
    if typed.trim() != suffix {
        return Err(CliError::new(
            "Confirmation did not match; no keypair was exported.",
        ));
    }
    Ok(())
}

pub fn run_keypair_export(args: &KeypairExportArgs, json: bool) -> CliOutcome<CliResult> {
    if json && args.stdout {
        return Err(CliError::usage("--json cannot be combined with --stdout."));
    }
    if args.stdout && args.write.output.is_some() {
        return Err(CliError::usage(
            "--output cannot be combined with --stdout.",
        ));
    }

    let mut loaded = load_key_file(&args.key)?;
    let outcome =
        (|| -> CliOutcome<CliResult> {
            let ids = parse_key_ids(std::slice::from_ref(&args.id))?;
            let id = *ids
                .first()
                .ok_or_else(|| CliError::usage("Provide a supported keypair identifier."))?;
            if algorithm(id).kind != KeyKind::Stored {
                return Err(CliError::usage(
                    "Only independently stored keypairs can be exported. \
                     Derived views cannot be exported as standalone keypairs.",
                ));
            }
            if !loaded.key.has_key(id) {
                return Err(CliError::usage(format!(
                    "The account does not contain {id}."
                )));
            }

            unlock_key(
                &mut loaded.key,
                PassphraseSource::from_flag(args.passphrase.passphrase_stdin),
            )?;
            confirm_private_key_export(
                loaded.key.fingerprint(),
                args.i_understand_the_risk,
                args.yes,
            )?;

            // The live handle is dropped before the account is locked in the outer cleanup.
            let data = {
                let pair = loaded.key.get_keypair(id)?;
                let mut bytes = match args.format.as_str() {
                    "cbor" => pair.to_cbor()?.to_vec(),
                    "json" => serde_json::to_vec_pretty(&pair.to_json()?)?,
                    "base64" => serde_json::to_vec_pretty(&pair.to_json_base64()?)?,
                    _ => {
                        return Err(CliError::usage(
                            "Keypair format must be json, base64, or cbor.",
                        ))
                    }
                };
                if args.format != "cbor" {
                    bytes.push(b'\n');
                }
                Zeroizing::new(bytes)
            };

            let extension = if args.format == "cbor" {
                "cbor"
            } else {
                "json"
            };
            let default_name = format!(
                "majik-keypair-{}-{}.{}",
                slugify(id.as_str(), 48),
                short_fingerprint(loaded.key.fingerprint(), 8),
                extension
            );

            if args.stdout {
                std::io::stdout().write_all(&data)?;
                return Ok(CliResult::ok(
                    "keypair export",
                    "Exported standalone keypair to stdout.",
                )
                .with("id", id.as_str())
                .with("format", args.format.as_str())
                .with("fingerprint", loaded.key.fingerprint())
                .with(
                    "warning",
                    "The export contains plaintext private key material. Protect it as a secret.",
                ));
            }

            let file = resolve_output_path(
                args.write.output.as_deref(),
                &default_name,
                if extension == "cbor" {
                    ".cbor"
                } else {
                    ".json"
                },
            );
            write_secure_file(&file, &data, args.write.overwrite)?;

            Ok(CliResult::ok("keypair export", "Exported standalone keypair.")
                .with("id", id.as_str())
                .with("format", args.format.as_str())
                .with("file", file.display().to_string())
                .with("fingerprint", loaded.key.fingerprint())
                .with(
                    "warning",
                    "The export contains plaintext private key material. Protect it as a secret.",
                ))
        })();

    lock_key(&mut loaded.key);
    outcome
}
pub fn run_keypair_import(args: &KeypairImportArgs) -> CliOutcome<CliResult> {
    let pair = parse_standalone_keypair(&args.keypair, args.format.as_deref())?;
    let mut loaded = load_key_file(&args.key)?;
    if loaded.dangerous {
        lock_key(&mut loaded.key);
        return Err(CliError::usage(
            "Import keypairs into a passphrase-encrypted account, not dangerous plaintext JSON.",
        ));
    }

    let (mnemonic, file_language) = read_mnemonic_input(args.mnemonic_file.as_deref())?;
    if file_language
        .as_ref()
        .is_some_and(|language| language != loaded.key.mnemonic_language().as_str())
    {
        return Err(CliError::new(
            "Mnemonic file language does not match the destination account's BIP-39 language.",
        ));
    }

    let passphrase = get_passphrase(
        PassphraseSource::from_flag(args.passphrase.passphrase_stdin),
        "Passphrase: ",
    )?;
    if !loaded.key.verify(&passphrase) {
        return Err(CliError::new("Incorrect destination account passphrase."));
    }

    let migrated = !loaded.key.is_argon2id();
    if migrated {
        loaded.key.migrate(&passphrase)?;
    }
    let id: KeyId = loaded.key.add_keypair(&pair, &mnemonic, &passphrase)?;
    let file = save_account(&mut loaded, &args.write)?;

    Ok(CliResult::ok(
        "keypair import",
        "Imported standalone keypair into the account.",
    )
    .with("id", id.as_str())
    .with("file", file.display().to_string())
    .with("migratedToArgon2id", migrated)
    .with("locked", loaded.key.is_locked()))
}

pub fn run_keypair_inspect(args: &KeypairFileArgs) -> CliOutcome<CliResult> {
    let pair = parse_standalone_keypair(&args.keypair, args.format.as_deref())?;
    let mut result = CliResult::ok(
        "keypair inspect",
        "Standalone keypair parsed and validated.",
    );
    for (name, value) in keypair_details(&pair)? {
        result = result.with(name, value);
    }
    Ok(result)
}

pub fn run_keypair_validate(args: &KeypairFileArgs) -> CliOutcome<CliResult> {
    let pair = parse_standalone_keypair(&args.keypair, args.format.as_deref())?;
    let mut result = CliResult::ok(
        "keypair validate",
        "Standalone keypair is structurally valid and its public/private material matches.",
    );
    for (name, value) in keypair_details(&pair)? {
        result = result.with(name, value);
    }
    Ok(result)
}

fn json_object_from_description(key: &MajikKey) -> Value {
    let fields: Map<String, Value> = describe_key(key)
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect();
    Value::Object(fields)
}

/// An interactive process-local session. No lock state is ever persisted to disk.
pub fn run_session(args: &SessionArgs) -> CliOutcome<CliResult> {
    if !is_interactive() {
        return Err(CliError::usage(
            "The session command requires an interactive terminal.",
        ));
    }

    let mut loaded = load_key_file(&args.key)?;
    if loaded.dangerous {
        lock_key(&mut loaded.key);
        return Err(CliError::usage(
            "Interactive sessions require a passphrase-encrypted JSON or MJKKEY account, \
             not dangerous plaintext JSON.",
        ));
    }
    lock_key(&mut loaded.key);

    println!(
        "\nMajik Key session — {}\n\
         Type help for commands. The account is locked automatically when the session ends.\n",
        loaded.key.fingerprint()
    );

    let result = (|| -> CliOutcome<()> {
        loop {
            let line = read_line("majik-key> ")?;
            let mut parts = line.split_whitespace();
            let Some(command) = parts.next() else {
                continue;
            };

            match command.to_ascii_lowercase().as_str() {
                "help" => println!(
                    "Commands: status, unlock, lock, info, keys, export <path> [json|mjkkey], exit"
                ),
                "status" => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "fingerprint": loaded.key.fingerprint(),
                        "locked": loaded.key.is_locked(),
                        "kdf": if loaded.key.is_argon2id() { "argon2id" } else { "pbkdf2" },
                        "keys": loaded.key.available_keys(None)
                    }))?
                ),
                "unlock" => {
                    if loaded.key.is_unlocked() {
                        println!("Account is already unlocked.");
                        continue;
                    }
                    let passphrase =
                        get_passphrase(PassphraseSource::env(ENV_PASSPHRASE), "Passphrase: ")?;
                    loaded.key.unlock(&passphrase)?;
                    println!("Account unlocked in this session.");
                }
                "lock" => {
                    loaded.key.lock();
                    println!("Account locked; in-memory secret buffers were cleared.");
                }
                "info" => println!(
                    "{}",
                    serde_json::to_string_pretty(&json_object_from_description(&loaded.key))?
                ),
                "keys" => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "keys": loaded.key.available_keys(None)
                    }))?
                ),
                "export" => {
                    let Some(path) = parts.next() else {
                        println!("Usage: export <path> [json|mjkkey]");
                        continue;
                    };
                    let format = parts.next().unwrap_or("mjkkey");
                    let target = resolve_cli_path(path);
                    match format {
                        "json" => {
                            let value = serialize_key(&loaded.key, false, false)?;
                            write_json_secure(&target, &value, false)?;
                        }
                        "mjkkey" => {
                            let mut bytes = loaded.key.to_mjkkey()?;
                            let result = write_secure_file(&target, &bytes, false);
                            bytes.fill(0);
                            result?;
                        }
                        _ => {
                            println!("Session export format must be json or mjkkey.");
                            continue;
                        }
                    }
                    println!("Exported {format} account to {}.", target.display());
                }
                "exit" | "quit" => break,
                _ => println!("Unknown command. Type help for available commands."),
            }
        }
        Ok(())
    })();

    lock_key(&mut loaded.key);
    result?;

    Ok(CliResult::ok(
        "session",
        "Session ended. Account locked and in-memory private key material cleared.",
    )
    .with("fingerprint", loaded.key.fingerprint())
    .with("locked", true))
}
