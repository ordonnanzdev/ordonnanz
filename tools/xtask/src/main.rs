//! Repository automation for ordonnanz.
//!
//! `xtask` is a normal Rust binary, not a shell script, so `cargo xtask check` behaves the
//! same on macOS, Linux and Windows.

mod clean;
mod commands;
mod generate;
mod layering;
mod macos_setup;
mod packaging;
mod reproducible;
mod signing;
mod update_feed;
mod update_manifest;

use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let command = arguments.first().map(String::as_str).unwrap_or("help");

    let result = match command {
        "check" => commands::check(arguments.iter().any(|argument| argument == "--strict")),
        "clean" => clean::run(&arguments),
        "build" | "test" => {
            let rest: &[String] = if arguments.len() > 1 {
                &arguments[1..]
            } else {
                &[]
            };
            clean::cargo_passthrough(command, rest)
        }
        "schema" => commands::generate_one("schema"),
        "openapi" => commands::generate_one("openapi"),
        "tokens" => commands::generate_one("tokens"),
        "generate" => commands::generate_all(),
        "bindings" => commands::bindings(arguments.iter().any(|argument| argument == "--check")),
        "conformance" => commands::conformance(),
        "release" => commands::release(arguments.iter().any(|argument| argument == "--dry-run")),
        "reproducible" => reproducible::run(&arguments),
        "package" => packaging::run(&arguments),
        "macos-setup" => macos_setup::run(&arguments),
        "sign-keygen" => sign_keygen(&arguments),
        "sign" => sign_file(&arguments),
        "sign-update" => sign_update(&arguments),
        "mirror-update" => mirror_update(&arguments),
        "verify-signature" => verify_signature(&arguments),
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        other => anyhow::bail!("unknown command `{other}`; try `cargo xtask help`"),
    };
    if matches!(
        command,
        "check" | "build" | "test" | "bindings" | "reproducible" | "package" | "macos-setup"
    ) {
        if let Err(error) = clean::auto_cleanup(&generate::workspace_root()) {
            eprintln!("xtask: automatic build-artifact cleanup failed: {error:#}");
        }
    }
    result
}

fn print_help() {
    println!(
        "\
ordonnanz repository tasks

usage: cargo xtask <command>

commands:
  check [--strict]   fmt + clippy + tests + generated-artifact drift + layering + deny
  clean [--dry-run] [--if-over-mb <N>]  remove regenerable build artifacts (target/, UI dist, native/Android builds, .DS_Store)
  build [cargo args...]  run `cargo build` then enforce the build-artifact budget
  test [cargo args...]   run `cargo test` then enforce the build-artifact budget
  schema             regenerate spec/schema and its example
  openapi            regenerate spec/openapi/openapi.json
  tokens             regenerate ui/tokens/dist/tokens.css
  generate           run schema, openapi and tokens
  bindings [--check] regenerate UniFFI Kotlin/Swift bindings or fail on drift
  conformance        reference-oracle suite (CI only)
  release --dry-run  verify every release precondition without writing
  reproducible [--target <triple>] [--source-date-epoch <seconds>]  build release binaries twice in isolated dirs and compare hashes
  package [--check] [--format deb|static|all] [--output <dir>] [--profile debug|release] [--arch <arch>]  validate definitions or build packages
  macos-setup [--check] [--signed] [--install-dir <dir>]  credential-free macOS checks, or build/sign/verify/install the local app (--signed uses your own env credentials without printing them)
  sign-keygen --output <file>   generate a random Ed25519 signing seed file
  sign <artifact> --key-file <file> [--output <file>]  sign an artifact
  verify-signature <artifact> --signature <file> --public-key <hex>  verify a signature
  sign-update <artifact> --key-file <file> --channel <channel> --target <os-arch>
       --url <https-url> [--notes-file <file>]  write a signed update manifest to stdout
  mirror-update <new-directory> --feed <https-url> --public-key <hex>
       --channel <channel> --target <os-arch>... [--tag <tag>]  prepare a private feed snapshot

Build-producing commands enforce ORDONNANZ_CLEAN_BUDGET_MB (default 10240 MiB) after they
finish. Over budget, they trim rebuildable incremental caches first, then debug artifacts,
then release artifacts, and only then any remaining regenerable build outputs."
    );
}

fn flag_value(arguments: &[String], flag: &str) -> anyhow::Result<Option<String>> {
    let mut index = 0;
    while index < arguments.len() {
        if arguments[index] == flag {
            let Some(value) = arguments.get(index + 1) else {
                anyhow::bail!("missing value for {flag}");
            };
            return Ok(Some(value.clone()));
        }
        index += 1;
    }
    Ok(None)
}

fn positionals(arguments: &[String]) -> Vec<String> {
    let mut values = Vec::new();
    let mut skip = false;
    for argument in arguments.iter().skip(1) {
        if skip {
            skip = false;
            continue;
        }
        if argument.starts_with("--") {
            skip = true;
            continue;
        }
        values.push(argument.clone());
    }
    values
}

fn sign_keygen(arguments: &[String]) -> anyhow::Result<()> {
    let output = flag_value(arguments, "--output")?
        .ok_or_else(|| anyhow::anyhow!("sign-keygen requires --output <file>"))?;
    let seed = signing::generate_seed()?;
    let key = signing::parse_seed_hex(&seed)?;
    let path = std::path::PathBuf::from(&output);
    std::fs::write(&path, format!("{seed}\n"))
        .map_err(|error| anyhow::anyhow!("cannot write {}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|error| anyhow::anyhow!("cannot restrict {}: {error}", path.display()))?;
    }
    println!(
        "wrote signing seed to {output} (keep it private); public key {}",
        signing::public_key_hex(&key)
    );
    Ok(())
}

fn sign_file(arguments: &[String]) -> anyhow::Result<()> {
    let positional = positionals(arguments);
    let artifact = positional
        .first()
        .ok_or_else(|| anyhow::anyhow!("sign requires an artifact path"))?;
    let key_file = flag_value(arguments, "--key-file")?
        .ok_or_else(|| anyhow::anyhow!("sign requires --key-file <path>"))?;
    let seed = std::fs::read_to_string(&key_file)
        .map_err(|error| anyhow::anyhow!("cannot read signing key file: {error}"))?;
    let key = signing::parse_seed_hex(&seed)?;
    let output = flag_value(arguments, "--output")?;
    let envelope = signing::sign_path(
        std::path::Path::new(artifact),
        &key,
        output.as_deref().map(std::path::Path::new),
    )?;
    println!(
        "signed {} ({}) with public key {}",
        envelope.artifact, envelope.sha256, envelope.public_key
    );
    Ok(())
}

fn sign_update(arguments: &[String]) -> anyhow::Result<()> {
    use std::io::Write as _;

    use anyhow::Context as _;

    let positional = positionals(arguments);
    let [artifact] = positional.as_slice() else {
        anyhow::bail!("sign-update requires one artifact path");
    };
    let required = |flag| {
        flag_value(arguments, flag)?.ok_or_else(|| anyhow::anyhow!("sign-update requires {flag}"))
    };
    let channel = required("--channel")?;
    let target = required("--target")?;
    let url = required("--url")?;
    let key_file = required("--key-file")?;
    let notes_file = flag_value(arguments, "--notes-file")?;
    let notes = notes_file
        .map(|path| update_manifest::read_notes(std::path::Path::new(&path)))
        .transpose()?
        .unwrap_or_default();
    let seed = std::fs::read_to_string(key_file).context("cannot read release signing key")?;
    let key = signing::parse_seed_hex(&seed)?;
    let package = std::fs::File::open(artifact).context("cannot open update package")?;
    if !package.metadata()?.is_file() {
        anyhow::bail!("the update package must be a regular file");
    }

    let manifest = update_manifest::sign(
        package,
        update_manifest::Release {
            version: env!("CARGO_PKG_VERSION"),
            channel: &channel,
            target: &target,
            url: &url,
            notes: &notes,
        },
        &key,
    )?;
    std::io::stdout().lock().write_all(&manifest)?;
    Ok(())
}

fn mirror_update(arguments: &[String]) -> anyhow::Result<()> {
    let positional = positionals(arguments);
    let [output] = positional.as_slice() else {
        anyhow::bail!("mirror-update requires a new output directory");
    };
    let required = |flag| {
        flag_value(arguments, flag)?.ok_or_else(|| anyhow::anyhow!("mirror-update requires {flag}"))
    };
    let feed = required("--feed")?;
    let channel = required("--channel")?;
    let targets: Vec<_> = arguments
        .windows(2)
        .filter(|pair| pair[0] == "--target")
        .map(|pair| pair[1].as_str())
        .collect();
    let key = required("--public-key")?;
    let tag = flag_value(arguments, "--tag")?;
    update_feed::mirror(
        std::path::Path::new(output),
        &feed,
        &channel,
        &targets,
        &key,
        tag.as_deref(),
    )
}

fn verify_signature(arguments: &[String]) -> anyhow::Result<()> {
    let positional = positionals(arguments);
    let artifact = positional
        .first()
        .ok_or_else(|| anyhow::anyhow!("verify-signature requires an artifact path"))?;
    let signature_file = flag_value(arguments, "--signature")?
        .ok_or_else(|| anyhow::anyhow!("verify-signature requires --signature <file>"))?;
    let public_key = flag_value(arguments, "--public-key")?
        .ok_or_else(|| anyhow::anyhow!("verify-signature requires --public-key <hex>"))?;
    let envelope = signing::read_envelope(std::path::Path::new(&signature_file))?;
    signing::verify_artifact(std::path::Path::new(artifact), &envelope, &public_key)?;
    println!("verified {} with pinned key", envelope.artifact);
    Ok(())
}
