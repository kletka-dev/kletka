use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal as _, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use kletka_types::secrets::{
    CreateSecretRequest, RevealedSecret, SecretFile, SecretFileInput, SecretInfo, Sensitive,
    SetVmSecretsRequest, UpdateSecretRequest, VmSecrets, encode_secret_content,
    normalize_secret_path, validate_secret_env_key, validate_secret_env_value,
    validate_secret_name,
};
use kletka_types::{Vm, VmStatus};

use super::commands::{Ctx, prompt_error};
use crate::error::{CliError, CliResult, io_error};

#[derive(Debug, Args)]
pub struct SecretInputs {
    /// Set a variable; `--env KEY` takes the value from your own environment, which keeps it out
    /// of the shell history
    #[arg(short, long = "env", value_name = "KEY[=VALUE]")]
    env: Vec<String>,

    /// Set the variables of a dotenv file ('-' for stdin)
    #[arg(long = "env-file", value_name = "PATH")]
    env_files: Vec<PathBuf>,

    /// Place a local file in the VM; relative to the home folder with '~/', mode 0600 by default
    #[arg(short, long = "file", value_name = "LOCAL:REMOTE[:MODE]")]
    files: Vec<String>,

    /// Install a package when the VM starts
    #[arg(short, long = "package", value_name = "NAME")]
    packages: Vec<String>,

    /// Run a shell command once in each VM, as `user` and after the packages. It is stored in
    /// plain text, so pass tokens as variables
    #[arg(long = "run", value_name = "COMMAND")]
    commands: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// List your secrets, or those attached to a VM with `-n`
    #[command(alias = "ls")]
    List {
        #[arg(short = 'n', long)]
        name: Option<String>,
    },
    /// Show what a secret holds
    Show {
        secret: String,
        /// Print the values as well
        #[arg(long)]
        reveal: bool,
    },
    /// Create a secret from variables, files, packages and commands
    Create {
        secret: String,
        #[arg(short, long, default_value = "")]
        description: String,
        #[command(flatten)]
        inputs: SecretInputs,
    },
    /// Change parts of a secret; the rest stays as it is
    Edit {
        secret: String,
        #[arg(long, value_name = "NEW_NAME")]
        rename: Option<String>,
        #[arg(short, long)]
        description: Option<String>,
        #[command(flatten)]
        inputs: SecretInputs,
        #[arg(long = "remove-env", value_name = "KEY")]
        remove_env: Vec<String>,
        #[arg(long = "remove-file", value_name = "REMOTE")]
        remove_files: Vec<String>,
        #[arg(long = "remove-package", value_name = "NAME")]
        remove_packages: Vec<String>,
        /// Forget a command, given as `kletka secret show` prints it
        #[arg(long = "remove-run", value_name = "COMMAND")]
        remove_commands: Vec<String>,
    },
    /// Delete a secret and detach it from every VM
    #[command(alias = "rm")]
    Delete {
        secret: String,
        #[arg(long)]
        force: bool,
    },
    /// Attach secrets to a VM, after (and so winning over) the ones it has
    Attach {
        #[arg(short = 'n', long)]
        name: Option<String>,
        #[arg(required = true, value_name = "SECRET")]
        secrets: Vec<String>,
    },
    /// Detach secrets from a VM
    Detach {
        #[arg(short = 'n', long)]
        name: Option<String>,
        #[arg(required = true, value_name = "SECRET")]
        secrets: Vec<String>,
    },
}

type Env = BTreeMap<String, Sensitive>;

impl SecretInputs {
    fn read_env(&self) -> CliResult<Env> {
        let mut env = Env::new();
        for path in &self.env_files {
            let raw = read_env_file(path)?;
            let parsed = parse_dotenv(&raw).map_err(|err| {
                CliError::new(format!(
                    "cannot read variables from '{}': {err}",
                    path.display()
                ))
            })?;
            env.extend(parsed);
        }
        for spec in &self.env {
            let (key, value) = parse_env(spec, |key| std::env::var(key).ok())?;
            env.insert(key, value);
        }
        for (key, value) in &env {
            validate_secret_env_key(key)?;
            validate_secret_env_value(key, value.expose())?;
        }
        Ok(env)
    }

    fn read_files(&self) -> CliResult<Vec<SecretFileInput>> {
        self.files.iter().map(|spec| read_file(spec)).collect()
    }
}

fn read_env_file(path: &Path) -> CliResult<String> {
    if path == Path::new("-") {
        let mut raw = String::new();
        return std::io::stdin()
            .read_to_string(&mut raw)
            .map(|_| raw)
            .map_err(|err| io_error("cannot read variables from stdin", err));
    }
    std::fs::read_to_string(path)
        .map_err(|err| io_error(format!("cannot read '{}'", path.display()), err))
}

fn parse_env(
    spec: &str,
    lookup: impl Fn(&str) -> Option<String>,
) -> CliResult<(String, Sensitive)> {
    if let Some((key, value)) = spec.split_once('=') {
        return Ok((key.to_string(), value.into()));
    }
    validate_secret_env_key(spec)?;
    let value = lookup(spec).ok_or_else(|| {
        CliError::new(format!(
            "the variable '{spec}' is not set in your environment"
        ))
        .hint(format!("export it first, or pass `--env {spec}=<value>`"))
    })?;
    Ok((spec.to_string(), value.into()))
}

/// Errors name the line but never quote it, as it may hold a value.
fn parse_dotenv(raw: &str) -> Result<Env, String> {
    let mut env = Env::new();
    for (index, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let at = |what: &str| format!("line {}: {what}", index + 1);
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| at("expected KEY=VALUE"))?;
        let value = parse_dotenv_value(value.trim_start()).map_err(at)?;
        env.insert(key.trim_end().to_string(), value.into());
    }
    Ok(env)
}

fn parse_dotenv_value(raw: &str) -> Result<String, &'static str> {
    let quote = match raw.chars().next() {
        Some(quote @ ('"' | '\'')) => quote,
        _ => {
            let end = [" #", "\t#"].iter().filter_map(|mark| raw.find(mark)).min();
            let end = if raw.starts_with('#') { Some(0) } else { end };
            return Ok(raw[..end.unwrap_or(raw.len())].trim_end().to_string());
        }
    };
    let mut value = String::new();
    let mut chars = raw[1..].chars();
    loop {
        match chars.next() {
            None => return Err("the quote is not closed (a value cannot span lines)"),
            Some(c) if c == quote => break,
            Some('\\') if quote == '"' => match chars.next() {
                Some('n') => value.push('\n'),
                Some('t') => value.push('\t'),
                Some(c @ ('"' | '\\' | '$' | '`')) => value.push(c),
                Some(c) => value.extend(['\\', c]),
                None => return Err("the quote is not closed (a value cannot span lines)"),
            },
            Some(c) => value.push(c),
        }
    }
    let rest = chars.as_str().trim_start();
    if !rest.is_empty() && !rest.starts_with('#') {
        return Err("unexpected text after the closing quote");
    }
    Ok(value)
}

fn parse_file(spec: &str) -> CliResult<(&str, &str, Option<&str>)> {
    let explain = || {
        CliError::new(format!("invalid file '{spec}'")).hint(
            "use LOCAL:REMOTE[:MODE], e.g. `./npmrc:~/.npmrc` or `app.toml:/etc/app.toml:0644`",
        )
    };
    let is_mode =
        |raw: &str| (3..=4).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_digit());
    let (paths, mode) = match spec.rsplit_once(':') {
        Some((paths, mode)) if is_mode(mode) => (paths, Some(mode)),
        _ => (spec, None),
    };
    let split = [":/", ":~/"]
        .iter()
        .filter_map(|mark| paths.rfind(mark))
        .max()
        .ok_or_else(explain)?;
    let (local, remote) = (&paths[..split], &paths[split + 1..]);
    if local.is_empty() {
        return Err(explain());
    }
    Ok((local, remote, mode))
}

fn read_file(spec: &str) -> CliResult<SecretFileInput> {
    let (local, remote, mode) = parse_file(spec)?;
    let content =
        std::fs::read(local).map_err(|err| io_error(format!("cannot read '{local}'"), err))?;
    Ok(SecretFileInput {
        path: normalize_secret_path(remote)?,
        content_base64: Some(encode_secret_content(&content)),
        mode: mode.map(str::to_string),
        owner: None,
    })
}

impl Ctx {
    pub(super) async fn secret(&self, command: &SecretCommand) -> CliResult<ExitCode> {
        match command {
            SecretCommand::List { name: Some(name) } => {
                let vm = self.resolve(Some(name.clone())).await?;
                let attached = self.client.vm_secrets(&vm).await?;
                self.output(&attached, || {
                    print!("{}", render_vm_secrets(&vm, &attached))
                })
            }
            SecretCommand::List { name: None } => {
                let secrets = self.client.secrets().await?;
                self.output(&secrets, || {
                    if secrets.is_empty() {
                        println!(
                            "No secrets found. Create one with `kletka secret create <name>`."
                        );
                    } else {
                        print!("{}", render_secrets(&secrets));
                    }
                })
            }
            SecretCommand::Show {
                secret,
                reveal: false,
            } => {
                let secret = self.client.secret(secret).await?;
                self.output(&secret, || print!("{}", render_secret(&secret)))
            }
            SecretCommand::Show {
                secret,
                reveal: true,
            } => {
                let revealed = self.client.reveal_secret(secret).await?;
                self.output(&revealed, || print!("{}", render_revealed(&revealed)))
            }
            SecretCommand::Create {
                secret,
                description,
                inputs,
            } => {
                validate_secret_name(secret)?;
                let created = self
                    .client
                    .create_secret(&CreateSecretRequest {
                        name: secret.clone(),
                        description: description.clone(),
                        env: inputs.read_env()?,
                        files: inputs.read_files()?,
                        packages: inputs.packages.clone(),
                        commands: inputs.commands.clone(),
                    })
                    .await?;
                self.output(&created, || {
                    println!("created secret '{}' ({})", created.name, summary(&created));
                    println!(
                        "attach it with `kletka secret attach {} -n <vm>`",
                        created.name
                    );
                })
            }
            SecretCommand::Edit { .. } => self.edit_secret(command).await,
            SecretCommand::Delete { secret, force } => self.delete_secret(secret, *force).await,
            SecretCommand::Attach { name, secrets } => {
                let vm = self.resolve(name.clone()).await?;
                let current = self.client.vm_secrets(&vm).await?;
                let mut wanted: Vec<String> =
                    current.secrets.iter().map(|s| s.id.to_string()).collect();
                let mut added = BTreeSet::new();
                for key in secrets {
                    let id = self.client.secret(key).await?.id.to_string();
                    if !wanted.contains(&id) && added.insert(id.clone()) {
                        wanted.push(id);
                    }
                }
                self.set_vm_secrets(&vm, wanted, false).await
            }
            SecretCommand::Detach { name, secrets } => {
                let vm = self.resolve(name.clone()).await?;
                let current = self.client.vm_secrets(&vm).await?;
                let named = |key: &str| {
                    let matches = |s: &&kletka_types::secrets::VmSecret| {
                        s.name == key || s.id.to_string() == key
                    };
                    let mut found: Vec<_> = current.secrets.iter().filter(matches).collect();
                    found.sort_by_key(|secret| !secret.owned);
                    found.first().map(|secret| secret.id).ok_or_else(|| {
                        CliError::new(format!("VM '{}' has no secret '{key}'", vm.name))
                            .hint(format!("see `kletka secret ls -n {}`", vm.name))
                    })
                };
                let gone = secrets
                    .iter()
                    .map(|key| named(key))
                    .collect::<CliResult<BTreeSet<_>>>()?;
                let wanted = current
                    .secrets
                    .iter()
                    .filter(|secret| !gone.contains(&secret.id))
                    .map(|secret| secret.id.to_string())
                    .collect();
                self.set_vm_secrets(&vm, wanted, true).await
            }
        }
    }

    async fn set_vm_secrets(
        &self,
        vm: &Vm,
        secrets: Vec<String>,
        detach_others: bool,
    ) -> CliResult<ExitCode> {
        let request = SetVmSecretsRequest {
            secrets,
            detach_others,
        };
        let attached = self.client.set_vm_secrets(vm, &request).await?;
        self.output(&attached, || print!("{}", render_vm_secrets(vm, &attached)))
    }

    async fn edit_secret(&self, command: &SecretCommand) -> CliResult<ExitCode> {
        let SecretCommand::Edit {
            secret,
            rename,
            description,
            inputs,
            remove_env,
            remove_files,
            remove_packages,
            remove_commands,
        } = command
        else {
            unreachable!()
        };
        let mut request = UpdateSecretRequest {
            name: rename.clone(),
            description: description.clone(),
            files: inputs.read_files()?,
            remove_files: remove_files.clone(),
            ..Default::default()
        };
        for (key, value) in inputs.read_env()? {
            request.env.insert(key, Some(value));
        }
        for key in remove_env {
            if request.env.insert(key.clone(), None).is_some() {
                return Err(CliError::new(format!(
                    "the variable '{key}' is both set and removed"
                )));
            }
        }
        if !inputs.packages.is_empty() || !remove_packages.is_empty() {
            let mut packages = self.client.secret(secret).await?.packages;
            for package in remove_packages {
                let before = packages.len();
                packages.retain(|known| known != package);
                if packages.len() == before {
                    return Err(CliError::new(format!(
                        "secret '{secret}' has no package '{package}'"
                    )));
                }
            }
            packages.extend(inputs.packages.iter().cloned());
            request.packages = Some(packages);
        }
        if !inputs.commands.is_empty() || !remove_commands.is_empty() {
            let mut commands = self.client.secret(secret).await?.commands;
            for command in remove_commands {
                let before = commands.len();
                commands.retain(|known| known != command.trim());
                if commands.len() == before {
                    return Err(CliError::new(format!(
                        "secret '{secret}' has no command '{command}'"
                    )));
                }
            }
            commands.extend(inputs.commands.iter().cloned());
            request.commands = Some(commands);
        }
        if request.is_empty() {
            return Err(CliError::new("nothing to change")
                .hint("pass e.g. `--env KEY=VALUE`, `--file` or `--remove-env KEY`"));
        }
        let updated = self.client.update_secret(secret, &request).await?;
        self.output(&updated, || {
            println!("updated secret '{}' ({})", updated.name, summary(&updated));
            if request.changes_contents() && !updated.vms.is_empty() {
                println!("it reaches {} at their next start", vm_names(&updated));
            }
        })
    }

    async fn delete_secret(&self, key: &str, force: bool) -> CliResult<ExitCode> {
        let secret = self.client.secret(key).await?;
        if !force {
            if !std::io::stdin().is_terminal() {
                return Err(CliError::new(format!(
                    "refusing to delete secret '{}' without confirmation",
                    secret.name
                ))
                .hint("pass `--force` to delete without a prompt"));
            }
            let question = match secret.vms.is_empty() {
                true => format!("Delete secret '{}'?", secret.name),
                false => format!(
                    "Delete secret '{}' and detach it from {}?",
                    secret.name,
                    vm_names(&secret)
                ),
            };
            let confirmed = inquire::Confirm::new(&question)
                .with_default(false)
                .prompt()
                .map_err(prompt_error)?;
            if !confirmed {
                return Ok(ExitCode::SUCCESS);
            }
        }
        self.client.delete_secret(&secret.id.to_string()).await?;
        self.output(&serde_json::json!({ "deleted": secret.name }), || {
            println!("deleted secret '{}'", secret.name)
        })
    }
}

fn plural(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

fn summary(secret: &SecretInfo) -> String {
    [
        plural(secret.env.len(), "variable"),
        plural(secret.files.len(), "file"),
        plural(secret.packages.len(), "package"),
        plural(secret.commands.len(), "command"),
    ]
    .join(", ")
}

fn vm_names(secret: &SecretInfo) -> String {
    let names: Vec<&str> = secret.vms.iter().map(|vm| vm.name.as_str()).collect();
    names.join(", ")
}

fn or_dash(text: String) -> String {
    if text.is_empty() {
        "-".to_string()
    } else {
        text
    }
}

fn render_secrets(secrets: &[SecretInfo]) -> String {
    let mut table = format!(
        "{:<24} {:<5} {:<6} {:<9} {:<9} {:<22} {}\n",
        "NAME", "VARS", "FILES", "PACKAGES", "COMMANDS", "UPDATED", "VMS"
    );
    for secret in secrets {
        table.push_str(&format!(
            "{:<24} {:<5} {:<6} {:<9} {:<9} {:<22} {}\n",
            secret.name,
            secret.env.len(),
            secret.files.len(),
            secret.packages.len(),
            secret.commands.len(),
            kletka_types::time::display(secret.updated_at),
            or_dash(vm_names(secret)),
        ));
    }
    table
}

fn render_secret(secret: &SecretInfo) -> String {
    let mut text = format!("{:<12} {}\n", "NAME", secret.name);
    if !secret.description.is_empty() {
        text.push_str(&format!("{:<12} {}\n", "DESCRIPTION", secret.description));
    }
    text.push_str(&format!("{:<12} {}\n", "VMS", or_dash(vm_names(secret))));
    text.push_str(&format!(
        "{:<12} {}\n",
        "UPDATED",
        kletka_types::time::display(secret.updated_at)
    ));
    text.push_str(&format!(
        "{:<12} {}\n",
        "VARIABLES",
        or_dash(secret.env.join(", "))
    ));
    text.push_str(&format!(
        "{:<12} {}\n",
        "PACKAGES",
        or_dash(secret.packages.join(", "))
    ));
    for command in &secret.commands {
        text.push_str(&format!("{:<12} {command}\n", "COMMAND"));
    }
    for file in &secret.files {
        text.push_str(&format!(
            "{:<12} {} ({}, {}, {} bytes)\n",
            "FILE",
            file.path,
            file.mode,
            file.owner.as_str(),
            file.size
        ));
    }
    text
}

fn quote_dotenv(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:@%+,".contains(c);
    if !value.is_empty() && value.chars().all(plain) {
        return value.to_string();
    }
    let mut quoted = String::from("\"");
    for c in value.chars() {
        if matches!(c, '"' | '\\' | '$' | '`') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

/// The variables come out as a dotenv file that `--env-file` reads back.
fn render_revealed(secret: &RevealedSecret) -> String {
    let mut text = String::new();
    for (key, value) in &secret.env {
        text.push_str(&format!("{key}={}\n", quote_dotenv(value.expose())));
    }
    for file in &secret.files {
        text.push_str(&format!(
            "\n# {} ({}, {})\n",
            file.path,
            file.mode,
            file.owner.as_str()
        ));
        let content = SecretFile {
            content_base64: file.content_base64.clone(),
            mode: file.mode.clone(),
            owner: file.owner,
        }
        .content()
        .ok()
        .and_then(|content| String::from_utf8(content).ok())
        .filter(|content| !content.contains('\0'));
        match content {
            Some(content) => {
                text.push_str(&content);
                if !content.is_empty() && !content.ends_with('\n') {
                    text.push('\n');
                }
            }
            None => text.push_str(&format!(
                "# {} bytes of binary data; use --json for the base64\n",
                file.size
            )),
        }
    }
    if !secret.packages.is_empty() {
        text.push_str(&format!("\n# packages: {}\n", secret.packages.join(" ")));
    }
    for command in &secret.commands {
        text.push_str(&format!(
            "\n# runs once: {}\n",
            command.replace('\n', "\n#   ")
        ));
    }
    text
}

fn render_vm_secrets(vm: &Vm, attached: &VmSecrets) -> String {
    let mut text = String::new();
    if attached.secrets.is_empty() {
        text.push_str(&format!("VM '{}' has no secrets attached\n", vm.name));
    } else {
        text.push_str(&format!("{:<24} {}\n", "NAME", "OWNER"));
        for secret in &attached.secrets {
            let owner = if secret.owned { "you" } else { "another user" };
            text.push_str(&format!("{:<24} {owner}\n", secret.name));
        }
    }
    if attached.restart_required {
        text.push_str(&format!(
            "changes apply at the next start: `kletka stop -n {0}`, then `kletka start -n {0}`\n",
            vm.name
        ));
    } else if vm.status != VmStatus::Running {
        text.push_str("changes apply at the next start\n");
    }
    if attached.guest_image_current == Some(false) && !attached.secrets.is_empty() {
        text.push_str(&format!(
            "the VM runs an older guest image, which may not support secrets; if they do not show \
             up, stop it and run `kletka rebase -n {}`\n",
            vm.name
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Command};

    fn dotenv(raw: &str) -> Result<BTreeMap<String, String>, String> {
        parse_dotenv(raw).map(|env| {
            env.into_iter()
                .map(|(key, value)| (key, value.expose().to_string()))
                .collect()
        })
    }

    #[test]
    fn dotenv_files_parse() {
        let env = dotenv(
            "# comment\n\nA=1\nexport B = two words # note\nC='$x \"q\" #1' # note\n\
             D=\"a \\\"b\\\" \\$c \\d\"\nE=\nF=a#b\nG=https://x/?a=b\r\nH= # empty\n",
        )
        .unwrap();
        for (key, value) in [
            ("A", "1"),
            ("B", "two words"),
            ("C", "$x \"q\" #1"),
            ("D", "a \"b\" $c \\d"),
            ("E", ""),
            ("F", "a#b"),
            ("G", "https://x/?a=b"),
            ("H", ""),
        ] {
            assert_eq!(env[key], value, "{key}");
        }
        for bad in ["A=1\nhunter2", "A=\"hunter2", "A='hunter2' x"] {
            let err = dotenv(bad).unwrap_err();
            assert!(err.starts_with("line "), "{err}");
            assert!(!err.contains("hunter2"), "{err}");
        }
    }

    #[test]
    fn revealed_variables_read_back() {
        for value in ["", "plain", " a 'b' \"c\" $d `e` #f \\ ", "a=b", "tab\t"] {
            let line = format!("K={}\n", quote_dotenv(value));
            assert_eq!(dotenv(&line).unwrap()["K"], value, "{line}");
        }
    }

    #[test]
    fn env_flags_take_values_from_the_environment() {
        let lookup = |key: &str| (key == "TOKEN").then(|| "from-env".to_string());
        let value = |spec: &str| parse_env(spec, lookup).map(|(_, v)| v.expose().to_string());
        assert_eq!(value("TOKEN").unwrap(), "from-env");
        assert_eq!(value("TOKEN=a=b").unwrap(), "a=b");
        assert_eq!(value("TOKEN=").unwrap(), "");
        assert!(value("MISSING").is_err());
    }

    #[test]
    fn file_flags_parse() {
        for (spec, expected) in [
            ("a:/etc/a", ("a", "/etc/a", None)),
            ("./a:~/.a:0644", ("./a", "~/.a", Some("0644"))),
            ("C:/x:/etc/a:600", ("C:/x", "/etc/a", Some("600"))),
            ("/tmp/a:/etc/b", ("/tmp/a", "/etc/b", None)),
        ] {
            assert_eq!(parse_file(spec).unwrap(), expected, "{spec}");
        }
        for spec in ["a", "a:etc/a", ":/etc/a", "a:0644"] {
            assert!(parse_file(spec).is_err(), "{spec}");
        }
    }

    #[test]
    fn secret_commands_parse() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["kletka"], args].concat());
        for args in [
            &["secret", "ls"][..],
            &["secret", "ls", "-n", "web"],
            &["secret", "show", "prod", "--reveal"],
            &[
                "secret",
                "create",
                "prod",
                "--env",
                "A=1",
                "--env",
                "B",
                "--package",
                "jq",
                "--run",
                "curl -fsSL https://x | bash",
            ],
            &[
                "secret",
                "edit",
                "prod",
                "--remove-env",
                "A",
                "--remove-run",
                "true",
                "--file",
                "a:/etc/a",
            ],
            &["secret", "rm", "prod", "--force"],
            &["secret", "attach", "prod", "extra", "-n", "web"],
            &["secret", "detach", "prod", "-n", "web"],
        ] {
            assert!(parse(args).is_ok(), "{args:?}");
        }
        assert!(parse(&["secret", "attach", "-n", "web"]).is_err());
        let cli = parse(&["create", "web", "--secret", "a", "--secret", "b"]).unwrap();
        assert!(matches!(cli.command, Command::Create { secrets, .. } if secrets == ["a", "b"]));
    }
}
