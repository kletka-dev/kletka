use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::time::{self, Timestamp};

pub const MAX_SECRETS_PER_USER: usize = 50;
pub const MAX_SECRETS_PER_VM: usize = 16;
pub const MAX_SECRET_NAME_LEN: usize = 32;
pub const MAX_SECRET_DESCRIPTION_LEN: usize = 200;
pub const MAX_SECRET_ENV_VARS: usize = 100;
pub const MAX_SECRET_FILES: usize = 50;
pub const MAX_SECRET_PACKAGES: usize = 100;
pub const MAX_SECRET_COMMANDS: usize = 20;
/// All commands of one secret. Small, because a command can run a script from a file.
pub const MAX_SECRET_COMMAND_BYTES: usize = 8 * 1024;
pub const MAX_SECRET_ENV_KEY_LEN: usize = 128;
pub const MAX_SECRET_PATH_LEN: usize = 512;
pub const MAX_SECRET_PACKAGE_LEN: usize = 128;
/// Names and values of all variables, both of one secret and of everything attached to a VM.
pub const MAX_SECRET_ENV_BYTES: usize = 64 * 1024;
/// Decoded size of one secret.
pub const MAX_SECRET_BYTES: usize = 256 * 1024;
/// Decoded size of everything attached to a VM. Kubernetes caps a Secret at 1 MiB, and the
/// rendered bundle shares the VM's Secret with its WireGuard config and ssh keys.
pub const MAX_SECRET_BUNDLE_BYTES: usize = 512 * 1024;

pub const DEFAULT_SECRET_FILE_MODE: &str = "0600";
pub const GUEST_HOME: &str = "/home/user";

/// A string that never shows up in `Debug` output.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sensitive(String);

impl Sensitive {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Sensitive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<T: Into<String>> From<T> for Sensitive {
    fn from(value: T) -> Self {
        Self(value.into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretFileOwner {
    Root,
    User,
}

impl SecretFileOwner {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::User => "user",
        }
    }

    fn default_for(path: &str) -> Self {
        if under(path, GUEST_HOME) {
            Self::User
        } else {
            Self::Root
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFileInfo {
    pub path: String,
    pub mode: String,
    pub owner: SecretFileOwner,
    pub size: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVm {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretInfo {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub env: Vec<String>,
    pub files: Vec<SecretFileInfo>,
    pub packages: Vec<String>,
    /// Shell scripts that run once per VM, as the login user. Not treated as secret.
    #[serde(default)]
    pub commands: Vec<String>,
    pub size_bytes: usize,
    pub vms: Vec<SecretVm>,
    #[serde(with = "time::rfc3339")]
    pub created_at: Timestamp,
    #[serde(with = "time::rfc3339")]
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealedSecretFile {
    pub path: String,
    pub mode: String,
    pub owner: SecretFileOwner,
    pub size: usize,
    pub content_base64: Sensitive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealedSecret {
    pub id: Uuid,
    pub name: String,
    pub env: BTreeMap<String, Sensitive>,
    pub files: Vec<RevealedSecretFile>,
    pub packages: Vec<String>,
    #[serde(default)]
    pub commands: Vec<String>,
}

/// A file to add or change. For a file the secret already has, anything left out stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretFileInput {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<Sensitive>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<SecretFileOwner>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSecretRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, Sensitive>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<SecretFileInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
}

/// Only what is listed changes. A `null` variable is removed; `packages` and
/// `commands` replace the whole list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSecretRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, Option<Sensitive>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<SecretFileInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commands: Option<Vec<String>>,
}

impl UpdateSecretRequest {
    pub fn changes_contents(&self) -> bool {
        !self.env.is_empty()
            || !self.files.is_empty()
            || !self.remove_files.is_empty()
            || self.packages.is_some()
            || self.commands.is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.name.is_none() && self.description.is_none() && !self.changes_contents()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSecret {
    pub id: Uuid,
    pub name: String,
    /// Whether the caller owns it. Nothing but the name of somebody else's secret is shown.
    pub owned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSecrets {
    /// In order: later secrets win over earlier ones.
    pub secrets: Vec<VmSecret>,
    /// The VM is up with an older set of secrets than the one listed here.
    pub restart_required: bool,
    /// `false` when the VM runs an older guest image than new VMs get. Guests that predate
    /// secrets ignore them until the VM is rebased. `null` when unknown.
    #[serde(default)]
    pub guest_image_current: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetVmSecretsRequest {
    pub secrets: Vec<String>,
    /// Required to leave out a secret that somebody else attached.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detach_others: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFile {
    pub content_base64: Sensitive,
    pub mode: String,
    pub owner: SecretFileOwner,
}

impl SecretFile {
    pub fn content(&self) -> Result<Vec<u8>, String> {
        BASE64
            .decode(self.content_base64.expose())
            .map_err(|_| "corrupt file content".to_string())
    }

    pub fn size(&self) -> usize {
        let encoded = self.content_base64.expose();
        let padding = encoded.bytes().rev().take_while(|b| *b == b'=').count();
        (encoded.len() / 4 * 3).saturating_sub(padding)
    }
}

/// What one secret holds, or everything attached to a VM merged into one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretContents {
    #[serde(default)]
    pub env: BTreeMap<String, Sensitive>,
    #[serde(default)]
    pub files: BTreeMap<String, SecretFile>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub commands: Vec<String>,
}

impl SecretContents {
    pub fn from_create(req: &CreateSecretRequest) -> Result<Self, String> {
        let mut contents = Self::default();
        contents.apply(&UpdateSecretRequest {
            env: req
                .env
                .iter()
                .map(|(key, value)| (key.clone(), Some(value.clone())))
                .collect(),
            files: req.files.clone(),
            packages: Some(req.packages.clone()),
            commands: Some(req.commands.clone()),
            ..Default::default()
        })?;
        Ok(contents)
    }

    pub fn apply(&mut self, req: &UpdateSecretRequest) -> Result<(), String> {
        for (key, value) in &req.env {
            match value {
                Some(value) => {
                    validate_secret_env_key(key)?;
                    validate_secret_env_value(key, value.expose())?;
                    self.env.insert(key.clone(), value.clone());
                }
                None => {
                    self.env
                        .remove(key)
                        .ok_or_else(|| format!("the secret has no variable '{key}' to remove"))?;
                }
            }
        }
        for path in &req.remove_files {
            let path = normalize_secret_path(path)?;
            self.files
                .remove(&path)
                .ok_or_else(|| format!("the secret has no file '{path}' to remove"))?;
        }
        let mut seen = BTreeSet::new();
        for input in &req.files {
            let path = normalize_secret_path(&input.path)?;
            if !seen.insert(path.clone()) {
                return Err(format!("the file '{path}' is listed twice"));
            }
            let existing = self.files.get(&path);
            let content_base64 = match (&input.content_base64, existing) {
                (Some(content), _) => canonical_base64(&path, content.expose())?,
                (None, Some(file)) => file.content_base64.clone(),
                (None, None) => {
                    return Err(format!("the new file '{path}' needs content_base64"));
                }
            };
            let mode = match (&input.mode, existing) {
                (Some(mode), _) => normalize_secret_mode(mode)?,
                (None, Some(file)) => file.mode.clone(),
                (None, None) => DEFAULT_SECRET_FILE_MODE.to_string(),
            };
            let owner = input
                .owner
                .or(existing.map(|file| file.owner))
                .unwrap_or_else(|| SecretFileOwner::default_for(&path));
            self.files.insert(
                path,
                SecretFile {
                    content_base64,
                    mode,
                    owner,
                },
            );
        }
        if let Some(packages) = &req.packages {
            self.packages.clear();
            for package in packages {
                validate_secret_package(package)?;
                self.add_package(package);
            }
        }
        if let Some(commands) = &req.commands {
            self.commands.clear();
            for command in commands {
                self.add_command(normalize_secret_command(command)?);
            }
        }
        self.check_limits()
    }

    fn check_limits(&self) -> Result<(), String> {
        for (count, max, what) in [
            (self.env.len(), MAX_SECRET_ENV_VARS, "variables"),
            (self.files.len(), MAX_SECRET_FILES, "files"),
            (self.packages.len(), MAX_SECRET_PACKAGES, "packages"),
            (self.commands.len(), MAX_SECRET_COMMANDS, "commands"),
        ] {
            if count > max {
                return Err(format!(
                    "a secret can hold at most {max} {what} (got {count})"
                ));
            }
        }
        for path in self.files.keys() {
            let nested = self.files.keys().find(|other| {
                other
                    .strip_prefix(path.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            });
            if let Some(nested) = nested {
                return Err(format!(
                    "'{path}' cannot be both a file and the folder of '{nested}'"
                ));
            }
        }
        if self.command_bytes() > MAX_SECRET_COMMAND_BYTES {
            return Err(format!(
                "the commands of a secret are limited to {} KiB in total; put a long script into \
                 a file and run that",
                MAX_SECRET_COMMAND_BYTES / 1024
            ));
        }
        if self.env_bytes() > MAX_SECRET_ENV_BYTES {
            return Err(format!(
                "the variables of a secret are limited to {} KiB in total (got {} KiB); put large \
                 values into a file",
                MAX_SECRET_ENV_BYTES / 1024,
                self.env_bytes().div_ceil(1024)
            ));
        }
        if self.size() > MAX_SECRET_BYTES {
            return Err(format!(
                "a secret is limited to {} KiB in total (got {} KiB)",
                MAX_SECRET_BYTES / 1024,
                self.size().div_ceil(1024)
            ));
        }
        Ok(())
    }

    fn add_package(&mut self, package: &str) {
        if !self.packages.iter().any(|known| known == package) {
            self.packages.push(package.to_string());
        }
    }

    fn add_command(&mut self, command: String) {
        if !self.commands.contains(&command) {
            self.commands.push(command);
        }
    }

    /// Lays `other` over this one: its variables and files win, packages and commands add up.
    pub fn merge(&mut self, other: Self) {
        self.env.extend(other.env);
        self.files.extend(other.files);
        for package in &other.packages {
            self.add_package(package);
        }
        for command in other.commands {
            self.add_command(command);
        }
    }

    fn command_bytes(&self) -> usize {
        self.commands.iter().map(String::len).sum()
    }

    pub fn env_bytes(&self) -> usize {
        self.env
            .iter()
            .map(|(key, value)| key.len() + value.expose().len())
            .sum()
    }

    pub fn size(&self) -> usize {
        self.env_bytes()
            + self
                .files
                .iter()
                .map(|(path, file)| path.len() + file.size())
                .sum::<usize>()
            + self.packages.iter().map(String::len).sum::<usize>()
            + self.command_bytes()
    }

    pub fn file_infos(&self) -> Vec<SecretFileInfo> {
        self.files
            .iter()
            .map(|(path, file)| SecretFileInfo {
                path: path.clone(),
                mode: file.mode.clone(),
                owner: file.owner,
                size: file.size(),
            })
            .collect()
    }
}

pub fn encode_secret_content(content: &[u8]) -> Sensitive {
    BASE64.encode(content).into()
}

fn canonical_base64(path: &str, raw: &str) -> Result<Sensitive, String> {
    let compact: String = raw.split_ascii_whitespace().collect();
    BASE64
        .decode(compact)
        .map(|content| encode_secret_content(&content))
        .map_err(|_| format!("the content of '{path}' is not valid base64"))
}

pub fn validate_secret_name(name: &str) -> Result<(), String> {
    crate::validate_label("secret", name, MAX_SECRET_NAME_LEN)
}

pub fn validate_secret_description(description: &str) -> Result<(), String> {
    if description.chars().count() > MAX_SECRET_DESCRIPTION_LEN
        || description.chars().any(char::is_control)
    {
        return Err(format!(
            "a description is one line of up to {MAX_SECRET_DESCRIPTION_LEN} characters"
        ));
    }
    Ok(())
}

/// Set by the login itself, or read-only in bash.
const RESERVED_ENV_KEYS: &[&str] = &[
    "_",
    "BASHOPTS",
    "BASH_VERSINFO",
    "EUID",
    "GROUPS",
    "HOME",
    "IFS",
    "LOGNAME",
    "OLDPWD",
    "PPID",
    "PWD",
    "SHELL",
    "SHELLOPTS",
    "SHLVL",
    "UID",
    "USER",
];

pub fn validate_secret_env_key(key: &str) -> Result<(), String> {
    let first_ok = key
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    if !first_ok
        || key.len() > MAX_SECRET_ENV_KEY_LEN
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!(
            "invalid variable name '{key}': use up to {MAX_SECRET_ENV_KEY_LEN} letters, digits \
             and underscores, not starting with a digit"
        ));
    }
    if key == "PATH" {
        return Err(
            "PATH cannot be set by a secret, because values are never expanded; add a file such \
             as /etc/profile.d/my-path.sh instead"
                .to_string(),
        );
    }
    if RESERVED_ENV_KEYS.contains(&key) {
        return Err(format!(
            "the variable '{key}' is set by the VM itself and cannot be overridden"
        ));
    }
    Ok(())
}

pub fn validate_secret_env_value(key: &str, value: &str) -> Result<(), String> {
    if value.contains(['\n', '\r']) {
        return Err(format!(
            "the value of '{key}' has a line break, which variables cannot carry; put it into a \
             file instead"
        ));
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(format!(
            "the value of '{key}' has a control character; put it into a file instead"
        ));
    }
    Ok(())
}

pub fn normalize_secret_mode(mode: &str) -> Result<String, String> {
    let digits = mode.trim();
    let valid =
        (3..=4).contains(&digits.len()) && digits.bytes().all(|b| (b'0'..=b'7').contains(&b));
    match u32::from_str_radix(digits, 8) {
        Ok(bits) if valid && bits <= 0o777 => Ok(format!("{bits:04o}")),
        _ => Err(format!(
            "invalid file mode '{mode}': use octal permissions between 0000 and 0777, e.g. 0600"
        )),
    }
}

fn under(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

pub fn normalize_secret_path(raw: &str) -> Result<String, String> {
    let reject = |why: &str| Err(format!("invalid file path '{}': {why}", raw.escape_debug()));
    let path = match raw.strip_prefix("~/") {
        Some(rest) => format!("{GUEST_HOME}/{rest}"),
        None => raw.to_string(),
    };
    if path.len() > MAX_SECRET_PATH_LEN {
        return reject(&format!("longer than {MAX_SECRET_PATH_LEN} bytes"));
    }
    if path
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\'))
    {
        return reject("control characters, double quotes and backslashes are not allowed");
    }
    let Some(relative) = path.strip_prefix('/') else {
        return reject("use an absolute path, or ~/ for the home folder");
    };
    if relative.split('/').any(|part| matches!(part, "." | "..")) {
        return reject("'.' and '..' are not allowed");
    }
    if relative.split('/').any(str::is_empty) {
        return reject("name a file, without empty path segments or a trailing slash");
    }
    if relative.split('/').any(|part| part.len() > 255) {
        return reject("a path segment is longer than 255 bytes");
    }
    if let Some(why) = protected(&path) {
        return reject(why);
    }
    Ok(path)
}

fn protected(path: &str) -> Option<&'static str> {
    const PSEUDO: &[&str] = &["/proc", "/sys", "/dev", "/run", "/var/run", "/var/lock"];
    const MANAGED: &[&str] = &[
        "/.kletka",
        "/boot",
        "/etc/hostname",
        "/etc/kletka",
        "/etc/resolv.conf",
        "/etc/ssh/sshd_config.d/00-kletka-secrets.conf",
        "/etc/ssh/sshd_config.d/kletka.conf",
        "/etc/wireguard/wg0.conf",
        "/home/user/.ssh/authorized_keys",
        "/old",
        "/rw",
        "/var/lib/kletka",
    ];
    const ACCOUNTS: &[&str] = &["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"];
    const SYSTEM: &[&str] = &["/etc", "/usr", "/lib", "/lib64", "/bin", "/sbin"];
    let any = |dirs: &[&str]| dirs.iter().any(|dir| under(path, dir));
    if any(PSEUDO) {
        return Some("this location does not survive a boot");
    }
    let kletka_part = || path.split('/').any(|part| part.starts_with("kletka-"));
    if any(MANAGED) || (any(SYSTEM) && kletka_part()) {
        return Some("this location is managed by kletka");
    }
    if any(ACCOUNTS) || path == GUEST_HOME {
        return Some("replacing it would break logins");
    }
    None
}

pub fn validate_secret_package(package: &str) -> Result<(), String> {
    let first_ok = package
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric());
    if !first_ok
        || package.len() > MAX_SECRET_PACKAGE_LEN
        || !package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-._:~".contains(&b))
    {
        return Err(format!(
            "invalid package name '{}': use a plain package name such as 'ripgrep' or 'gcc-c++'",
            package.escape_debug()
        ));
    }
    Ok(())
}

pub fn normalize_secret_command(command: &str) -> Result<String, String> {
    let command = command.replace("\r\n", "\n").trim().to_string();
    if command.is_empty() {
        return Err("a command cannot be empty".to_string());
    }
    if command
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
    {
        return Err("a command cannot have control characters".to_string());
    }
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, content: &[u8]) -> SecretFileInput {
        SecretFileInput {
            path: path.into(),
            content_base64: Some(encode_secret_content(content)),
            ..Default::default()
        }
    }

    fn contents(
        env: &[(&str, &str)],
        files: &[(&str, &[u8])],
        packages: &[&str],
    ) -> SecretContents {
        SecretContents::from_create(&CreateSecretRequest {
            name: "x".into(),
            env: env
                .iter()
                .map(|(key, value)| (key.to_string(), (*value).into()))
                .collect(),
            files: files
                .iter()
                .map(|(path, content)| file(path, content))
                .collect(),
            packages: packages.iter().map(ToString::to_string).collect(),
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn debug_output_never_shows_values() {
        let create = CreateSecretRequest {
            name: "x".into(),
            env: BTreeMap::from([("TOKEN".into(), "hunter2".into())]),
            files: vec![file("/etc/app", b"hunter2")],
            ..Default::default()
        };
        let update = UpdateSecretRequest {
            env: BTreeMap::from([("TOKEN".into(), Some("hunter2".into()))]),
            files: create.files.clone(),
            ..Default::default()
        };
        let stored = SecretContents::from_create(&create).unwrap();
        let encoded = encode_secret_content(b"hunter2");
        for dump in [
            format!("{create:?}"),
            format!("{update:?}"),
            format!("{stored:?}"),
        ] {
            assert!(dump.contains("TOKEN"), "{dump}");
            assert!(!dump.contains("hunter2"), "{dump}");
            assert!(!dump.contains(encoded.expose()), "{dump}");
        }
    }

    #[test]
    fn paths_normalize_and_reject_unsafe_locations() {
        for (raw, expected) in [
            ("/etc/app/config.toml", "/etc/app/config.toml"),
            ("~/.npmrc", "/home/user/.npmrc"),
            ("/home/user/a b/ü.txt", "/home/user/a b/ü.txt"),
            ("/opt/kletka-tools/x", "/opt/kletka-tools/x"),
            ("/runner/x", "/runner/x"),
        ] {
            assert_eq!(normalize_secret_path(raw).as_deref(), Ok(expected));
        }
        for raw in [
            "",
            "/",
            "etc/app",
            "~",
            "~root/x",
            "/etc/",
            "/etc//app",
            "/etc/../proc/x",
            "~/../root/x",
            "/etc/./app",
            "/etc/a\0b",
            "/etc/a\nb",
            "/etc/a\tb",
            "/etc/a\"b",
            "/proc/sys/x",
            "/sys/x",
            "/dev/x",
            "/run/x",
            "/var/run/x",
            "/etc/kletka/secrets.env",
            "/var/lib/kletka/secrets/manifest",
            "/etc/wireguard/wg0.conf",
            "/usr/lib/systemd/system/kletka-seed.service",
            "/lib/systemd/system/kletka-seed.service",
            "/etc/systemd/system/kletka-seed.service.d/x.conf",
            "/usr/local/sbin/kletka-seed",
            "/etc/passwd",
            "/home/user",
            "/home/user/.ssh/authorized_keys",
        ] {
            assert!(normalize_secret_path(raw).is_err(), "{raw:?}");
        }
        assert!(normalize_secret_path(&format!("/{}", "a/".repeat(300))).is_err());
    }

    #[test]
    fn env_modes_and_packages_are_validated() {
        for key in ["TOKEN", "_x", "a1", "LD_LIBRARY_PATH"] {
            assert!(validate_secret_env_key(key).is_ok(), "{key}");
        }
        for key in ["", "1A", "A-B", "A B", "A=B", "ÄB", "PATH", "HOME", "UID"] {
            assert!(validate_secret_env_key(key).is_err(), "{key}");
        }
        assert!(validate_secret_env_value("K", "a 'b' \"c\" $d `e` #f \\ \t ü").is_ok());
        let err = validate_secret_env_value("K", "a\nb").unwrap_err();
        assert!(err.contains("file"), "{err}");
        assert!(!err.contains("a\nb"));
        assert!(validate_secret_env_value("K", "a\0b").is_err());

        assert_eq!(normalize_secret_mode("644").as_deref(), Ok("0644"));
        assert_eq!(normalize_secret_mode("0755").as_deref(), Ok("0755"));
        for mode in ["", "8", "0888", "4755", "+600", "rw", "00600"] {
            assert!(normalize_secret_mode(mode).is_err(), "{mode}");
        }

        for package in ["ripgrep", "gcc-c++", "python3.12", "libc6:i386"] {
            assert!(validate_secret_package(package).is_ok(), "{package}");
        }
        for package in [
            "", "-y", "--root=/", "a b", "a;b", "$(id)", "../x.rpm", "/x", "@group", "a\nb",
        ] {
            assert!(validate_secret_package(package).is_err(), "{package}");
        }
    }

    #[test]
    fn files_get_sane_defaults() {
        let contents = contents(
            &[],
            &[("~/.npmrc", b"a".as_slice()), ("/etc/app", b"\x00\xff")],
            &[],
        );
        let infos = contents.file_infos();
        assert_eq!(infos[0].path, "/etc/app");
        assert_eq!(infos[0].owner, SecretFileOwner::Root);
        assert_eq!(infos[0].size, 2);
        assert_eq!(infos[1].owner, SecretFileOwner::User);
        assert_eq!(infos[1].mode, "0600");
        assert_eq!(contents.files["/etc/app"].content().unwrap(), b"\x00\xff");
    }

    #[test]
    fn updates_touch_only_what_they_name() {
        let mut stored = contents(
            &[("A", "1"), ("B", "2")],
            &[("/etc/a", b"a".as_slice()), ("/etc/b", b"b")],
            &["jq"],
        );
        stored
            .apply(&UpdateSecretRequest {
                env: BTreeMap::from([("A".into(), Some("9".into())), ("B".into(), None)]),
                files: vec![SecretFileInput {
                    path: "/etc/a".into(),
                    mode: Some("644".into()),
                    ..Default::default()
                }],
                remove_files: vec!["/etc/b".into()],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(stored.env["A"].expose(), "9");
        assert!(!stored.env.contains_key("B"));
        assert_eq!(stored.files["/etc/a"].content().unwrap(), b"a");
        assert_eq!(stored.files["/etc/a"].mode, "0644");
        assert!(!stored.files.contains_key("/etc/b"));
        assert_eq!(stored.packages, ["jq"]);

        for bad in [
            UpdateSecretRequest {
                env: BTreeMap::from([("NOPE".into(), None)]),
                ..Default::default()
            },
            UpdateSecretRequest {
                remove_files: vec!["/etc/nope".into()],
                ..Default::default()
            },
            UpdateSecretRequest {
                files: vec![SecretFileInput {
                    path: "/etc/new".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            UpdateSecretRequest {
                files: vec![file("/etc/a/nested", b"x")],
                ..Default::default()
            },
            UpdateSecretRequest {
                files: vec![file("/etc/c", b"x"), file("/etc/c", b"y")],
                ..Default::default()
            },
        ] {
            assert!(stored.clone().apply(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn later_secrets_win_and_packages_add_up() {
        let mut merged = contents(
            &[("A", "1"), ("B", "1")],
            &[("/etc/a", b"1".as_slice())],
            &["jq", "git"],
        );
        merged.merge(contents(
            &[("B", "2")],
            &[("/etc/a", b"2".as_slice()), ("/etc/b", b"2")],
            &["git", "zsh"],
        ));
        assert_eq!(merged.env["A"].expose(), "1");
        assert_eq!(merged.env["B"].expose(), "2");
        assert_eq!(merged.files["/etc/a"].content().unwrap(), b"2");
        assert_eq!(merged.files.len(), 2);
        assert_eq!(merged.packages, ["jq", "git", "zsh"]);
    }

    #[test]
    fn commands_keep_their_order_and_run_once() {
        let with = |commands: &[&str]| {
            SecretContents::from_create(&CreateSecretRequest {
                commands: commands.iter().map(ToString::to_string).collect(),
                ..Default::default()
            })
        };
        let mut merged = with(&[" b\r\nc \n", "a"]).unwrap();
        assert_eq!(merged.commands, ["b\nc", "a"]);
        merged.merge(with(&["z", "a"]).unwrap());
        assert_eq!(merged.commands, ["b\nc", "a", "z"]);
        for bad in ["", " \n", "a\0b", "a\x1bb"] {
            assert!(with(&[bad]).is_err(), "{bad:?}");
        }
        assert!(with(&[&"x".repeat(MAX_SECRET_COMMAND_BYTES)]).is_ok());
        assert!(with(&[&"x".repeat(MAX_SECRET_COMMAND_BYTES + 1)]).is_err());
        let many: Vec<String> = (0..=MAX_SECRET_COMMANDS).map(|n| n.to_string()).collect();
        assert!(with(&many.iter().map(String::as_str).collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn limits_are_enforced() {
        let create = |req: CreateSecretRequest| SecretContents::from_create(&req);
        let sized = |bytes: usize| CreateSecretRequest {
            files: vec![file("/etc/a", &vec![0; bytes])],
            ..Default::default()
        };
        assert!(create(sized(MAX_SECRET_BYTES - "/etc/a".len())).is_ok());
        assert!(
            create(sized(MAX_SECRET_BYTES))
                .unwrap_err()
                .contains("256 KiB")
        );
        assert!(
            create(CreateSecretRequest {
                env: BTreeMap::from([("A".into(), "x".repeat(MAX_SECRET_ENV_BYTES).into())]),
                ..Default::default()
            })
            .unwrap_err()
            .contains("64 KiB")
        );
        assert!(
            create(CreateSecretRequest {
                env: (0..=MAX_SECRET_ENV_VARS)
                    .map(|n| (format!("K{n}"), "".into()))
                    .collect(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            create(CreateSecretRequest {
                files: vec![SecretFileInput {
                    path: "/etc/a".into(),
                    content_base64: Some("not base64!".into()),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn the_largest_bundle_fits_a_kubernetes_secret() {
        let mut bundle = SecretContents::default();
        bundle
            .env
            .insert("K".into(), "\"".repeat(MAX_SECRET_ENV_BYTES - 1).into());
        let command_bytes = MAX_SECRETS_PER_VM * MAX_SECRET_COMMAND_BYTES;
        bundle.commands.push("\"".repeat(command_bytes));
        let files = MAX_SECRETS_PER_VM * MAX_SECRET_FILES;
        let each = (MAX_SECRET_BUNDLE_BYTES - MAX_SECRET_ENV_BYTES - command_bytes) / files;
        for n in 0..files {
            let path = format!("/{n:03}");
            bundle.files.insert(
                path.clone(),
                SecretFile {
                    content_base64: encode_secret_content(&vec![0xff; each - path.len()]),
                    mode: "0600".into(),
                    owner: SecretFileOwner::Root,
                },
            );
        }
        assert!(bundle.size() <= MAX_SECRET_BUNDLE_BYTES);
        let rendered = serde_json::to_string(&bundle).unwrap().len();
        let rest = crate::MAX_WIREGUARD_CONFIG_BYTES + 8 * crate::MAX_SSH_KEY_BYTES;
        assert!(rendered + rest < 1024 * 1024, "{rendered}");
    }

    #[test]
    fn unknown_fields_are_refused_rather_than_ignored() {
        assert!(serde_json::from_str::<UpdateSecretRequest>(r#"{"remove_env": ["A"]}"#).is_err());
        let update: UpdateSecretRequest =
            serde_json::from_str(r#"{"env": {"A": null, "B": "x"}}"#).unwrap();
        assert_eq!(update.env["A"], None);
        assert!(update.env["B"].is_some());
    }
}
