use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;

use kletka_types::secrets::SecretContents;

/// Lays a bundle out the way the guest's `kletka-secrets` reads it: plain files, so that the
/// guest needs nothing beyond bash and coreutils.
pub(crate) fn write_seed(seed_dir: &Path, bundle: &SecretContents) -> Result<(), String> {
    let dir = seed_dir.join("secrets");
    let write = |name: &str, content: &[u8]| {
        fs::write(dir.join(name), content).map_err(|err| format!("cannot write secrets: {err}"))
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir.join("files"))
        .map_err(|err| format!("cannot create the secrets dir: {err}"))?;

    write("env", env_file(bundle).as_bytes())?;
    write("sshd.conf", sshd_config(bundle).as_bytes())?;
    write("packages", lines(&bundle.packages).as_bytes())?;

    if !bundle.commands.is_empty() {
        fs::create_dir(dir.join("commands"))
            .map_err(|err| format!("cannot create the commands dir: {err}"))?;
    }
    for (index, command) in bundle.commands.iter().enumerate() {
        write(&format!("commands/{index}"), format!("{command}\n").as_bytes())?;
    }

    let mut list = Vec::new();
    for (index, (path, file)) in bundle.files.iter().enumerate() {
        write(
            &format!("files/{index}"),
            &file.content().map_err(|err| format!("{path}: {err}"))?,
        )?;
        list.push(format!(
            "{index}\t{}\t{}\t{path}",
            file.mode,
            file.owner.as_str()
        ));
    }
    write("files.list", lines(&list).as_bytes())
}

fn lines(items: &[String]) -> String {
    items.iter().map(|item| format!("{item}\n")).collect()
}

fn quote(value: &str, special: &[char]) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for c in value.chars() {
        if special.contains(&c) {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

/// Read by bash and by systemd's `EnvironmentFile=`, which unescape double quotes alike.
fn env_file(bundle: &SecretContents) -> String {
    bundle
        .env
        .iter()
        .map(|(key, value)| {
            let value = quote(value.expose(), &['"', '\\', '$', '`']);
            format!("{key}={value}\n")
        })
        .collect()
}

/// One line, because sshd only honours the first `SetEnv`.
fn sshd_config(bundle: &SecretContents) -> String {
    if bundle.env.is_empty() {
        return String::new();
    }
    let assignments: Vec<String> = bundle
        .env
        .iter()
        .map(|(key, value)| quote(&format!("{key}={}", value.expose()), &['"', '\\']))
        .collect();
    format!("SetEnv {}\n", assignments.join(" "))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;
    use std::process::Command;

    use kletka_types::secrets::{
        CreateSecretRequest, MAX_SECRET_ENV_BYTES, SecretFileInput, encode_secret_content,
    };

    use super::*;
    use crate::test_util::TempDir;

    const NASTY: &[&str] = &[
        "",
        "plain",
        "two  spaces ",
        " leading",
        "a'b\"c",
        "$HOME ${HOME} $(id) `id`",
        "# not a comment",
        "x #y",
        "back\\slash \\n \\\" \\$ \\",
        "tab\there",
        "!history ~ * ? [a] {b,c} ; & | < > ( )",
        "ünï 🦀",
        "a=b=c",
        "%h %% %u",
    ];

    fn nasty_env() -> BTreeMap<String, String> {
        NASTY
            .iter()
            .enumerate()
            .map(|(n, value)| (format!("K{n}"), value.to_string()))
            .collect()
    }

    fn bundle(env: &BTreeMap<String, String>, files: &[(&str, &[u8], &str)]) -> SecretContents {
        SecretContents::from_create(&CreateSecretRequest {
            env: env
                .iter()
                .map(|(key, value)| (key.clone(), value.as_str().into()))
                .collect(),
            files: files
                .iter()
                .map(|(path, content, mode)| SecretFileInput {
                    path: path.to_string(),
                    content_base64: Some(encode_secret_content(content)),
                    mode: Some(mode.to_string()),
                    owner: None,
                })
                .collect(),
            ..Default::default()
        })
        .unwrap()
    }

    fn parse_nul_env(output: &[u8]) -> BTreeMap<String, String> {
        String::from_utf8(output.to_vec())
            .unwrap()
            .split('\0')
            .filter_map(|entry| entry.split_once('='))
            .filter(|(key, _)| key.starts_with('K'))
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn env_file_round_trips_through_a_shell_without_being_evaluated() {
        let dir = TempDir::new("secrets-env");
        let env = nasty_env();
        write_seed(dir.path(), &bundle(&env, &[])).unwrap();
        let output = Command::new("bash")
            .args(["-c", "set -a; . \"$0\"; env -0"])
            .arg(dir.path().join("secrets/env"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .output()
            .unwrap();
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_eq!(parse_nul_env(&output.stdout), env);
    }

    /// OpenSSH's `argv_split`, which reads the arguments of a config line.
    fn argv_split(line: &str) -> Vec<String> {
        let chars: Vec<char> = line.chars().collect();
        let mut words = Vec::new();
        let mut i = 0;
        while i < chars.len() {
            if matches!(chars[i], ' ' | '\t') {
                i += 1;
                continue;
            }
            if chars[i] == '#' {
                break;
            }
            let (mut word, mut quote) = (String::new(), None);
            while i < chars.len() {
                let next = chars.get(i + 1).copied();
                match (chars[i], quote) {
                    ('\\', _) if matches!(next, Some('\'' | '"' | '\\')) => {
                        i += 1;
                        word.push(chars[i]);
                    }
                    ('\\', None) if next == Some(' ') => {
                        i += 1;
                        word.push(' ');
                    }
                    (' ' | '\t', None) => break,
                    (c @ ('"' | '\''), None) => quote = Some(c),
                    (c, Some(q)) if c == q => quote = None,
                    (c, _) => word.push(c),
                }
                i += 1;
            }
            words.push(word);
        }
        words
    }

    #[test]
    fn sshd_config_round_trips_on_a_single_line() {
        let env = nasty_env();
        let config = sshd_config(&bundle(&env, &[]));
        assert_eq!(config.lines().count(), 1);
        let words = argv_split(config.trim_end_matches('\n'));
        assert_eq!(words[0], "SetEnv");
        let parsed: BTreeMap<String, String> = words[1..]
            .iter()
            .map(|word| word.split_once('=').unwrap())
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        assert_eq!(parsed, env);
        assert_eq!(sshd_config(&SecretContents::default()), "");
    }

    #[test]
    fn a_full_sized_env_stays_one_config_line() {
        let env = BTreeMap::from([("K".to_string(), "\"".repeat(MAX_SECRET_ENV_BYTES - 1))]);
        assert_eq!(sshd_config(&bundle(&env, &[])).lines().count(), 1);
    }

    /// Runs the guest script on a scratch root.
    struct Guest(TempDir);

    impl Guest {
        fn new(label: &str) -> Self {
            let guest = Self(TempDir::new(label));
            for dir in [
                "etc/ssh/sshd_config.d",
                "home/user",
                "run/kletka",
                "var/lib",
            ] {
                fs::create_dir_all(guest.path(dir)).unwrap();
            }
            guest
        }

        fn path(&self, path: &str) -> PathBuf {
            self.0.path().join(path.trim_start_matches('/'))
        }

        fn write(&self, path: &str, content: &str) {
            fs::create_dir_all(self.path(path).parent().unwrap()).unwrap();
            fs::write(self.path(path), content).unwrap();
        }

        fn read(&self, path: &str) -> Option<String> {
            fs::read_to_string(self.path(path)).ok()
        }

        fn mode(&self, path: &str) -> u32 {
            fs::metadata(self.path(path)).unwrap().permissions().mode() & 0o7777
        }

        fn boot(&self, bundle: &SecretContents) -> (bool, String) {
            write_seed(&self.path("run/kletka"), bundle).unwrap();
            let result = self.script("kletka-secrets");
            assert!(!self.path("run/kletka/secrets").exists());
            result
        }

        fn script(&self, name: &str) -> (bool, String) {
            let scripts = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../docker/rootfs/rootfs/usr/local/sbin"
            );
            let output = Command::new("bash")
                .arg(Path::new(scripts).join(name))
                .env("KLETKA_ROOT", self.0.path())
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.is_empty(), "{stderr}");
            (
                output.status.success(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
            )
        }

        fn boot_files(&self, files: &[(&str, &[u8], &str)]) {
            let (ok, log) = self.boot(&bundle(&BTreeMap::new(), files));
            assert!(ok, "{log}");
        }
    }

    #[test]
    fn guest_writes_files_and_takes_them_back() {
        let guest = Guest::new("secrets-files");
        guest.write("/etc/app.conf", "original");
        fs::set_permissions(
            guest.path("/etc/app.conf"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        let binary = b"\x00\xff\n\n".as_slice();
        guest.boot_files(&[
            ("/etc/app.conf", b"overlay", "0600"),
            ("/opt/new dir/bin", binary, "0755"),
            ("~/.config/app/key", b"k", "0400"),
        ]);
        assert_eq!(guest.read("/etc/app.conf").as_deref(), Some("overlay"));
        assert_eq!(guest.mode("/etc/app.conf"), 0o600);
        assert_eq!(fs::read(guest.path("/opt/new dir/bin")).unwrap(), binary);
        assert_eq!(guest.mode("/opt/new dir/bin"), 0o755);
        assert_eq!(guest.mode("/opt/new dir"), 0o755);
        assert_eq!(guest.mode("/home/user/.config"), 0o700);
        assert_eq!(guest.mode("/home/user/.config/app/key"), 0o400);

        guest.boot_files(&[
            ("/etc/app.conf", b"overlay 2", "0644"),
            ("~/.config/app/key", b"k", "0600"),
        ]);
        assert_eq!(guest.read("/etc/app.conf").as_deref(), Some("overlay 2"));
        assert_eq!(guest.mode("/home/user/.config/app/key"), 0o600);
        assert!(!guest.path("/opt/new dir/bin").exists());

        guest.boot_files(&[]);
        assert_eq!(guest.read("/etc/app.conf").as_deref(), Some("original"));
        assert_eq!(guest.mode("/etc/app.conf"), 0o640);
        assert!(!guest.path("/home/user/.config/app/key").exists());
        assert_eq!(
            guest.read("/var/lib/kletka/secrets/manifest").as_deref(),
            Some("")
        );
        let leftovers = fs::read_dir(guest.path("/var/lib/kletka/secrets/originals")).unwrap();
        assert_eq!(leftovers.count(), 0);
    }

    #[test]
    fn guest_respects_files_changed_in_the_vm() {
        let guest = Guest::new("secrets-changed");
        let kept = || -> Vec<String> {
            fs::read_dir(guest.path("/var/lib/kletka/secrets/kept"))
                .unwrap()
                .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
                .collect()
        };
        guest.write("/etc/a", "original");
        guest.boot_files(&[("/etc/a", b"v1", "0600"), ("/etc/b", b"v1", "0600")]);
        guest.write("/etc/a", "mine");
        guest.write("/etc/b", "mine");

        guest.boot_files(&[("/etc/a", b"v1", "0600"), ("/etc/b", b"v1", "0600")]);
        assert_eq!(guest.read("/etc/a").as_deref(), Some("mine"));
        assert!(kept().is_empty());

        guest.boot_files(&[("/etc/a", b"v1", "0600"), ("/etc/b", b"v2", "0600")]);
        assert_eq!(guest.read("/etc/b").as_deref(), Some("v2"));
        assert_eq!(kept(), ["mine"]);

        guest.boot_files(&[]);
        assert_eq!(guest.read("/etc/a").as_deref(), Some("mine"));
        assert!(!guest.path("/etc/b").exists());
        assert_eq!(kept().len(), 2);
        assert!(kept().contains(&"original".to_string()));
    }

    #[test]
    fn guest_recovers_from_an_interrupted_boot() {
        let guest = Guest::new("secrets-interrupted");
        guest.write("/etc/a", "original");
        guest.boot_files(&[("/etc/a", b"v1", "0600"), ("/etc/b", b"v1", "0600")]);
        fs::remove_file(guest.path("/var/lib/kletka/secrets/manifest")).unwrap();

        guest.boot_files(&[("/etc/a", b"v2", "0600"), ("/etc/b", b"v2", "0600")]);
        assert_eq!(guest.read("/etc/a").as_deref(), Some("v2"));
        guest.boot_files(&[]);
        assert_eq!(guest.read("/etc/a").as_deref(), Some("original"));
        assert!(!guest.path("/etc/b").exists());
    }

    #[test]
    fn commands_run_until_they_succeed_once() {
        let guest = Guest::new("secrets-commands");
        let out = guest.path("/out");
        let boot = |commands: &[String]| {
            let bundle = SecretContents::from_create(&CreateSecretRequest {
                commands: commands.to_vec(),
                ..Default::default()
            })
            .unwrap();
            let (ok, log) = guest.boot(&bundle);
            assert!(ok, "{log}");
            guest.script("kletka-commands")
        };
        let say = |word: &str| format!("echo {word} >> '{}'", out.display());
        let commands = [
            say("one"),
            // Neither a failing download nor a failing line may pass for a success.
            format!("{}\nfalse | cat\n{}", say("two"), say("never")),
            format!("cat\n{}", say("three")),
        ];

        let (ok, log) = boot(&commands);
        assert!(!ok, "{log}");
        assert_eq!(guest.read("/out").as_deref(), Some("one\ntwo\nthree\n"));
        assert_eq!(guest.mode("/run/kletka-commands"), 0o750);
        assert_eq!(guest.mode("/run/kletka-commands/0"), 0o640);

        boot(&commands);
        assert_eq!(
            guest.read("/out").as_deref(),
            Some("one\ntwo\nthree\ntwo\n"),
            "only the failed one runs again"
        );

        let (ok, log) = boot(&[say("one"), say("edited")]);
        assert!(ok, "{log}");
        assert!(guest.read("/out").unwrap().ends_with("two\nedited\n"));

        boot(&[]);
        assert!(!guest.path("/run/kletka-commands").exists());
    }

    #[test]
    fn one_bad_file_does_not_stop_the_rest() {
        let guest = Guest::new("secrets-bad");
        let outside = guest.path("/srv/outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(guest.path("/etc/folder")).unwrap();
        std::os::unix::fs::symlink(&outside, guest.path("/home/user/link")).unwrap();
        guest.write("/srv/target", "untouched");
        std::os::unix::fs::symlink(guest.path("/srv/target"), guest.path("/etc/linked")).unwrap();
        guest.write("/etc/plain", "x");

        let files: &[(&str, &[u8], &str)] = &[
            ("/etc/folder", b"x", "0600"),
            ("/etc/linked", b"overlay", "0600"),
            ("/etc/plain/child", b"x", "0600"),
            ("/etc/zzz", b"fine", "0600"),
            ("/home/user/link/x", b"x", "0600"),
        ];
        let env = BTreeMap::from([("K1".to_string(), "v".to_string())]);
        let (ok, log) = guest.boot(&bundle(&env, files));
        assert!(!ok);
        for path in ["/etc/folder", "/etc/plain/child", "/home/user/link/x"] {
            assert!(
                log.contains(&format!("{path}: could not be written")),
                "{log}"
            );
        }
        assert_eq!(guest.read("/etc/zzz").as_deref(), Some("fine"));
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
        assert_eq!(guest.read("/srv/target").as_deref(), Some("untouched"));
        assert_eq!(guest.read("/etc/linked").as_deref(), Some("overlay"));
        assert_eq!(
            guest.read("/etc/kletka/secrets.env").as_deref(),
            Some("K1=\"v\"\n")
        );
        assert_eq!(guest.mode("/etc/kletka/secrets.env"), 0o640);

        guest.boot_files(&[]);
        assert!(guest.path("/etc/linked").is_symlink());
        assert_eq!(guest.read("/etc/kletka/secrets.env").as_deref(), Some(""));
        assert!(
            !guest
                .path("/etc/ssh/sshd_config.d/00-kletka-secrets.conf")
                .exists()
        );
    }
}
