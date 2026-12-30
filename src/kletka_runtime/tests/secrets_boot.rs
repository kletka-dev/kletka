use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use kletka::image::ROOTFS_FILE;
use kletka::store::VmRecord;
use kletka::system::KletkaPaths;
use kletka_runtime::runtime::VmRuntime;
use kletka_types::VmSpec;
use kletka_types::secrets::{
    CreateSecretRequest, SecretContents, SecretFileInput, encode_secret_content,
};

mod common;
use common::*;

/// Each test has a data dir of its own, and so hands out the same addresses as the others.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const NASTY: &str = "a 'b' \"c\" $HOME $(id) `id` #d \\ \\n %h !x ünï";

fn inject_secrets_support(rootfs: &Path) {
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docker/rootfs/rootfs");
    let preset = std::env::temp_dir().join(format!("kletka-secrets-preset-{}", std::process::id()));
    std::fs::write(&preset, "enable kletka-*.service\n").unwrap();
    // Without a preset the first boot would disable the new units again.
    let mut commands = format!(
        "write {} /usr/lib/systemd/system-preset/49-kletka-e2e.preset\n",
        preset.display()
    );
    for (path, mode) in [
        ("usr/local/sbin/kletka-seed", "0100755"),
        ("usr/local/sbin/kletka-secrets", "0100755"),
        ("usr/local/sbin/kletka-packages", "0100755"),
        ("usr/local/sbin/kletka-commands", "0100755"),
        ("usr/lib/systemd/system/kletka-secrets.service", "0100644"),
        ("usr/lib/systemd/system/kletka-packages.service", "0100644"),
        ("usr/lib/systemd/system/kletka-commands.service", "0100644"),
        ("etc/profile.d/kletka-secrets.sh", "0100644"),
    ] {
        let local = tree.join(path);
        commands.push_str(&format!(
            "rm /{path}\nwrite {} /{path}\nsif /{path} mode {mode}\n",
            local.display()
        ));
    }
    for unit in ["kletka-secrets", "kletka-packages", "kletka-commands"] {
        commands.push_str(&format!(
            "symlink /etc/systemd/system/multi-user.target.wants/{unit}.service \
             /usr/lib/systemd/system/{unit}.service\n"
        ));
    }
    let script = std::env::temp_dir().join(format!("kletka-secrets-cmds-{}", std::process::id()));
    std::fs::write(&script, commands).unwrap();
    let status = std::process::Command::new("debugfs")
        .args(["-w", "-f"])
        .arg(&script)
        .arg(rootfs)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    let _ = std::fs::remove_file(&script);
    let _ = std::fs::remove_file(&preset);
    assert!(status.success(), "debugfs injection failed");
}

fn bundle(env: &[(&str, &str)], files: &[(&str, &str)], packages: &[&str]) -> SecretContents {
    SecretContents::from_create(&CreateSecretRequest {
        name: "e2e".into(),
        description: String::new(),
        env: env
            .iter()
            .map(|(key, value)| (key.to_string(), (*value).into()))
            .collect::<BTreeMap<_, _>>(),
        files: files
            .iter()
            .map(|(path, content)| SecretFileInput {
                path: path.to_string(),
                content_base64: Some(encode_secret_content(content.as_bytes())),
                mode: None,
                owner: None,
            })
            .collect(),
        packages: packages.iter().map(ToString::to_string).collect(),
        commands: Vec::new(),
    })
    .unwrap()
}

async fn guest(paths: &KletkaPaths, vm: &VmRecord, command: &str) -> String {
    let result =
        tokio::time::timeout(Duration::from_secs(60), guest_ssh_ok(paths, vm, command)).await;
    match result {
        Ok(Ok(output)) => output,
        other => {
            dump_serial_tail(paths, &vm.id.to_string());
            panic!("'{command}' failed: {other:?}");
        }
    }
}

async fn restart(runtime: &VmRuntime, vm: &VmRecord, secrets: &SecretContents) -> VmRecord {
    runtime.stop_vm(&vm.name).await.unwrap();
    let started = runtime
        .start_vm_with_wireguard(&vm.name, Some("secrets-check"), None, None, Some(secrets))
        .await
        .unwrap();
    serde_json::from_value(started).unwrap()
}

#[tokio::test]
#[ignore = "requires firecracker, /dev/kvm, a prebuilt guest image and network access"]
async fn secrets_reach_the_guest_and_leave_again() {
    if !have_prerequisites() {
        return;
    }
    let _turn = ONE_AT_A_TIME.lock().await;
    let Some(source) = source_image() else {
        eprintln!("skipping: no prebuilt image under ~/.local/share/kletka/images/default");
        return;
    };
    let data = std::env::temp_dir().join(format!("kletka-e2e-secrets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let paths = KletkaPaths::with_data_dir(&data);
    paths.ensure().unwrap();
    let image = make_overlay_image(&data, &source);
    inject_secrets_support(&image.join(ROOTFS_FILE));
    let runtime = VmRuntime::new(paths.clone()).unwrap();

    let big = "x".repeat(60 * 1024);
    let first = bundle(
        &[("NASTY", NASTY), ("BIG", &big)],
        &[
            ("~/.config/app/token", "tok"),
            ("/etc/app/conf", "conf"),
            ("/etc/issue", "replaced"),
        ],
        &["tree"],
    );
    let spec = VmSpec {
        name: "secrets-check".to_string(),
        image: "default".to_string(),
        ..VmSpec::default()
    };
    let vm = runtime
        .create_vm_with_wireguard(spec, Some("secrets-check"), None, None, Some(&first))
        .await
        .unwrap_or_else(|err| panic!("create failed: {err}"));

    assert_eq!(guest(&paths, &vm, "hostname").await, "secrets-check");
    let journal = guest(
        &paths,
        &vm,
        "sudo journalctl -b --no-pager -u kletka-secrets -u kletka-seed",
    )
    .await;
    println!("{journal}");
    assert!(!journal.contains("ünï"), "values stay out of the journal");
    for (what, command) in [
        ("exec", "printf %s \"$NASTY\""),
        ("login shell", "env -i bash -lc 'printf %s \"$NASTY\"'"),
        (
            "systemd",
            "sudo systemd-run -q --pipe -p EnvironmentFile=/etc/kletka/secrets.env \
             printenv NASTY",
        ),
    ] {
        assert_eq!(guest(&paths, &vm, command).await, NASTY, "{what}");
    }
    assert_eq!(
        guest(&paths, &vm, "printf %s \"$BIG\" | wc -c").await,
        big.len().to_string()
    );
    assert_eq!(
        guest(
            &paths,
            &vm,
            "sudo stat -c '%a %U %n' ~/.config ~/.config/app/token /etc/app /etc/app/conf \
             /etc/kletka/secrets.env",
        )
        .await,
        "700 user /home/user/.config\n600 user /home/user/.config/app/token\n755 root /etc/app\n\
         600 root /etc/app/conf\n640 root /etc/kletka/secrets.env"
    );
    assert_eq!(guest(&paths, &vm, "sudo cat /etc/issue").await, "replaced");
    assert_eq!(
        guest(&paths, &vm, "sudo ls -A /run/kletka | wc -l").await,
        "0"
    );

    let mut installed = false;
    for _ in 0..60 {
        if guest(&paths, &vm, "command -v tree || true").await == "/usr/bin/tree" {
            installed = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let journal = guest(
        &paths,
        &vm,
        "sudo journalctl -b --no-pager -u kletka-packages | tail -n 25",
    )
    .await;
    println!("{journal}");
    assert!(installed, "the package was not installed");

    guest(&paths, &vm, "echo mine > ~/.config/app/token").await;
    let second = bundle(
        &[("NASTY", "changed")],
        &[("/etc/app/conf", "new")],
        &["tree"],
    );
    let vm = restart(&runtime, &vm, &second).await;
    assert_eq!(
        guest(&paths, &vm, "printf %s \"$NASTY$BIG\"").await,
        "changed"
    );
    assert_eq!(guest(&paths, &vm, "sudo cat /etc/app/conf").await, "new");
    assert_eq!(
        guest(&paths, &vm, "cat ~/.config/app/token").await,
        "mine",
        "a file changed in the VM stays"
    );
    assert_ne!(guest(&paths, &vm, "cat /etc/issue").await, "replaced");

    let vm = restart(&runtime, &vm, &SecretContents::default()).await;
    assert_eq!(guest(&paths, &vm, "printf %s \"x$NASTY\"").await, "x");
    assert_eq!(
        guest(&paths, &vm, "sudo test -e /etc/app/conf || echo gone").await,
        "gone"
    );
    assert_eq!(guest(&paths, &vm, "command -v tree").await, "/usr/bin/tree");
    assert_eq!(
        guest(&paths, &vm, "systemctl is-failed kletka-secrets || true").await,
        "active"
    );

    runtime.delete_vm(&vm.name).await.unwrap();
    let _ = std::fs::remove_dir_all(&data);
}

/// Waits for the commands of this boot to be through, and returns their log.
async fn commands_log(paths: &KletkaPaths, vm: &VmRecord) -> String {
    let show = "sudo journalctl -b --no-pager -o cat -u kletka-commands";
    for _ in 0..60 {
        let log = guest(paths, vm, show).await;
        if log.contains("Deactivated") || log.contains("Failed with result") {
            return log;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("the commands did not end: {}", guest(paths, vm, show).await);
}

#[tokio::test]
#[ignore = "requires firecracker, /dev/kvm and a prebuilt guest image"]
async fn commands_run_once_per_vm() {
    if !have_prerequisites() {
        return;
    }
    let _turn = ONE_AT_A_TIME.lock().await;
    let Some(source) = source_image() else {
        eprintln!("skipping: no prebuilt image under ~/.local/share/kletka/images/default");
        return;
    };
    let data = std::env::temp_dir().join(format!("kletka-e2e-commands-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let paths = KletkaPaths::with_data_dir(&data);
    paths.ensure().unwrap();
    let image = make_overlay_image(&data, &source);
    inject_secrets_support(&image.join(ROOTFS_FILE));
    let runtime = VmRuntime::new(paths.clone()).unwrap();

    // `bash` is there already, so that this needs no downloads.
    let mut secrets = bundle(&[("NASTY", NASTY)], &[], &["bash"]);
    secrets.commands = vec![
        "id -un >> ~/ran\nprintf '%s\\n' \"$NASTY\" >> ~/ran".into(),
        "echo 'echo piped >> ~/ran' | bash".into(),
        "echo tried >> ~/ran; false | bash".into(),
    ];
    let spec = VmSpec {
        name: "secrets-check".to_string(),
        image: "default".to_string(),
        ..VmSpec::default()
    };
    let vm = runtime
        .create_vm_with_wireguard(spec, Some("secrets-check"), None, None, Some(&secrets))
        .await
        .unwrap_or_else(|err| panic!("create failed: {err}"));
    let log = commands_log(&paths, &vm).await;
    println!("{log}");
    let first = format!("user\n{NASTY}\npiped\ntried");
    assert_eq!(guest(&paths, &vm, "cat ~/ran").await, first);

    let vm = restart(&runtime, &vm, &secrets).await;
    println!("{}", commands_log(&paths, &vm).await);
    assert_eq!(
        guest(&paths, &vm, "cat ~/ran").await,
        format!("{first}\ntried"),
        "only the failed command runs again"
    );

    secrets.commands[2] = "echo fixed >> ~/ran".into();
    let vm = restart(&runtime, &vm, &secrets).await;
    commands_log(&paths, &vm).await;
    let vm = restart(&runtime, &vm, &secrets).await;
    let log = commands_log(&paths, &vm).await;
    assert!(log.contains("all 3 commands ran before"), "{log}");
    assert_eq!(
        guest(&paths, &vm, "cat ~/ran").await,
        format!("{first}\ntried\nfixed")
    );

    runtime.delete_vm(&vm.name).await.unwrap();
    let _ = std::fs::remove_dir_all(&data);
}
