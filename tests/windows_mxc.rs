#![cfg(windows)]

use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Barrier,
    thread,
    time::Duration,
};

use shuwei::{
    CommandSpec, Error, ExitStatus, FileAccess, Output, PathRule, Policy, SandboxId, SandboxManager,
};

fn cmd(workspace: &Path, arguments: &[&str]) -> CommandSpec {
    let windows = PathBuf::from(env::var_os("SystemRoot").unwrap());
    let mut command = CommandSpec::new(windows.join(r"System32\cmd.exe"));
    command.cwd = Some(workspace.to_owned());
    command.args.extend(
        ["/d", "/c"]
            .into_iter()
            .chain(arguments.iter().copied())
            .map(Into::into),
    );
    command.timeout = Some(Duration::from_secs(15));
    command
}

fn run(manager: &SandboxManager, id: SandboxId, workspace: &Path, arguments: &[&str]) -> Output {
    manager
        .spawn(id, cmd(workspace, arguments))
        .unwrap()
        .wait_with_output()
        .unwrap()
}

fn assert_success(output: &Output) {
    assert_eq!(
        output.status,
        ExitStatus::Exited(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_denied(output: &Output) {
    assert!(
        matches!(output.status, ExitStatus::Exited(code) if code != 0),
        "{output:?}"
    );
}

#[test]
#[ignore = "requires native MXC ProcessContainer with denied-path support"]
fn overlapping_path_rules_are_enforced_by_mxc() {
    use FileAccess::{Deny, ReadOnly, ReadWrite};

    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let output = root.join("output");
    let outside = tempfile::tempdir().unwrap();
    let readonly = output.join("readonly");
    let denied = output.join("private");
    let reopened = denied.join("public");
    let reopened_readonly = denied.join("shared");
    fs::create_dir_all(&readonly).unwrap();
    fs::create_dir_all(&reopened).unwrap();
    fs::create_dir(&reopened_readonly).unwrap();
    fs::write(root.join("input.txt"), b"input").unwrap();
    fs::write(readonly.join("input.txt"), b"readonly").unwrap();
    fs::write(denied.join("secret.txt"), b"secret").unwrap();
    fs::write(reopened_readonly.join("input.txt"), b"shared").unwrap();
    fs::write(outside.path().join("input.txt"), b"outside").unwrap();

    let policy = Policy::new([
        PathRule::new(&reopened, ReadWrite),
        PathRule::new(root, ReadOnly),
        PathRule::new(&readonly, ReadOnly),
        PathRule::new(&denied, Deny),
        PathRule::new(&output, ReadWrite),
        PathRule::new(&reopened_readonly, ReadOnly),
    ])
    .unwrap();
    let manager = SandboxManager::new().unwrap();
    assert!(manager.probe().unwrap().supports_denied_paths);
    let id = manager.create(policy).unwrap();

    let read = run(&manager, id, root, &["type", "input.txt"]);
    assert_success(&read);
    assert_eq!(read.stdout, b"input");
    assert_denied(&run(&manager, id, root, &["echo", "changed", ">input.txt"]));
    assert_success(&run(
        &manager,
        id,
        root,
        &["echo", "new", r">output\new.txt"],
    ));
    assert_success(&run(
        &manager,
        id,
        root,
        &["type", r"output\readonly\input.txt"],
    ));
    assert_denied(&run(
        &manager,
        id,
        root,
        &["echo", "changed", r">output\readonly\input.txt"],
    ));
    assert_denied(&run(
        &manager,
        id,
        root,
        &["type", r"output\private\secret.txt"],
    ));
    assert_success(&run(
        &manager,
        id,
        root,
        &["echo", "public", r">output\private\public\new.txt"],
    ));
    let shared = run(
        &manager,
        id,
        root,
        &["type", r"output\private\shared\input.txt"],
    );
    assert_success(&shared);
    assert_eq!(shared.stdout, b"shared");
    assert_denied(&run(
        &manager,
        id,
        root,
        &["echo", "changed", r">output\private\shared\input.txt"],
    ));

    let outside_file = outside.path().join("input.txt");
    assert_denied(&run(
        &manager,
        id,
        root,
        &["type", outside_file.to_str().unwrap()],
    ));
    assert_eq!(fs::read(root.join("input.txt")).unwrap(), b"input");
    assert_eq!(fs::read(readonly.join("input.txt")).unwrap(), b"readonly");
    assert!(output.join("new.txt").is_file());
    assert!(reopened.join("new.txt").is_file());

    let file_rule = Policy::new([
        PathRule::new(root, ReadWrite),
        PathRule::new(root.join("input.txt"), Deny),
    ])
    .unwrap();
    let revision = manager.inspect(id).unwrap().policy_revision;
    manager.update_policy(id, revision, file_rule).unwrap();
    assert_denied(&run(&manager, id, root, &["type", "input.txt"]));

    let file_grant = Policy::new([PathRule::new(root.join("input.txt"), ReadOnly)]).unwrap();
    assert!(matches!(
        manager.create(file_grant),
        Err(Error::UnsupportedPolicy(_))
    ));
    manager.close(id).unwrap();
}

#[test]
#[ignore = "requires native MXC ProcessContainer"]
fn file_updates_apply_to_new_runs_and_preserve_active_snapshots() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let initial = Policy::new([PathRule::new(root, FileAccess::ReadWrite)]).unwrap();
    let next = Policy::new([PathRule::new(root, FileAccess::ReadOnly)]).unwrap();
    let manager = SandboxManager::new().unwrap();
    let id = manager.create(initial).unwrap();
    let before = manager.inspect(id).unwrap().policy_revision;
    let mut active = manager
        .spawn(
            id,
            cmd(root, &["set", "/p", "signal=&echo", "old", ">old.txt"]),
        )
        .unwrap();

    let update = manager.update_policy(id, before, next.clone()).unwrap();
    assert_eq!(update.active_runs.len(), 1);
    assert_eq!(update.active_runs[0].id, active.id());
    assert_eq!(update.active_runs[0].policy_revision, before);
    assert_ne!(update.policy_revision, before);
    assert!(matches!(
        manager.update_policy(id, before, next),
        Err(Error::RevisionConflict { .. })
    ));
    assert_denied(&run(&manager, id, root, &["echo", "new", ">new.txt"]));

    let mut stdin = active.take_stdin().unwrap();
    stdin.write_all(b"go\r\n").unwrap();
    drop(stdin);
    assert_success(&active.wait_with_output().unwrap());
    assert!(root.join("old.txt").is_file());
    assert!(!root.join("new.txt").exists());

    let mut waiting = manager
        .spawn(id, cmd(root, &["set", "/p", "signal="]))
        .unwrap();
    let stdin = waiting.take_stdin().unwrap();
    manager.close(id).unwrap();
    drop(stdin);
    assert_eq!(waiting.wait().unwrap(), ExitStatus::Terminated);
}

#[test]
#[ignore = "requires native MXC ProcessContainer"]
fn concurrent_sandboxes_apply_independent_policies_and_close_independently() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let readonly = Policy::new([PathRule::new(root, FileAccess::ReadOnly)]).unwrap();
    let readwrite = Policy::new([PathRule::new(root, FileAccess::ReadWrite)]).unwrap();
    let manager = SandboxManager::new().unwrap();
    let reader = manager.create(readonly).unwrap();
    let writer = manager.create(readwrite).unwrap();

    let start = Barrier::new(2);
    let (mut read_run, mut write_run) = thread::scope(|scope| {
        let read_run = scope.spawn(|| {
            start.wait();
            manager.spawn(
                reader,
                cmd(
                    root,
                    &["set", "/p", "signal=&echo", "reader", ">result.txt"],
                ),
            )
        });
        let write_run = scope.spawn(|| {
            start.wait();
            manager.spawn(
                writer,
                cmd(
                    root,
                    &["set", "/p", "signal=&echo", "writer", ">result.txt"],
                ),
            )
        });
        (
            read_run.join().unwrap().unwrap(),
            write_run.join().unwrap().unwrap(),
        )
    });

    let mut read_stdin = read_run.take_stdin().unwrap();
    read_stdin.write_all(b"go\r\n").unwrap();
    drop(read_stdin);
    assert_denied(&read_run.wait_with_output().unwrap());
    let result = root.join("result.txt");
    assert!(!result.try_exists().unwrap());

    let mut waiting = manager
        .spawn(reader, cmd(root, &["set", "/p", "signal="]))
        .unwrap();
    let waiting_stdin = waiting.take_stdin().unwrap();
    manager.close(reader).unwrap();
    drop(waiting_stdin);
    assert_eq!(waiting.wait().unwrap(), ExitStatus::Terminated);
    assert!(matches!(manager.inspect(reader), Err(Error::SandboxNotFound(id)) if id == reader));
    assert!(
        matches!(manager.spawn(reader, cmd(root, &["echo", "closed"])), Err(Error::SandboxNotFound(id)) if id == reader)
    );
    assert_eq!(
        manager.inspect(writer).unwrap().active_runs[0].id,
        write_run.id()
    );

    let mut write_stdin = write_run.take_stdin().unwrap();
    write_stdin.write_all(b"go\r\n").unwrap();
    drop(write_stdin);
    assert_success(&write_run.wait_with_output().unwrap());
    assert_eq!(fs::read_to_string(result).unwrap().trim(), "writer");
    manager.close(writer).unwrap();
}

#[test]
fn conflicting_windows_path_aliases_are_rejected_before_launch() {
    let workspace = tempfile::tempdir().unwrap();
    let path = workspace.path().join("MixedCase");
    fs::create_dir(&path).unwrap();
    let policy = Policy::new([
        PathRule::new(&path, FileAccess::ReadOnly),
        PathRule::new(path.with_file_name("mixedcase"), FileAccess::ReadWrite),
    ])
    .unwrap();

    let manager = SandboxManager::new().unwrap();
    assert!(matches!(
        manager.create(policy),
        Err(Error::InvalidPolicy { .. })
    ));
}

#[test]
#[ignore = "requires native MXC ProcessContainer"]
fn a_pending_command_times_out_even_with_stdin_open() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let policy = Policy::new([PathRule::new(root, FileAccess::ReadOnly)]).unwrap();
    let manager = SandboxManager::new().unwrap();
    let id = manager.create(policy).unwrap();
    let mut command = cmd(root, &["set", "/p", "signal="]);
    command.timeout = Some(Duration::from_millis(100));

    let mut run = manager.spawn(id, command).unwrap();
    let stdin = run.take_stdin().unwrap();
    assert_eq!(run.wait().unwrap(), ExitStatus::TimedOut);
    drop(stdin);
    assert!(manager.inspect(id).unwrap().active_runs.is_empty());
}
