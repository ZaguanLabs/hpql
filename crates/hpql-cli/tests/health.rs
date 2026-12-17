#![forbid(unsafe_code)]
#![cfg(unix)]

use std::os::unix::net::UnixListener;
use std::process::Command;

#[test]
fn health_requires_a_live_server_and_times_out_during_login() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("stalled.sock");
    let local = dir.path().join("local.db");
    let stalled = UnixListener::bind(&socket)?;
    // Close the socket even if the CLI regresses and never times out.
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let listener = std::thread::spawn(move || {
        let _ = wait.recv_timeout(std::time::Duration::from_secs(8));
        drop(stalled);
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_hpql"));
    command
        .env_clear()
        .arg("-S")
        .arg(socket)
        .args(["health", "--timeout-secs", "1"]);
    let local_result = command.env("HPQL_LOCAL_DB", &local).output()?;
    assert!(!local_result.status.success() && !local.exists());
    assert!(String::from_utf8_lossy(&local_result.stderr).contains("requires a server"));
    let stalled_result = command.env_remove("HPQL_LOCAL_DB").output()?;
    drop(release);
    listener.join().unwrap();
    assert!(!stalled_result.status.success() && stalled_result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&stalled_result.stderr).contains("health check timed out"));
    Ok(())
}
