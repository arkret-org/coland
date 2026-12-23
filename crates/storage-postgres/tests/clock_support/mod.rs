//! Cross-connection time tests must observe the actual PostgreSQL lock wait.

use std::process::{Command, Stdio};
use std::time::Duration;

use coland_storage_postgres::PgPool;
use diesel::sql_types::{Bool, Integer};
use diesel_async::{AsyncPgConnection, RunQueryDsl};

#[derive(diesel::QueryableByName)]
struct Backend {
    #[diesel(sql_type = Integer)]
    pid: i32,
}

#[derive(diesel::QueryableByName)]
struct Wait {
    #[diesel(sql_type = Bool)]
    blocked: bool,
}

pub async fn observe_wait(pool: &PgPool, blocker: &mut AsyncPgConnection) {
    let backend = diesel::sql_query("SELECT pg_backend_pid() AS pid")
        .get_result::<Backend>(blocker)
        .await
        .unwrap();
    let mut observer = pool.get().await.unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if diesel::sql_query(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity \
                 WHERE datname=current_database() AND wait_event_type='Lock' \
                 AND $1=ANY(pg_blocking_pids(pid))) AS blocked",
            )
            .bind::<Integer, _>(backend.pid)
            .get_result::<Wait>(&mut *observer)
            .await
            .unwrap()
            .blocked
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no waiting backend observed");
}

/// Exercise the same test in a new process with no shared pools or clock state.
/// The leased database URL and fixture identities travel only in a private pipe.
pub fn run_in_new_process(name: &str, input: &impl serde::Serialize) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(0x0800_0000);
    }
    let mut child = command
        .args(["--exact", name])
        .env("COLAND_CLOCK_CHILD", name)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "isolated worker did not pass {name}"
    );
}
