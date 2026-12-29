//! 무엇 때문에 떠 있는지(출처) 테스트(합성 이름·경로만).

mod common;

use std::collections::BTreeMap;

use common::*;
use stopcat_analyze::analyze;
use stopcat_model::{OwnerState, Proc, ProcStatus, RunsFor, RunsForKind, Snapshot};

const NOW: u64 = 1_791_900_000_000;
const HOUR: u64 = 3_600_000;
const DAEMON: &str = "/opt/homebrew/lib/node_modules/agent-browser/bin/agent-browser-darwin-arm64";
const NODE: &str = "/Users/demo/.local/share/fnm/node-versions/v24.0.0/installation/bin/node";

fn proc_(pid: i32, ppid: i32, exe: &str, cwd: Option<&str>) -> Proc {
    Proc {
        pid,
        ppid,
        pgid: pid,
        uid: 501,
        // 부모(작은 pid)가 먼저 시작한 것으로 둔다.
        start_time_unix_ms: NOW - HOUR + pid as u64,
        name: exe.rsplit('/').next().unwrap_or(exe).to_string(),
        exe: Some(exe.to_string()),
        argv: vec![exe.to_string()],
        argv_readable: true,
        env: BTreeMap::new(),
        env_readable: true,
        cwd: cwd.map(str::to_string),
        status: ProcStatus::Sleeping,
        has_tty: false,
        footprint_bytes: Some(1 << 20),
        rss_bytes: Some(1 << 20),
        cpu_time_ns: Some(0),
        cpu_pct: Some(0.0),
        threads: Some(1),
        nice: Some(0),
        translated: false,
        tcp: None,
        disk_read_bytes: Some(0),
        disk_written_bytes: Some(0),
        disk_io_delta_bytes: Some(0),
    }
}

fn env(mut p: Proc, key: &str, value: &str) -> Proc {
    p.env.insert(key.into(), value.into());
    p
}

fn world(extra: Vec<Proc>) -> Snapshot {
    let mut s = load("pressure_1_normal");
    s.processes.extend(extra);
    s
}

fn runs_for(s: &Snapshot, pid: i32) -> RunsFor {
    class(&analyze(s), pid).runs_for.clone()
}

fn kind_and_name(s: &Snapshot, pid: i32) -> (RunsForKind, String) {
    let r = runs_for(s, pid);
    (r.kind, r.name)
}

/// 부모와 끊긴 데몬도 표지 파일 없는 작업 폴더로 출처를 안다. 주인 판정은 그대로 모름이다.
#[test]
fn detached_daemon_uses_its_working_folder() {
    let daemon = env(
        proc_(8000, 1, DAEMON, Some("/Users/demo/dev/shop-group")),
        "AGENT_BROWSER_SESSION",
        "qa-view",
    );
    let s = world(vec![daemon]);
    let r = runs_for(&s, 8000);
    assert_eq!(r.kind, RunsForKind::Folder);
    assert_eq!(r.name, "shop-group");
    assert_eq!(r.path.as_deref(), Some("~/dev/shop-group"));
    assert_eq!(r.session.as_deref(), Some("qa-view"));
    assert_eq!(class(&analyze(&s), 8000).usage.owner, OwnerState::Unknown);
}

#[test]
fn project_beats_session_folder_and_session_folder_beats_plain_folder() {
    let session = |p| env(p, "PI_SESSION_CWD", "/Users/demo/dev/group");
    let mut s = world(vec![
        session(proc_(8000, 1, NODE, Some("/Users/demo/dev/shop/web"))),
        session(proc_(8001, 1, NODE, Some("/Users/demo/evidence/run1"))),
        session(proc_(8002, 1, NODE, Some("/private/tmp/try"))),
    ]);
    s.project_roots.insert(
        "/Users/demo/dev/shop/web".into(),
        "/Users/demo/dev/shop".into(),
    );
    use RunsForKind::*;
    assert_eq!(kind_and_name(&s, 8000), (Project, "shop".into()));
    assert_eq!(kind_and_name(&s, 8001), (Folder, "group".into()));
    assert_eq!(kind_and_name(&s, 8002), (Folder, "group".into()));
}

#[test]
fn zombie_and_home_folder_child_inherit_from_parent() {
    let mut zombie = proc_(8001, 8000, "", None);
    zombie.exe = None;
    zombie.argv.clear();
    zombie.status = ProcStatus::Zombie;
    let s = world(vec![
        proc_(8000, 1, NODE, Some("/Users/demo/dev/group")),
        zombie,
        proc_(8002, 8000, NODE, Some("/Users/demo")),
    ]);
    for pid in [8001, 8002] {
        assert_eq!(
            kind_and_name(&s, pid),
            (RunsForKind::Folder, "group".into()),
            "{pid}"
        );
    }
}

#[test]
fn app_child_without_work_folder_belongs_to_the_app() {
    let app = "/Applications/Desk.app/Contents/MacOS/Desk";
    let s = world(vec![
        proc_(8000, 1, app, Some("/")),
        proc_(8001, 8000, NODE, Some("/")),
        proc_(8002, 8000, NODE, Some("/Users/demo/dev/group")),
    ]);
    assert_eq!(
        kind_and_name(&s, 8001),
        (RunsForKind::App, "Desk".to_string())
    );
    let r = runs_for(&s, 8002);
    assert_eq!((r.name.as_str(), r.via.as_deref()), ("group", Some("Desk")));
}

/// Homebrew 폴더에는 `.git`이 있지만 프로젝트가 아니다.
#[test]
fn homebrew_service_is_a_service_not_a_project() {
    let cwd = "/opt/homebrew/var/postgresql@17";
    let exe = "/opt/homebrew/Cellar/postgresql@17/17.1/bin/postgres";
    let mut s = world(vec![proc_(8000, 1, exe, Some(cwd))]);
    s.project_roots.insert(cwd.into(), "/opt/homebrew".into());
    s.launchd_job_labels
        .insert(8000, "homebrew.mxcl.postgresql@17".into());
    assert_eq!(
        kind_and_name(&s, 8000),
        (RunsForKind::Service, "homebrew.mxcl.postgresql@17".into())
    );
}

#[test]
fn launchd_labels_of_apps_and_macos_are_readable() {
    let mut s = world(vec![
        proc_(
            8000,
            1,
            "/Users/demo/Tools/Chat.app/Contents/MacOS/Chat",
            Some("/"),
        ),
        proc_(8001, 1, "/usr/libexec/rapportd", Some("/")),
    ]);
    s.launchd_job_labels
        .insert(8000, "application.com.demo.chat.123.456".into());
    s.launchd_job_labels
        .insert(8001, "com.apple.rapportd".into());
    assert_eq!(kind_and_name(&s, 8000), (RunsForKind::App, "Chat".into()));
    assert_eq!(runs_for(&s, 8001).kind, RunsForKind::System);
}

#[test]
fn claude_temp_folder_points_back_to_its_project() {
    let tmp = "/private/tmp/claude-501/-Users-demo-dev-my-shop/00000000-1111-4222-8333-444444444444/scratchpad";
    let orphan = proc_(8001, 1, NODE, Some(tmp));
    let known = world(vec![
        proc_(8000, 1, NODE, Some("/Users/demo/dev/my.shop")),
        orphan.clone(),
    ]);
    assert_eq!(runs_for(&known, 8001).name, "my.shop");
    assert_eq!(runs_for(&world(vec![orphan]), 8001).name, "dev-my-shop");
}

#[test]
fn folder_names_say_which_work_it_is() {
    let s = world(vec![
        proc_(8000, 1, NODE, Some("/Users/demo/evidence/temple/qa")),
        proc_(8001, 1, NODE, Some("/Users/demo/dev/shop/.worktrees/fix-1")),
        proc_(8002, 1, NODE, Some("/Users/demo/test")),
    ]);
    assert_eq!(runs_for(&s, 8000).name, "temple/qa");
    assert_eq!(runs_for(&s, 8001).name, "shop/fix-1");
    assert_eq!(runs_for(&s, 8002).name, "test");
}

/// 단서가 하나도 없어도 프로그램 이름과 위치는 보여 준다.
#[test]
fn every_process_has_a_name() {
    let lone = proc_(8000, 1, "/Users/demo/bin/mystery", Some("/Users/demo"));
    let s = world(vec![lone]);
    let r = runs_for(&s, 8000);
    assert_eq!((r.kind, r.name.as_str()), (RunsForKind::Program, "mystery"));
    assert_eq!(r.path.as_deref(), Some("~/bin/mystery"));
    for c in analyze(&s).classified {
        assert!(!c.runs_for.name.is_empty(), "{c:?}");
    }
}
