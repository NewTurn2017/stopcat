//! 무엇 때문에 떠 있는지(프로젝트·작업 폴더·앱·서비스·시스템·프로그램). 화면 표시용이다.
//!
//! 주인(`Ctx::owner`)과 달리 정리 판정에 쓰지 않는다. 그래서 작업 폴더나 부모처럼 '살아 있는지'를
//! 말해 주지 못하는 단서도 쓰고, 마지막에는 프로그램 이름으로 채워 빈 값이 없다.

use std::collections::BTreeSet;

use stopcat_model::{ExeOrigin, Kind, RunsFor, RunsForKind, display_path};

use crate::ctx::{Ctx, agent_tmp_cwd};
use crate::fmt::safe;

/// 이것만으로는 어느 작업인지 알 수 없는 폴더 이름. 앞 폴더 이름을 붙인다.
const GENERIC_LEAVES: &[&str] = &[
    "app", "apps", "backend", "build", "client", "dist", "frontend", "main", "packages", "qa",
    "scripts", "server", "src", "test", "tests", "tmp", "web",
];

fn leaf(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_tmp(dir: &str) -> bool {
    dir.starts_with("/private/tmp/") || dir.starts_with("/tmp/")
}

/// 사람이 작업하는 폴더인지. 홈 자체, 홈의 숨김 폴더(도구 상태), 시스템·Homebrew 폴더는 아니다.
fn is_work_dir(dir: &str, home: &str) -> bool {
    let in_home = dir.strip_prefix(home).and_then(|r| r.strip_prefix('/'));
    if let Some(rest) = in_home.filter(|_| !home.is_empty()) {
        let tool_state = rest.starts_with('.') && !rest.contains("/worktrees/");
        let app_data = rest.starts_with("Library/") || rest.starts_with("Applications/");
        return !rest.is_empty() && !tool_state && !app_data;
    }
    dir.starts_with("/Volumes/") || (is_tmp(dir) && !agent_tmp_cwd(dir))
}

/// 화면에 쓰는 폴더 이름. 저장소 안 워크트리는 "저장소/워크트리", 흔한 이름은 "앞 폴더/이름".
fn dir_name(dir: &str, home: &str) -> String {
    let name = leaf(dir);
    let parent = match dir.find("/.").map(|k| &dir[..k]) {
        Some(repo) if repo != home && dir.contains("worktrees/") => Some(repo),
        _ if GENERIC_LEAVES.contains(&name) => dir.rsplit_once('/').map(|(p, _)| p),
        _ => None,
    };
    match parent.filter(|p| !p.is_empty() && *p != home) {
        Some(p) => safe(&format!("{}/{name}", leaf(p))),
        None => safe(name),
    }
}

/// Claude는 작업 폴더 경로에서 글자·숫자가 아닌 문자를 모두 `-`로 바꿔 임시 폴더 이름으로 쓴다.
fn claude_encoded(dir: &str) -> String {
    dir.replace(|ch: char| !ch.is_ascii_alphanumeric(), "-")
}

struct Finder<'c, 'a> {
    c: &'c Ctx<'a>,
    home: &'a str,
    /// 이번 스냅샷에 나온 작업 폴더(Claude 임시 폴더 이름과 맞춰 본다).
    known_dirs: BTreeSet<&'a str>,
}

impl Finder<'_, '_> {
    fn work_place(&self, dir: &str) -> Option<RunsFor> {
        let dir = dir.trim_end_matches('/');
        let (kind, at) = match self.c.s.project_roots.get(dir) {
            Some(root) if is_work_dir(root, self.home) => (RunsForKind::Project, root.as_str()),
            _ if is_work_dir(dir, self.home) => (RunsForKind::Folder, dir),
            _ => return None,
        };
        let path = safe(&display_path(at, self.home));
        Some(RunsFor::new(kind, dir_name(at, self.home), Some(path)))
    }

    /// 자기 프로젝트, 에이전트 세션이 알려 준 작업 폴더, 자기 cwd 순서. 임시 폴더는 뺀다.
    fn stated_place(&self, i: usize) -> Option<RunsFor> {
        let p = &self.c.procs[i];
        let place = |d: Option<&str>| d.filter(|d| !is_tmp(d)).and_then(|d| self.work_place(d));
        let own = place(p.cwd.as_deref());
        if own.as_ref().is_some_and(|r| r.kind == RunsForKind::Project) {
            return own;
        }
        place(p.env.get("PI_SESSION_CWD").map(String::as_str)).or(own)
    }

    /// `/private/tmp/claude-501/-Users-me-dev-shop/…` → shop.
    fn claude_tmp_place(&self, i: usize) -> Option<RunsFor> {
        let cwd = self.c.procs[i].cwd.as_deref()?;
        let rest = cwd
            .strip_prefix("/private/tmp/claude-")
            .or_else(|| cwd.strip_prefix("/tmp/claude-"))?;
        let encoded = rest.split('/').nth(1).filter(|s| s.starts_with('-'))?;
        let known = self
            .known_dirs
            .iter()
            .find(|d| claude_encoded(d) == encoded);
        if let Some(place) = known.and_then(|d| self.work_place(d)) {
            return Some(place);
        }
        let name = encoded
            .strip_prefix(claude_encoded(self.home).as_str())
            .map(|s| s.trim_start_matches('-'))
            .filter(|s| !s.is_empty())?;
        Some(RunsFor::new(
            RunsForKind::Folder,
            safe(name),
            Some(safe(cwd)),
        ))
    }

    /// 앱 번들 이름. 자동화용 브라우저는 쓰는 쪽이 따로 있으므로 앱으로 치지 않는다.
    fn app(&self, i: usize) -> Option<String> {
        let f = &self.c.feats[i];
        let own_app =
            f.origin == ExeOrigin::AppBundle && self.c.cls[i].kind != Kind::HeadlessBrowser;
        f.app.as_deref().filter(|_| own_app).map(safe)
    }

    /// launchd 작업 이름. 열려 있는 앱은 `application.<번들 ID>.<숫자>.<숫자>`로 잡혀 앱으로 돌린다.
    fn launchd_job(&self, i: usize) -> Option<RunsFor> {
        let c = self.c;
        let label = c.s.launchd_job_labels.get(&c.procs[i].pid)?;
        if label.starts_with("com.apple.") {
            return None;
        }
        let Some(bundle) = label.strip_prefix("application.") else {
            return Some(RunsFor::new(RunsForKind::Service, safe(label), None));
        };
        let id = bundle.trim_end_matches(|ch: char| ch == '.' || ch.is_ascii_digit());
        let name = c.feats[i].app.as_deref().unwrap_or(id);
        Some(RunsFor::new(RunsForKind::App, safe(name), None))
    }

    fn is_system(&self, i: usize) -> bool {
        let p = &self.c.procs[i];
        self.c.cls[i].kind == Kind::System
            || matches!(
                self.c.feats[i].origin,
                ExeOrigin::System | ExeOrigin::Platform
            )
            || (p.uid == 0 && p.exe.is_none())
    }

    fn find(&self, i: usize, parent: Option<&RunsFor>) -> RunsFor {
        let c = self.c;
        let app = self
            .app(i)
            .map(|name| RunsFor::new(RunsForKind::App, name, None));
        if let Some(r) = app
            .as_ref()
            .filter(|_| matches!(c.cls[i].kind, Kind::GuiApp | Kind::AppHelper))
        {
            return r.clone();
        }
        let from_parent = |kinds: &[RunsForKind]| parent.filter(|r| kinds.contains(&r.kind));
        let owner = c.owner[i].session.and_then(|r| c.idx.get(&r.pid));
        self.stated_place(i)
            .or_else(|| self.stated_place(*owner?))
            .or_else(|| self.claude_tmp_place(i))
            .or_else(|| from_parent(&[RunsForKind::Project, RunsForKind::Folder]).cloned())
            .or_else(|| self.work_place(c.procs[i].cwd.as_deref()?))
            .or(app)
            .or_else(|| from_parent(&[RunsForKind::App, RunsForKind::Service]).cloned())
            .or_else(|| self.launchd_job(i))
            .unwrap_or_else(|| {
                if self.is_system(i) {
                    return RunsFor::new(RunsForKind::System, "macOS 시스템".into(), None);
                }
                let f = &c.feats[i];
                let path = safe(&display_path(&f.exe_path, self.home));
                RunsFor::new(RunsForKind::Program, safe(&f.exe_base), Some(path))
            })
    }
}

pub(crate) fn compute(c: &Ctx) -> Vec<RunsFor> {
    let known_dirs = c
        .procs
        .iter()
        .filter_map(|p| p.cwd.as_deref())
        .chain(c.s.project_roots.values().map(String::as_str))
        .collect();
    let finder = Finder {
        c,
        home: c.s.host.home_dir.trim_end_matches('/'),
        known_dirs,
    };
    let n = c.procs.len();
    let mut out: Vec<Option<RunsFor>> = vec![None; n];
    let mut apps: Vec<Option<String>> = vec![None; n];
    for &i in &c.topo {
        let parent = c.parent[i];
        apps[i] = finder
            .app(i)
            .or_else(|| parent.and_then(|j| apps[j].clone()));
        let up = parent.and_then(|j| out[j].as_ref());
        let mut r = finder.find(i, up);
        let env = &c.procs[i].env;
        r.session = env
            .get("AGENT_BROWSER_SESSION")
            .map(|s| safe(s))
            .or_else(|| up.and_then(|u| u.session.clone()));
        r.via = c.owner[i]
            .label
            .clone()
            .or_else(|| {
                env.contains_key("PI_CODING_AGENT")
                    .then(|| "omo".to_string())
            })
            .or_else(|| apps[i].clone())
            .filter(|v| *v != r.name);
        out[i] = Some(r);
    }
    out.into_iter().flatten().collect()
}
