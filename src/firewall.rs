//! Firewall "ask" mode and the Connections list (v1.1).
//!
//! * Every program that opens a connection is recorded (name, path,
//!   first / last seen). The Connections tab lists them. This works
//!   whether the firewall is on or off.
//! * While the firewall is OFF, every program seen is remembered as
//!   allowed, so "new" later means "never seen before".
//! * While the firewall is ON, the blocker engine adds a WFP
//!   default-block filter plus a permit filter for each allowed
//!   program (see `crate::blocker`). A program that is not allowed is
//!   blocked and shows up here as a pending question: Allow always,
//!   Allow this time (until Internet Control closes), or Block. An
//!   unanswered question blocks after `ASK_TIMEOUT` (for this run
//!   only; it is asked again next time).
//! * Block uses the normal per-app block list, so a blocked program
//!   stays blocked in both modes.
//! * The filters live in Internet Control's dynamic WFP session:
//!   if it exits or crashes, Windows removes them and the internet is
//!   never left locked.
//!
//! Detection comes from a WinDivert SOCKET-layer handle in sniff mode
//! (connect / accept events carry the process id). Sniffing never
//! blocks anything by itself.
//!
//! All state sits behind one mutex in a process-wide singleton, so
//! the watcher thread, the blocker thread, the bridge and the UI can
//! reach it without extra plumbing.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a question waits for an answer before the program is
/// blocked (for this run).
pub const ASK_TIMEOUT: Duration = Duration::from_secs(30);

/// Most programs kept in the Connections list.
pub const MAX_APPS: usize = 500;

/// A program in the Connections list, as saved in the config.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SavedApp {
    pub path: String,
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub last_seen: u64,
}

/// What the user answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    AllowAlways,
    AllowOnce,
    /// The caller also adds the program to the block list.
    Block,
}

/// How a program stands right now (for the Connections list).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Allowed,
    AllowedOnce,
    Blocked,
    Waiting,
    /// Firewall on, not allowed (question timed out this run).
    Denied,
    /// Essential Windows parts that are always allowed.
    System,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Allowed => "Allowed",
            Status::AllowedOnce => "Allowed this time",
            Status::Blocked => "Blocked",
            Status::Waiting => "Waiting for you",
            Status::Denied => "Not allowed",
            Status::System => "Windows (always)",
        }
    }
    pub fn code(self) -> i32 {
        match self {
            Status::Allowed => 0,
            Status::AllowedOnce => 1,
            Status::Blocked => 2,
            Status::Waiting => 3,
            Status::Denied => 4,
            Status::System => 5,
        }
    }
}

/// One row of the Connections list.
#[allow(dead_code)] // first_seen / hits: kept for a future details view
#[derive(Debug, Clone, PartialEq)]
pub struct AppInfo {
    pub key: String,
    pub path: String,
    pub name: String,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Connection attempts seen during this run.
    pub hits: u64,
    pub status: Status,
}

/// The question at the front of the queue.
#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    pub key: String,
    pub path: String,
    pub name: String,
    pub seconds_left: u64,
    pub queued: usize,
}

struct Pending {
    key: String,
    since: Instant,
}

struct SeenApp {
    path: String,
    first_seen: u64,
    last_seen: u64,
    hits: u64,
}

#[derive(Default)]
struct Inner {
    enabled: bool,
    allowed: HashSet<String>,
    once: HashSet<String>,
    denied: HashSet<String>,
    apps: HashMap<String, SeenApp>,
    pending: VecDeque<Pending>,
    essentials: HashSet<String>,
    dirty: bool,
    /// The watcher could not start (no admin / no WinDivert).
    unavailable: Option<String>,
}

pub struct Firewall {
    inner: Mutex<Inner>,
    blocked: RwLock<Option<Arc<RwLock<HashSet<String>>>>>,
}

static FIREWALL: OnceLock<Firewall> = OnceLock::new();

/// The process-wide firewall state.
pub fn get() -> &'static Firewall {
    FIREWALL.get_or_init(|| Firewall {
        inner: Mutex::new(Inner::default()),
        blocked: RwLock::new(None),
    })
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// File name without the folder, e.g. `chrome.exe`.
pub fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

/// "just now", "5 min ago", "3 h ago", "2 days ago".
pub fn ago(then: u64, now: u64) -> String {
    if then == 0 {
        return String::new();
    }
    let s = now.saturating_sub(then);
    if s < 60 {
        "just now".to_string()
    } else if s < 3600 {
        format!("{} min ago", s / 60)
    } else if s < 86_400 {
        format!("{} h ago", s / 3600)
    } else {
        let d = s / 86_400;
        format!("{d} day{} ago", if d == 1 { "" } else { "s" })
    }
}

/// Programs that are always allowed while the firewall is on:
/// Internet Control itself and svchost.exe (DNS, DHCP, time sync,
/// Windows Update). Without svchost nothing could resolve names.
fn essential_paths() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(exe) = std::env::current_exe() {
        set.insert(exe.to_string_lossy().to_lowercase());
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    set.insert(format!(r"{root}\System32\svchost.exe").to_lowercase());
    set
}

impl Firewall {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_blocked(&self, key: &str) -> bool {
        self.blocked
            .read()
            .ok()
            .and_then(|b| b.as_ref().and_then(|set| set.read().ok().map(|s| s.contains(key))))
            .unwrap_or(false)
    }

    /// Load the saved state. Call once at startup.
    pub fn init(
        &self,
        enabled: bool,
        allowed: &[String],
        apps: &[SavedApp],
        blocked: Arc<RwLock<HashSet<String>>>,
    ) {
        if let Ok(mut b) = self.blocked.write() {
            *b = Some(blocked);
        }
        let mut inner = self.lock();
        inner.enabled = enabled;
        inner.allowed = allowed.iter().map(|p| p.to_lowercase()).collect();
        inner.essentials = essential_paths();
        for a in apps {
            if a.path.is_empty() {
                continue;
            }
            inner.apps.insert(
                a.path.to_lowercase(),
                SeenApp {
                    path: a.path.clone(),
                    first_seen: a.first_seen,
                    last_seen: a.last_seen,
                    hits: 0,
                },
            );
        }
    }

    /// Write the state into the config (call before saving it).
    pub fn export(&self) -> (bool, Vec<String>, Vec<SavedApp>) {
        let inner = self.lock();
        let mut allowed: Vec<String> = inner.allowed.iter().cloned().collect();
        allowed.sort();
        let mut apps: Vec<SavedApp> = inner
            .apps
            .values()
            .map(|a| SavedApp {
                path: a.path.clone(),
                first_seen: a.first_seen,
                last_seen: a.last_seen,
            })
            .collect();
        apps.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        apps.truncate(MAX_APPS);
        (inner.enabled, allowed, apps)
    }

    /// True once after something worth saving changed.
    pub fn take_dirty(&self) -> bool {
        std::mem::take(&mut self.lock().dirty)
    }

    pub fn enabled(&self) -> bool {
        self.lock().enabled
    }

    pub fn set_enabled(&self, on: bool) {
        let mut inner = self.lock();
        if inner.enabled != on {
            inner.enabled = on;
            inner.dirty = true;
            if !on {
                // Nothing is asked while off; drop open questions
                // (they were only blocked by the firewall).
                inner.pending.clear();
                inner.denied.clear();
            }
        }
    }

    pub fn set_unavailable(&self, reason: Option<String>) {
        self.lock().unavailable = reason;
    }

    pub fn unavailable(&self) -> Option<String> {
        self.lock().unavailable.clone()
    }

    /// A program opened (or tried to open) a connection.
    pub fn observe(&self, path: &str) {
        let key = path.to_lowercase();
        let blocked = self.is_blocked(&key);
        let now = now_unix();
        let mut inner = self.lock();
        let entry = inner.apps.entry(key.clone()).or_insert_with(|| SeenApp {
            path: path.to_string(),
            first_seen: now,
            last_seen: 0,
            hits: 0,
        });
        // Save at most once a minute per app for last-seen updates.
        let save_seen = entry.last_seen + 60 <= now;
        entry.last_seen = now;
        entry.hits += 1;
        if save_seen {
            inner.dirty = true;
        }
        if inner.apps.len() > MAX_APPS + 50 {
            prune(&mut inner.apps);
        }
        if !inner.enabled {
            if inner.allowed.insert(key) {
                inner.dirty = true;
            }
            return;
        }
        if blocked
            || inner.essentials.contains(&key)
            || inner.allowed.contains(&key)
            || inner.once.contains(&key)
            || inner.denied.contains(&key)
            || inner.pending.iter().any(|p| p.key == key)
        {
            return;
        }
        crate::log::log(&format!("firewall: asking about {path}"));
        inner.pending.push_back(Pending {
            key,
            since: Instant::now(),
        });
    }

    /// Unanswered questions past the timeout become "not allowed"
    /// for this run. Called a few times a second.
    pub fn tick(&self) {
        let mut inner = self.lock();
        while let Some(front) = inner.pending.front() {
            if front.since.elapsed() < ASK_TIMEOUT {
                break;
            }
            let p = inner.pending.pop_front().expect("front exists");
            crate::log::log(&format!("firewall: no answer for {}, blocked for now", p.key));
            inner.denied.insert(p.key);
        }
    }

    /// The user's answer for one program (from a question or from
    /// the Connections list).
    pub fn decide(&self, key: &str, d: Decision) {
        let key = key.to_lowercase();
        let mut inner = self.lock();
        inner.pending.retain(|p| p.key != key);
        match d {
            Decision::AllowAlways => {
                inner.denied.remove(&key);
                inner.once.remove(&key);
                inner.allowed.insert(key);
                inner.dirty = true;
            }
            Decision::AllowOnce => {
                inner.denied.remove(&key);
                inner.once.insert(key);
            }
            Decision::Block => {
                inner.once.remove(&key);
                if inner.allowed.remove(&key) {
                    inner.dirty = true;
                }
                inner.denied.insert(key);
            }
        }
    }

    /// Forget a program (removes it from the list and from allowed).
    pub fn forget(&self, key: &str) {
        let key = key.to_lowercase();
        let mut inner = self.lock();
        inner.apps.remove(&key);
        inner.allowed.remove(&key);
        inner.once.remove(&key);
        inner.denied.remove(&key);
        inner.pending.retain(|p| p.key != key);
        inner.dirty = true;
    }

    /// Exe paths the WFP permit filters must cover, or `None` when
    /// the firewall is off (no default-block at all).
    pub fn permit_set(&self) -> Option<HashSet<String>> {
        let inner = self.lock();
        if !inner.enabled {
            return None;
        }
        let mut set: HashSet<String> = inner.allowed.clone();
        set.extend(inner.once.iter().cloned());
        set.extend(inner.essentials.iter().cloned());
        Some(set)
    }

    /// The question to show now, if any.
    pub fn question(&self) -> Option<Question> {
        let inner = self.lock();
        let p = inner.pending.front()?;
        let path = inner
            .apps
            .get(&p.key)
            .map(|a| a.path.clone())
            .unwrap_or_else(|| p.key.clone());
        Some(Question {
            key: p.key.clone(),
            name: file_name(&path),
            path,
            seconds_left: ASK_TIMEOUT.saturating_sub(p.since.elapsed()).as_secs(),
            queued: inner.pending.len().saturating_sub(1),
        })
    }

    /// The Connections list, most recent first.
    pub fn apps(&self) -> Vec<AppInfo> {
        let blocked: HashSet<String> = self
            .blocked
            .read()
            .ok()
            .and_then(|b| b.as_ref().and_then(|s| s.read().ok().map(|s| s.clone())))
            .unwrap_or_default();
        let inner = self.lock();
        let mut rows: Vec<AppInfo> = inner
            .apps
            .iter()
            .map(|(key, a)| AppInfo {
                key: key.clone(),
                path: a.path.clone(),
                name: file_name(&a.path),
                first_seen: a.first_seen,
                last_seen: a.last_seen,
                hits: a.hits,
                status: status_of(&inner, &blocked, key),
            })
            .collect();
        rows.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then_with(|| a.name.cmp(&b.name)));
        rows
    }
}

fn status_of(inner: &Inner, blocked: &HashSet<String>, key: &str) -> Status {
    if blocked.contains(key) {
        Status::Blocked
    } else if inner.essentials.contains(key) {
        Status::System
    } else if inner.pending.iter().any(|p| p.key == key) {
        Status::Waiting
    } else if inner.allowed.contains(key) {
        Status::Allowed
    } else if inner.once.contains(key) {
        Status::AllowedOnce
    } else if inner.enabled {
        Status::Denied
    } else {
        Status::Allowed
    }
}

/// Keep the `MAX_APPS` most recently seen programs.
fn prune(apps: &mut HashMap<String, SeenApp>) {
    let mut order: Vec<(String, u64)> = apps.iter().map(|(k, a)| (k.clone(), a.last_seen)).collect();
    order.sort_by(|a, b| b.1.cmp(&a.1));
    for (k, _) in order.into_iter().skip(MAX_APPS) {
        apps.remove(&k);
    }
}

/// Start the watcher thread (WinDivert SOCKET layer, sniff only).
#[cfg(windows)]
pub fn spawn_watcher() {
    use windivert::prelude::*;
    let flags = WinDivertFlags::default().set_sniff();
    let divert = match WinDivert::socket("!loopback and (event == CONNECT or event == ACCEPT)", 0, flags) {
        Ok(d) => d,
        Err(e) => {
            let msg = format!("Connection watcher could not start: {e}");
            crate::log::log(&format!("firewall: {msg}"));
            get().set_unavailable(Some(msg));
            return;
        }
    };
    crate::log::log("firewall: connection watcher started");
    std::thread::spawn(move || {
        let own_pid = std::process::id();
        let mut cache: HashMap<u32, (Option<String>, Instant)> = HashMap::new();
        loop {
            let packet = match divert.recv(None) {
                Ok(p) => p,
                Err(e) => {
                    crate::log::log(&format!("firewall: watcher stopped: {e}"));
                    get().set_unavailable(Some(format!("Connection watcher stopped: {e}")));
                    return;
                }
            };
            let pid = packet.address.process_id();
            if pid == 0 || pid == 4 || pid == own_pid {
                continue;
            }
            // PIDs get reused: cache an exe path for 10 s only.
            let fresh = cache
                .get(&pid)
                .map(|(_, t)| t.elapsed() < Duration::from_secs(10))
                .unwrap_or(false);
            if !fresh {
                if cache.len() > 2048 {
                    cache.clear();
                }
                cache.insert(pid, (crate::capture::exe_for_pid(pid), Instant::now()));
            }
            if let Some((Some(path), _)) = cache.get(&pid) {
                get().observe(path);
            }
        }
    });
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn spawn_watcher() {
    get().set_unavailable(Some("The firewall is only available on Windows.".to_string()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Firewall {
        let fw = Firewall {
            inner: Mutex::new(Inner::default()),
            blocked: RwLock::new(None),
        };
        fw.init(false, &[], &[], Arc::new(RwLock::new(HashSet::new())));
        fw
    }

    #[test]
    fn apps_seen_while_off_become_allowed_and_are_not_asked_later() {
        let fw = fresh();
        fw.observe(r"C:\Apps\Chrome.exe");
        fw.set_enabled(true);
        fw.observe(r"C:\Apps\Chrome.exe");
        assert!(fw.question().is_none());
        assert!(fw.permit_set().unwrap().contains(r"c:\apps\chrome.exe"));
    }

    #[test]
    fn new_app_while_on_is_asked_once() {
        let fw = fresh();
        fw.set_enabled(true);
        fw.observe(r"C:\New\tool.exe");
        fw.observe(r"C:\New\tool.exe");
        let q = fw.question().unwrap();
        assert_eq!(q.name, "tool.exe");
        assert_eq!(q.queued, 0);
        assert!(!fw.permit_set().unwrap().contains(r"c:\new\tool.exe"));
        fw.decide(&q.key, Decision::AllowAlways);
        assert!(fw.question().is_none());
        assert!(fw.permit_set().unwrap().contains(r"c:\new\tool.exe"));
    }

    #[test]
    fn allow_once_is_not_saved() {
        let fw = fresh();
        fw.set_enabled(true);
        fw.observe(r"C:\x.exe");
        fw.decide(r"C:\x.exe", Decision::AllowOnce);
        assert!(fw.permit_set().unwrap().contains(r"c:\x.exe"));
        let (_, allowed, _) = fw.export();
        assert!(!allowed.contains(&r"c:\x.exe".to_string()));
    }

    #[test]
    fn blocked_apps_are_never_asked() {
        let blocked = Arc::new(RwLock::new(HashSet::from([r"c:\bad.exe".to_string()])));
        let fw = Firewall {
            inner: Mutex::new(Inner::default()),
            blocked: RwLock::new(None),
        };
        fw.init(true, &[], &[], blocked);
        fw.observe(r"C:\bad.exe");
        assert!(fw.question().is_none());
        assert_eq!(fw.apps()[0].status, Status::Blocked);
    }

    #[test]
    fn off_means_no_default_block() {
        let fw = fresh();
        assert!(fw.permit_set().is_none());
    }

    #[test]
    fn ago_and_file_name() {
        assert_eq!(file_name(r"C:\a\b\c.exe"), "c.exe");
        assert_eq!(ago(100, 130), "just now");
        assert_eq!(ago(0, 130), "");
        assert_eq!(ago(100, 100 + 7200), "2 h ago");
        assert_eq!(ago(100, 100 + 86_400), "1 day ago");
    }
}
