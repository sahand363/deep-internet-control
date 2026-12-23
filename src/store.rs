//! Persistence: selected adapter + daily totals.
//!
//! Stored as JSON in `%APPDATA%\internet-control\config.json` on Windows
//! (or `$HOME/.config/internet-control/config.json` elsewhere).
//! Daily totals are keyed by calendar date and reset at midnight.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
#[cfg(not(windows))]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(windows))]
use crate::meter::civil_from_days;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// LUID of the selected adapter, if the user picked one explicitly.
    pub selected_luid: Option<u64>,
    /// Friendly name of the selected adapter (shown / used as a fallback
    /// match if the LUID is gone).
    pub selected_name: Option<String>,
    /// Full exe paths blocked by the user (v0.3). Blocking itself only
    /// applies while the app is running (WinDivert intercept drops the
    /// packets; when the app closes, traffic flows normally again), but
    /// the *list* is remembered so the same apps are blocked again next
    /// time the app opens. Nothing is applied at system level.
    #[serde(default)]
    pub blocked_exes: Vec<String>,
    /// "Run on startup" checkbox state (v0.3). The HKCU Run key is
    /// created/deleted when this changes; see `crate::startup`.
    #[serde(default)]
    pub run_on_startup: bool,
    /// Minimal view toggle (v0.3, kept in v0.4): only the big
    /// download/upload numbers, session totals and IP.
    #[serde(default)]
    pub minimal: bool,
    /// Apps list view: Rate or Total (v0.4 toggle).
    #[serde(default)]
    pub app_view: crate::state::AppView,
    /// Dark theme (v0.6). True = dark, false = light. Defaults to
    /// dark for saved configs written before v0.6 (no field present).
    #[serde(default = "default_true")]
    pub dark_theme: bool,
    /// Window opacity 0.2..=1.0 (v0.7). 1.0 = fully opaque.
    /// Defaults to opaque for saved configs written before v0.7.
    #[serde(default = "default_opacity")]
    pub opacity: f32,
    /// Which adapters the top numbers come from (v0.7): Auto = smart
    /// switch to the busiest carrying interface (the v0.4–v0.6
    /// behaviour, the default), All = sum of all adapters,
    /// Named(names) = sum of just these adapter names. The old
    /// single-selection fields below are kept: Auto mode still uses
    /// them, and they survive a round-trip back to Auto.
    #[serde(default)]
    pub adapter_selection: crate::state::AdapterSelection,
    /// Keep the window above other windows (v1.0 pin button).
    #[serde(default)]
    pub pinned: bool,
    /// Last normal-view window size (v1.0), restored on launch and
    /// when leaving Minimal.
    #[serde(default)]
    pub window_size: Option<(f32, f32)>,
    /// Top-left corner of the window in screen pixels (v1.1), for
    /// whichever view (Minimal / normal) was open last.
    #[serde(default)]
    pub window_pos: Option<(i32, i32)>,
    /// Firewall "ask first" mode (v1.1).
    #[serde(default)]
    pub firewall_enabled: bool,
    /// Programs the firewall lets through (lowercase exe paths).
    #[serde(default)]
    pub firewall_allowed: Vec<String>,
    /// Programs seen connecting (the Connections tab).
    #[serde(default)]
    pub firewall_apps: Vec<crate::firewall::SavedApp>,
}

fn default_true() -> bool {
    true
}

fn default_opacity() -> f32 {
    crate::opacity::OPACITY_DEFAULT
}

impl Default for Config {
    fn default() -> Self {
        Self {
            selected_luid: None,
            selected_name: None,
            blocked_exes: Vec::new(),
            run_on_startup: false,
            minimal: false,
            app_view: crate::state::AppView::default(),
            dark_theme: true,
            opacity: crate::opacity::OPACITY_DEFAULT,
            adapter_selection: crate::state::AdapterSelection::default(),
            pinned: false,
            window_size: None,
            window_pos: None,
            firewall_enabled: false,
            firewall_allowed: Vec::new(),
            firewall_apps: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DailyTotals {
    /// `YYYY-MM-DD`.
    pub date: String,
    pub down_bytes: u64,
    pub up_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Store {
    pub config: Config,
    pub today: DailyTotals,
}

impl Store {
    pub fn data_dir() -> PathBuf {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.is_empty() {
                return PathBuf::from(appdata).join("internet-control");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".config").join("internet-control");
        }
        PathBuf::from("internet-control")
    }

    pub fn path() -> PathBuf {
        Self::data_dir().join("config.json")
    }

    /// Today's date as `YYYY-MM-DD` in local time.
    #[cfg(windows)]
    pub fn today_date() -> String {
        // Local time via Win32, so "today" rolls over at local midnight.
        let st = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
        format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay)
    }

    /// Today's date as `YYYY-MM-DD` (UTC fallback on non-Windows builds,
    /// which are only used for `cargo test`).
    #[cfg(not(windows))]
    pub fn today_date() -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let days = secs.div_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        format!("{y:04}-{m:02}-{d:02}")
    }

    pub fn load() -> Self {
        let path = Self::path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Self::default_with_today();
        };
        let Ok(mut store) = serde_json::from_str::<Store>(&text) else {
            return Self::default_with_today();
        };
        // Rollover at midnight: a stored date that is not today resets.
        if store.today.date != Self::today_date() {
            store.today = DailyTotals {
                date: Self::today_date(),
                ..Default::default()
            };
        }
        store
    }

    /// Copy the firewall state into the config (before `save`).
    pub fn export_firewall(&mut self) {
        let (on, allowed, apps) = crate::firewall::get().export();
        self.config.firewall_enabled = on;
        self.config.firewall_allowed = allowed;
        self.config.firewall_apps = apps;
    }

    /// Start a fresh day when the local date changed. Returns true
    /// when it rolled over. Cheap enough to call on every batch.
    pub fn roll_over_if_new_day(&mut self) -> bool {
        let today = Self::today_date();
        if self.today.date == today {
            return false;
        }
        self.today = DailyTotals {
            date: today,
            ..Default::default()
        };
        true
    }

    fn default_with_today() -> Self {
        Self {
            config: Config::default(),
            today: DailyTotals {
                date: Self::today_date(),
                ..Default::default()
            },
        }
    }

    pub fn save(&self) {
        let path = Self::path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        // The firewall keeps its own live state; always save the
        // current one, whoever calls save().
        let mut copy = self.clone();
        copy.export_firewall();
        if let Ok(text) = serde_json::to_string_pretty(&copy) {
            let _ = std::fs::write(&path, text);
        }
    }
}
