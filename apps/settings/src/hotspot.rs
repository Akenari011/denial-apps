//! A portable Wi-Fi hotspot. Wi-Fi 5 on 2.4/5 GHz goes through NetworkManager's
//! D-Bus API, keeping one dedicated connection profile (`Denial Hotspot`, mode
//! `ap`, IPv4 `shared`). Wi-Fi 6/7 and 6 GHz go through the privileged
//! `/usr/lib/bixi/bixi-hotspot-ctl` helper (hostapd + dnsmasq + nft), when it
//! is installed. All settings are also saved to `~/.config/denial/hotspot.json`
//! so both engines remember them; `follow` runs off the UI thread and reads
//! the helper's `/run/bixi-hotspot/status.json` on every `REFRESH` poll.

use std::collections::{BTreeSet, HashMap};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_channel::Sender;
use futures_lite::{FutureExt, StreamExt};
use zbus::fdo::DBusProxy;
use zbus::zvariant::{DynamicType, ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, MatchRule, MessageStream};

use crate::props::{self, Props, get, path};

const SERVICE: &str = "org.freedesktop.NetworkManager";
const ROOT: &str = "/org/freedesktop/NetworkManager";
const MANAGER: &str = "org.freedesktop.NetworkManager";
const DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const WIRELESS: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const SETTINGS_ROOT: &str = "/org/freedesktop/NetworkManager/Settings";
const SETTINGS_IFACE: &str = "org.freedesktop.NetworkManager.Settings";

/// The name of our saved NetworkManager connection profile.
pub const PROFILE_ID: &str = "Denial Hotspot";
/// `NM_DEVICE_TYPE_WIFI`.
const DEVICE_TYPE_WIFI: u32 = 2;
/// NM Device states used while a hotspot comes up.
const STATE_DISCONNECTED: u32 = 30;
const STATE_PREPARE: u32 = 40;
const STATE_ACTIVATED: u32 = 100;
const STATE_FAILED: u32 = 120;

/// Said when NetworkManager cannot share IPv4 without dnsmasq.
pub const DNSMASQ_MISSING: &str = "Install dnsmasq to share this connection";

/// The privileged helper that runs hostapd for Wi-Fi 6/7 and 6 GHz hotspots.
const HELPER: &str = "/usr/lib/bixi/bixi-hotspot-ctl";
/// Where the helper leaves its running state and DHCP leases.
const HELPER_STATUS: &str = "/run/bixi-hotspot/status.json";
const HELPER_LEASES: &str = "/run/bixi-hotspot/dnsmasq.leases";
const HELPER_PID: &str = "/run/bixi-hotspot/hostapd.pid";
/// Said when the helper cannot do what was asked.
const HELPER_START_FAILED: &str = "The hotspot helper could not start the hotspot";
const HELPER_STOP_FAILED: &str = "The hotspot helper could not stop the hotspot";
const HELPER_UNAVAILABLE: &str = "The hotspot helper is not available";
const HELPER_NO_ANSWER: &str = "The hotspot helper did not answer";
const HELPER_BAD_NAME: &str = "A hotspot name cannot contain quotes or backslashes";
const HELPER_BAD_PASSWORD: &str = "A hotspot password cannot contain a vertical bar (|)";

const SETTLE: Duration = Duration::from_millis(150);
const RETRY: Duration = Duration::from_secs(2);
/// Also polls leases and neighbours, which raise no D-Bus signal.
const REFRESH: Duration = Duration::from_secs(2);
const START_LIMIT: Duration = Duration::from_secs(30);

/// The 2.4 GHz (`bg`), 5 GHz (`a`) or 6 GHz (`6ghz`) band the hotspot uses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Band {
    #[default]
    Bg24,
    A5,
    A6,
}

impl Band {
    pub const LABELS: [&'static str; 3] = ["2.4 GHz", "5 GHz", "6 GHz"];

    pub fn nm(self) -> &'static str {
        match self {
            Band::Bg24 => "bg",
            Band::A5 => "a",
            Band::A6 => "6ghz",
        }
    }

    pub fn from_nm(band: &str) -> Self {
        match band {
            "6ghz" => Band::A6,
            "a" => Band::A5,
            _ => Band::Bg24,
        }
    }

    pub fn index(self) -> usize {
        match self {
            Band::Bg24 => 0,
            Band::A5 => 1,
            Band::A6 => 2,
        }
    }

    pub fn from_index(index: usize) -> Self {
        match index {
            1 => Band::A5,
            2 => Band::A6,
            _ => Band::Bg24,
        }
    }
}

/// The Wi-Fi generation the hotspot advertises: 802.11ac, ax or be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Standard {
    Wifi5,
    Wifi6,
    #[default]
    Wifi7,
}

impl Standard {
    pub const LABELS: [&'static str; 3] = ["Wi-Fi 5", "Wi-Fi 6", "Wi-Fi 7"];

    pub fn index(self) -> usize {
        match self {
            Standard::Wifi5 => 0,
            Standard::Wifi6 => 1,
            Standard::Wifi7 => 2,
        }
    }

    pub fn from_index(index: usize) -> Self {
        match index {
            0 => Standard::Wifi5,
            1 => Standard::Wifi6,
            _ => Standard::Wifi7,
        }
    }

    /// The helper's argument: `5`, `6` or `7`.
    pub fn number(self) -> &'static str {
        match self {
            Standard::Wifi5 => "5",
            Standard::Wifi6 => "6",
            Standard::Wifi7 => "7",
        }
    }

    pub fn from_number(number: &str) -> Self {
        match number {
            "5" => Standard::Wifi5,
            "6" => Standard::Wifi6,
            _ => Standard::Wifi7,
        }
    }
}

/// How the hotspot keeps strangers out: WPA2, WPA3, or open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Security {
    #[default]
    Wpa2,
    Wpa3,
    Open,
}

impl Security {
    pub const LABELS: [&'static str; 3] = ["WPA2", "WPA3", "No password"];

    pub fn index(self) -> usize {
        match self {
            Security::Wpa2 => 0,
            Security::Wpa3 => 1,
            Security::Open => 2,
        }
    }

    pub fn from_index(index: usize) -> Self {
        match index {
            1 => Security::Wpa3,
            2 => Security::Open,
            _ => Security::Wpa2,
        }
    }

    /// 6 GHz networks require SAE (WPA3).
    pub fn allowed_on(self, band: Band) -> bool {
        self == Security::Wpa3 || band != Band::A6
    }

    /// The helper's argument and the saved settings' word.
    pub fn key(self) -> &'static str {
        match self {
            Security::Wpa2 => "wpa2",
            Security::Wpa3 => "wpa3",
            Security::Open => "open",
        }
    }

    pub fn from_key(key: &str) -> Self {
        match key {
            "wpa3" => Security::Wpa3,
            "open" => Security::Open,
            _ => Security::Wpa2,
        }
    }
}

/// How far the hotspot has come on the Wi-Fi device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Off,
    Starting,
    On,
    Stopping,
}

/// What the page shows and edits for the hotspot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub ssid: String,
    pub password: String,
    pub band: Band,
    pub standard: Standard,
    pub security: Security,
    pub hidden: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            ssid: default_ssid(),
            password: random_password(),
            band: Band::default(),
            standard: Standard::default(),
            security: Security::default(),
            hidden: false,
        }
    }
}

/// Everything the hotspot page shows at one moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub phase: Phase,
    pub config: Config,
    pub has_device: bool,
    /// Devices on the hotspot now.
    pub clients: usize,
    pub dnsmasq: bool,
}

/// SSIDs are 1 to 32 bytes and hold no NUL or control character.
pub fn valid_ssid(ssid: &str) -> bool {
    !ssid.trim().is_empty()
        && ssid.len() <= 32
        && ssid.chars().all(|c| c != '\0' && !c.is_control())
}

/// A WPA2/WPA3 passphrase is 8 to 63 printable ASCII characters.
pub fn valid_password(password: &str) -> bool {
    (8..=63).contains(&password.len())
        && password.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && password.trim().chars().count() >= 8
}

/// A 10-character passphrase from unambiguous letters and digits.
pub fn random_password() -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 10];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok();
    if !filled {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|since| since.as_nanos() as u64)
            .unwrap_or(1);
        let mut seed = nanos ^ (u64::from(std::process::id()) << 32) ^ 0x9e37_79b9_7f4a_7c15;
        for byte in &mut bytes {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *byte = seed as u8;
        }
    }
    bytes
        .iter()
        .map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()] as char)
        .collect()
}

fn random_uuid() -> String {
    let mut b = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut b);
    } else {
        let p = random_password();
        for (dst, src) in b.iter_mut().zip(p.bytes()) {
            *dst = src;
        }
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

fn default_ssid() -> String {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| valid_ssid(name))
        .unwrap_or_else(|| PROFILE_ID.to_owned());
    if name.len() <= 32 {
        return name;
    }
    let mut cut = 32;
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    name[..cut].to_owned()
}

/// Whether `dnsmasq` is installed where NetworkManager or PATH finds it.
pub fn dnsmasq_available() -> bool {
    dnsmasq_candidates().iter().any(|path| is_executable(path))
}

fn dnsmasq_candidates() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = [
        "/usr/bin/dnsmasq",
        "/usr/sbin/dnsmasq",
        "/usr/local/bin/dnsmasq",
        "/usr/local/sbin/dnsmasq",
        "/bin/dnsmasq",
        "/sbin/dnsmasq",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            paths.push(dir.join("dnsmasq"));
        }
    }
    paths
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// What the privileged helper says about the hotspot it runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HelperStatus {
    active: bool,
    iface: String,
    band: Option<Band>,
    standard: Option<Standard>,
    ssid: Option<String>,
    security: Option<Security>,
    hidden: Option<bool>,
}

/// Whether the hostapd helper is installed where pkexec can run it.
fn helper_available() -> bool {
    is_executable(Path::new(HELPER))
}

/// Whether `config` needs hostapd rather than NetworkManager.
fn needs_helper(config: &Config) -> bool {
    config.standard != Standard::Wifi5 || config.band == Band::A6
}

/// Whether starting `config` goes through the hostapd helper.
fn use_helper(config: &Config) -> bool {
    helper_available() && needs_helper(config)
}

/// The helper's `start` arguments, or why the settings cannot be passed to it.
fn helper_start_args(config: &Config) -> Result<Vec<String>, String> {
    if !valid_ssid(&config.ssid) {
        return Err("A hotspot name needs 1 to 32 characters".into());
    }
    if config.ssid.contains('"') || config.ssid.contains('\\') {
        return Err(HELPER_BAD_NAME.into());
    }
    let security = if config.band == Band::A6 {
        Security::Wpa3
    } else {
        config.security
    };
    if security != Security::Open {
        if !valid_password(&config.password) {
            return Err("A hotspot password needs 8 to 63 characters".into());
        }
        if config.password.contains('|') {
            return Err(HELPER_BAD_PASSWORD.into());
        }
    }
    let mut args = vec![
        "start".to_owned(),
        config.ssid.clone(),
        config.band.nm().to_owned(),
        config.standard.number().to_owned(),
        security.key().to_owned(),
        (if config.hidden { "1" } else { "0" }).to_owned(),
    ];
    if security != Security::Open {
        args.push(config.password.clone());
    }
    Ok(args)
}

/// Why a helper command failed, in words the page can show.
fn helper_failure(output: &std::process::Output, fallback: &str) -> String {
    if matches!(output.status.code(), Some(126 | 127)) {
        "Not allowed to change hotspot settings".into()
    } else {
        fallback.into()
    }
}

/// Runs the helper through pkexec off the UI thread.
async fn run_helper(args: Vec<String>) -> Result<std::process::Output, String> {
    let (tx, rx) = async_channel::bounded(1);
    let _ = std::thread::spawn(move || {
        let output = std::process::Command::new("pkexec")
            .arg(HELPER)
            .args(&args)
            .output();
        let _ = tx.send_blocking(output);
    });
    rx.recv()
        .await
        .map_err(|_| HELPER_NO_ANSWER.to_owned())?
        .map_err(|error| {
            eprintln!("settings: hotspot helper: {error}");
            HELPER_UNAVAILABLE.to_owned()
        })
}

fn read_helper_status() -> Option<HelperStatus> {
    let text = std::fs::read_to_string(HELPER_STATUS).ok()?;
    parse_helper_status(&text)
}

fn parse_helper_status(text: &str) -> Option<HelperStatus> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let active = value
        .get("active")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let iface = value
        .get("iface")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let band = match value.get("band").and_then(serde_json::Value::as_str) {
        Some("bg") => Some(Band::Bg24),
        Some("a") => Some(Band::A5),
        Some("6ghz") => Some(Band::A6),
        _ => None,
    };
    let standard = value
        .get("standard")
        .and_then(serde_json::Value::as_str)
        .and_then(|number| match number {
            "5" => Some(Standard::Wifi5),
            "6" => Some(Standard::Wifi6),
            "7" => Some(Standard::Wifi7),
            _ => None,
        });
    let ssid = value
        .get("ssid")
        .and_then(serde_json::Value::as_str)
        .filter(|ssid| valid_ssid(ssid))
        .map(str::to_owned);
    let security = value
        .get("security")
        .and_then(serde_json::Value::as_str)
        .and_then(|key| match key {
            "wpa2" => Some(Security::Wpa2),
            "wpa3" => Some(Security::Wpa3),
            "open" => Some(Security::Open),
            _ => None,
        });
    let hidden = value.get("hidden").and_then(serde_json::Value::as_bool);
    Some(HelperStatus {
        active,
        iface,
        band,
        standard,
        ssid,
        security,
        hidden,
    })
}

fn helper_active() -> bool {
    read_helper_status().is_some_and(|status| status.active)
}

fn helper_pidfile_exists() -> bool {
    Path::new(HELPER_PID).exists()
}

/// Where the page saves all hotspot settings, including the Wi-Fi standard.
fn saved_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty())?;
    Some(PathBuf::from(home).join(".config/denial/hotspot.json"))
}

fn saved_json(config: &Config) -> String {
    serde_json::json!({
        "ssid": config.ssid.as_str(),
        "password": config.password.as_str(),
        "band": config.band.nm(),
        "security": config.security.key(),
        "standard": config.standard.number(),
        "hidden": config.hidden,
    })
    .to_string()
}

/// Reads a saved config; invalid names or passwords are ignored so the caller
/// falls back to the NetworkManager profile or the defaults.
fn parse_saved(text: &str) -> Option<Config> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let ssid = value.get("ssid")?.as_str()?.to_owned();
    if !valid_ssid(&ssid) {
        return None;
    }
    let password = value
        .get("password")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let band = match value.get("band").and_then(serde_json::Value::as_str) {
        Some("a") => Band::A5,
        Some("6ghz") => Band::A6,
        _ => Band::Bg24,
    };
    let security = Security::from_key(
        value
            .get("security")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("wpa2"),
    );
    let security = if band == Band::A6 {
        Security::Wpa3
    } else {
        security
    };
    if security != Security::Open && !valid_password(&password) {
        return None;
    }
    let standard = Standard::from_number(
        value
            .get("standard")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("7"),
    );
    let hidden = value
        .get("hidden")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    Some(Config {
        ssid,
        password,
        band,
        standard,
        security,
        hidden,
    })
}

fn load_saved() -> Option<Config> {
    let path = saved_path()?;
    let text = std::fs::read_to_string(path).ok()?;
    parse_saved(&text)
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all().ok();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Saves the hotspot settings (password included, mode 0600) for both engines.
fn save_saved(config: &Config) {
    let Some(path) = saved_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        if let Err(error) = std::fs::create_dir_all(parent) {
            eprintln!("settings: hotspot config directory: {error}");
            return;
        }
    }
    let tmp = path.with_extension("json.tmp");
    if let Err(error) = write_private(&tmp, &saved_json(config)) {
        eprintln!("settings: hotspot config: {error}");
        let _ = std::fs::remove_file(&tmp);
        return;
    }
    if let Err(error) = std::fs::rename(&tmp, &path) {
        eprintln!("settings: hotspot config: {error}");
        let _ = std::fs::remove_file(&tmp);
    }
}

type Settings = HashMap<String, HashMap<String, OwnedValue>>;

/// Talks to NetworkManager over `bus`. Cloning shares the profile cache and
/// the generation counter, so a slow start never overrides a later stop.
#[derive(Clone)]
pub struct Link {
    bus: Connection,
    generation: Arc<AtomicU64>,
    profile_path: Arc<Mutex<Option<String>>>,
    last_password: Arc<Mutex<String>>,
    attempted_default: Arc<AtomicBool>,
}

impl Link {
    pub fn new(bus: Connection) -> Self {
        Self {
            bus,
            generation: Arc::new(AtomicU64::new(0)),
            profile_path: Arc::new(Mutex::new(None)),
            last_password: Arc::new(Mutex::new(random_password())),
            attempted_default: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn call<B, R>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> zbus::Result<R>
    where
        B: serde::Serialize + DynamicType,
        R: serde::de::DeserializeOwned + zbus::zvariant::Type,
    {
        let reply = self
            .bus
            .call_method(Some(SERVICE), path, Some(interface), method, body)
            .await?;
        reply.body().deserialize()
    }

    /// Reads the hotspot's state and settings. On its first pass, if no
    /// profile exists yet, saves one with a random password to NM.
    pub async fn read(&self) -> Result<State, String> {
        let objects = props::objects(&self.bus, SERVICE, "/org/freedesktop")
            .await
            .map_err(zerr)?;
        let mut wifi_devices = Vec::new();
        for (dev_path, interfaces) in &objects {
            let Some(dev) = interfaces.get(DEVICE) else {
                continue;
            };
            if get::<u32>(Some(dev), "DeviceType") == Some(DEVICE_TYPE_WIFI)
                || interfaces.contains_key(WIRELESS)
            {
                wifi_devices.push(dev_path.clone());
            }
        }
        let helper = read_helper_status().filter(|status| status.active);
        let has_device = !wifi_devices.is_empty() || helper_available();
        let saved = load_saved();
        let found = self.find_profile().await;
        let mut config = match (&saved, &found) {
            (Some(saved), _) => saved.clone(),
            (None, Some((conn_path, settings))) => self.read_config(conn_path, settings).await,
            (None, None) => Config::default(),
        };
        if let Some(helper) = &helper {
            if let Some(band) = helper.band {
                config.band = band;
            }
            if let Some(standard) = helper.standard {
                config.standard = standard;
            }
            if let Some(ssid) = &helper.ssid {
                config.ssid = ssid.clone();
            }
            if let Some(security) = helper.security {
                config.security = security;
            }
            if let Some(hidden) = helper.hidden {
                config.hidden = hidden;
            }
        }
        if config.band == Band::A6 && config.security != Security::Wpa3 {
            config.security = Security::Wpa3;
        }
        let broken = !valid_ssid(&config.ssid)
            || (config.security != Security::Open && !valid_password(&config.password));
        if broken {
            if !valid_ssid(&config.ssid) {
                config.ssid = default_ssid();
            }
            if config.security != Security::Open && !valid_password(&config.password) {
                config.password = random_password();
            }
            if found.is_some() || saved.is_some() {
                let _ = self.ensure_profile(&config).await;
            }
        }
        if found.is_none() && !self.attempted_default.swap(true, Ordering::SeqCst) {
            // Persist the default SSID and generated password in NM once.
            let _ = self.ensure_profile(&config).await;
        }
        if saved.as_ref() != Some(&config) {
            save_saved(&config);
        }
        self.remember_password(&config.password);

        let mut active: Option<(&str, u32)> = None;
        for (obj_path, interfaces) in &objects {
            let Some(props) = interfaces.get(ACTIVE) else {
                continue;
            };
            let conn_path = path(Some(props), "Connection");
            let ours = get::<String>(Some(props), "Id").as_deref() == Some(PROFILE_ID)
                || (conn_path.is_some()
                    && found.as_ref().map(|(path, _)| path.as_str()) == conn_path.as_deref());
            if ours {
                active = Some((
                    obj_path.as_str(),
                    get::<u32>(Some(props), "State").unwrap_or(0),
                ));
                break;
            }
        }

        let nm_phase = match active.as_ref().map(|(_, state)| *state) {
            None => Phase::Off,
            // ActiveConnection state: 1 = activating, 2 = activated, 3 = deactivating.
            Some(3) => Phase::Stopping,
            Some(2) => {
                // The device reaches state 100 once the AP interface is up.
                let activated = wifi_devices.iter().any(|dev_path| {
                    objects
                        .get(dev_path)
                        .and_then(|i| i.get(DEVICE))
                        .is_some_and(|dev| {
                            get::<u32>(Some(dev), "State") == Some(STATE_ACTIVATED)
                                && path(Some(dev), "ActiveConnection").as_deref()
                                    == Some(active.as_ref().unwrap().0)
                        })
                });
                if activated {
                    Phase::On
                } else {
                    Phase::Starting
                }
            }
            Some(_) => Phase::Starting,
        };
        let phase = if helper.is_some() {
            Phase::On
        } else {
            nm_phase
        };
        let iface = active
            .as_ref()
            .and_then(|(obj_path, _)| objects.get(*obj_path).and_then(|i| i.get(ACTIVE)))
            .and_then(|props| active_interface(&objects, props))
            .or_else(|| {
                wifi_devices.iter().find_map(|dev_path| {
                    objects
                        .get(dev_path)
                        .and_then(|i| i.get(DEVICE))
                        .and_then(|dev| get::<String>(Some(dev), "Interface"))
                })
            })
            .unwrap_or_default();
        let clients = if phase == Phase::On {
            match &helper {
                Some(helper) if !helper.iface.is_empty() => helper_client_count(&helper.iface),
                Some(_) => helper_client_count("wlan0"),
                None => client_count(&iface),
            }
        } else {
            0
        };
        Ok(State {
            phase,
            config,
            has_device,
            clients,
            dnsmasq: dnsmasq_available(),
        })
    }

    pub async fn set_enabled(&self, on: bool) -> Result<(), String> {
        if on {
            self.start().await
        } else {
            self.stop().await
        }
    }

    pub async fn set_ssid(&self, ssid: String) -> Result<Config, String> {
        let ssid = ssid.trim().to_owned();
        if !valid_ssid(&ssid) {
            return Err("A hotspot name needs 1 to 32 characters".into());
        }
        let mut config = self.current_config().await;
        config.ssid = ssid;
        self.apply_config(config).await
    }

    pub async fn set_password(&self, password: String) -> Result<Config, String> {
        if !valid_password(&password) {
            return Err("A hotspot password needs 8 to 63 characters".into());
        }
        let mut config = self.current_config().await;
        config.password = password;
        self.apply_config(config).await
    }

    /// Sets the band; moving to 6 GHz also switches security to WPA3.
    pub async fn set_band(&self, band: Band) -> Result<Config, String> {
        let mut config = self.current_config().await;
        config.band = band;
        if !config.security.allowed_on(band) {
            config.security = Security::Wpa3;
            if !valid_password(&config.password) {
                config.password = random_password();
            }
        }
        self.apply_config(config).await
    }

    /// Sets WPA2, WPA3 or Open security (6 GHz stays on WPA3).
    pub async fn set_security(&self, security: Security) -> Result<Config, String> {
        let mut config = self.current_config().await;
        if !security.allowed_on(config.band) {
            return Err("6 GHz networks need WPA3 security".into());
        }
        config.security = security;
        if security != Security::Open && !valid_password(&config.password) {
            config.password = random_password();
        }
        self.apply_config(config).await
    }

    pub async fn set_hidden(&self, hidden: bool) -> Result<Config, String> {
        let mut config = self.current_config().await;
        config.hidden = hidden;
        self.apply_config(config).await
    }

    /// Sets the Wi-Fi generation; changing it restarts a running hotspot so
    /// NetworkManager and the hostapd helper swap engines when needed.
    pub async fn set_standard(&self, standard: Standard) -> Result<Config, String> {
        let mut config = self.current_config().await;
        config.standard = standard;
        self.apply_config(config).await
    }

    async fn start(&self) -> Result<(), String> {
        if !dnsmasq_available() {
            return Err(DNSMASQ_MISSING.into());
        }
        let mut config = self.current_config().await;
        if !valid_ssid(&config.ssid) {
            config.ssid = default_ssid();
        }
        if config.security != Security::Open && !valid_password(&config.password) {
            config.password = random_password();
        }
        if config.band == Band::A6 {
            config.security = Security::Wpa3;
        }
        if use_helper(&config) {
            return self.start_helper(&config).await;
        }
        self.start_nm(&config).await
    }

    /// Starts the hotspot through hostapd, stopping a NetworkManager hotspot
    /// first so the two never fight over the interface.
    async fn start_helper(&self, config: &Config) -> Result<(), String> {
        let args = helper_start_args(config)?;
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let objects = props::objects(&self.bus, SERVICE, "/org/freedesktop")
            .await
            .map_err(zerr)?;
        if self.running_active(&objects) {
            self.deactivate_nm().await?;
            self.wait_nm_inactive().await;
        }
        if self.generation.load(Ordering::SeqCst) != generation {
            return Ok(());
        }
        if let Err(error) = self.ensure_profile(config).await {
            eprintln!("settings: hotspot profile for helper: {error}");
        }
        save_saved(config);
        self.remember_password(&config.password);
        let output = run_helper(args).await?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            eprintln!("settings: hotspot helper start: {}", stderr.trim());
            return Err(helper_failure(&output, HELPER_START_FAILED));
        }
        if self.generation.load(Ordering::SeqCst) != generation {
            // A stop arrived while the helper was starting; take it down again.
            let _ = self.stop_helper().await;
            return Ok(());
        }
        if !helper_active() {
            return Err(HELPER_START_FAILED.into());
        }
        Ok(())
    }

    /// Starts the hotspot through NetworkManager; the hostapd helper, if it is
    /// running or left processes behind, is stopped first.
    async fn start_nm(&self, config: &Config) -> Result<(), String> {
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if helper_active() || helper_pidfile_exists() {
            self.stop_helper().await?;
        }
        if self.generation.load(Ordering::SeqCst) != generation {
            return Ok(());
        }
        let objects = props::objects(&self.bus, SERVICE, "/org/freedesktop")
            .await
            .map_err(zerr)?;
        let wifi_device = objects
            .iter()
            .find(|(_, interfaces)| {
                interfaces.get(DEVICE).is_some_and(|dev| {
                    get::<u32>(Some(dev), "DeviceType") == Some(DEVICE_TYPE_WIFI)
                        || interfaces.contains_key(WIRELESS)
                })
            })
            .map(|(dev_path, _)| dev_path.clone())
            .ok_or_else(|| "No Wi-Fi hardware".to_owned())?;

        if let Some(manager) = objects.get(ROOT).and_then(|i| i.get(MANAGER)) {
            if !get::<bool>(Some(manager), "WirelessEnabled").unwrap_or(true) {
                let _: () = self
                    .call(
                        ROOT,
                        "org.freedesktop.DBus.Properties",
                        "Set",
                        &(MANAGER, "WirelessEnabled", Value::from(true)),
                    )
                    .await
                    .map_err(zerr)?;
            }
        }
        // Wait for the Wi-Fi device to leave UNAVAILABLE (20) after enabling radio.
        let ready_deadline = std::time::Instant::now() + Duration::from_secs(6);
        while std::time::Instant::now() < ready_deadline {
            if self.generation.load(Ordering::SeqCst) != generation {
                return Ok(());
            }
            if self
                .device_state(&wifi_device)
                .await
                .is_some_and(|s| s >= STATE_DISCONNECTED)
            {
                break;
            }
            async_io::Timer::after(SETTLE).await;
        }

        let conn_path = self.ensure_profile(config).await?;
        save_saved(config);
        self.remember_password(&config.password);
        if self.running_active(&objects) {
            return Ok(());
        }
        if self.generation.load(Ordering::SeqCst) != generation {
            return Ok(());
        }
        let _: OwnedObjectPath = self
            .call(
                ROOT,
                MANAGER,
                "ActivateConnection",
                &(object(&conn_path), object(&wifi_device), object("/")),
            )
            .await
            .map_err(zerr)?;

        let deadline = std::time::Instant::now() + START_LIMIT;
        let mut saw_starting = false;
        while std::time::Instant::now() < deadline {
            if self.generation.load(Ordering::SeqCst) != generation {
                return Ok(());
            }
            match self.device_state(&wifi_device).await {
                Some(STATE_ACTIVATED) => {
                    let objects = props::objects(&self.bus, SERVICE, "/org/freedesktop")
                        .await
                        .map_err(zerr)?;
                    if self.running_active(&objects) {
                        return Ok(());
                    }
                }
                Some(STATE_FAILED) => {
                    return Err("NetworkManager could not start the hotspot".into());
                }
                Some(STATE_PREPARE..STATE_ACTIVATED) => saw_starting = true,
                Some(STATE_DISCONNECTED) if saw_starting => {
                    return Err("The hotspot stopped while starting".into());
                }
                _ => {}
            }
            async_io::Timer::after(Duration::from_millis(400)).await;
        }
        Err("The hotspot did not start in time".into())
    }

    /// Runs the helper's `stop`; fails when the helper is not installed.
    async fn stop_helper(&self) -> Result<(), String> {
        if !helper_available() {
            return Err(HELPER_UNAVAILABLE.into());
        }
        let output = run_helper(vec!["stop".to_owned()]).await?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        eprintln!("settings: hotspot helper stop: {}", stderr.trim());
        Err(helper_failure(&output, HELPER_STOP_FAILED))
    }

    /// Deactivates our NetworkManager hotspot connection, if one is active.
    async fn deactivate_nm(&self) -> Result<(), String> {
        let objects = props::objects(&self.bus, SERVICE, "/org/freedesktop")
            .await
            .map_err(zerr)?;
        let mut active = Vec::new();
        for (obj_path, interfaces) in &objects {
            let Some(props) = interfaces.get(ACTIVE) else {
                continue;
            };
            if get::<String>(Some(props), "Id").as_deref() == Some(PROFILE_ID) {
                active.push(obj_path.clone());
            }
        }
        for path in active {
            let result: zbus::Result<()> = self
                .call(ROOT, MANAGER, "DeactivateConnection", &(object(&path),))
                .await;
            if let Err(error) = result {
                eprintln!("settings: hotspot deactivate {path}: {error}");
            }
        }
        Ok(())
    }

    /// Waits until NetworkManager no longer lists our hotspot as active.
    async fn wait_nm_inactive(&self) {
        for _ in 0..25 {
            async_io::Timer::after(Duration::from_millis(200)).await;
            let Ok(objects) = props::objects(&self.bus, SERVICE, "/org/freedesktop").await else {
                break;
            };
            if !self.running_active(&objects) {
                break;
            }
        }
    }

    async fn stop(&self) -> Result<(), String> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let mut first_error: Option<String> = None;
        let config = self.current_config().await;
        let helper_on = helper_active() || helper_pidfile_exists();
        if helper_on || (helper_available() && use_helper(&config)) {
            if let Err(error) = self.stop_helper().await {
                first_error = Some(error);
            }
        }
        if let Err(error) = self.deactivate_nm().await {
            first_error.get_or_insert(error);
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Saves `config` and, if the hotspot is on or coming up, restarts it so
    /// the new SSID, password, security, band, standard or hidden flag takes
    /// effect, swapping between NetworkManager and the hostapd helper as needed.
    async fn apply_config(&self, mut config: Config) -> Result<Config, String> {
        if config.band == Band::A6 {
            config.security = Security::Wpa3;
        }
        if use_helper(&config) {
            // Reject names and passwords hostapd cannot be given before saving.
            helper_start_args(&config)?;
            if let Err(error) = self.ensure_profile(&config).await {
                eprintln!("settings: hotspot profile for helper: {error}");
            }
        } else {
            self.ensure_profile(&config).await?;
        }
        save_saved(&config);
        self.remember_password(&config.password);
        let objects = props::objects(&self.bus, SERVICE, "/org/freedesktop")
            .await
            .map_err(zerr)?;
        let nm_on = self.running_active(&objects);
        let helper_on = helper_active() || helper_pidfile_exists();
        if nm_on || helper_on {
            if helper_on {
                self.stop_helper().await?;
            }
            if nm_on {
                self.deactivate_nm().await?;
                self.wait_nm_inactive().await;
            }
            self.start().await?;
        }
        Ok(config)
    }

    fn remember_password(&self, password: &str) {
        if !password.is_empty() {
            if let Ok(mut last) = self.last_password.lock() {
                *last = password.to_owned();
            }
        }
    }

    async fn current_config(&self) -> Config {
        if let Some(saved) = load_saved() {
            return saved;
        }
        match self.find_profile().await {
            Some((path, settings)) => self.read_config(&path, &settings).await,
            None => Config {
                password: self
                    .last_password
                    .lock()
                    .map(|p| p.clone())
                    .unwrap_or_else(|_| random_password()),
                ..Config::default()
            },
        }
    }

    async fn find_profile(&self) -> Option<(String, Settings)> {
        let cached = self.profile_path.lock().ok().and_then(|p| p.clone());
        if let Some(path) = cached {
            if let Ok(settings) = self
                .call::<_, Settings>(&path, CONNECTION, "GetSettings", &())
                .await
            {
                if get::<String>(settings.get("connection"), "id").as_deref() == Some(PROFILE_ID) {
                    return Some((path, settings));
                }
            }
            if let Ok(mut p) = self.profile_path.lock() {
                *p = None;
            }
        }
        let paths: Vec<OwnedObjectPath> = self
            .call(SETTINGS_ROOT, SETTINGS_IFACE, "ListConnections", &())
            .await
            .ok()?;
        for path in paths {
            let path = path.to_string();
            let Ok(settings) = self
                .call::<_, Settings>(&path, CONNECTION, "GetSettings", &())
                .await
            else {
                continue;
            };
            if get::<String>(settings.get("connection"), "id").as_deref() == Some(PROFILE_ID) {
                if let Ok(mut p) = self.profile_path.lock() {
                    *p = Some(path.clone());
                }
                return Some((path, settings));
            }
        }
        None
    }

    async fn read_config(&self, conn_path: &str, settings: &Settings) -> Config {
        let wireless = settings.get("802-11-wireless");
        let ssid = String::from_utf8_lossy(&get::<Vec<u8>>(wireless, "ssid").unwrap_or_default())
            .into_owned();
        let band = Band::from_nm(&get::<String>(wireless, "band").unwrap_or_default());
        let security = match settings.get("802-11-wireless-security") {
            Some(section) => match get::<String>(Some(section), "key-mgmt").as_deref() {
                Some("sae") => Security::Wpa3,
                Some("wpa-psk") => Security::Wpa2,
                _ => Security::Open,
            },
            None => Security::Open,
        };
        let mut password =
            get::<String>(settings.get("802-11-wireless-security"), "psk").unwrap_or_default();
        if password.is_empty() && security != Security::Open {
            if let Ok(secrets) = self
                .call::<_, Settings>(
                    conn_path,
                    CONNECTION,
                    "GetSecrets",
                    &("802-11-wireless-security",),
                )
                .await
            {
                password = get::<String>(secrets.get("802-11-wireless-security"), "psk")
                    .unwrap_or_default();
            }
        }
        if password.is_empty() {
            password = self
                .last_password
                .lock()
                .map(|p| p.clone())
                .unwrap_or_else(|_| random_password());
        }
        Config {
            ssid,
            password,
            band,
            standard: Standard::default(),
            security,
            hidden: get::<bool>(wireless, "hidden").unwrap_or(false),
        }
    }

    /// Creates or updates the dedicated hotspot profile and returns its path.
    async fn ensure_profile(&self, config: &Config) -> Result<String, String> {
        let mut config = config.clone();
        if config.band == Band::A6 {
            config.security = Security::Wpa3;
        }
        let existing = self.find_profile().await;
        let mut settings: Settings = if let Some((_, current)) = &existing {
            let mut current = current.clone();
            if let Ok(secrets) = self
                .call::<_, Settings>(
                    &existing.as_ref().unwrap().0,
                    CONNECTION,
                    "GetSecrets",
                    &("802-11-wireless-security",),
                )
                .await
            {
                for (name, values) in secrets {
                    current.entry(name).or_default().extend(values);
                }
            }
            current
        } else {
            Settings::new()
        };
        for (name, values) in hotspot_settings(&config) {
            settings.entry(name).or_default().extend(values);
        }
        if config.security == Security::Open {
            // Open networks carry no 802-11-wireless-security group.
            settings.remove("802-11-wireless-security");
        }
        {
            let section = settings.entry("connection".into()).or_default();
            if !section.contains_key("uuid") {
                section.insert("uuid".into(), props::owned(random_uuid()));
            }
        }

        match &existing {
            Some((conn_path, _)) => {
                self.call::<_, ()>(conn_path, CONNECTION, "Update", &(settings,))
                    .await
                    .map_err(zerr)?;
                Ok(conn_path.clone())
            }
            None => {
                let conn_path: OwnedObjectPath = self
                    .call(SETTINGS_ROOT, SETTINGS_IFACE, "AddConnection", &(settings,))
                    .await
                    .map_err(zerr)?;
                let conn_path = conn_path.to_string();
                if let Ok(mut p) = self.profile_path.lock() {
                    *p = Some(conn_path.clone());
                }
                Ok(conn_path)
            }
        }
    }

    /// Whether our hotspot profile is active or coming up on a device.
    fn running_active(&self, objects: &props::Objects) -> bool {
        for (_, interfaces) in objects {
            let Some(props) = interfaces.get(ACTIVE) else {
                continue;
            };
            if get::<String>(Some(props), "Id").as_deref() == Some(PROFILE_ID)
                && get::<u32>(Some(props), "State") != Some(3)
            {
                return true;
            }
        }
        false
    }

    async fn device_state(&self, device_path: &str) -> Option<u32> {
        let value: OwnedValue = self
            .call(
                device_path,
                "org.freedesktop.DBus.Properties",
                "Get",
                &(DEVICE, "State"),
            )
            .await
            .ok()?;
        u32::try_from(Value::from(value)).ok()
    }
}

fn hotspot_settings(config: &Config) -> Settings {
    fn map(pairs: Vec<(&str, OwnedValue)>) -> HashMap<String, OwnedValue> {
        pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
    }
    let mut settings = HashMap::from([
        (
            "connection".to_owned(),
            map(vec![
                ("id", props::owned(PROFILE_ID)),
                ("type", props::owned("802-11-wireless")),
                ("autoconnect", props::owned(false)),
            ]),
        ),
        (
            "802-11-wireless".to_owned(),
            map(vec![
                ("ssid", props::owned(config.ssid.as_bytes().to_vec())),
                ("mode", props::owned("ap")),
                ("band", props::owned(config.band.nm())),
                ("hidden", props::owned(config.hidden)),
            ]),
        ),
        (
            "ipv4".to_owned(),
            map(vec![("method", props::owned("shared"))]),
        ),
        (
            "ipv6".to_owned(),
            map(vec![("method", props::owned("ignore"))]),
        ),
    ]);
    if config.security != Security::Open {
        let key_mgmt = match config.security {
            Security::Wpa3 => "sae",
            _ => "wpa-psk",
        };
        settings.insert(
            "802-11-wireless-security".to_owned(),
            map(vec![
                ("key-mgmt", props::owned(key_mgmt)),
                ("psk", props::owned(config.password.clone())),
                ("psk-flags", props::owned(0u32)),
                ("proto", props::owned(vec!["rsn".to_owned()])),
                ("pairwise", props::owned(vec!["ccmp".to_owned()])),
                ("group", props::owned(vec!["ccmp".to_owned()])),
            ]),
        );
    }
    settings
}

fn object(path: &str) -> ObjectPath<'_> {
    ObjectPath::try_from(path).unwrap_or_else(|_| ObjectPath::from_static_str_unchecked("/"))
}

fn zerr(error: zbus::Error) -> String {
    eprintln!("settings: hotspot NetworkManager: {error}");
    if matches!(&error, zbus::Error::MethodError(name, ..) if name.as_str().contains("PermissionDenied") || name.as_str().contains("NotAuthorized"))
    {
        return "Not allowed to change hotspot settings".into();
    }
    let text = error.to_string();
    if text.contains("dnsmasq") {
        return DNSMASQ_MISSING.into();
    }
    text
}

fn active_interface(objects: &props::Objects, active: &Props) -> Option<String> {
    let device = get::<Vec<OwnedObjectPath>>(Some(active), "Devices")
        .and_then(|devices| devices.into_iter().next())
        .map(|path| path.to_string())
        .or_else(|| path(Some(active), "Device"))?;
    let dev = objects.get(&device).and_then(|i| i.get(DEVICE))?;
    get::<String>(Some(dev), "Interface")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Counts devices on the hostapd helper's AP from its dnsmasq leases and the
/// kernel's ARP table; unreadable or missing files simply give 0.
fn helper_client_count(iface: &str) -> usize {
    let now = unix_now();
    let mut macs = BTreeSet::new();
    if let Ok(text) = std::fs::read_to_string(HELPER_LEASES) {
        macs.extend(lease_macs(&text, now));
    }
    if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
        macs.extend(arp_macs(&arp, iface));
    }
    macs.len()
}

/// Counts devices on the hotspot's interface from dnsmasq's lease files and
/// the kernel's ARP table; unreadable or missing files simply give 0.
pub fn client_count(iface: &str) -> usize {
    let now = unix_now();
    let mut macs = BTreeSet::new();
    let dir = Path::new("/var/lib/NetworkManager");
    let preferred = dir.join(format!("dnsmasq-{iface}.leases"));
    if preferred.is_file() {
        if let Ok(text) = std::fs::read_to_string(&preferred) {
            macs.extend(lease_macs(&text, now));
        }
    } else if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("dnsmasq-") && name.ends_with(".leases") {
                if let Ok(text) = std::fs::read_to_string(entry.path()) {
                    macs.extend(lease_macs(&text, now));
                }
            }
        }
    }
    if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
        macs.extend(arp_macs(&arp, iface));
    }
    macs.len()
}

fn lease_macs(text: &str, now: u64) -> BTreeSet<String> {
    let mut macs = BTreeSet::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let expiry = parts[0].parse::<u64>().unwrap_or(0);
        // dnsmasq stores expiry as Unix seconds; 0 means no expiry.
        if expiry != 0 && expiry <= now {
            continue;
        }
        let mac = parts[1].to_ascii_lowercase();
        if valid_mac(&mac) && parts[2].contains('.') {
            macs.insert(mac);
        }
    }
    macs
}

fn arp_macs(text: &str, iface: &str) -> BTreeSet<String> {
    let mut macs = BTreeSet::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        if !iface.is_empty() && parts[5] != iface {
            continue;
        }
        let flags = u32::from_str_radix(parts[2].trim_start_matches("0x"), 16).unwrap_or(0);
        let mac = parts[3].to_ascii_lowercase();
        if flags & 0x2 != 0 && valid_mac(&mac) {
            macs.insert(mac);
        }
    }
    macs
}

fn valid_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac != "00:00:00:00:00:00"
        && mac.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                b == b':'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// What the app hears from `follow`.
pub enum Update {
    Link(Option<Link>),
    State(State),
}

/// Follows NetworkManager's hotspot until `updates` closes.
pub async fn follow(updates: Sender<Update>) {
    while !updates.is_closed() {
        if let Err(error) = follow_manager(&updates).await {
            eprintln!("settings: hotspot: {error}");
            let _ = updates.send(Update::Link(None)).await;
            async_io::Timer::after(RETRY).await;
        }
    }
}

async fn follow_manager(updates: &Sender<Update>) -> zbus::Result<()> {
    let bus = Connection::system().await?;
    let dbus = DBusProxy::new(&bus).await?;
    let mut owners = std::pin::pin!(
        dbus.receive_name_owner_changed_with_args(&[(0, SERVICE)])
            .await?
    );
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(SERVICE)?
        .build();
    let signals = MessageStream::for_match_rule(rule, &bus, Some(256)).await?;
    let mut signals = std::pin::pin!(signals);

    loop {
        if !dbus.name_has_owner(SERVICE.try_into()?).await? {
            let _ = updates.send(Update::Link(None)).await;
            owners.next().await;
            continue;
        }
        let link = Link::new(bus.clone());
        if updates
            .send(Update::Link(Some(link.clone())))
            .await
            .is_err()
        {
            return Ok(());
        }
        loop {
            match link.read().await {
                Ok(state) => {
                    if updates.send(Update::State(state)).await.is_err() {
                        return Ok(());
                    }
                }
                Err(error) => eprintln!("settings: reading hotspot: {error}"),
            }
            let owner_changed = async {
                let _ = signals.next().await;
                false
            }
            .or(async {
                owners.next().await;
                true
            })
            .or(async {
                async_io::Timer::after(REFRESH).await;
                false
            })
            .await;
            if owner_changed {
                break;
            }
            async_io::Timer::after(SETTLE).await;
            while let Some(Some(_)) = futures_lite::future::poll_once(signals.next()).await {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssid_and_password_rules() {
        assert!(valid_ssid("Denial Hotspot"));
        assert!(!valid_ssid(""));
        assert!(!valid_ssid("   "));
        assert!(valid_ssid(&"a".repeat(32)));
        assert!(!valid_ssid(&"a".repeat(33)));

        assert!(valid_password("abc12345"));
        assert!(!valid_password("abc1234"));
        assert!(valid_password(&"x".repeat(63)));
        assert!(!valid_password(&"x".repeat(64)));
    }

    #[test]
    fn generated_passwords_are_ten_readable_characters() {
        let a = random_password();
        let b = random_password();
        assert_eq!(a.len(), 10);
        assert!(valid_password(&a));
        assert_ne!(a, b);
    }

    #[test]
    fn band_and_security_map_to_nm_values() {
        assert_eq!(Band::from_nm(Band::Bg24.nm()), Band::Bg24);
        assert_eq!(Band::from_nm(Band::A5.nm()), Band::A5);
        assert_eq!(Band::from_nm(Band::A6.nm()), Band::A6);
        assert_eq!(Band::A6.nm(), "6ghz");
        assert_eq!(Band::from_index(2), Band::A6);
        assert!(Security::Open.allowed_on(Band::Bg24));
        assert!(!Security::Open.allowed_on(Band::A6));
        assert!(Security::Wpa3.allowed_on(Band::A6));
    }

    #[test]
    fn profile_has_ap_shared_and_security_settings() {
        let mut config = Config {
            ssid: "Test AP".into(),
            password: "password123".into(),
            band: Band::A6,
            standard: Standard::Wifi7,
            security: Security::Wpa3,
            hidden: true,
        };
        let settings = hotspot_settings(&config);
        let wireless = settings.get("802-11-wireless").unwrap();
        assert_eq!(get::<String>(Some(wireless), "mode").as_deref(), Some("ap"));
        assert_eq!(
            get::<String>(Some(wireless), "band").as_deref(),
            Some("6ghz")
        );
        assert_eq!(get::<bool>(Some(wireless), "hidden"), Some(true));
        assert_eq!(
            get::<String>(settings.get("ipv4"), "method").as_deref(),
            Some("shared")
        );
        assert_eq!(
            get::<String>(settings.get("ipv6"), "method").as_deref(),
            Some("ignore")
        );
        let security = settings.get("802-11-wireless-security").unwrap();
        assert_eq!(
            get::<String>(Some(security), "key-mgmt").as_deref(),
            Some("sae")
        );
        assert_eq!(
            get::<Vec<String>>(Some(security), "proto"),
            Some(vec!["rsn".to_owned()])
        );

        config.security = Security::Wpa2;
        let settings = hotspot_settings(&config);
        assert_eq!(
            get::<String>(settings.get("802-11-wireless-security"), "key-mgmt").as_deref(),
            Some("wpa-psk")
        );

        config.security = Security::Open;
        assert!(!hotspot_settings(&config).contains_key("802-11-wireless-security"));
    }

    #[test]
    fn leases_and_arp_count_active_neighbours() {
        let leases = "1900000000 aa:bb:cc:dd:ee:01 10.42.0.2 phone *\n100 aa:bb:cc:dd:ee:02 10.42.0.3 old *\n0 aa:bb:cc:dd:ee:03 10.42.0.4 tablet *\n";
        assert_eq!(lease_macs(leases, 1_800_000_000).len(), 2);
        let arp = "IP address       HW type     Flags       HW address            Mask     Device\n10.42.0.2     0x1         0x2         aa:bb:cc:dd:ee:01     *        wlan0\n10.42.0.9     0x1         0x2         aa:bb:cc:dd:ee:09     *        wlan0\n10.42.0.8     0x1         0x0         aa:bb:cc:dd:ee:08     *        wlan0\n10.42.0.7     0x1         0x2         aa:bb:cc:dd:ee:07     *        eth0\n";
        assert_eq!(arp_macs(arp, "wlan0").len(), 2);
    }

    fn owned(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    #[test]
    fn standard_and_security_map_to_words_and_helper_values() {
        assert_eq!(Standard::default(), Standard::Wifi7);
        assert_eq!(Standard::LABELS, ["Wi-Fi 5", "Wi-Fi 6", "Wi-Fi 7"]);
        for (index, standard) in [Standard::Wifi5, Standard::Wifi6, Standard::Wifi7]
            .into_iter()
            .enumerate()
        {
            assert_eq!(standard.index(), index);
            assert_eq!(Standard::from_index(index), standard);
            assert_eq!(Standard::from_number(standard.number()), standard);
        }
        assert_eq!(Standard::from_number("5").number(), "5");
        assert_eq!(Standard::from_number("unknown"), Standard::Wifi7);
        for security in [Security::Wpa2, Security::Wpa3, Security::Open] {
            assert_eq!(Security::from_key(security.key()), security);
        }
        assert_eq!(Security::from_key("unknown"), Security::Wpa2);
    }

    #[test]
    fn hostapd_is_needed_for_wifi_6_7_and_6_ghz() {
        let mut config = Config {
            ssid: "Test AP".into(),
            password: "password123".into(),
            band: Band::Bg24,
            standard: Standard::Wifi5,
            security: Security::Wpa2,
            hidden: false,
        };
        assert!(!needs_helper(&config));
        config.band = Band::A5;
        assert!(!needs_helper(&config));
        config.standard = Standard::Wifi6;
        assert!(needs_helper(&config));
        config.standard = Standard::Wifi7;
        config.band = Band::Bg24;
        assert!(needs_helper(&config));
        config.standard = Standard::Wifi5;
        config.band = Band::A6;
        assert!(needs_helper(&config));
    }

    #[test]
    fn helper_start_arguments_are_checked() {
        let mut config = Config {
            ssid: "Test AP".into(),
            password: "password123".into(),
            band: Band::Bg24,
            standard: Standard::Wifi7,
            security: Security::Wpa2,
            hidden: false,
        };
        assert_eq!(
            helper_start_args(&config).unwrap(),
            owned(&["start", "Test AP", "bg", "7", "wpa2", "0", "password123"])
        );
        config.hidden = true;
        config.security = Security::Open;
        config.password.clear();
        assert_eq!(
            helper_start_args(&config).unwrap(),
            owned(&["start", "Test AP", "bg", "7", "open", "1"])
        );
        config.band = Band::A6;
        config.security = Security::Wpa2;
        config.password = "password123".into();
        assert_eq!(
            helper_start_args(&config).unwrap(),
            owned(&["start", "Test AP", "6ghz", "7", "wpa3", "1", "password123"])
        );
        config.band = Band::Bg24;
        config.security = Security::Wpa3;
        config.ssid = "Bad\"AP".into();
        assert_eq!(helper_start_args(&config).unwrap_err(), HELPER_BAD_NAME);
        config.ssid = "Bad\\AP".into();
        assert_eq!(helper_start_args(&config).unwrap_err(), HELPER_BAD_NAME);
        config.ssid = "Test AP".into();
        config.password = "abcd|efgh".into();
        assert_eq!(helper_start_args(&config).unwrap_err(), HELPER_BAD_PASSWORD);
    }

    #[test]
    fn saved_config_round_trips_and_tolerates_missing_fields() {
        let config = Config {
            ssid: "Test AP".into(),
            password: "password123".into(),
            band: Band::A5,
            standard: Standard::Wifi6,
            security: Security::Wpa2,
            hidden: true,
        };
        let text = saved_json(&config);
        assert_eq!(parse_saved(&text), Some(config));

        let minimal = parse_saved(r#"{"ssid":"Minimal","password":"abcdefgh"}"#).unwrap();
        assert_eq!(minimal.band, Band::Bg24);
        assert_eq!(minimal.standard, Standard::Wifi7);
        assert_eq!(minimal.security, Security::Wpa2);
        assert!(!minimal.hidden);

        let six =
            parse_saved(r#"{"ssid":"Six","password":"abcdefgh","band":"6ghz","security":"wpa2"}"#)
                .unwrap();
        assert_eq!(six.security, Security::Wpa3);
        let open = parse_saved(r#"{"ssid":"Open","security":"open"}"#).unwrap();
        assert_eq!(open.security, Security::Open);
        assert!(open.password.is_empty());

        assert!(parse_saved(r#"{"ssid":"","password":"abcdefgh"}"#).is_none());
        assert!(parse_saved(r#"{"ssid":"X","password":"short"}"#).is_none());
        assert!(parse_saved("not json").is_none());
    }

    #[test]
    fn helper_status_is_read_for_engine_state() {
        let text = r#"{"active":true,"iface":"wlan0","band":"6ghz","standard":"6","ssid":"Test AP","security":"wpa3","hidden":true}"#;
        let status = parse_helper_status(text).unwrap();
        assert!(status.active);
        assert_eq!(status.iface, "wlan0");
        assert_eq!(status.band, Some(Band::A6));
        assert_eq!(status.standard, Some(Standard::Wifi6));
        assert_eq!(status.ssid.as_deref(), Some("Test AP"));
        assert_eq!(status.security, Some(Security::Wpa3));
        assert_eq!(status.hidden, Some(true));

        let off = parse_helper_status(r#"{"active":false}"#).unwrap();
        assert!(!off.active);
        assert_eq!(off.band, None);
        assert_eq!(off.standard, None);
        assert!(parse_helper_status("not json").is_none());
    }
}
