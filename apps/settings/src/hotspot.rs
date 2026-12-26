//! A portable Wi-Fi hotspot through NetworkManager's D-Bus API. Keeps one
//! dedicated connection profile (`Denial Hotspot`, mode `ap`, IPv4 `shared`),
//! starts and stops it on the Wi-Fi device, and follows its phase and the
//! number of devices sharing it. `follow` runs off the UI thread.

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
    pub security: Security,
    pub hidden: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            ssid: default_ssid(),
            password: random_password(),
            band: Band::default(),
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
        let has_device = !wifi_devices.is_empty();
        let found = self.find_profile().await;
        let config = match &found {
            Some((conn_path, settings)) => self.read_config(conn_path, settings).await,
            None => Config::default(),
        };
        let mut config = config;
        let broken = !valid_ssid(&config.ssid)
            || (config.security != Security::Open && !valid_password(&config.password));
        if broken {
            if !valid_ssid(&config.ssid) {
                config.ssid = default_ssid();
            }
            if config.security != Security::Open && !valid_password(&config.password) {
                config.password = random_password();
            }
            if found.is_some() {
                let _ = self.ensure_profile(&config).await;
            }
        }
        if found.is_none() && !self.attempted_default.swap(true, Ordering::SeqCst) {
            // Persist the default SSID and generated password in NM once.
            let _ = self.ensure_profile(&config).await;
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

        let phase = match active.as_ref().map(|(_, state)| *state) {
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
            client_count(&iface)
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

    async fn start(&self) -> Result<(), String> {
        if !dnsmasq_available() {
            return Err(DNSMASQ_MISSING.into());
        }
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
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
        let conn_path = self.ensure_profile(&config).await?;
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

    async fn stop(&self) -> Result<(), String> {
        self.generation.fetch_add(1, Ordering::SeqCst);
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

    /// Saves `config` and, if the hotspot is on or coming up, restarts it so
    /// the new SSID, password, security, band or hidden flag takes effect.
    async fn apply_config(&self, mut config: Config) -> Result<Config, String> {
        if config.band == Band::A6 {
            config.security = Security::Wpa3;
        }
        self.ensure_profile(&config).await?;
        self.remember_password(&config.password);
        let objects = props::objects(&self.bus, SERVICE, "/org/freedesktop")
            .await
            .map_err(zerr)?;
        if self.running_active(&objects) {
            self.stop().await?;
            for _ in 0..25 {
                async_io::Timer::after(Duration::from_millis(200)).await;
                let Ok(objects) = props::objects(&self.bus, SERVICE, "/org/freedesktop").await
                else {
                    break;
                };
                if !self.running_active(&objects) {
                    break;
                }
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

/// Counts devices on the hotspot's interface from dnsmasq's lease files and
/// the kernel's ARP table; unreadable or missing files simply give 0.
pub fn client_count(iface: &str) -> usize {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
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
}
