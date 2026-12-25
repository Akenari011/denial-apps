//! Reverse wireless charging through the SC96281 driver's misc device
//! (`/dev/sc96281_wls`), driven through the privileged
//! `/usr/lib/bixi/bixi-revchg-ctl` helper. The helper's `status` is read only
//! while the Battery page shows; its `on`/`off` run off the UI thread.

use std::path::Path;
use std::process::Command;

use crate::presence::Presence;

const DEVICE: &str = "/dev/sc96281_wls";
const HELPER: &str = "/usr/lib/bixi/bixi-revchg-ctl";

/// What the driver is doing, as `state=` says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Off,
    WaitPing,
    Transfer,
}

impl Phase {
    fn from_key(key: &str) -> Self {
        match key {
            "wait_ping" => Phase::WaitPing,
            "transfer" => Phase::Transfer,
            _ => Phase::Off,
        }
    }
}

/// One status line from the driver, parsed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Whether the charger answered; false when the helper says `available=0`.
    pub available: bool,
    /// Whether TX was requested (`enable_tx=1`).
    pub enable_tx: bool,
    /// Whether TX is actually running (`active=1`).
    pub active: bool,
    pub phase: Phase,
    /// Die temperature in °C, when reported.
    pub tdie_c: Option<i32>,
    /// Why TX last stopped, as the driver names it.
    pub reason: String,
}

impl State {
    /// Whether the switch reads as on: TX requested or running.
    pub fn on(&self) -> bool {
        self.enable_tx || self.active
    }
}

/// Whether this phone has the reverse wireless charger: the device node or the
/// helper. Cached for a second, so render can ask.
pub fn supported() -> bool {
    static DEVICE_NOW: Presence = Presence::new(DEVICE);
    static HELPER_NOW: Presence = Presence::new(HELPER);
    DEVICE_NOW.get() || HELPER_NOW.get()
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

fn helper_available() -> bool {
    is_executable(Path::new(HELPER))
}

/// Reads the charger's status. The helper runs through pkexec (its polkit rule
/// allows wheel without a password); without it, or if it fails, the misc
/// device is read directly when it can be.
pub fn read() -> State {
    if helper_available() {
        if let Ok(output) = Command::new("pkexec").arg(HELPER).arg("status").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Some(state) = parse(&text) {
                    return state;
                }
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                eprintln!(
                    "settings: reverse wireless charging status: {}",
                    stderr.trim()
                );
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string(DEVICE) {
        if let Some(state) = parse(&text) {
            return state;
        }
    }
    State::default()
}

/// Turns reverse wireless charging on or off, then returns the new status.
pub fn set(on: bool) -> Result<State, String> {
    let arg = if on { "on" } else { "off" };
    if helper_available() {
        match Command::new("pkexec").arg(HELPER).arg(arg).output() {
            Ok(output) if output.status.success() => return Ok(read()),
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                eprintln!(
                    "settings: reverse wireless charging {arg}: {}",
                    stderr.trim()
                );
                return Err(if matches!(output.status.code(), Some(126 | 127)) {
                    "Not allowed to change reverse wireless charging".into()
                } else {
                    "Could not change reverse wireless charging".into()
                });
            }
            Err(error) => {
                eprintln!("settings: reverse wireless charging {arg}: {error}");
                return Err("Could not change reverse wireless charging".into());
            }
        }
    }
    if !Path::new(DEVICE).exists() {
        return Err("Reverse wireless charging is not available".into());
    }
    let value = if on { "1\n" } else { "0\n" };
    if let Err(error) = std::fs::write(DEVICE, value) {
        eprintln!("settings: reverse wireless charging {arg}: {error}");
        return Err("Could not change reverse wireless charging".into());
    }
    Ok(read())
}

/// Parses the driver's `key=value ... reason=...` line, or the helper's
/// `available=0` when the device node is missing.
pub fn parse(text: &str) -> Option<State> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if text.lines().any(|line| line.trim() == "available=0") {
        return Some(State::default());
    }
    let (head, reason) = match text.split_once("reason=") {
        Some((head, rest)) => (head, rest.lines().next().unwrap_or("").trim().to_owned()),
        None => (text, String::new()),
    };
    let mut state = State {
        available: true,
        ..State::default()
    };
    let mut saw_key = false;
    for token in head.split_whitespace() {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "enable_tx" => {
                state.enable_tx = truthy(value);
                saw_key = true;
            }
            "active" => {
                state.active = truthy(value);
                saw_key = true;
            }
            "state" => {
                state.phase = Phase::from_key(value);
                saw_key = true;
            }
            "tdie_c" => {
                state.tdie_c = value.parse::<i32>().ok();
                saw_key = true;
            }
            "available" => {
                if !truthy(value) {
                    return Some(State::default());
                }
                saw_key = true;
            }
            _ => {}
        }
    }
    if !saw_key {
        return None;
    }
    state.reason = reason;
    Some(state)
}

fn truthy(value: &str) -> bool {
    matches!(value, "1" | "true" | "on" | "yes")
}

/// A driver exit reason as a sentence to show, or None when it only means the
/// user (or nothing) turned it off.
pub fn reason_key(reason: &str) -> Option<&'static str> {
    match reason {
        "" | "none" | "user disable" | "disabled" | "not_probed" | "shutdown" | "unbind" => None,
        "battery SOC < 20%" => Some("Battery below 20%"),
        "battery temperature > 42 C" | "battery temperature > 45 C" => Some("Battery too warm"),
        "battery temperature unavailable" => Some("Battery temperature unavailable"),
        "battery SOC unavailable" => Some("Battery level unavailable"),
        "usb online" => Some("Charger connected"),
        "FOD" => Some("Foreign object detected"),
        "GET_TX" => Some("Stopped by the other device"),
        "ping timeout" => Some("No device found"),
        "transfer timeout" => Some("Charging timed out"),
        "cep timeout" | "ept timeout" => Some("Device removed"),
        "tx protection error" => Some("Protection error"),
        "SC8541 OVP gate close failed"
        | "reverse boost 5000 mV failed"
        | "reverse boost enable failed"
        | "reverse boost ramp failed"
        | "i2c self-check failed"
        | "enter TX mode write failed"
        | "int status read failed"
        | "int clear write failed"
        | "err code read failed"
        | "vout read failed"
        | "vrect read failed"
        | "iout read failed"
        | "tdie read failed"
        | "enable TX FOD failed" => Some("Hardware error"),
        _ => Some("Stopped"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_driver_status_line() {
        let line = "enable_tx=1 active=1 state=transfer status=power_transfer vout_mv=9000 vrect_mv=5000 iout_raw=120 tdie_c=30 err_code=0x00 reason=none\n";
        let state = parse(line).unwrap();
        assert!(state.available);
        assert!(state.enable_tx);
        assert!(state.active);
        assert_eq!(state.phase, Phase::Transfer);
        assert_eq!(state.tdie_c, Some(30));
        assert_eq!(state.reason, "none");
        assert!(state.on());
        assert_eq!(reason_key(&state.reason), None);
    }

    #[test]
    fn parses_waiting_and_stopped_reasons() {
        let waiting = "enable_tx=1 active=1 state=wait_ping status=pinging vout_mv=0 vrect_mv=0 iout_raw=0 tdie_c=28 err_code=0x00 reason=none\n";
        let state = parse(waiting).unwrap();
        assert_eq!(state.phase, Phase::WaitPing);
        assert!(state.on());

        let low = "enable_tx=0 active=0 state=off status=disabled vout_mv=0 vrect_mv=0 iout_raw=0 tdie_c=0 err_code=0x00 reason=battery SOC < 20%\n";
        let state = parse(low).unwrap();
        assert!(!state.on());
        assert_eq!(state.phase, Phase::Off);
        assert_eq!(state.reason, "battery SOC < 20%");
        assert_eq!(reason_key(&state.reason), Some("Battery below 20%"));

        let user = "enable_tx=0 active=0 state=off status=disabled vout_mv=0 vrect_mv=0 iout_raw=0 tdie_c=0 err_code=0x00 reason=user disable\n";
        let state = parse(user).unwrap();
        assert_eq!(state.reason, "user disable");
        assert_eq!(reason_key(&state.reason), None);
    }

    #[test]
    fn parses_unavailable_and_garbage() {
        assert_eq!(parse("available=0\n"), Some(State::default()));
        assert!(parse("").is_none());
        assert!(parse("nothing useful").is_none());
    }

    #[test]
    fn maps_exit_reasons_to_words() {
        assert_eq!(reason_key("usb online"), Some("Charger connected"));
        assert_eq!(reason_key("FOD"), Some("Foreign object detected"));
        assert_eq!(reason_key("ping timeout"), Some("No device found"));
        assert_eq!(reason_key("transfer timeout"), Some("Charging timed out"));
        assert_eq!(reason_key("cep timeout"), Some("Device removed"));
        assert_eq!(reason_key("tx protection error"), Some("Protection error"));
        assert_eq!(reason_key("i2c self-check failed"), Some("Hardware error"));
        assert_eq!(reason_key("something new"), Some("Stopped"));
        assert_eq!(reason_key("user disable"), None);
        assert_eq!(reason_key("none"), None);
        assert_eq!(reason_key("not_probed"), None);
    }
}
