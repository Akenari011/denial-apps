//! dmail's `org.dmail.Voice1`, the modem's calls, and callaudio's
//! `org.callaudio.CallAudio1`, which mutes the microphone during one and
//! moves it to the loudspeaker. See
//! Phonewave's services/modem/dmail/DESIGN.md and services/audio/callaudio.

use zbus::proxy;

/// Id, number (empty when withheld), direction (`in` or `out`), state, and
/// the Unix time it connected (0 until then).
pub type CallRow = (u8, String, String, String, i64);
/// A call of the log: id, number (empty when withheld), direction (`in` or
/// `out`), outcome (answered, missed, declined, unanswered), and the Unix
/// times it started, connected (0 if it never did) and ended.
pub type LoggedCall = (u64, String, String, String, i64, i64, i64);

#[proxy(
    interface = "org.dmail.Voice1",
    default_service = "org.dmail",
    default_path = "/org/dmail"
)]
pub trait Voice1 {
    /// States: dialing, alerting, incoming, waiting, active, held, ending.
    /// Ended calls leave the list.
    #[zbus(property)]
    fn calls(&self) -> zbus::Result<Vec<CallRow>>;

    /// `(call_id, sim_slot)` mapping exposed by DSDS-aware dmail.
    #[zbus(property)]
    fn call_slots(&self) -> zbus::Result<Vec<(u8, u8)>>;

    /// Returns the new call's id. A number is digits, +, * and #.
    fn dial(&self, number: &str) -> zbus::Result<u8>;

    /// Dials on an explicit 1-based SIM slot without switching the default SIM
    /// or DDS. Returns the exposed call id.
    fn dial_on_slot(&self, number: &str, slot: u8) -> zbus::Result<u8>;

    fn answer(&self, id: u8) -> zbus::Result<()>;

    /// Ends a call, or turns down an incoming one.
    fn hangup(&self, id: u8) -> zbus::Result<()>;

    /// Returns once the digits have sounded.
    fn send_dtmf(&self, id: u8, digits: &str) -> zbus::Result<()>;

    /// Puts an active call on hold; it shows held in `Calls` once the
    /// network has done it.
    fn hold(&self, id: u8) -> zbus::Result<()>;

    /// Takes a held call off hold, as Hold.
    fn resume(&self, id: u8) -> zbus::Result<()>;

    /// Up to `limit` logged calls with ids below `before` (0 for the newest),
    /// newest first.
    fn list_call_log(&self, before: u64, limit: u32) -> zbus::Result<Vec<LoggedCall>>;

    /// CallLogDeleted follows.
    fn delete_logged_call(&self, id: u64) -> zbus::Result<()>;

    /// A call that ended went into the log.
    #[zbus(signal)]
    fn call_logged(&self, id: u64) -> zbus::Result<()>;

    #[zbus(signal)]
    fn call_log_deleted(&self, id: u64) -> zbus::Result<()>;
}

/// Per-SIM snapshot from `Modem1.SimStates`:
/// `(slot, state, technology, signal, operator, roaming, attached)`.
pub type SimStatusRow = (u8, String, String, u8, String, bool, bool);

/// Read-only view of `org.dmail.Modem1` used by Calls. Intentionally omits
/// `SetSimSlot` so choosing a SIM for a call never switches DDS or mobile data.
#[proxy(
    interface = "org.dmail.Modem1",
    default_service = "org.dmail",
    default_path = "/org/dmail"
)]
pub trait Modem1 {
    #[zbus(property)]
    fn sim_slot(&self) -> zbus::Result<u8>;

    #[zbus(property)]
    fn sim_states(&self) -> zbus::Result<Vec<SimStatusRow>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimInfo {
    pub slot: u8,
    pub state: String,
    pub operator: String,
    pub roaming: bool,
    pub attached: bool,
}

impl SimInfo {
    pub fn registered(&self) -> bool {
        self.state == "registered"
    }
}

/// Keeps valid physical slots (1 or 2), sorted by slot number.
pub fn parse_sim_states(rows: &[SimStatusRow]) -> Vec<SimInfo> {
    let mut sims: Vec<SimInfo> = rows
        .iter()
        .filter(|r| r.0 == 1 || r.0 == 2)
        .map(|r| SimInfo {
            slot: r.0,
            state: r.1.clone(),
            operator: r.4.trim().to_owned(),
            roaming: r.5,
            attached: r.6,
        })
        .collect();
    sims.sort_by_key(|s| s.slot);
    sims
}

pub fn has_dual_sim(sims: &[SimInfo]) -> bool {
    sims.len() >= 2
}

/// Picks the dialer's selected SIM slot without switching DDS: keeps `current`
/// if it is still present, else follows dmail's default `sim_slot`, else falls
/// back to the first present slot or 1.
pub fn default_call_slot(sims: &[SimInfo], sim_slot: u8, current: u8) -> u8 {
    if sims.is_empty() {
        return if sim_slot == 1 || sim_slot == 2 {
            sim_slot
        } else {
            1
        };
    }
    if sims.iter().any(|s| s.slot == current) {
        return current;
    }
    if sims.iter().any(|s| s.slot == sim_slot) {
        return sim_slot;
    }
    sims[0].slot
}

/// Short badge label for a slot (`SIM 1`, or `SIM 1 · Operator` when known).
pub fn sim_badge_label(slot: u8, sims: &[SimInfo]) -> String {
    let op = sims
        .iter()
        .find(|s| s.slot == slot)
        .map(|s| s.operator.trim())
        .unwrap_or("");
    if op.is_empty() {
        format!("SIM {slot}")
    } else {
        let short: String = op.chars().take(10).collect();
        format!("SIM {slot} · {short}")
    }
}

pub fn call_slot_for(call_id: u8, call_slots: &[(u8, u8)]) -> Option<u8> {
    call_slots
        .iter()
        .find(|&&(id, slot)| id == call_id && (slot == 1 || slot == 2))
        .map(|&(_, slot)| slot)
}

/// Whether a `DialOnSlot` error indicates an older `dmail` lacking the method
/// (safe to fall back to `Dial`), as opposed to a real modem/slot error.
pub fn should_fallback_dial(error: &zbus::Error) -> bool {
    let text = error.to_string();
    text.contains("UnknownMethod")
        || text.contains("No such method")
        || text.contains("UnknownInterface")
}

#[proxy(
    interface = "org.callaudio.CallAudio1",
    default_service = "org.callaudio",
    default_path = "/org/callaudio"
)]
pub trait CallAudio1 {
    /// The other side hears nothing; each call starts unmuted.
    #[zbus(property)]
    fn muted(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn set_muted(&self, muted: bool) -> zbus::Result<()>;

    /// The call plays on the loudspeaker, else the earpiece; each call
    /// starts on the earpiece.
    #[zbus(property)]
    fn speaker(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn set_speaker(&self, speaker: bool) -> zbus::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(slot: u8, state: &str, op: &str) -> SimStatusRow {
        (slot, state.into(), "5g".into(), 70, op.into(), false, true)
    }

    #[test]
    fn parses_and_selects_dual_sim_slots() {
        let sims = parse_sim_states(&[
            row(2, "registered", " 中国联通 "),
            row(9, "registered", "ignored"),
            row(1, "searching", "中国移动"),
        ]);
        assert_eq!(sims.len(), 2);
        assert_eq!(sims[0].slot, 1);
        assert!(!sims[0].registered());
        assert_eq!(sims[1].slot, 2);
        assert!(sims[1].registered());
        assert!(has_dual_sim(&sims));

        // Explicit choice is preserved while present.
        assert_eq!(default_call_slot(&sims, 1, 2), 2);
        // Unset choice follows dmail default sim_slot.
        assert_eq!(default_call_slot(&sims, 2, 0), 2);
        // Removed slot falls back to dmail default, then first present.
        let only_two = parse_sim_states(&[row(2, "registered", "CU")]);
        assert!(!has_dual_sim(&only_two));
        assert_eq!(default_call_slot(&only_two, 1, 1), 2);
        // Empty sim_states falls back to sim_slot or 1.
        assert_eq!(default_call_slot(&[], 2, 0), 2);
        assert_eq!(default_call_slot(&[], 0, 0), 1);
    }

    #[test]
    fn formats_badge_and_maps_call_slots() {
        let sims = parse_sim_states(&[
            row(1, "registered", "China Mobile Very Long"),
            row(2, "registered", ""),
        ]);
        assert_eq!(sim_badge_label(1, &sims), "SIM 1 · China Mobi");
        assert_eq!(sim_badge_label(2, &sims), "SIM 2");
        assert_eq!(call_slot_for(129, &[(1, 1), (129, 2)]), Some(2));
        assert_eq!(call_slot_for(5, &[(1, 1), (129, 2)]), None);
    }

    #[test]
    fn falls_back_only_when_dial_on_slot_is_missing() {
        let missing = zbus::Error::MethodError(
            "org.freedesktop.DBus.Error.UnknownMethod".try_into().unwrap(),
            Some("No such method 'DialOnSlot'".into()),
            zbus::message::Message::method_call("/", "Ping")
                .unwrap()
                .build(&())
                .unwrap(),
        );
        let not_ready = zbus::Error::MethodError(
            "org.dmail.Error.NotReady".try_into().unwrap(),
            Some("SIM 2 is not registered".into()),
            zbus::message::Message::method_call("/", "Ping")
                .unwrap()
                .build(&())
                .unwrap(),
        );
        assert!(should_fallback_dial(&missing));
        assert!(!should_fallback_dial(&not_ready));
    }
}
