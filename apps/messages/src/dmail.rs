//! dmail's `org.dmail.Messages1`, the phone's SMS store and sending, and the
//! modem state from `org.dmail.Modem1`. See Phonewave's
//! services/modem/dmail/DESIGN.md.

use zbus::proxy;

/// Peer; the last message's text, time and whether it was outgoing; the unread
/// count.
pub type ConversationRow = (String, String, i64, bool, u32);
/// Id, outgoing, text, time and state: received; or sending, sent, failed,
/// delivered, undelivered or expired.
pub type MessageRow = (u64, bool, String, i64, String);
/// A search hit: the peer, then the message as in `MessageRow`.
pub type FoundRow = (String, u64, bool, String, i64, String);
/// A message from a blocked sender: id, sender, text, time.
pub type BlockedRow = (u64, String, String, i64);
/// A message's attachment: content type, file name, size.
pub type PartRow = (String, String, u64);
/// An attachment in a conversation: message id, index among its message's
/// attachments, content type, file name, size.
pub type ConversationPartRow = (u64, u32, String, String, u64);

#[proxy(
    interface = "org.dmail.Messages1",
    default_service = "org.dmail",
    default_path = "/org/dmail"
)]
pub trait Messages1 {
    /// Whether sent messages ask the network for delivery reports.
    #[zbus(property)]
    fn delivery_reports(&self) -> zbus::Result<bool>;

    /// Saved; applies to messages sent from then on.
    fn set_delivery_reports(&self, enabled: bool) -> zbus::Result<()>;

    /// Newest first, archived ones left out.
    fn list_conversations(&self) -> zbus::Result<Vec<ConversationRow>>;

    /// The archived conversations, newest first.
    fn list_archived_conversations(&self) -> zbus::Result<Vec<ConversationRow>>;

    /// Up to `limit` messages older than `before` (0 for the newest), newest
    /// first.
    fn list_messages(&self, peer: &str, before: i64, limit: u32) -> zbus::Result<Vec<MessageRow>>;

    /// `(id, slot)` pairs matching `ListMessages` filtering and paging.
    fn list_message_slots(
        &self,
        peer: &str,
        before: i64,
        limit: u32,
    ) -> zbus::Result<Vec<(u64, u8)>>;

    /// Stores the message as sending and returns its id; MessageChanged
    /// follows.
    fn send(&self, peer: &str, text: &str) -> zbus::Result<u64>;

    /// Sends on an explicit 1-based SIM slot without switching the default SIM
    /// or DDS. Returns an error without storing when that slot is not ready.
    fn send_on_slot(&self, peer: &str, text: &str, slot: u8) -> zbus::Result<u64>;

    /// ConversationRead follows.
    fn mark_read(&self, peer: &str) -> zbus::Result<()>;

    /// A message in a conversation or in the blocked folder.
    fn delete(&self, id: u64) -> zbus::Result<()>;

    /// ConversationDeleted follows.
    fn delete_conversation(&self, peer: &str) -> zbus::Result<()>;

    /// ConversationArchived follows. A new message brings it back.
    fn set_archived(&self, peer: &str, archived: bool) -> zbus::Result<()>;

    /// Messages with a word starting with each word of `text`, newest first.
    fn search(&self, text: &str, limit: u32) -> zbus::Result<Vec<FoundRow>>;

    /// BlockedChanged follows.
    fn block(&self, number: &str) -> zbus::Result<()>;

    /// The sender's messages go back to its conversation, read.
    /// BlockedChanged follows.
    fn unblock(&self, number: &str) -> zbus::Result<()>;

    fn list_blocked(&self) -> zbus::Result<Vec<String>>;

    /// The blocked folder, newest first, older than `before` (0 for the
    /// newest).
    fn list_blocked_messages(&self, before: i64, limit: u32) -> zbus::Result<Vec<BlockedRow>>;

    /// A message's attachments (an MMS's pictures), in order; none for SMS.
    fn list_parts(&self, id: u64) -> zbus::Result<Vec<PartRow>>;

    /// Every attachment in the conversation with `peer`.
    fn list_conversation_parts(&self, peer: &str) -> zbus::Result<Vec<ConversationPartRow>>;

    /// The attachment at `index` in ListParts, opened read-only.
    fn open_part(&self, id: u64, index: u32) -> zbus::Result<zbus::zvariant::OwnedFd>;

    #[zbus(signal)]
    fn message_received(&self, id: u64, peer: String) -> zbus::Result<()>;

    #[zbus(signal)]
    fn message_changed(&self, id: u64, state: String) -> zbus::Result<()>;

    #[zbus(signal)]
    fn conversation_read(&self, peer: String) -> zbus::Result<()>;

    #[zbus(signal)]
    fn conversation_deleted(&self, peer: String) -> zbus::Result<()>;

    #[zbus(signal)]
    fn conversation_archived(&self, peer: String, archived: bool) -> zbus::Result<()>;

    #[zbus(signal)]
    fn blocked_changed(&self) -> zbus::Result<()>;
}

/// Per-SIM snapshot from `Modem1.SimStates`:
/// `(slot, state, technology, signal, operator, roaming, attached)`.
pub type SimStatusRow = (u8, String, String, u8, String, bool, bool);

#[proxy(
    interface = "org.dmail.Modem1",
    default_service = "org.dmail",
    default_path = "/org/dmail"
)]
pub trait Modem1 {
    /// off, starting, no-sim, locked, searching, registered or failed. Only
    /// `registered` sends.
    #[zbus(property)]
    fn state(&self) -> zbus::Result<String>;

    /// The SIM for SMS and data, 1 or 2.
    #[zbus(property)]
    fn sim_slot(&self) -> zbus::Result<u8>;

    /// Per-slot standby registration states exposed by DSDS-aware dmail.
    #[zbus(property)]
    fn sim_states(&self) -> zbus::Result<Vec<SimStatusRow>>;

    /// Saved and applied at once.
    fn set_sim_slot(&self, slot: u8) -> zbus::Result<()>;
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

/// Resolves the effective SIM slot for a thread without touching DDS: uses
/// the thread's explicit pick while present, else dmail's `sim_slot`, else
/// the first present slot or 1.
pub fn effective_send_slot(sims: &[SimInfo], sim_slot: u8, chosen: Option<u8>) -> u8 {
    if let Some(slot) = chosen
        && (slot == 1 || slot == 2)
        && (sims.is_empty() || sims.iter().any(|s| s.slot == slot))
    {
        return slot;
    }
    if (sim_slot == 1 || sim_slot == 2)
        && (sims.is_empty() || sims.iter().any(|s| s.slot == sim_slot))
    {
        return sim_slot;
    }
    sims.first().map_or(1, |s| s.slot)
}

/// Returns the next present slot when cycling the composer's SIM badge.
pub fn next_send_slot(sims: &[SimInfo], current: u8) -> u8 {
    if sims.len() < 2 {
        return current;
    }
    let idx = sims.iter().position(|s| s.slot == current).unwrap_or(0);
    sims[(idx + 1) % sims.len()].slot
}

/// State string to validate before sending: checks the chosen slot's entry in
/// `sim_states` when available, else falls back to legacy `Modem1.State`.
pub fn send_state_for_slot<'a>(
    sims: &'a [SimInfo],
    slot: u8,
    fallback_modem_state: &'a str,
) -> &'a str {
    if let Some(info) = sims.iter().find(|s| s.slot == slot) {
        return info.state.as_str();
    }
    fallback_modem_state
}

/// Short badge label for the composer (`SIM 1`, or `SIM 1 · Operator`).
pub fn sim_badge_label(slot: u8, sims: &[SimInfo]) -> String {
    let op = sims
        .iter()
        .find(|s| s.slot == slot)
        .map(|s| s.operator.trim())
        .unwrap_or("");
    if op.is_empty() {
        format!("SIM {slot}")
    } else {
        let short: String = op.chars().take(6).collect();
        format!("SIM {slot} · {short}")
    }
}

/// Pure sending eligibility check for a given modem/slot state string.
/// Returns `None` when sending is allowed, else `(kind, english_reason)`.
pub fn send_block_reason(state: &str) -> Option<(SendBlock, &'static str)> {
    match state {
        "registered" => None,
        "no-sim" => Some((SendBlock::Sim, "No SIM card")),
        "locked" => Some((SendBlock::Lock, "The SIM is locked")),
        "failed" => Some((SendBlock::Alert, "The modem is not working")),
        _ => Some((SendBlock::Network, "No mobile network")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendBlock {
    Sim,
    Lock,
    Alert,
    Network,
}

/// Whether a `SendOnSlot` failure means an older `dmail` lacking the method
/// (safe to fall back to `Send`). Real modem/slot errors never fall back so a
/// message is never silently routed through the wrong SIM.
pub fn should_fallback_send(error: &zbus::Error) -> bool {
    let text = error.to_string();
    text.contains("UnknownMethod")
        || text.contains("No such method")
        || text.contains("UnknownInterface")
}

/// Reads `(id, slot)` pairs for a page of messages, returning an empty list
/// when talking to an older `dmail` that lacks `ListMessageSlots`.
pub async fn message_slots_or_empty(
    dmail: &Messages1Proxy<'_>,
    peer: &str,
    before: i64,
    limit: u32,
) -> Vec<(u64, u8)> {
    dmail
        .list_message_slots(peer, before, limit)
        .await
        .unwrap_or_default()
}

/// Resolves the target SIM slot for retrying a failed message: prefers the
/// original slot recorded for that message (even if that SIM is currently
/// absent or unregistered so we never silently misroute to the other SIM),
/// falling back to the conversation/default slot only when no slot was recorded.
pub fn retry_send_slot(
    recorded_slot: Option<u8>,
    sims: &[SimInfo],
    default_slot: u8,
    thread_slot: Option<u8>,
) -> u8 {
    match recorded_slot {
        Some(slot) if slot == 1 || slot == 2 => slot,
        _ => effective_send_slot(sims, default_slot, thread_slot),
    }
}

pub async fn send_on_slot_with_fallback(
    dmail: &Messages1Proxy<'_>,
    peer: &str,
    text: &str,
    slot: u8,
) -> zbus::Result<u64> {
    match dmail.send_on_slot(peer, text, slot).await {
        Ok(id) => Ok(id),
        Err(error) if should_fallback_send(&error) => dmail.send(peer, text).await,
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(slot: u8, state: &str, op: &str) -> SimStatusRow {
        (slot, state.into(), "5g".into(), 65, op.into(), false, true)
    }

    #[test]
    fn cannot_send_checks_selected_sim_not_only_primary() {
        let sims = parse_sim_states(&[
            row(1, "searching", "中国移动"),
            row(2, "registered", "中国联通"),
        ]);
        // Primary SIM 1 has no service -> blocked; SIM 2 is registered -> allowed!
        let s1 = send_state_for_slot(&sims, 1, "searching");
        let s2 = send_state_for_slot(&sims, 2, "searching");
        assert_eq!(
            send_block_reason(s1),
            Some((SendBlock::Network, "No mobile network"))
        );
        assert_eq!(send_block_reason(s2), None);

        // Legacy dmail (empty sim_states) falls back to Modem1.State.
        assert_eq!(send_state_for_slot(&[], 2, "registered"), "registered");
        assert_eq!(send_block_reason(send_state_for_slot(&[], 2, "locked")), Some((SendBlock::Lock, "The SIM is locked")));
    }

    #[test]
    fn resolves_and_cycles_per_thread_slot() {
        let sims = parse_sim_states(&[row(1, "registered", "CMCC"), row(2, "registered", "CU")]);
        assert!(has_dual_sim(&sims));
        assert_eq!(effective_send_slot(&sims, 1, None), 1);
        assert_eq!(effective_send_slot(&sims, 1, Some(2)), 2);
        assert_eq!(next_send_slot(&sims, 1), 2);
        assert_eq!(next_send_slot(&sims, 2), 1);
        assert_eq!(sim_badge_label(1, &sims), "SIM 1 · CMCC");
        let only_two = parse_sim_states(&[row(2, "registered", "")]);
        assert!(!has_dual_sim(&only_two));
        assert_eq!(effective_send_slot(&only_two, 1, Some(1)), 2);
        assert_eq!(sim_badge_label(2, &only_two), "SIM 2");
    }

    #[test]
    fn falls_back_only_when_send_on_slot_is_missing() {
        let missing = zbus::Error::MethodError(
            "org.freedesktop.DBus.Error.UnknownMethod".try_into().unwrap(),
            Some("No such method 'SendOnSlot'".into()),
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
        assert!(should_fallback_send(&missing));
        assert!(!should_fallback_send(&not_ready));
    }

    #[test]
    fn retry_keeps_original_message_slot_over_thread_and_default() {
        let both = parse_sim_states(&[row(1, "registered", "CMCC"), row(2, "registered", "CU")]);
        // After restart (thread_slot = None, default = SIM 1), retrying a SIM 2 message stays on SIM 2.
        assert_eq!(retry_send_slot(Some(2), &both, 1, None), 2);
        // Even if the composer was switched to SIM 1, retrying a SIM 2 message stays on SIM 2.
        assert_eq!(retry_send_slot(Some(2), &both, 1, Some(1)), 2);
        // Even if SIM 2 is currently absent, keep SIM 2 so caller blocks instead of misrouting to SIM 1.
        let only_one = parse_sim_states(&[row(1, "registered", "CMCC")]);
        assert_eq!(retry_send_slot(Some(2), &only_one, 1, Some(1)), 2);
        // Without a recorded slot (legacy dmail), fall back to thread/default slot.
        assert_eq!(retry_send_slot(None, &both, 1, Some(2)), 2);
        assert_eq!(retry_send_slot(None, &both, 1, None), 1);
        assert_eq!(retry_send_slot(Some(0), &both, 2, None), 2);
    }
}
