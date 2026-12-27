//! Network change notifications on Fuchsia.
//!
//! A background thread watches `fuchsia.net.interfaces.State` over a Zircon
//! channel and turns interface change events into [`NetworkMessage::Change`]
//! messages for the actor. If the component does not have access to the
//! protocol, the monitor logs a warning and otherwise behaves like the noop
//! monitor. If a watcher that was working gets closed (for example because the
//! netstack dropped a slow client), it reconnects with exponential backoff.
//!
//! The Rust FIDL bindings for `fuchsia.net.interfaces` live in the Fuchsia
//! tree, not on crates.io, so the two messages the backend needs
//! (`State.GetWatcher` and `Watcher.Watch`) and the response event kind are
//! encoded and decoded by hand in this module.

use std::time::Duration;

#[cfg(fuchsia)]
mod monitor;
#[cfg(fuchsia)]
pub(super) use monitor::{Error, RouteMonitor};

/// FIDL method ordinal for `fuchsia.net.interfaces/State.GetWatcher`.
///
/// SHA-256 of the selector `fuchsia.net.interfaces/State.GetWatcher`, with the
/// top bit cleared, per RFC-0029 and RFC-0120.
const GET_WATCHER_ORDINAL: u64 = 5_756_202_622_262_852_323;
/// FIDL method ordinal for `fuchsia.net.interfaces/Watcher.Watch`.
const WATCH_ORDINAL: u64 = 6_126_979_800_581_992_179;

const FIDL_MAGIC_NUMBER_INITIAL: u8 = 1;
const FIDL_AT_REST_FLAGS_V2: [u8; 2] = 2u16.to_le_bytes();
const FIDL_TXID_NO_RESPONSE: u32 = 0;
/// Presence indicator for a present out-of-line/vector object on the wire.
const FIDL_ALLOC_PRESENT_U64: u64 = u64::MAX;
/// Presence indicator for a present handle on the wire.
const FIDL_HANDLE_PRESENT: u32 = u32::MAX;

/// Event ordinal for `Event.existing`.
const EVENT_EXISTING: u64 = 1;
/// Event ordinal for `Event.added`.
const EVENT_ADDED: u64 = 2;
/// Event ordinal for `Event.removed`.
const EVENT_REMOVED: u64 = 3;
/// Event ordinal for `Event.changed`.
const EVENT_CHANGED: u64 = 4;
/// Event ordinal for `Event.idle`.
const EVENT_IDLE: u64 = 5;

/// Initial delay before reconnecting a watcher that previously worked.
const INITIAL_BACKOFF: Duration = Duration::from_millis(50);
/// Maximum delay between reconnect attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// A single event returned by `fuchsia.net.interfaces/Watcher.Watch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchEvent {
    Existing,
    Added,
    Removed,
    Changed,
    Idle,
}

impl WatchEvent {
    /// Whether this event means an interface or its addresses may have changed.
    fn triggers_change(self) -> bool {
        matches!(
            self,
            WatchEvent::Added | WatchEvent::Removed | WatchEvent::Changed
        )
    }
}

/// Builds a FIDL v3 transactional message header.
fn transaction_header(txid: u32, ordinal: u64) -> [u8; 16] {
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(&txid.to_le_bytes());
    header[4..6].copy_from_slice(&FIDL_AT_REST_FLAGS_V2);
    // Dynamic flags are zero for strict methods.
    header[7] = FIDL_MAGIC_NUMBER_INITIAL;
    header[8..].copy_from_slice(&ordinal.to_le_bytes());
    header
}

/// Encodes the one-way `fuchsia.net.interfaces/State.GetWatcher` request.
///
/// The request body is a `StateGetWatcherRequest` struct with an empty
/// `WatcherOptions` table (encoded as a zero-length vector of envelopes) and
/// the `Watcher` server endpoint handle. The handle itself is passed out of
/// band in the `zx_channel_write` handle vector.
fn get_watcher_request() -> [u8; 40] {
    let mut message = [0u8; 40];
    message[..16].copy_from_slice(&transaction_header(
        FIDL_TXID_NO_RESPONSE,
        GET_WATCHER_ORDINAL,
    ));

    // options table: count = 0, data = FIDL_ALLOC_PRESENT.
    message[24..32].copy_from_slice(&FIDL_ALLOC_PRESENT_U64.to_le_bytes());

    // watcher: server_end handle presence indicator, followed by padding.
    message[32..36].copy_from_slice(&FIDL_HANDLE_PRESENT.to_le_bytes());
    message
}

/// Encodes a two-way `fuchsia.net.interfaces/Watcher.Watch` request.
///
/// `Watch` takes no arguments, so the message consists of the header only.
fn watch_request(txid: u32) -> [u8; 16] {
    transaction_header(txid, WATCH_ORDINAL)
}

/// Parses a `Watcher.Watch` response and returns the event kind.
///
/// Only the event kind is decoded; the event payload is not needed because any
/// interface change triggers a fresh [`crate::interfaces::State::new`] read.
fn parse_watch_event(message: &[u8], expected_txid: u32) -> Option<WatchEvent> {
    if message.len() < 32 {
        return None;
    }
    let txid = u32::from_le_bytes(message[..4].try_into().ok()?);
    let at_rest_flags = u16::from_le_bytes(message[4..6].try_into().ok()?);
    let magic = message[7];
    let ordinal = u64::from_le_bytes(message[8..16].try_into().ok()?);
    if txid != expected_txid
        || magic != FIDL_MAGIC_NUMBER_INITIAL
        || at_rest_flags & u16::from_le_bytes(FIDL_AT_REST_FLAGS_V2) == 0
        || ordinal != WATCH_ORDINAL
    {
        return None;
    }

    let kind = u64::from_le_bytes(message[16..24].try_into().ok()?);
    match kind {
        EVENT_EXISTING => Some(WatchEvent::Existing),
        EVENT_ADDED => Some(WatchEvent::Added),
        EVENT_REMOVED => Some(WatchEvent::Removed),
        EVENT_CHANGED => Some(WatchEvent::Changed),
        EVENT_IDLE => Some(WatchEvent::Idle),
        _ => None,
    }
}

/// Returns the next valid user-space transaction ID for a two-way call.
fn next_txid(txid: u32) -> u32 {
    let next = txid.wrapping_add(1) & 0x7fff_ffff;
    if next == 0 { 1 } else { next }
}

/// Doubles the reconnect backoff, capped at [`MAX_BACKOFF`].
fn next_backoff(current: Duration) -> Duration {
    current.saturating_mul(2).min(MAX_BACKOFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(txid: u32, ordinal: u64, kind: u64) -> [u8; 32] {
        let mut message = [0u8; 32];
        message[..16].copy_from_slice(&transaction_header(txid, ordinal));
        message[16..24].copy_from_slice(&kind.to_le_bytes());
        // A zero envelope is enough: only the event kind is read.
        message
    }

    #[test]
    fn test_get_watcher_request_encoding() {
        let expected = [
            0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01, 0xe3, 0x3a, 0x26, 0x8b, 0xc9, 0x23,
            0xe2, 0x4f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(get_watcher_request(), expected);
    }

    #[test]
    fn test_watch_request_encoding() {
        let expected = [
            0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01, 0xf3, 0xee, 0xae, 0x9f, 0xaa, 0x67,
            0x07, 0x55,
        ];
        assert_eq!(watch_request(1), expected);
    }

    #[test]
    fn test_parse_watch_event_kinds() {
        for (kind, expected) in [
            (EVENT_EXISTING, WatchEvent::Existing),
            (EVENT_ADDED, WatchEvent::Added),
            (EVENT_REMOVED, WatchEvent::Removed),
            (EVENT_CHANGED, WatchEvent::Changed),
            (EVENT_IDLE, WatchEvent::Idle),
        ] {
            let message = response(1, WATCH_ORDINAL, kind);
            assert_eq!(parse_watch_event(&message, 1), Some(expected));
        }
    }

    #[test]
    fn test_watch_event_triggers_change() {
        assert!(!WatchEvent::Existing.triggers_change());
        assert!(WatchEvent::Added.triggers_change());
        assert!(WatchEvent::Removed.triggers_change());
        assert!(WatchEvent::Changed.triggers_change());
        assert!(!WatchEvent::Idle.triggers_change());
    }

    #[test]
    fn test_parse_watch_event_rejects_invalid_messages() {
        let valid = response(7, WATCH_ORDINAL, EVENT_CHANGED);
        assert_eq!(parse_watch_event(&valid, 7), Some(WatchEvent::Changed));

        // Wrong transaction id.
        assert_eq!(parse_watch_event(&valid, 8), None);
        // Short buffer.
        assert_eq!(parse_watch_event(&valid[..31], 7), None);
        // Wrong magic number.
        let mut bad = valid;
        bad[7] = 0;
        assert_eq!(parse_watch_event(&bad, 7), None);
        // Missing v2 at-rest flag.
        let mut bad = valid;
        bad[4] = 0;
        bad[5] = 0;
        assert_eq!(parse_watch_event(&bad, 7), None);
        // Wrong ordinal.
        let mut bad = valid;
        bad[8..16].copy_from_slice(&GET_WATCHER_ORDINAL.to_le_bytes());
        assert_eq!(parse_watch_event(&bad, 7), None);
        // Unknown event kind.
        let bad = response(7, WATCH_ORDINAL, 6);
        assert_eq!(parse_watch_event(&bad, 7), None);
        // Epitaph ordinal is not a Watch response.
        let bad = response(7, u64::MAX, EVENT_CHANGED);
        assert_eq!(parse_watch_event(&bad, 7), None);
    }

    #[test]
    fn test_next_txid() {
        assert_eq!(next_txid(1), 2);
        assert_eq!(next_txid(0x7fff_fffe), 0x7fff_ffff);
        assert_eq!(next_txid(0x7fff_ffff), 1);
    }

    #[test]
    fn test_next_backoff() {
        assert_eq!(next_backoff(INITIAL_BACKOFF), INITIAL_BACKOFF * 2);
        assert_eq!(next_backoff(MAX_BACKOFF), MAX_BACKOFF);
        assert_eq!(next_backoff(MAX_BACKOFF / 2), MAX_BACKOFF);
        assert_eq!(next_backoff(Duration::ZERO), Duration::ZERO);
    }
}
