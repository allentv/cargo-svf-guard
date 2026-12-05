//! case_11_safe_control_raii — clean, bug-free RAII (negative control).
//!
//! Every allocation is owned by a type whose `Drop` frees it exactly once;
//! there are no raw pointers, no manual frees, and no early returns that
//! can strand ownership. `cargo-svf-guard` must report **zero** diagnostics
//! for this crate — any finding here is a false positive.

/// An event log: the `Vec` buffer owns its allocation and releases it on
/// drop, on every path.
pub struct Session {
    id: u64,
    events: Vec<String>,
}

impl Session {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            events: Vec::new(),
        }
    }

    pub fn record(&mut self, event: &str) {
        self.events.push(event.to_owned());
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn last(&self) -> Option<&str> {
        self.events.last().map(String::as_str)
    }
}

/// Builds a session, records every event, and drops the session before
/// returning: all allocations are freed exactly once on all paths,
/// including the zero-event case.
pub fn audit(id: u64, events: &[&str]) -> usize {
    let mut session = Session::new(id);
    for event in events {
        session.record(event);
    }
    let count = session.event_count();
    drop(session);
    count
}

/// Consumes a session in place — ownership stays with the caller.
pub fn summarize(session: &mut Session) -> String {
    format!("session {} has {} event(s)", session.id(), session.event_count())
}
