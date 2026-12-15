use std::time::{Duration, Instant};

use cryonet_uapi::MtuState;

use super::Frame;
use crate::config::Timing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MtuView {
    pub(crate) pmtu: Option<u16>,
    pub(crate) pmtu_verified: bool,
    pub(crate) state: MtuState,
}

#[derive(Clone, Copy)]
enum State {
    Disabled,
    Searching,
    Confirmed(u16),
    FloorFallback,
}

struct Attempt {
    token: u64,
    size: u16,
    retried: bool,
}

/// Sizes are inner IP bytes throughout. PathSender accounts for the outer
/// IP/UDP and authenticated frame exactly once when computing the ceiling.
pub(crate) struct MtuProber {
    floor: u16,
    ceiling: u16,
    low: Option<u16>,
    high: u16,
    candidate: u16,
    state: State,
    active: Option<Attempt>,
    next: Option<Instant>,
    retry_timeout: Duration,
    recheck: Duration,
}

impl MtuProber {
    pub(crate) fn new(
        timing: Timing,
        enabled: bool,
        floor: u16,
        ceiling: u16,
        now: Instant,
    ) -> Self {
        let floor = floor.min(ceiling);
        Self {
            floor,
            ceiling,
            low: None,
            high: ceiling,
            candidate: ceiling,
            state: if enabled {
                State::Searching
            } else {
                State::Disabled
            },
            active: None,
            next: enabled.then_some(now),
            retry_timeout: timing.probe_timeout(None),
            recheck: timing.large * 6,
        }
    }

    pub(crate) fn view(&self) -> MtuView {
        let (pmtu, state) = match self.state {
            State::Disabled => (Some(self.ceiling), MtuState::Off),
            State::Searching => (None, MtuState::Searching),
            State::Confirmed(size) => (Some(size), MtuState::Confirmed),
            State::FloorFallback => (Some(self.floor), MtuState::FloorFallback),
        };
        MtuView {
            pmtu,
            pmtu_verified: matches!(self.state, State::Confirmed(_)),
            state,
        }
    }

    pub(crate) fn limit(&self) -> u16 {
        self.view().pmtu.unwrap_or(if self.high == self.ceiling {
            self.ceiling
        } else {
            self.low.unwrap_or(self.floor)
        })
    }

    // Disabled uses the configured ceiling. Only Searching has no published
    // MTU, so keep the applied value within the new path's hard ceiling
    // without advertising a temporary search bound to the kernel.
    pub(crate) fn target_mtu(&self, applied_mtu: u16) -> u16 {
        self.view().pmtu.unwrap_or(applied_mtu.min(self.ceiling))
    }

    pub(crate) fn start_recheck(&mut self, size: u16, now: Instant) {
        if matches!(self.state, State::Confirmed(mtu) if mtu == size && mtu > self.floor)
            && self.active.is_none()
            && self.next.is_some_and(|next| next > now)
        {
            // A successful recheck finishes immediately. A timeout follows
            // the same retry and shrink procedure as a periodic check.
            self.high = size;
            self.candidate = size;
            self.next = Some(now);
        }
    }

    pub(crate) fn next_wakeup(&self) -> Option<Instant> {
        self.next
    }

    pub(crate) fn poll(&mut self, now: Instant, timeout: Duration) -> Option<Frame> {
        if now < self.next? {
            return None;
        }
        let mut retried = false;
        if let Some(attempt) = self.active.take() {
            if attempt.retried {
                self.reject(attempt.size, now);
                if now < self.next? {
                    return None;
                }
            } else {
                retried = true;
            }
        }
        let token = rand::random();
        let size = self.candidate;
        self.active = Some(Attempt {
            token,
            size,
            retried,
        });
        // A PMTU probe can be the first packet to encounter a higher RTT.
        self.next = Some(now + if retried { self.retry_timeout } else { timeout });
        Some(Frame::Probe { token, size })
    }

    pub(crate) fn ack(&mut self, token: u64, size: u16, now: Instant) {
        if self
            .active
            .as_ref()
            .is_some_and(|p| p.token == token && p.size == size)
        {
            self.active = None;
            self.low = Some(size);
            if matches!(self.state, State::FloorFallback) {
                self.state = State::Confirmed(size);
            }
            self.advance(size, now);
        }
    }

    pub(crate) fn too_big(&mut self, size: u16, now: Instant) {
        if !matches!(self.state, State::Disabled | State::FloorFallback) {
            self.active = None;
            self.reject(size, now);
        }
    }

    fn reject(&mut self, size: u16, now: Instant) {
        if size <= self.floor {
            self.low = None;
            self.finish(State::FloorFallback, now);
            return;
        }
        self.high = self.high.min(size - 1);
        if self.low.is_some_and(|low| size <= low) {
            self.low = None;
            self.state = State::Searching;
        }
        // Recheck the current limit before lowering it after a failed growth
        // probe. A new search must verify the floor before any bisection.
        match self.low {
            Some(low) if size != self.ceiling => self.advance(low, now),
            _ => {
                self.candidate = self.low.unwrap_or(self.floor);
                self.next = Some(now);
            }
        }
    }

    fn advance(&mut self, low: u16, now: Instant) {
        if low == self.high {
            self.finish(State::Confirmed(low), now);
        } else {
            self.candidate = low + (self.high - low).div_ceil(2);
            self.next = Some(now);
        }
    }

    fn finish(&mut self, state: State, now: Instant) {
        self.state = state;
        self.high = self.ceiling;
        self.candidate = match state {
            State::FloorFallback => self.floor,
            _ => self.ceiling,
        };
        self.next = Some(now + self.recheck);
    }
}
