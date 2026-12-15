use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use super::{Frame, Report};
use crate::config::Timing;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct QualityView {
    pub(crate) local_path_gen: u64,
    pub(crate) remote_path_gen: u64,
    pub(crate) roamed_count: u64,
    pub(crate) spoofed_packets_dropped: u64,
    pub(crate) sample_seq: u64,
    pub(crate) baseline_ready: bool,
    pub(crate) last_sample: Option<Instant>,
    pub(crate) rtt_ms: Option<f64>,
    pub(crate) rtt_var_ms: Option<f64>,
    pub(crate) tx_loss_ppm: Option<u32>,
    pub(crate) rx_loss_ppm: Option<u32>,
}

#[derive(Default)]
struct Window(VecDeque<bool>);

impl Window {
    fn last_lost(&self) -> bool {
        self.0.front().copied().unwrap_or(false)
    }

    fn settle(&mut self, lost: bool, timing: Timing) {
        self.0.push_front(lost);
        self.0.truncate(timing.slow_window);
    }

    fn loss(&self, timing: Timing) -> u32 {
        // Unfilled slots are healthy. A single failure counts only in the slow window.
        let failures = |n| self.0.iter().take(n).filter(|&&lost| lost).count() as u64;
        let slow = 1_000_000 * failures(timing.slow_window) / timing.slow_window as u64;
        let fast = failures(timing.fast_window);
        let weighted = if fast >= 2 {
            750_000 * fast / timing.fast_window as u64
        } else {
            0
        };
        slow.max(weighted) as u32
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Echo(u64),
    Regular(u16),
    Burst,
}

struct Pending {
    kind: Kind,
    seq: u64,
    sent: Instant,
    deadline: Instant,
}

struct Burst {
    remaining: usize,
    next: Instant,
    failed_size: Option<u16>,
    heard_echo: bool,
}

pub(crate) struct Quality {
    timing: Timing,
    pub(crate) view: QualityView,
    origin: Instant,
    echo_seq: u64,
    large_seq: u64,
    next_echo: Instant,
    next_large: Instant,
    pending: Vec<Pending>,
    small: Window,
    large: Window,
    small_settled: usize,
    large_acked: bool,
    ready: bool,
    peer_ready: bool,
    last_report: Option<(u32, u64)>,
    awaiting_path_ack: bool,
    burst: Option<Burst>,
    recheck: Option<u16>,
    cooldown_until: Instant,
}

impl Quality {
    pub(crate) fn new(timing: Timing, view: QualityView, now: Instant) -> Self {
        Self {
            timing,
            view,
            origin: now,
            echo_seq: 0,
            large_seq: 0,
            next_echo: now,
            next_large: now,
            pending: Vec::new(),
            small: Window::default(),
            large: Window::default(),
            small_settled: 0,
            large_acked: false,
            ready: false,
            peer_ready: false,
            last_report: None,
            awaiting_path_ack: false,
            burst: None,
            recheck: None,
            cooldown_until: now,
        }
    }

    fn reset(&mut self, now: Instant) {
        let view = QualityView {
            local_path_gen: self.view.local_path_gen,
            remote_path_gen: self.view.remote_path_gen,
            roamed_count: self.view.roamed_count,
            spoofed_packets_dropped: self.view.spoofed_packets_dropped,
            ..QualityView::default()
        };
        // Never reuse a sequence: a delayed ACK may echo our unchanged local
        // generation while the remote end is switching to a new path.
        *self = Self {
            echo_seq: self.echo_seq,
            large_seq: self.large_seq,
            awaiting_path_ack: self.awaiting_path_ack,
            ..Self::new(self.timing, view, now)
        };
    }

    pub(crate) fn roam(&mut self, count: u64, now: Instant) {
        self.view.local_path_gen += count;
        self.view.roamed_count += count;
        self.reset(now);
        // A request can arrive from the new endpoint before the peer learns
        // our new generation. Only an echoed generation proves it has reset.
        self.awaiting_path_ack = true;
    }

    fn observe_remote(&mut self, generation: u64, now: Instant) -> bool {
        let previous = self.view.remote_path_gen;
        if generation == 0 || generation < previous {
            return false;
        }
        self.view.remote_path_gen = generation;
        if previous != 0 && generation != previous {
            self.reset(now);
        }
        true
    }

    pub(crate) fn timeout(&self) -> Duration {
        // An expired echo may mean the path got slower. Give new probes
        // the initial budget until another echo measures the path.
        if self.small.last_lost() {
            return self.timing.probe_timeout(None);
        }
        self.measured_timeout()
    }

    fn measured_timeout(&self) -> Duration {
        self.timing.probe_timeout(
            self.view
                .rtt_ms
                .map(|ms| Duration::from_secs_f64(ms / 1000.)),
        )
    }

    pub(crate) fn next_wakeup(&self, has_mtu: bool) -> Instant {
        let mut at = self.next_echo;
        if has_mtu {
            at = at.min(self.next_large);
            if let Some(burst) = &self.burst
                && burst.remaining > 0
            {
                at = at.min(burst.next);
            }
        }
        self.pending
            .iter()
            .map(|p| p.deadline)
            .fold(at, Instant::min)
    }

    fn report(&self) -> Report {
        Report {
            loss_ppm: self.view.tx_loss_ppm.unwrap_or_default(),
            ready: self.ready,
        }
    }

    fn peer_report(&mut self, report: Report, order: (u32, u64)) {
        // A valid EchoReq or matching EchoAck proves small packets can reach
        // us even when its report is stale or a path change is unacknowledged.
        if let Some(burst) = &mut self.burst {
            burst.heard_echo = true;
        }
        // Both frame types share the authenticated packet order across rekeys.
        // A reordered report must not overwrite newer quality measurements.
        if self.awaiting_path_ack || self.last_report.is_some_and(|last| order <= last) {
            return;
        }
        self.last_report = Some(order);
        self.view.rx_loss_ppm = Some(report.loss_ppm);
        self.peer_ready = report.ready;
        self.view.baseline_ready |= self.ready && self.peer_ready;
    }

    // Challenges and key confirmations use the same accounting, without
    // moving the periodic heartbeat or invalidating another in-flight echo.
    pub(crate) fn echo(&mut self, now: Instant) -> Frame {
        self.expire(now);
        self.echo_seq += 1;
        let sent_us = now.duration_since(self.origin).as_micros() as u64;
        self.pending.push(Pending {
            kind: Kind::Echo(sent_us),
            seq: self.echo_seq,
            sent: now,
            deadline: now + self.timeout(),
        });
        Frame::EchoReq {
            path_gen: self.view.local_path_gen,
            seq: self.echo_seq,
            sent_us,
            report: self.report(),
        }
    }

    pub(crate) fn poll(&mut self, now: Instant, mtu: Option<u16>) -> Option<Frame> {
        self.expire(now);
        if self.next_echo <= now {
            self.next_echo = now + self.timing.echo;
            return Some(self.echo(now));
        }
        let mtu = mtu?;
        let kind = if let Some(burst) = &mut self.burst
            && burst.remaining > 0
            && burst.next <= now
        {
            burst.remaining -= 1;
            burst.next = now + self.timing.burst_step();
            burst.failed_size = burst.failed_size.filter(|&size| size == mtu);
            Kind::Burst
        } else if self.next_large <= now {
            self.next_large = now + self.timing.large;
            Kind::Regular(mtu)
        } else {
            return None;
        };
        self.large_seq += 1;
        self.pending.push(Pending {
            kind,
            seq: self.large_seq,
            sent: now,
            deadline: now + self.timeout(),
        });
        Some(Frame::LargeProbe {
            path_gen: self.view.local_path_gen,
            seq: self.large_seq,
            size: mtu,
        })
    }

    fn expire(&mut self, now: Instant) {
        while let Some(index) = self.pending.iter().position(|p| p.deadline <= now) {
            self.settle(index, true, now);
        }
    }

    pub(crate) fn take_recheck(&mut self) -> Option<u16> {
        self.recheck.take()
    }

    fn settle(&mut self, index: usize, lost: bool, now: Instant) {
        let probe = self.pending.remove(index);
        match probe.kind {
            Kind::Echo(_) => {
                self.small.settle(lost, self.timing);
                self.small_settled += 1;
                if !lost {
                    let elapsed = now.duration_since(probe.sent);
                    let sample = elapsed.as_secs_f64() * 1000.;
                    // Smoothing a sample outside the old budget could make
                    // the very next echo time out again at the same RTT.
                    let previous = self
                        .view
                        .rtt_ms
                        .filter(|_| elapsed < self.measured_timeout())
                        .unwrap_or(sample);
                    let deviation = self.view.rtt_var_ms.unwrap_or_default();
                    self.view.rtt_ms = Some(previous + (sample - previous) / 8.);
                    self.view.rtt_var_ms = Some((3. * deviation + (sample - previous).abs()) / 4.);
                }
            }
            Kind::Regular(_) | Kind::Burst => {
                self.large.settle(lost, self.timing);
                self.large_acked |= !lost;
                if !lost && let Some(burst) = &mut self.burst {
                    burst.failed_size = None;
                }
                if lost
                    && let Kind::Regular(size) = probe.kind
                    && now >= self.cooldown_until
                {
                    self.burst = Some(Burst {
                        remaining: self.timing.burst,
                        next: now + self.timing.burst_step(),
                        failed_size: Some(size),
                        heard_echo: false,
                    });
                    self.cooldown_until = now + self.timing.burst_cooldown();
                }
            }
        }
        self.view.sample_seq += 1;
        self.view.last_sample = Some(now);
        self.view.tx_loss_ppm = Some(
            self.small
                .loss(self.timing)
                .max(self.large.loss(self.timing)),
        );
        // Wait for every outcome, even when ACKs and deadlines are reordered.
        // The loss above must be visible before PMTU discovery can resume.
        if self.burst.as_ref().is_some_and(|b| b.remaining == 0)
            && !self.pending.iter().any(|p| p.kind == Kind::Burst)
        {
            self.recheck = self
                .burst
                .take()
                .filter(|b| b.heard_echo)
                .and_then(|b| b.failed_size);
        }
        self.ready |= self.small_settled >= 3 && self.large_acked && self.burst.is_none();
        self.view.baseline_ready |= self.ready && self.peer_ready;
    }

    pub(crate) fn receive(
        &mut self,
        frame: Frame,
        order: (u32, u64),
        now: Instant,
    ) -> Option<Frame> {
        self.expire(now);
        let local = self.view.local_path_gen;
        match frame {
            Frame::EchoReq {
                path_gen,
                seq,
                sent_us,
                report,
            } => {
                if !self.observe_remote(path_gen, now) {
                    return None;
                }
                self.peer_report(report, order);
                Some(Frame::EchoAck {
                    echoed_path_gen: path_gen,
                    responder_path_gen: local,
                    seq,
                    sent_us,
                    report: self.report(),
                })
            }
            Frame::LargeProbe { path_gen, seq, .. } => self
                .observe_remote(path_gen, now)
                .then_some(Frame::LargeAck {
                    echoed_path_gen: path_gen,
                    responder_path_gen: local,
                    seq,
                }),
            Frame::EchoAck {
                echoed_path_gen,
                responder_path_gen,
                seq,
                sent_us,
                report,
            } if echoed_path_gen == local && self.observe_remote(responder_path_gen, now) => {
                let index = self
                    .pending
                    .iter()
                    .position(|p| p.seq == seq && p.kind == Kind::Echo(sent_us))?;
                self.settle(index, false, now);
                self.awaiting_path_ack = false;
                self.peer_report(report, order);
                None
            }
            Frame::LargeAck {
                echoed_path_gen,
                responder_path_gen,
                seq,
            } if echoed_path_gen == local && self.observe_remote(responder_path_gen, now) => {
                let index = self
                    .pending
                    .iter()
                    .position(|p| p.seq == seq && !matches!(p.kind, Kind::Echo(_)))?;
                self.settle(index, false, now);
                None
            }
            _ => None,
        }
    }
}
