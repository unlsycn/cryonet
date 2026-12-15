//! In-band frames. The authenticated InnerFrameKind already distinguishes
//! these from IP packets. All integer fields use network byte order.
mod mtu;
mod quality;

use bytes::{Buf, BufMut, Bytes, BytesMut};
pub(super) use mtu::{MtuProber, MtuView};
pub(super) use quality::{Quality, QualityView};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Report {
    loss_ppm: u32,
    ready: bool,
}

impl Report {
    fn write(self, buf: &mut BytesMut) {
        buf.put_u32(self.loss_ppm);
        buf.put_u8(u8::from(self.ready));
    }

    fn read(buf: &mut &[u8]) -> Option<Self> {
        let loss_ppm = buf.try_get_u32().ok()?;
        let ready = buf.try_get_u8().ok()?;
        (loss_ppm <= 1_000_000 && ready <= 1).then_some(Self {
            loss_ppm,
            ready: ready == 1,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Frame {
    Probe {
        token: u64,
        size: u16,
    },
    Ack {
        token: u64,
        size: u16,
    },
    EchoReq {
        path_gen: u64,
        seq: u64,
        sent_us: u64,
        report: Report,
    },
    EchoAck {
        echoed_path_gen: u64,
        responder_path_gen: u64,
        seq: u64,
        sent_us: u64,
        report: Report,
    },
    LargeProbe {
        path_gen: u64,
        seq: u64,
        size: u16,
    },
    LargeAck {
        echoed_path_gen: u64,
        responder_path_gen: u64,
        seq: u64,
    },
}

impl Frame {
    pub(super) fn encode(self) -> Bytes {
        let mut buf = BytesMut::new();
        match self {
            Self::Probe { token, size } => {
                buf.put_u8(1);
                buf.put_u64(token);
                buf.resize(size.into(), 0);
            }
            Self::Ack { token, size } => {
                buf.put_u8(2);
                buf.put_u64(token);
                buf.put_u16(size);
            }
            Self::EchoReq {
                path_gen,
                seq,
                sent_us,
                report,
            } => {
                buf.put_u8(3);
                buf.put_u64(path_gen);
                buf.put_u64(seq);
                buf.put_u64(sent_us);
                report.write(&mut buf);
            }
            Self::EchoAck {
                echoed_path_gen,
                responder_path_gen,
                seq,
                sent_us,
                report,
            } => {
                buf.put_u8(4);
                buf.put_u64(echoed_path_gen);
                buf.put_u64(responder_path_gen);
                buf.put_u64(seq);
                buf.put_u64(sent_us);
                report.write(&mut buf);
            }
            Self::LargeProbe {
                path_gen,
                seq,
                size,
            } => {
                buf.put_u8(5);
                buf.put_u64(path_gen);
                buf.put_u64(seq);
                buf.resize(size.into(), 0);
            }
            Self::LargeAck {
                echoed_path_gen,
                responder_path_gen,
                seq,
            } => {
                buf.put_u8(6);
                buf.put_u64(echoed_path_gen);
                buf.put_u64(responder_path_gen);
                buf.put_u64(seq);
            }
        }
        buf.freeze()
    }

    pub(super) fn parse(mut data: &[u8]) -> Option<Self> {
        // Echo the actual received length so truncated probes cannot raise PMTU.
        let size = u16::try_from(data.len()).ok()?;
        let frame = match data.try_get_u8().ok()? {
            1 => {
                return Some(Self::Probe {
                    token: data.try_get_u64().ok()?,
                    size,
                });
            }
            2 => Self::Ack {
                token: data.try_get_u64().ok()?,
                size: data.try_get_u16().ok()?,
            },
            3 => Self::EchoReq {
                path_gen: data.try_get_u64().ok()?,
                seq: data.try_get_u64().ok()?,
                sent_us: data.try_get_u64().ok()?,
                report: Report::read(&mut data)?,
            },
            4 => Self::EchoAck {
                echoed_path_gen: data.try_get_u64().ok()?,
                responder_path_gen: data.try_get_u64().ok()?,
                seq: data.try_get_u64().ok()?,
                sent_us: data.try_get_u64().ok()?,
                report: Report::read(&mut data)?,
            },
            5 => {
                return Some(Self::LargeProbe {
                    path_gen: data.try_get_u64().ok()?,
                    seq: data.try_get_u64().ok()?,
                    size,
                });
            }
            6 => Self::LargeAck {
                echoed_path_gen: data.try_get_u64().ok()?,
                responder_path_gen: data.try_get_u64().ok()?,
                seq: data.try_get_u64().ok()?,
            },
            _ => return None,
        };
        data.is_empty().then_some(frame)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::config::Timing;

    fn endpoint(generation: u64, now: Instant, timing: Timing) -> Quality {
        Quality::new(
            timing,
            QualityView {
                local_path_gen: generation,
                ..QualityView::default()
            },
            now,
        )
    }

    #[derive(Default)]
    struct Wire(u64);

    impl Wire {
        fn order(&mut self) -> (u32, u64) {
            self.0 += 1;
            (1, self.0)
        }

        fn transfer(
            &mut self,
            sender: &mut Quality,
            receiver: &mut Quality,
            now: Instant,
            lose_large: bool,
        ) -> usize {
            let mut large = 0;
            while let Some(frame) = sender.poll(now, Some(1443)) {
                let bytes = frame.encode();
                if matches!(frame, Frame::LargeProbe { .. }) {
                    assert_eq!(bytes.len(), 1443);
                    large += 1;
                    if lose_large {
                        continue;
                    }
                }
                let reply = receiver
                    .receive(Frame::parse(&bytes).unwrap(), self.order(), now)
                    .unwrap();
                sender.receive(Frame::parse(&reply.encode()).unwrap(), self.order(), now);
            }
            large
        }
    }

    #[test]
    fn large_probes_match_the_supplied_inner_mtu() {
        let now = Instant::now();
        for mtu in [1360, 1423] {
            let mut quality = endpoint(1, now, Timing::default());
            let probe = std::iter::from_fn(|| quality.poll(now, Some(mtu)))
                .find(|f| matches!(f, Frame::LargeProbe { .. }))
                .unwrap();
            assert_eq!(probe.encode().len(), usize::from(mtu));
        }
    }

    #[test]
    fn a_higher_rtt_costs_one_echo_and_does_not_freeze_the_estimate() {
        let timing = Timing::default();
        let start = Instant::now();
        let mut a = endpoint(1, start, timing);
        let mut b = endpoint(9, start, timing);
        let mut wire = Wire::default();
        for (n, ms) in [2, 600, 600, 600].into_iter().enumerate() {
            let now = start + timing.echo * n as u32;
            let ack = b.receive(a.echo(now), wire.order(), now).unwrap();
            a.receive(ack, wire.order(), now + Duration::from_millis(ms));
        }
        assert_eq!(a.view.rtt_ms, Some(600.));
        assert_eq!(a.view.tx_loss_ppm, Some(31_250));
    }

    #[test]
    fn large_black_hole_is_reported_in_both_directions_even_during_warmup() {
        let start = Instant::now();
        let timing = Timing {
            echo: Duration::from_millis(400),
            large: Duration::from_secs(1),
            ..Timing::default()
        };
        let mut a = endpoint(1, start, timing);
        let mut b = endpoint(9, start, timing);
        let mut wire = Wire::default();
        let mut large = 0;
        let mut now = start;
        while now <= start + timing.echo * 2 {
            large += wire.transfer(&mut a, &mut b, now, true);
            wire.transfer(&mut b, &mut a, now, false);
            now = a.next_wakeup(true).min(b.next_wakeup(true));
        }
        assert_eq!(large, 5);
        assert_eq!(a.view.sample_seq, 8);
        assert_eq!(a.view.tx_loss_ppm, Some(468_750));
        assert_eq!(b.view.rx_loss_ppm, a.view.tx_loss_ppm);
        assert_eq!(a.view.rx_loss_ppm, Some(0));
        assert_eq!(a.take_recheck(), Some(1443));
        assert_eq!(b.take_recheck(), None);
        assert!(!a.view.baseline_ready && !b.view.baseline_ready);
        while now < start + timing.large * 2 {
            large += wire.transfer(&mut a, &mut b, now, true);
            wire.transfer(&mut b, &mut a, now, false);
            now = a.next_wakeup(true).min(b.next_wakeup(true));
        }
        assert_eq!(large, 6, "cooldown suppresses another burst");
        assert_eq!(a.take_recheck(), None);
    }

    #[test]
    fn recheck_requires_total_burst_loss_and_echo_traffic() {
        let timing = Timing::default();
        let start = Instant::now();
        let after_burst = |heard| {
            let mut a = endpoint(1, start, timing);
            let mut b = endpoint(9, start, timing);
            let mut wire = Wire::default();
            let delayed = b.echo(start);
            let order = wire.order();
            a.receive(b.echo(start), wire.order(), start);
            let mut replies = Vec::new();
            let mut now = start;
            while replies.len() <= timing.burst {
                now = a.next_wakeup(true);
                while let Some(frame) = a.poll(now, Some(1443)) {
                    if let Frame::LargeProbe { .. } = frame {
                        replies.push(b.receive(frame, wire.order(), now).unwrap());
                    }
                }
            }
            assert_eq!(a.take_recheck(), None);
            if heard {
                // Small packets can still arrive out of order during a burst.
                a.receive(delayed, order, now);
            }
            (a, b, wire, replies, now)
        };
        for (heard, ack, expected) in [
            (false, None, None),
            (true, Some(1), None),
            (true, Some(timing.burst), None),
            (true, None, Some(1443)),
        ] {
            let (mut a, _, mut wire, replies, now) = after_burst(heard);
            if let Some(i) = ack {
                a.receive(replies[i], wire.order(), now);
            }
            a.poll(now + timing.echo, Some(1443));
            assert_eq!(a.take_recheck(), expected);
        }
        let (mut a, mut b, mut wire, _, now) = after_burst(false);
        let ack = b.receive(a.echo(now), wire.order(), now).unwrap();
        a.receive(ack, wire.order(), now);
        a.poll(now + timing.echo, Some(1443));
        assert_eq!(a.take_recheck(), Some(1443));

        let (mut a, _, _, _, now) = after_burst(true);
        a.roam(1, now);
        a.poll(now + timing.echo, Some(1443));
        assert_eq!(a.take_recheck(), None);
    }

    #[test]
    fn ready_latches_until_either_path_changes_and_reordered_acks_do_not_restore_it() {
        let start = Instant::now();
        let timing = Timing::default();
        let mut a = endpoint(1, start, timing);
        let mut b = endpoint(9, start, timing);
        let mut wire = Wire::default();
        for n in 0..=3 {
            let now = start + timing.echo * n;
            wire.transfer(&mut a, &mut b, now, n == 3);
            wire.transfer(&mut b, &mut a, now, false);
        }
        let now = start + timing.echo * 3 + timing.echo / 4;
        wire.transfer(&mut a, &mut b, now, false);
        assert_eq!(a.view.tx_loss_ppm, Some(31_250));
        assert!(a.view.baseline_ready && b.view.baseline_ready);
        let old = b.receive(a.echo(now), wire.order(), now).unwrap();
        let old_order = wire.order();
        let before_roam = a.echo(now);
        let request_order = wire.order();
        let delayed = a.echo(now);
        let delayed_order = wire.order();
        b.roam(1, now);
        // A request on the remapped port still carries the old path's loss
        // and readiness. Reply so the peer can learn our new generation.
        assert!(b.receive(before_roam, request_order, now).is_some());
        assert_eq!(b.view.rx_loss_ppm, None);
        wire.transfer(&mut b, &mut a, now, false);
        assert_eq!(b.view.rx_loss_ppm, Some(0));
        b.receive(delayed, delayed_order, now);
        assert_eq!(b.view.rx_loss_ppm, Some(0));
        a.receive(old, old_order, now);
        assert_eq!((a.view.local_path_gen, a.view.remote_path_gen), (1, 10));
        assert_eq!(a.view.sample_seq, 0);
        assert_eq!(a.view.rtt_ms, None);
        assert!(!a.view.baseline_ready && !b.view.baseline_ready);
    }

    fn confirm_path_mtu(mtu: &mut MtuProber, limit: u16) {
        let now = mtu.next_wakeup().unwrap();
        let timeout = Timing::default().probe_timeout(None);
        let previous = mtu.view().pmtu;
        while let Some(probe) = mtu.poll(now, timeout) {
            let Frame::Probe { token, size } = Frame::parse(&probe.encode()).unwrap() else {
                panic!()
            };
            if let Some(applied) = previous {
                assert_eq!(mtu.target_mtu(applied), applied, "published a search bound");
                if applied == limit {
                    assert_eq!(mtu.limit(), limit, "limit changed on a stable path");
                }
            }
            if size <= limit {
                mtu.ack(token, size, now);
            } else {
                mtu.too_big(size, now);
            }
        }
        assert_eq!(mtu.view().pmtu, Some(limit));
    }

    #[test]
    fn mtu_search_finds_the_exact_inner_limit_and_rechecks_after_a_shrink() {
        let mut mtu = MtuProber::new(Timing::default(), true, 1280, 1443, Instant::now());
        for limit in [1443, 1360, 1360, 1320, 1443] {
            confirm_path_mtu(&mut mtu, limit);
        }
    }

    #[test]
    fn a_pmtu_retry_can_succeed_before_echo_learns_the_higher_rtt() {
        let timing = Timing::default();
        let now = Instant::now();
        let timeout = timing.probe_timeout(Some(Duration::from_millis(2)));
        let mut mtu = MtuProber::new(timing, true, 1280, 1443, now);
        confirm_path_mtu(&mut mtu, 1443);
        mtu.start_recheck(1443, now);
        let Some(Frame::Probe { token, size }) = mtu.poll(now, timeout) else {
            panic!()
        };
        let Some(Frame::Probe { token: retry, .. }) = mtu.poll(now + timeout, timeout) else {
            panic!()
        };
        let late = now + Duration::from_millis(600);
        mtu.ack(token, size, late);
        let arrival = late + timeout;
        assert!(mtu.poll(arrival, timeout).is_none());
        mtu.ack(retry, size, arrival);
        assert_eq!(mtu.view().pmtu, Some(1443));
        assert!(mtu.next_wakeup().unwrap() > arrival + timing.echo);
    }

    #[test]
    fn a_fast_recheck_retries_the_confirmed_size_before_shrinking() {
        let timing = Timing::default();
        let timeout = timing.probe_timeout(None);
        let now = Instant::now();
        let mut mtu = MtuProber::new(timing, true, 1280, 1443, now);
        confirm_path_mtu(&mut mtu, 1360);
        mtu.start_recheck(1443, now);
        assert!(mtu.poll(now, timeout).is_none());
        mtu.start_recheck(1360, now);
        let Some(Frame::Probe { token, size: 1360 }) = mtu.poll(now, timeout) else {
            panic!()
        };
        mtu.start_recheck(1360, now);
        assert!(mtu.poll(now, timeout).is_none());
        mtu.ack(token, 1360, now);
        assert!(mtu.poll(now, timeout).is_none());

        mtu.start_recheck(1360, now);
        for at in [now, now + timeout] {
            assert!(matches!(
                mtu.poll(at, timeout),
                Some(Frame::Probe { size: 1360, .. })
            ));
            assert_eq!(mtu.view().pmtu, Some(1360));
        }
        confirm_path_mtu(&mut mtu, 1320);
        assert_eq!(mtu.target_mtu(1360), 1320);
    }

    #[test]
    fn handoff_clamps_the_tun_mtu_without_advertising_search_bounds() {
        let timing = Timing::default();
        let now = Instant::now();
        let mut mtu = MtuProber::new(timing, true, 1280, 1423, now);
        assert_eq!(mtu.target_mtu(1443), 1423);
        assert_eq!(mtu.target_mtu(1360), 1360);
        mtu.too_big(1423, now);
        assert_eq!(mtu.target_mtu(1423), 1423);
        mtu.too_big(1280, now);
        assert_eq!(mtu.target_mtu(1423), 1280);
    }

    #[test]
    fn unverified_floor_still_probes_at_full_size_and_recovers_at_the_exact_floor() {
        let timing = Timing::default();
        let start = Instant::now();
        let mut mtu = MtuProber::new(timing, true, 1280, 1443, start);
        let disabled = MtuProber::new(timing, false, 1280, 1443, start);
        assert_eq!(disabled.view().pmtu, Some(1443));
        assert_eq!(disabled.target_mtu(1280), 1443);
        assert!(!disabled.view().pmtu_verified);
        assert!(disabled.next_wakeup().is_none());
        assert_eq!(mtu.view().pmtu, None);
        let timeout = timing.probe_timeout(None);
        let search = |mtu: &mut MtuProber, limit: u16| {
            let mut now = mtu.next_wakeup().unwrap();
            let deadline = now + timing.large * 6;
            while now < deadline {
                let Some(Frame::Probe { token, size }) = mtu.poll(now, timeout) else {
                    break;
                };
                if size <= limit {
                    mtu.ack(token, size, now);
                }
                now = mtu.next_wakeup().unwrap();
            }
        };

        search(&mut mtu, 1280 - 16);
        assert_eq!(mtu.view().pmtu, Some(1280));
        assert!(!mtu.view().pmtu_verified);
        let mut quality = endpoint(1, start, timing);
        let large = std::iter::from_fn(|| quality.poll(start, mtu.view().pmtu))
            .find(|f| matches!(f, Frame::LargeProbe { .. }))
            .unwrap();
        assert_eq!(large.encode().len(), 1280);

        search(&mut mtu, 1280);
        assert_eq!(mtu.view().pmtu, Some(1280));
        assert!(mtu.view().pmtu_verified);
        let next = mtu.next_wakeup().unwrap();
        mtu.start_recheck(1280, next - timing.echo);
        assert_eq!(mtu.next_wakeup(), Some(next));
    }
}
