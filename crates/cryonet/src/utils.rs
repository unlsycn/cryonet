use std::time::Duration;

pub(crate) use tokio::time::{Instant, Interval, MissedTickBehavior, interval, timeout};

pub(crate) fn is_initiator(me: u64, peer: u64) -> bool {
    (me < peer) ^ (((me ^ peer) & 1) != 0)
}

pub(crate) fn jitter(period: Duration, ratio: f64) -> Duration {
    let ratio = ratio.clamp(0.0, 1.0);
    period.mul_f64(1.0 - ratio + 2.0 * ratio * rand::random::<f64>())
}

pub(crate) fn jitter_up(period: Duration, ratio: f64) -> Duration {
    let ratio = ratio.clamp(0.0, 1.0);
    period.mul_f64(1.0 + ratio * rand::random::<f64>())
}

pub(crate) fn delayed_interval(period: Duration) -> Interval {
    let mut interval = interval(period);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

pub(crate) fn random_below(bound: usize) -> usize {
    if bound == 0 {
        0
    } else {
        rand::random_range(0..bound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_ratio_keeps_the_period() {
        assert_eq!(jitter(Duration::from_secs(3), 0.0), Duration::from_secs(3));
        assert_eq!(
            jitter_up(Duration::from_secs(3), 0.0),
            Duration::from_secs(3)
        );
    }

    #[test]
    fn jitter_stays_near_the_period() {
        let period = Duration::from_secs(10);
        let mut values = Vec::new();
        for _ in 0..64 {
            let value = jitter(period, 0.2);
            assert!(value >= Duration::from_secs(7) && value <= Duration::from_secs(13));
            values.push(value);

            let value = jitter_up(period, 0.2);
            assert!(value >= period && value <= Duration::from_secs(13));
        }
        assert!(values.iter().any(|value| *value != values[0]));
    }
}
