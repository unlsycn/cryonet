use std::time::Duration;

use anyhow::{Result, ensure};
use clap::Parser;
use cryonet_uapi::DEFAULT_ECHO_INTERVAL_MS;

fn milliseconds(value: &str) -> Result<Duration, std::num::ParseIntError> {
    value.parse().map(Duration::from_millis)
}

#[derive(Clone, Copy, Debug, Parser)]
pub(crate) struct Timing {
    #[arg(long = "ws-hello-ms", value_parser = milliseconds, default_value = "4000")]
    pub(crate) ws_hello: Duration,
    #[arg(long = "echo-ms", value_parser = milliseconds, default_value = DEFAULT_ECHO_INTERVAL_MS.to_string())]
    pub(crate) echo: Duration,
    #[arg(long = "large-ms", value_parser = milliseconds, default_value = "5000")]
    pub(crate) large: Duration,
    #[arg(long = "handshake-ms", value_parser = milliseconds, default_value = "5000")]
    pub(crate) handshake: Duration,
    #[arg(long = "rekey-ms", value_parser = milliseconds, default_value = "180000")]
    pub(crate) rekey: Duration,
    #[arg(long, default_value_t = 8)]
    pub(crate) fast_window: usize,
    #[arg(long, default_value_t = 32)]
    pub(crate) slow_window: usize,
    #[arg(long, default_value_t = 4)]
    pub(crate) burst: usize,
}

impl Default for Timing {
    fn default() -> Self {
        Self::parse_from(["timing"])
    }
}

impl Timing {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            [self.ws_hello, self.echo, self.handshake, self.rekey]
                .iter()
                .all(|d| !d.is_zero()),
            "intervals must be positive"
        );
        ensure!(
            self.large >= 2 * self.echo,
            "--large-ms must be at least twice --echo-ms"
        );
        ensure!(
            self.rekey > self.previous_grace(),
            "--rekey-ms must exceed the key confirmation and grace period ({:?})",
            self.previous_grace()
        );
        ensure!(
            self.fast_window > 0
                && self.fast_window <= self.slow_window
                && (3..=u32::MAX as usize).contains(&self.slow_window),
            "invalid fast or slow window"
        );
        ensure!(
            (1..u32::MAX as usize).contains(&self.burst) && !self.burst_step().is_zero(),
            "invalid burst size"
        );
        Ok(())
    }

    pub(crate) fn ws_preempt(self) -> Duration {
        self.ws_hello * 3 / 2
    }

    pub(crate) fn ws_timeout(self) -> Duration {
        self.ws_hello * 5
    }

    pub(crate) fn igp_dump(self) -> Duration {
        self.ws_hello * 4
    }

    pub(crate) fn select_grace(self) -> Duration {
        self.handshake / 5
    }

    pub(crate) fn select_timeout(self) -> Duration {
        self.handshake * 2
    }

    pub(crate) fn probe_timeout(self, rtt: Option<Duration>) -> Duration {
        let max = self.echo * 3 / 4;
        rtt.map_or(max, |rtt| (rtt * 4).clamp(self.echo / 4, max))
    }

    pub(crate) fn burst_step(self) -> Duration {
        self.echo / (self.burst as u32 + 1)
    }

    pub(crate) fn burst_cooldown(self) -> Duration {
        self.large * 6
    }

    pub(crate) fn registry_protection(self) -> Duration {
        self.echo * 4
    }

    pub(crate) fn soft_timeout(self) -> Duration {
        self.echo * 5
    }

    pub(crate) fn hard_timeout(self) -> Duration {
        self.echo * 15
    }

    pub(crate) fn confirm_timeout(self) -> Duration {
        self.handshake.max(self.echo * 5 / 2)
    }

    pub(crate) fn previous_grace(self) -> Duration {
        self.confirm_timeout() * 3
    }

    pub(crate) fn key_max_age(self) -> Duration {
        self.rekey * 10
    }

    pub(crate) fn cert_interval(self) -> Duration {
        Duration::from_secs(60).min(self.rekey / 3)
    }
}
