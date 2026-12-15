use std::{
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};
use clap::Parser;
use cryonet_costd::{BirdConfigPublisher, CostConfig, CostController, poll_peers};
use cryonet_uapi::DEFAULT_ECHO_INTERVAL_MS;

/// Publish Cryonet peer costs to BIRD Babel.
#[derive(Parser)]
struct Args {
    #[arg(default_value = "/run/cryonet/cryonet.ctl")]
    uapi: PathBuf,
    #[arg(default_value = "birdc")]
    birdc: PathBuf,
    #[arg(
        long,
        env = "CRYONET_COSTD_CONFIG",
        default_value = "/run/cryonet-costd/babel-cost.conf"
    )]
    config: PathBuf,
    /// Override the polling period derived from half the daemon's Echo interval.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    poll_ms: Option<u64>,
    #[arg(long, env = "CRYONET_COSTD_HOP_COST", default_value_t = CostConfig::default().hop_cost)]
    hop_cost: f64,
    #[arg(long, env = "CRYONET_COSTD_LOSS_WEIGHT", default_value_t = CostConfig::default().loss_weight)]
    loss_weight: f64,
    #[arg(long, env = "CRYONET_COSTD_RELAY_PENALTY", default_value_t = CostConfig::default().relay_penalty)]
    relay_penalty: f64,
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u32).range(1..))]
    babel_hello_ms: u32,
    #[arg(long, default_value_t = 12, value_parser = clap::value_parser!(u8).range(1..=16))]
    babel_limit: u8,
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(
        [args.hop_cost, args.loss_weight, args.relay_penalty]
            .iter()
            .all(|x| x.is_finite() && *x >= 0.0),
        "cost parameters must be finite and non-negative"
    );
    ensure!(args.loss_weight > 0.0, "loss weight must be positive");
    let publisher = BirdConfigPublisher {
        path: args.config,
        birdc: args.birdc,
        hello_ms: args.babel_hello_ms,
        limit: args.babel_limit,
    };
    let config = CostConfig {
        hop_cost: args.hop_cost,
        loss_weight: args.loss_weight,
        relay_penalty: args.relay_penalty,
    };
    let mut controller = CostController::default();
    let mut published = None;
    // Bootstrap with the default Echo interval until the first successful UAPI poll.
    let mut period = args
        .poll_ms
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_millis(DEFAULT_ECHO_INTERVAL_MS) / 2);
    loop {
        let now = Instant::now();
        let mut next = controller.clone();
        match poll_peers(&args.uapi, period) {
            Ok(status) => {
                if args.poll_ms.is_none() {
                    period = Duration::from_millis(status.echo_interval_ms) / 2;
                }
                next.observe(&status, &config, now);
            }
            Err(error) => {
                eprintln!("cryonet-costd: UAPI poll failed: {error:#}");
                next.unavailable();
            }
        }
        if let Some(costs) = next.costs() {
            if published.as_ref() != Some(&costs)
                && let Err(error) = publisher.publish(&costs)
            {
                // The file may have changed even though BIRD rejected the operation.
                published = None;
                eprintln!("cryonet-costd: BIRD update failed: {error:#}");
            } else {
                published = Some(costs);
                controller = next;
            }
        }
        thread::sleep(period.saturating_sub(now.elapsed()));
    }
}
