mod server;
mod verify;

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};

use crate::server::{now_unix, run_server, HookConfig};
use crate::verify::{build_signed_headers, verify_webhook_signature};

#[derive(Parser)]
#[command(
    name = "hookbin",
    version,
    about = "Self-hosted Webhook.site & Smee.io alternative in Rust — catch, HMAC-verify, diff & replay webhooks locally"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start local webhook catcher + monochrome Live Inspector UI (/__ui)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        #[arg(short, long, default_value_t = 4040)]
        port: u16,

        /// Signing secret for Stripe / GitHub / Slack HMAC-SHA256 verification
        #[arg(long)]
        secret: Option<String>,

        /// Optional target URL to auto-forward every incoming webhook (like smee-client)
        #[arg(long)]
        forward: Option<String>,

        /// Preload a sample signed Stripe webhook on startup
        #[arg(long)]
        demo: bool,
    },

    /// Fire a cryptographically signed Stripe, GitHub, or Slack test webhook
    Fire {
        /// Destination webhook URL
        #[arg(long, default_value = "http://127.0.0.1:4040/hook/stripe")]
        url: String,

        /// Provider signature scheme: stripe | github | slack
        #[arg(long, default_value = "stripe")]
        provider: String,

        /// Shared signing secret
        #[arg(long, default_value = "whsec_demo_123")]
        secret: String,

        /// JSON payload string
        #[arg(
            long,
            default_value = r#"{"id":"evt_test_01","type":"invoice.payment_succeeded","amount":4900}"#
        )]
        body: String,
    },

    /// Benchmark HMAC-SHA256 webhook signature verification throughput
    Benchmark {
        #[arg(long, default_value_t = 50000)]
        iterations: usize,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Serve {
            host,
            port,
            secret,
            forward,
            demo,
        } => {
            let cfg = HookConfig {
                host,
                port,
                secret,
                forward_url: forward,
                demo,
            };
            if let Err(e) = run_server(cfg) {
                eprintln!("Error: {e}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }

        Commands::Fire {
            url,
            provider,
            secret,
            body,
        } => {
            let ts = now_unix();
            let headers = build_signed_headers(&provider, &secret, ts, body.as_bytes());
            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(8))
                .build();
            let mut req = agent.post(&url).set("Content-Type", "application/json");
            for (k, v) in headers {
                req = req.set(&k, &v);
            }
            match req.send_string(&body) {
                Ok(resp) => {
                    println!(
                        "Fired signed {provider} webhook -> {url} (HTTP {})",
                        resp.status()
                    );
                    ExitCode::SUCCESS
                }
                Err(ureq::Error::Status(code, _)) => {
                    println!("Fired signed {provider} webhook -> {url} (HTTP {code})");
                    ExitCode::SUCCESS
                }
                Err(ureq::Error::Transport(e)) => {
                    eprintln!("Error sending webhook: {e}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Benchmark { iterations } => {
            let secret = "whsec_benchmark_secret";
            let body = br#"{"id":"evt_bench","type":"invoice.payment_succeeded","data":{"amount":4900,"currency":"usd"}}"#;
            let hdrs: BTreeMap<String, String> =
                build_signed_headers("stripe", secret, 1765000000, body)
                    .into_iter()
                    .collect();

            let started = Instant::now();
            let mut verified = 0usize;
            for _ in 0..iterations {
                if verify_webhook_signature(&hdrs, body, Some(secret)).status == "VERIFIED" {
                    verified += 1;
                }
            }
            let elapsed = started.elapsed().as_secs_f64().max(0.0001);
            println!(
                "hookbin benchmark: {verified}/{iterations} Stripe HMAC-SHA256 verifications in {:.3}s ({:.0} verifies/sec)",
                elapsed,
                (verified as f64) / elapsed
            );
            ExitCode::SUCCESS
        }
    }
}
