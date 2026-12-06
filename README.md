# hookbin

[![CI](https://github.com/rm-rf-enjoyer163/hookbin/actions/workflows/ci.yml/badge.svg)](https://github.com/rm-rf-enjoyer163/hookbin/actions/workflows/ci.yml)
[![Live Preview](https://img.shields.io/badge/Live_Preview-Inspector_UI-111111.svg)](https://rm-rf-enjoyer163.github.io/hookbin/)
[![Release](https://img.shields.io/github/v/release/rm-rf-enjoyer163/hookbin?color=111111&label=release)](https://github.com/rm-rf-enjoyer163/hookbin/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-111111.svg)](LICENSE)

**Self-hosted Webhook.site & Smee.io alternative rewritten in Rust — catch, HMAC-SHA256 verify (Stripe / GitHub / Slack), JSON-diff, and 1-click replay webhooks locally in a single native binary.**

**[Open the Interactive Inspector Preview →](https://rm-rf-enjoyer163.github.io/hookbin/)**

![hookbin webhook inspector](docs/preview.png)

## Features

- **Constant-Time HMAC-SHA256 Verification** — automatically detects and cryptographically verifies **Stripe** (`Stripe-Signature: t=...,v1=...`), **GitHub** (`X-Hub-Signature-256`), and **Slack** (`X-Slack-Signature: v0=...`) signatures.
- **1-Click Localhost Replay & Auto-Forwarding** — replay any captured webhook to `http://127.0.0.1:3000/webhooks` straight from the monochrome UI, or auto-forward live with `--forward`.
- **Signed Test Webhook Generator (`hookbin fire`)** — send cryptographically signed Stripe, GitHub, or Slack test events without external CLIs.
- **Structural JSON Diff (`/__api/diff?a=1&b=2`)** — spot added, removed, and changed JSON fields between two webhook payloads instantly.

## Quick Start

```bash
# Start local catcher + monochrome Live Inspector (http://127.0.0.1:4040/__ui)
hookbin serve --port 4040 --secret whsec_demo_123 --demo

# Fire a real HMAC-signed Stripe or GitHub test webhook
hookbin fire --provider stripe --secret whsec_demo_123 --url http://127.0.0.1:4040/hook/stripe

# Auto-forward every incoming webhook to your local backend
hookbin serve --port 4040 --forward http://127.0.0.1:3000/api/webhooks
```

## License

MIT
