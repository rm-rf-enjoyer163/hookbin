---
name: hookbin
description: Catch, HMAC-SHA256 verify (Stripe/GitHub/Slack), JSON-diff, and replay webhooks locally using the single-binary Rust hookbin CLI (self-hosted Webhook.site alternative).
license: MIT
metadata:
  version: "1.0.0"
  author: "rm-rf-enjoyer163"
  repository: "https://github.com/rm-rf-enjoyer163/hookbin"
---

# hookbin — Local Rust Webhook Inspector & Replayer

```bash
node skills/hookbin/scripts/ensure-binary.mjs
hookbin serve --port 4040 --secret whsec_demo_123 --forward http://127.0.0.1:3000/webhooks
hookbin fire --provider stripe --secret whsec_demo_123
```
