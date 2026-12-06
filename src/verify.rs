use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SignatureCheck {
    pub provider: String,
    pub status: String, // "VERIFIED" | "INVALID" | "UNSIGNED"
    pub detail: String,
}

pub fn compute_hmac_hex(secret: &str, payload: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_webhook_signature(
    headers: &BTreeMap<String, String>,
    body: &[u8],
    secret: Option<&str>,
) -> SignatureCheck {
    let lower: BTreeMap<String, &str> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
        .collect();

    // 1. Stripe: Stripe-Signature: t=...,v1=...
    if let Some(&sig_hdr) = lower.get("stripe-signature") {
        let Some(sec) = secret else {
            return SignatureCheck {
                provider: "Stripe".to_string(),
                status: "UNSIGNED".to_string(),
                detail: "Pass --secret to verify Stripe-Signature".to_string(),
            };
        };
        let mut ts = None;
        let mut v1 = None;
        for part in sig_hdr.split(',') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k == "t" {
                    ts = Some(v);
                } else if k == "v1" {
                    v1 = Some(v);
                }
            }
        }
        if let (Some(t), Some(sig)) = (ts, v1) {
            let mut signed = Vec::with_capacity(t.len() + 1 + body.len());
            signed.extend_from_slice(t.as_bytes());
            signed.push(b'.');
            signed.extend_from_slice(body);
            let expected = compute_hmac_hex(sec, &signed);
            let ok = ct_eq(&expected, &sig.to_ascii_lowercase());
            return SignatureCheck {
                provider: "Stripe".to_string(),
                status: if ok { "VERIFIED" } else { "INVALID" }.to_string(),
                detail: if ok {
                    format!("HMAC-SHA256 valid (t={t})")
                } else {
                    "Stripe v1 HMAC mismatch".to_string()
                },
            };
        }
    }

    // 2. GitHub: X-Hub-Signature-256: sha256=...
    if let Some(&sig_hdr) = lower.get("x-hub-signature-256") {
        let Some(sec) = secret else {
            return SignatureCheck {
                provider: "GitHub".to_string(),
                status: "UNSIGNED".to_string(),
                detail: "Pass --secret to verify X-Hub-Signature-256".to_string(),
            };
        };
        let provided = sig_hdr.strip_prefix("sha256=").unwrap_or(sig_hdr);
        let expected = compute_hmac_hex(sec, body);
        let ok = ct_eq(&expected, &provided.to_ascii_lowercase());
        return SignatureCheck {
            provider: "GitHub".to_string(),
            status: if ok { "VERIFIED" } else { "INVALID" }.to_string(),
            detail: if ok {
                "X-Hub-Signature-256 valid".to_string()
            } else {
                "GitHub SHA-256 HMAC mismatch".to_string()
            },
        };
    }

    // 3. Slack: X-Slack-Signature: v0=... + X-Slack-Request-Timestamp
    if let Some(&sig_hdr) = lower.get("x-slack-signature") {
        let Some(sec) = secret else {
            return SignatureCheck {
                provider: "Slack".to_string(),
                status: "UNSIGNED".to_string(),
                detail: "Pass --secret to verify X-Slack-Signature".to_string(),
            };
        };
        let ts = lower.get("x-slack-request-timestamp").copied().unwrap_or("");
        let provided = sig_hdr.strip_prefix("v0=").unwrap_or(sig_hdr);
        let mut base = Vec::with_capacity(4 + ts.len() + body.len());
        base.extend_from_slice(b"v0:");
        base.extend_from_slice(ts.as_bytes());
        base.push(b':');
        base.extend_from_slice(body);
        let expected = compute_hmac_hex(sec, &base);
        let ok = ct_eq(&expected, &provided.to_ascii_lowercase());
        return SignatureCheck {
            provider: "Slack".to_string(),
            status: if ok { "VERIFIED" } else { "INVALID" }.to_string(),
            detail: if ok {
                format!("Slack v0 HMAC valid (ts={ts})")
            } else {
                "Slack v0 HMAC mismatch".to_string()
            },
        };
    }

    SignatureCheck {
        provider: "Generic".to_string(),
        status: "UNSIGNED".to_string(),
        detail: "No Stripe/GitHub/Slack signature header present".to_string(),
    }
}

pub fn build_signed_headers(
    provider: &str,
    secret: &str,
    ts: u64,
    body: &[u8],
) -> Vec<(String, String)> {
    match provider.to_ascii_lowercase().as_str() {
        "stripe" => {
            let mut msg = format!("{ts}.").into_bytes();
            msg.extend_from_slice(body);
            let sig = compute_hmac_hex(secret, &msg);
            vec![("Stripe-Signature".to_string(), format!("t={ts},v1={sig}"))]
        }
        "github" => {
            let sig = compute_hmac_hex(secret, body);
            vec![
                ("X-Hub-Signature-256".to_string(), format!("sha256={sig}")),
                ("X-GitHub-Event".to_string(), "push".to_string()),
            ]
        }
        "slack" => {
            let mut msg = format!("v0:{ts}:").into_bytes();
            msg.extend_from_slice(body);
            let sig = compute_hmac_hex(secret, &msg);
            vec![
                ("X-Slack-Request-Timestamp".to_string(), ts.to_string()),
                ("X-Slack-Signature".to_string(), format!("v0={sig}")),
            ]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_stripe_github_and_slack_hmac_signatures() {
        let body = br#"{"type":"invoice.paid","amount":4900}"#;
        let secret = "whsec_test_local_123";

        for prov in ["stripe", "github", "slack"] {
            let hdrs: BTreeMap<String, String> = build_signed_headers(prov, secret, 1765000000, body)
                .into_iter()
                .collect();
            let ok = verify_webhook_signature(&hdrs, body, Some(secret));
            assert_eq!(ok.status, "VERIFIED");

            let bad = verify_webhook_signature(&hdrs, body, Some("wrong_secret"));
            assert_eq!(bad.status, "INVALID");
        }
    }
}
