use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{json, Value};
use tiny_http::{Header, Request, Response, Server};

use crate::verify::{build_signed_headers, verify_webhook_signature, SignatureCheck};

pub const MAX_EVENTS: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct CapturedWebhook {
    pub id: u64,
    pub ts: u64,
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub pretty_body: String,
    pub signature: SignatureCheck,
    pub forward_status: Option<u16>,
}

pub struct HookConfig {
    pub host: String,
    pub port: u16,
    pub secret: Option<String>,
    pub forward_url: Option<String>,
    pub demo: bool,
}

struct SharedHooks {
    seq: AtomicU64,
    events: Mutex<VecDeque<CapturedWebhook>>,
    secret: Option<String>,
    forward_url: Option<String>,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pretty_json(raw: &str) -> String {
    serde_json::from_str::<Value>(raw)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or_else(|_| raw.to_string())
}

pub fn forward_webhook(
    target_url: &str,
    method: &str,
    headers: &BTreeMap<String, String>,
    body: &str,
) -> Result<u16, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(8))
        .build();
    let mut req = agent.request(method, target_url);
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        if matches!(kl.as_str(), "host" | "content-length" | "connection") {
            continue;
        }
        req = req.set(k, v);
    }
    match req.send_string(body) {
        Ok(resp) => Ok(resp.status()),
        Err(ureq::Error::Status(code, _)) => Ok(code),
        Err(ureq::Error::Transport(e)) => Err(e.to_string()),
    }
}

pub fn compute_json_diff(a: &str, b: &str) -> Vec<String> {
    let mut diffs = Vec::new();
    let (Ok(va), Ok(vb)) = (serde_json::from_str::<Value>(a), serde_json::from_str::<Value>(b))
    else {
        if a != b {
            diffs.push("Raw body differs (non-JSON payload)".to_string());
        }
        return diffs;
    };
    diff_values("$", &va, &vb, &mut diffs);
    diffs
}

fn diff_values(path: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
    if a == b {
        return;
    }
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            for (k, va) in ma {
                match mb.get(k) {
                    Some(vb) => diff_values(&format!("{path}.{k}"), va, vb, out),
                    None => out.push(format!("- {path}.{k}: {va}")),
                }
            }
            for (k, vb) in mb {
                if !ma.contains_key(k) {
                    out.push(format!("+ {path}.{k}: {vb}"));
                }
            }
        }
        _ => out.push(format!("~ {path}: {a} -> {b}")),
    }
}

fn respond_json(request: Request, status: u16, body: String) {
    let mut resp = Response::from_string(body).with_status_code(status);
    if let Ok(h) = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]) {
        resp.add_header(h);
    }
    if let Ok(h) = Header::from_bytes(&b"Access-Control-Allow-Origin"[..], &b"*"[..]) {
        resp.add_header(h);
    }
    let _ = request.respond(resp);
}

fn record_event(
    state: &SharedHooks,
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
) -> CapturedWebhook {
    let id = state.seq.fetch_add(1, Ordering::Relaxed) + 1;
    let sig = verify_webhook_signature(&headers, body.as_bytes(), state.secret.as_deref());
    let forward_status = state
        .forward_url
        .as_deref()
        .and_then(|url| forward_webhook(url, &method, &headers, &body).ok());

    let ev = CapturedWebhook {
        id,
        ts: now_unix(),
        method,
        path,
        headers,
        pretty_body: pretty_json(&body),
        body,
        signature: sig,
        forward_status,
    };

    if let Ok(mut guard) = state.events.lock() {
        if guard.len() >= MAX_EVENTS {
            guard.pop_front();
        }
        guard.push_back(ev.clone());
    }
    ev
}

pub fn run_server(cfg: HookConfig) -> Result<(), String> {
    let bind_addr = format!("{}:{}", cfg.host, cfg.port);
    let server = Server::http(&bind_addr)
        .map_err(|e| format!("Failed to bind hookbin on {bind_addr}: {e}"))?;

    let state = Arc::new(SharedHooks {
        seq: AtomicU64::new(0),
        events: Mutex::new(VecDeque::with_capacity(MAX_EVENTS)),
        secret: cfg.secret.clone(),
        forward_url: cfg.forward_url.clone(),
    });

    if cfg.demo {
        let secret = cfg.secret.as_deref().unwrap_or("whsec_demo_123");
        let ts = now_unix();
        let b1 = r#"{"id":"evt_101","type":"invoice.payment_succeeded","data":{"amount_paid":4900,"currency":"usd","customer":"cus_991"}}"#;
        let mut h1: BTreeMap<String, String> = build_signed_headers("stripe", secret, ts, b1.as_bytes())
            .into_iter()
            .collect();
        h1.insert("Content-Type".to_string(), "application/json".to_string());
        record_event(&state, "POST".to_string(), "/hook/stripe".to_string(), h1, b1.to_string());
    }

    println!("hookbin v{} ready", env!("CARGO_PKG_VERSION"));
    println!("  Capture Endpoint:  http://{bind_addr}/hook/<provider>");
    println!("  Live Inspector:    http://{bind_addr}/__ui");
    if let Some(ref f) = cfg.forward_url {
        println!("  Auto-Forwarding:   -> {f}");
    }

    for mut request in server.incoming_requests() {
        let method = request.method().as_str().to_ascii_uppercase();
        let raw_url = request.url().to_string();
        let (path, qs) = raw_url.split_once('?').unwrap_or((&raw_url, ""));

        if method == "GET" && (path == "/" || path == "/__ui" || path == "/__ui/") {
            let mut resp = Response::from_string(UI_HTML).with_status_code(200);
            if let Ok(h) = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
            {
                resp.add_header(h);
            }
            let _ = request.respond(resp);
            continue;
        }

        if method == "GET" && path == "/__api/events" {
            let list: Vec<CapturedWebhook> = state
                .events
                .lock()
                .map(|g| g.iter().rev().cloned().collect())
                .unwrap_or_default();
            respond_json(
                request,
                200,
                serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string()),
            );
            continue;
        }

        if method == "GET" && path == "/__api/diff" {
            let mut id_a = None;
            let mut id_b = None;
            for p in qs.split('&') {
                if let Some(v) = p.strip_prefix("a=") {
                    id_a = v.parse::<u64>().ok();
                } else if let Some(v) = p.strip_prefix("b=") {
                    id_b = v.parse::<u64>().ok();
                }
            }
            let diffs = if let (Some(a), Some(b), Ok(guard)) = (id_a, id_b, state.events.lock()) {
                let ea = guard.iter().find(|e| e.id == a);
                let eb = guard.iter().find(|e| e.id == b);
                match (ea, eb) {
                    (Some(x), Some(y)) => compute_json_diff(&x.body, &y.body),
                    _ => vec!["Event ID not found".to_string()],
                }
            } else {
                vec!["Provide ?a=<id>&b=<id>".to_string()]
            };
            respond_json(request, 200, json!({ "diffs": diffs }).to_string());
            continue;
        }

        if method == "POST" && path == "/__api/replay" {
            let mut raw_body = String::new();
            let _ = request.as_reader().read_to_string(&mut raw_body);
            let parsed = serde_json::from_str::<Value>(&raw_body).unwrap_or(Value::Null);
            let event_id = parsed.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
            let target = parsed
                .get("target")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let found = state
                .events
                .lock()
                .ok()
                .and_then(|g| g.iter().find(|e| e.id == event_id).cloned());
            match found {
                Some(ev) if !target.is_empty() => {
                    match forward_webhook(&target, &ev.method, &ev.headers, &ev.body) {
                        Ok(code) => respond_json(
                            request,
                            200,
                            json!({ "ok": true, "target": target, "status": code }).to_string(),
                        ),
                        Err(e) => respond_json(
                            request,
                            502,
                            json!({ "ok": false, "error": e }).to_string(),
                        ),
                    }
                }
                _ => respond_json(
                    request,
                    400,
                    json!({ "ok": false, "error": "Invalid event id or target URL" }).to_string(),
                ),
            }
            continue;
        }

        if method == "DELETE" && path == "/__api/events" {
            if let Ok(mut g) = state.events.lock() {
                g.clear();
            }
            respond_json(request, 200, r#"{"cleared":true}"#.to_string());
            continue;
        }

        // Capture every other request as an incoming webhook
        let headers: BTreeMap<String, String> = request
            .headers()
            .iter()
            .map(|h| (h.field.as_str().to_string(), h.value.as_str().to_string()))
            .collect();
        let mut body = String::new();
        let _ = request.as_reader().read_to_string(&mut body);

        let ev = record_event(&state, method, raw_url, headers, body);
        println!(
            "  #{:<4} {:6} {:28} [{} · {}]",
            ev.id, ev.method, ev.path, ev.signature.provider, ev.signature.status
        );
        respond_json(
            request,
            200,
            json!({
                "captured": true,
                "id": ev.id,
                "signature": ev.signature
            })
            .to_string(),
        );
    }

    Ok(())
}

const UI_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>hookbin — Local Rust Webhook Inspector</title>
  <style>
    :root { --bg:#050506; --s1:#0d0d10; --s2:#151519; --bd:#242429; --txt:#f4f4f5; --mut:#a1a1aa; --dim:#71717a; }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { background:var(--bg); color:var(--txt); font-family:ui-monospace,Menlo,Consolas,monospace; padding:26px; }
    .wrap { max-width:1120px; margin:0 auto; }
    header { display:flex; justify-content:space-between; align-items:center; padding-bottom:16px; border-bottom:1px solid var(--bd); flex-wrap:wrap; gap:12px; }
    h1 { font-size:18px; }
    .sub { color:var(--mut); font-size:12px; margin-top:4px; }
    button { font:inherit; font-size:12px; font-weight:700; padding:7px 13px; border-radius:6px; cursor:pointer; border:1px solid #3f3f46; background:var(--s2); color:#fff; }
    button.primary { background:#fff; color:#050506; border-color:#fff; }
    input { background:#09090b; border:1px solid #3f3f46; color:#fff; padding:7px 10px; border-radius:6px; font:inherit; font-size:12px; width:280px; }
    .grid { display:grid; grid-template-columns:340px 1fr; gap:16px; margin-top:18px; }
    @media (max-width:860px) { .grid { grid-template-columns:1fr; } }
    .card { background:var(--s1); border:1px solid var(--bd); border-radius:10px; overflow:hidden; min-height:480px; }
    .head { padding:11px 14px; border-bottom:1px solid var(--bd); color:var(--mut); font-size:12px; display:flex; justify-content:space-between; }
    .row { padding:11px 14px; border-bottom:1px solid #18181b; cursor:pointer; font-size:12px; }
    .row:hover, .row.active { background:var(--s2); }
    .badge { display:inline-block; padding:2px 7px; border-radius:4px; font-size:10.5px; font-weight:700; }
    .badge.ok { background:#fff; color:#050506; }
    .badge.warn { background:#27272a; color:#d4d4d8; border:1px solid #52525b; }
    pre { background:#09090b; border:1px solid var(--bd); border-radius:6px; padding:12px; overflow:auto; margin-top:10px; font-size:12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div><h1>hookbin</h1><div class="sub">Local Webhook Catcher · Stripe/GitHub/Slack HMAC-SHA256 Verifier · 1-Click Replay</div></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="primary" onclick="sendDemo()">Fire Test Webhook</button>
        <button onclick="clearAll()">Clear</button>
      </div>
    </header>
    <div class="grid">
      <div class="card"><div class="head"><span>Captured Events</span><span id="cnt">0</span></div><div id="list"></div></div>
      <div class="card"><div class="head"><span id="dTitle">Select an event</span><span id="dSig"></span></div><div id="detail" style="padding:16px;color:#71717a;font-size:12px">Waiting for webhooks at POST /hook/...</div></div>
    </div>
  </div>
  <script>
    let events = [], activeId = null;
    function esc(s) { return (s||"").replace(/[&<>]/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;" }[c])); }
    function select(id) {
      activeId = id;
      const e = events.find(x => x.id === id);
      if (!e) return;
      document.getElementById("dTitle").textContent = `#${e.id} ${e.method} ${e.path}`;
      document.getElementById("dSig").textContent = `${e.signature.provider} · ${e.signature.status}`;
      document.getElementById("detail").innerHTML = `
        <div style="display:flex;gap:8px;align-items:center;margin-bottom:12px;flex-wrap:wrap">
          <input id="replayUrl" value="http://127.0.0.1:3000/webhooks" />
          <button class="primary" onclick="replay(${e.id})">Replay to Target</button>
          <span id="replayRes" style="color:#a1a1aa"></span>
        </div>
        <div style="color:#a1a1aa;margin-bottom:6px">Signature: ${esc(e.signature.detail)}</div>
        <pre>${esc(JSON.stringify(e.headers, null, 2))}</pre>
        <pre>${esc(e.pretty_body)}</pre>`;
      render();
    }
    function render() {
      document.getElementById("cnt").textContent = String(events.length);
      document.getElementById("list").innerHTML = events.map(e => `
        <div class="row ${e.id===activeId?"active":""}" onclick="select(${e.id})">
          <div><strong>${e.method}</strong> ${esc(e.path)}</div>
          <div style="margin-top:5px"><span class="badge ${e.signature.status==="VERIFIED"?"ok":"warn"}">${e.signature.provider} · ${e.signature.status}</span></div>
        </div>`).join("") || `<div class="row" style="color:#71717a">No events yet.</div>`;
    }
    async function refresh() {
      events = await (await fetch("/__api/events")).json();
      render();
      if (!activeId && events.length) select(events[0].id);
    }
    async function sendDemo() {
      await fetch("/hook/stripe", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ id:"evt_"+Date.now(), type:"checkout.session.completed", amount:2900 }) });
      await refresh();
    }
    async function replay(id) {
      const target = document.getElementById("replayUrl").value;
      const res = await fetch("/__api/replay", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ id, target }) });
      document.getElementById("replayRes").textContent = JSON.stringify(await res.json());
    }
    async function clearAll() { await fetch("/__api/events", { method:"DELETE" }); activeId=null; await refresh(); }
    refresh();
    setInterval(refresh, 2500);
  </script>
</body>
</html>"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_diff_detects_added_removed_and_changed_fields() {
        let a = r#"{"type":"invoice.paid","amount":4900,"legacy":true}"#;
        let b = r#"{"type":"invoice.paid","amount":9900,"currency":"usd"}"#;
        let diffs = compute_json_diff(a, b);
        assert!(diffs.iter().any(|d| d.contains("$.amount")));
        assert!(diffs.iter().any(|d| d.contains("- $.legacy")));
        assert!(diffs.iter().any(|d| d.contains("+ $.currency")));
    }
}
