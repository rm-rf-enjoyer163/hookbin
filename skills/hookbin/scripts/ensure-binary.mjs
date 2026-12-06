#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";

const REPO = "rm-rf-enjoyer163/hookbin";
const IS_WIN = process.platform === "win32";
const BIN_NAME = IS_WIN ? "hookbin.exe" : "hookbin";

function tryWhich(cmd) {
  try { execFileSync(cmd, ["--version"], { stdio: "ignore" }); return cmd; } catch { return null; }
}

function getAssetName() {
  if (process.platform === "win32" && process.arch === "x64") return "hookbin-windows-x86_64.exe";
  if (process.platform === "darwin" && process.arch === "arm64") return "hookbin-macos-aarch64.tar.gz";
  if (process.platform === "linux" && process.arch === "x64") return "hookbin-linux-x86_64.tar.gz";
  throw new Error(`Install from source: cargo install --git https://github.com/${REPO}`);
}

async function main() {
  const existing = tryWhich(BIN_NAME);
  if (existing) { console.log(existing); return; }
  const cacheDir = path.join(os.homedir(), ".hookbin", "bin");
  const localBin = path.join(cacheDir, BIN_NAME);
  if (fs.existsSync(localBin) && tryWhich(localBin)) { console.log(localBin); return; }
  fs.mkdirSync(cacheDir, { recursive: true });
  const asset = getAssetName();
  const res = await fetch(`https://github.com/${REPO}/releases/latest/download/${asset}`, { redirect: "follow" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (IS_WIN) fs.writeFileSync(localBin, buf);
  else {
    const tgz = path.join(cacheDir, asset);
    fs.writeFileSync(tgz, buf);
    execFileSync("tar", ["-xzf", tgz, "-C", cacheDir], { stdio: "inherit" });
    fs.unlinkSync(tgz);
    fs.chmodSync(localBin, 0o755);
  }
  execFileSync(localBin, ["--version"], { stdio: "ignore" });
  console.log(localBin);
}

main().catch((e) => { console.error(`[hookbin] ${e.message}`); process.exit(1); });
