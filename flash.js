import { ESPLoader } from "./esptool/index.js";

const $ = (id) => document.getElementById(id);
const serialOK = "serial" in navigator;

// RTC watchdog registers: [config0, config1, write protect]
const WDT = {
  "ESP32-C5": [0x600b1c00, 0x600b1c04, 0x600b1c18],
  "ESP32-S3": [0x60008098, 0x6000809c, 0x600080b0],
};
const WDT_KEY = 0x50d83aa1;
const CMD_FLASH_MD5 = 0x13;
// The boards' own USB, and the CH340, CP210x and FTDI serial chips.
const USB = [0x303a, 0x1a86, 0x10c4, 0x0403].map((usbVendorId) => ({ usbVendorId }));

let manifest = null;
let busy = false;

function log(line) {
  $("logbox").hidden = false;
  $("log").textContent += line + "\n";
  $("log").scrollTop = $("log").scrollHeight;
}

function status(text, bad = false) {
  $("status").textContent = text;
  $("status").classList.toggle("bad", bad);
  if (text) log(text);
}

function progress(done, total) {
  $("bar").hidden = false;
  $("fill").style.width = (total ? Math.min(100, (100 * done) / total) : 0) + "%";
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const picked = (name) => document.querySelector(`input[name=${name}]:checked`)?.value;

function refresh() {
  const ready = manifest && picked("board") && picked("mode");
  $("go").disabled = busy || !serialOK || !ready;
  $("go").textContent = busy ? "Working. Keep the board plugged in."
    : !ready ? "Pick a board and an option first"
    : picked("mode") === "update" ? "Update" : "Erase and install";
  $("boards").disabled = $("modes").disabled = busy;
}

function addBoard(b) {
  const label = document.createElement("label");
  label.className = "opt";
  const input = document.createElement("input");
  input.type = "radio"; input.name = "board"; input.value = b.id;
  const name = document.createElement("b");
  name.textContent = b.name;
  const what = document.createElement("span");
  what.textContent = b.what;
  label.append(input, name, what);
  $("boardopts").append(label);
}

const u32 = (n) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
const hex = (bytes) => bytes.map((b) => b.toString(16).padStart(2, "0")).join("");

async function flashMd5(stub, offset, size) {
  const [, data] = await stub.checkCommand(
    CMD_FLASH_MD5, [...u32(offset), ...u32(size), ...u32(0), ...u32(0)], 0,
    10000 + (size / 1048576) * 10000);
  return hex(Array.from(data).slice(0, 16));
}

async function watchdog(stub, chip, resetNow) {
  const [config0, config1, protect] = WDT[chip];
  await stub.writeRegister(protect, WDT_KEY);
  if (resetNow) {
    await stub.writeRegister(config1, 2000);
    await stub.writeRegister(config0, ((1 << 31) | (5 << 28) | (1 << 8) | 2) >>> 0);
  } else {
    await stub.writeRegister(config0, 0);
  }
  await stub.writeRegister(protect, 0);
}

async function download(part) {
  const r = await fetch(`${part.file}?v=${manifest.version}`);
  if (!r.ok) throw new Error(`Couldn't download ${part.name} (${r.status}).`);
  const buf = await r.arrayBuffer();
  if (buf.byteLength !== part.size) throw new Error(`The download of ${part.name} is incomplete. Try again.`);
  return buf;
}

async function run() {
  const board = manifest.boards.find((b) => b.id === picked("board"));
  const fresh = picked("mode") === "fresh";
  let port, loader, stub, touched = false;

  try {
    try {
      port = await navigator.serial.requestPort({ filters: USB });
      await port.open({ baudRate: 115200 });
      loader = new ESPLoader(port, { log, debug: () => {}, error: log });
    } catch (e) {
      if (e.name === "NotFoundError") { status("No port picked."); return; }
      if (e.name === "InvalidStateError" || e.name === "NetworkError")
        throw new Error("Couldn't open the port. Close anything else using it, then try again.");
      throw e;
    }
    status("Connecting to the board…");
    await loader.initialize();
    const chip = loader.chipName;
    if (WDT[chip]) {
      stub = await loader.runStub();
      await watchdog(stub, chip, false);
    }
    if (chip !== board.chip) throw new Error(`This board has an ${chip}, but the ${board.name} has an ${board.chip}. Nothing was changed.`);

    let parts = board.parts;
    if (!fresh) {
      const table = parts.find((p) => p.name === "partition table");
      if (await flashMd5(stub, table.offset, table.size) !== table.md5)
        throw new Error("This board isn't running a SniffCheck version that can be updated here. Nothing was changed. Use Fresh install, which erases it first.");
      status("Checking what needs updating…");
      const stale = [];
      for (const p of parts) if (await flashMd5(stub, p.offset, p.size) !== p.md5) stale.push(p);
      parts = stale;
    }

    status("Downloading…");
    const data = [];
    for (const p of parts) data.push(await download(p));

    if (fresh) {
      status("Erasing the board. This can take a minute…");
      touched = true;
      await stub.eraseFlash();
    }

    const total = parts.reduce((n, p) => n + p.size, 0);
    let done = 0;
    for (const [i, p] of parts.entries()) {
      status(`Writing ${p.name} (${i + 1} of ${parts.length})…`);
      touched = true;
      await stub.flashData(data[i], (n) => progress(done + n, total), p.offset, true);
      if (await flashMd5(stub, p.offset, p.size) !== p.md5) throw new Error(`${p.name} didn't write correctly.`);
      done += p.size;
      progress(done, total);
    }

    try { await watchdog(stub, chip, true); } catch (_) { }
    status(parts.some((p) => p.name !== "boot settings") ? `Done. Your board now has v${manifest.version} and is restarting.`
      : `Your board already has v${manifest.version}. It's restarting.`);
  } catch (e) {
    let msg = e?.message || String(e);
    if (/sync|timed out/i.test(msg)) msg = "The board didn't answer. Unplug it, hold BOOT, plug it back in, let go, and try again.";
    if (touched) msg += " The install didn't finish, so the board may not start. Run it again to fix that.";
    status(msg, true);
    log(e?.stack || String(e));
    if (stub && !touched) try { await watchdog(stub, loader.chipName, true); } catch (_) { }
  } finally {
    await sleep(300);
    // The restart takes the port away, and then the engine never finishes these.
    try { await Promise.race([(stub || loader)?.disconnect(), sleep(2000)]); } catch (_) { }
    try { await Promise.race([port?.close(), sleep(2000)]); } catch (_) { }
  }
}

$("go").addEventListener("click", async () => {
  if (busy) return;
  busy = true;
  $("log").textContent = "";
  $("bar").hidden = true;
  $("fill").style.width = "0";
  refresh();
  try { await run(); } finally { busy = false; refresh(); }
});
document.addEventListener("change", refresh);
window.addEventListener("beforeunload", (e) => { if (busy) e.preventDefault(); });

$("unsupported").hidden = serialOK;
try {
  const r = await fetch("manifest.json", { cache: "no-store" });
  if (!r.ok) throw new Error(r.status);
  manifest = await r.json();
  $("version").textContent = `Firmware v${manifest.version}`;
  manifest.boards.forEach(addBoard);
} catch (_) {
  status("Couldn't load the firmware list. Reload the page.", true);
}
refresh();
