#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const sdvPath = path.join(os.homedir(), ".codex/skills/studio-demo-video/scripts/cdp_screencast.mjs");
const {
  launchScreencastChrome,
  CdpSession,
  CursorOverlay,
  ScreencastRecorder,
  smoothScrollTo,
  writeCaptureManifest,
} = await import(pathToFileURL(sdvPath).href);

async function smoothDragSlider(cdp, selector, fromVal, toVal, durationMs, { moveMs = 700, haloColor = "#00E5FF", endRippleColor = "#00E5FF" } = {}) {
  await CursorOverlay._ensureInstalled(cdp);
  return cdp.evalJs(`(async () => {
    const fnEnter = performance.now();
    const slider = document.querySelector(${JSON.stringify(selector)});
    if (!slider) throw new Error('Slider not found: ' + ${JSON.stringify(selector)});
    const nativeSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    const min = Number(slider.min || 0);
    const max = Number(slider.max || 100);
    const stepSize = Number(slider.step || 1);
    const rect = slider.getBoundingClientRect();
    const setReactVal = (v) => {
      nativeSetter.call(slider, String(v));
      slider.dispatchEvent(new Event('input', { bubbles: true }));
      slider.dispatchEvent(new Event('change', { bubbles: true }));
    };
    const quantize = (v) => Math.max(min, Math.min(max, min + Math.round((v - min) / stepSize) * stepSize));
    const thumbPt = (v) => ({
      x: rect.left + 9 + ((v - min) / Math.max(1e-6, max - min)) * Math.max(1, rect.width - 18),
      y: rect.top + rect.height * 0.5,
    });
    const initVal = quantize(${Number(fromVal)});
    setReactVal(initVal);
    const p0 = thumbPt(initVal);
    await window.__sdvStudio.moveTo(p0.x, p0.y, ${Number(moveMs)});
    window.__sdvStudio.setDragHalo(true, ${JSON.stringify(haloColor)});
    await new Promise((r) => setTimeout(r, 110));

    let lastVal = initVal;
    const marks = [{ dtMs: 0, value: initVal }];
    const start = performance.now();
    const prepMs = Math.round(start - fnEnter);
    await new Promise((resolve) => {
      function step(now) {
        const t = Math.min(1, (now - start) / ${Number(durationMs)});
        const eased = 0.55 * (0.5 - 0.5 * Math.cos(Math.PI * t)) + 0.45 * t;
        const val = ${Number(fromVal)} + (${Number(toVal)} - ${Number(fromVal)}) * eased;
        const pt = thumbPt(val);
        window.__sdvStudio.setPos(pt.x, pt.y, 1);
        const qVal = quantize(val);
        if (qVal !== lastVal) {
          lastVal = qVal;
          setReactVal(qVal);
          marks.push({ dtMs: Math.round(now - start), value: qVal });
        }
        if (t < 1) requestAnimationFrame(step);
        else resolve();
      }
      requestAnimationFrame(step);
    });
    const finalVal = quantize(${Number(toVal)});
    setReactVal(finalVal);
    const pf = thumbPt(finalVal);
    window.__sdvStudio.setPos(pf.x, pf.y, 1);
    window.__sdvStudio.spawnRipple(pf.x, pf.y, ${JSON.stringify(endRippleColor)}, 420);
    window.__sdvStudio.setDragHalo(false);
    return { prepMs, fromVal: initVal, toVal: finalVal, marks };
  })()`);
}

const ROOT = path.resolve(import.meta.dirname, "..");
const OUT_DIR = path.join(ROOT, "video/build/frames");
const TIMELINE_PATH = path.join(ROOT, "video/build/audio/timeline.json");
const BENCH_LIVE = JSON.parse(fs.readFileSync(path.join(ROOT, "BENCHMARK_LIVE_RESULTS.json"), "utf-8"));
const FORK8_ID = BENCH_LIVE.ids.forkMachineIds[7];
const ACTION_PIN = process.env.PULSE_ACTION_PIN || "virtax-0119";
const APP_URL = `http://45.77.139.14:8088/?machine=${FORK8_ID}`;

const timeline = JSON.parse(fs.readFileSync(TIMELINE_PATH, "utf-8"));
const scene2Ms = timeline.scenes.find((s) => s.id === 2)?.duration_ms ?? 37568;
const scene3Ms = timeline.scenes.find((s) => s.id === 3)?.duration_ms ?? 21980;

console.log(`[INIT] Resetting Amsterdam cluster fork-8 (${FORK8_ID}) to deterministic hibernated state...`);
await fetch("http://45.77.139.14:8088/api/action", {
  method: "POST",
  headers: {
    "content-type": "application/json",
    "x-pulse-pin": ACTION_PIN,
  },
  body: JSON.stringify({ action: "breached" }),
});
await new Promise((r) => setTimeout(r, 4500));

const chrome = await launchScreencastChrome({ width: 1440, height: 900, dpr: 2 });
const cdp = new CdpSession(chrome.wsUrl, { width: 1440, height: 900, dpr: 2 });

try {
  await cdp.connect();
  await cdp.navigate(APP_URL, { waitSelector: "#btn-step-woken", settleMs: 2200 });
  await CursorOverlay.install(cdp, { accentColor: "#00E5FF" });
  await CursorOverlay.setPosition(cdp, 360, 260, 1);

  const rec = new ScreencastRecorder(cdp, OUT_DIR, {
    format: "jpeg",
    quality: 94,
    maxWidth: 2560,
    maxHeight: 1600,
    everyNthFrame: 1,
    minFrameGapMs: 24,
  });

  // Scene 2 (37.57s):
  // 0..15.8s: Inspect live 45.77.139.14 9-VM CoW DAG & frozen fork-8 receipt
  // 15.9..25.8s: Click Top-Up & Host --wakes -> watch live Amsterdam wake -> scroll 9-VM table -> scroll top
  // 26.0..37.5s: Click Enforce Egress & Hibernate -> watch Host/Route detach + live freeze back to 0 MiB
  await rec.recordSequence(
    "seq0_live_console",
    {
      label: "Live Amsterdam Virtax 0.1.19 Wake + Table Inspect + Hibernate",
      urlBar: `http://45.77.139.14:8088/?machine=${FORK8_ID}`,
      minActiveFps: 15,
      targetDurationMs: scene2Ms,
    },
    async (seq) => {
      seq.setTag("inspect_kpis");
      await CursorOverlay.moveTo(cdp, 320, 305, 1600);
      await CursorOverlay.moveTo(cdp, 375, 480, 1800);
      await CursorOverlay.moveTo(cdp, 650, 625, 1800);

      seq.setTag("inspect_receipt");
      await smoothScrollTo(cdp, 220, 1400);
      await CursorOverlay.clickSelector(cdp, "#btn-copy-proof", {
        moveMs: 1100,
        rippleColor: "#00E5FF",
        afterMs: 900,
      });
      await smoothScrollTo(cdp, 0, 1300);
      await seq.holdUntil(15600);

      seq.setTag("wake_fork8");
      await CursorOverlay.clickSelector(cdp, "#btn-step-woken", {
        moveMs: 950,
        rippleColor: "#00E5FF",
        afterMs: 2800,
      });
      await CursorOverlay.moveTo(cdp, 650, 625, 1200);
      await smoothScrollTo(cdp, "#section-table", 1400, { offsetY: -130 });
      await seq.wait(1100);
      await smoothScrollTo(cdp, 0, 1200);
      await seq.holdUntil(25900);

      seq.setTag("hibernate_fork8");
      await CursorOverlay.clickSelector(cdp, "#btn-step-breached", {
        moveMs: 950,
        rippleColor: "#FF2E54",
        afterMs: 2800,
      });
      await CursorOverlay.moveTo(cdp, 650, 625, 1600);
      await CursorOverlay.moveTo(cdp, 520, 480, 2200);
    },
  );

  // Scene 3 (21.98s):
  // 0..10.5s: Glide across Verified A/B eBPF Overhead (8.22 Gbps, 26.48ms +0.80%, 2.30ms WhoIs, 1.49s->1.22s)
  // 10.6..21.9s: Scroll to Policy Composer -> drag Soft Egress (32->72) & Hard Freeze (12->26) -> Copy TOML
  await rec.recordSequence(
    "seq1_policy_composer",
    {
      label: "A/B Overhead Telemetry & Real-Time cluster.toml Policy Composer",
      urlBar: "http://45.77.139.14:8088/",
      minActiveFps: 15,
      targetDurationMs: scene3Ms,
    },
    async (seq) => {
      seq.setTag("focus_overhead");
      await CursorOverlay.moveTo(cdp, 1020, 470, 1500);
      await CursorOverlay.moveTo(cdp, 1220, 470, 1600);
      await CursorOverlay.moveTo(cdp, 1220, 565, 1500);
      await CursorOverlay.moveTo(cdp, 1020, 565, 1500);
      await smoothScrollTo(cdp, "#panel-policy", 1300, { offsetY: -150 });
      await seq.holdUntil(10400);

      seq.setTag("drag_soft_egress");
      const s0 = seq.elapsedMs();
      const drag1 = await smoothDragSlider(cdp, "#slider-soft-egress", 32, 72, 2600, {
        moveCursor: true,
        moveMs: 750,
        haloColor: "#00E5FF",
        endRippleColor: "#00E5FF",
      });
      seq.stampRangeFromMarks(s0 + drag1.prepMs, drag1.marks, "soft_");

      seq.setTag("drag_hard_freeze");
      const s1 = seq.elapsedMs();
      const drag2 = await smoothDragSlider(cdp, "#slider-hard-freeze", 12, 26, 2600, {
        moveCursor: true,
        moveMs: 700,
        haloColor: "#FFB020",
        endRippleColor: "#00E5FF",
      });
      seq.stampRangeFromMarks(s1 + drag2.prepMs, drag2.marks, "hard_");

      seq.setTag("copy_toml");
      await CursorOverlay.clickSelector(cdp, "#btn-copy-toml", {
        moveMs: 700,
        rippleColor: "#00E5FF",
        afterMs: 800,
      });

      seq.setTag("return_top");
      await smoothScrollTo(cdp, 0, 1100);
      await CursorOverlay.hide(cdp, 350);
    },
  );

  rec.assertSmoothness({ minActiveFps: 15 });
  await writeCaptureManifest(OUT_DIR, {
    sequences: rec.sequences,
    meta: { appUrl: APP_URL, cluster: "45.77.139.14:7400" },
  });
  console.log(`[DONE] Live CDP capture passed smoothness gate!`);
} finally {
  cdp.close();
  await chrome.close();
}
