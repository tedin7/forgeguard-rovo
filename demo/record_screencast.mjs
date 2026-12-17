import { chromium } from "playwright";
import { mkdir, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPreviewServer } from "./local_preview_server.mjs";

const demoDir = path.dirname(fileURLToPath(import.meta.url));
const outputDir = path.join(demoDir, "output");
await mkdir(outputDir, { recursive: true });
const server = createPreviewServer();
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const address = server.address();
const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
let context;
let rawVideo;
const startedAt = Date.now();
try {
  context = await browser.newContext({
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 1,
    acceptDownloads: true,
    recordVideo: { dir: outputDir, size: { width: 1920, height: 1080 } },
  });
  const page = await context.newPage();
  const downloadWrites = [];
  page.on("download", (download) => {
    downloadWrites.push(download.saveAs(path.join(outputDir, download.suggestedFilename())));
  });
  await page.goto(`http://127.0.0.1:${address.port}`, { waitUntil: "networkidle" });
  await page.locator('[data-issue="SEC-101"]').waitFor();
  const flowStartedAt = Date.now();
  await page.waitForTimeout(1200);
  await page.locator('[data-issue="SEC-101"]').click();
  await page.waitForTimeout(1000);
  await page.locator("#scan").click();
  await page.locator("#decision").filter({ hasText: "POLICY: BLOCK" }).waitFor();
  // Hold through t=12s keyframe (screencast t≈6s) showing POLICY: BLOCK + rule IDs
  await page.waitForTimeout(9500);
  await page.locator("#verify-chain").click();
  await page.locator("#chain-status").filter({ hasText: "VERIFIED" }).waitFor();
  // Hold through t=22s keyframe (screencast t≈16s) showing SHA-256 VERIFIED chain
  await page.waitForTimeout(9500);
  await page.locator("#export").click();
  await page.locator("#export-area").waitFor({ state: "visible" });
  // Hold through t=32s keyframe (screencast t≈26s) showing Signed JSON preview
  await page.waitForTimeout(9500);
  await page.locator("#show-csv").click();
  // Hold through t=42s keyframe (screencast t≈36s) showing CSV evidence preview
  const remaining = 39_000 - (Date.now() - flowStartedAt);
  if (remaining > 0) await page.waitForTimeout(remaining);
  await Promise.all(downloadWrites);
  rawVideo = await page.video().path();
  await context.close();
  context = null;
  const screencastPath = path.join(outputDir, "screencast.webm");
  await rename(rawVideo, screencastPath);
  await writeFile(path.join(outputDir, "recording.json"), `${JSON.stringify({
    width: 1920,
    height: 1080,
    flowDurationSeconds: (Date.now() - flowStartedAt) / 1000,
    totalRecordingSeconds: (Date.now() - startedAt) / 1000,
    interactions: ["select-issue", "scan", "policy-block", "verify-chain", "export", "preview-csv", "preview-json"],
  }, null, 2)}\n`);
  console.log(screencastPath);
} finally {
  if (context) await context.close();
  await browser.close();
  await new Promise((resolve) => server.close(resolve));
}
