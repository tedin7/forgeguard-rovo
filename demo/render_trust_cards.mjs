import { chromium } from "playwright";
import { mkdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const outputDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "output");
await mkdir(outputDir, { recursive: true });
const base = `<style>*{box-sizing:border-box}body{margin:0;width:1920px;height:1080px;font-family:Arial,sans-serif;color:white;overflow:hidden}.scene{width:1920px;height:1080px;padding:120px 150px;background:radial-gradient(circle at 80% 20%,#173f68 0,transparent 42%),radial-gradient(circle at 12% 85%,#164d45 0,transparent 40%),#071a30;display:flex;flex-direction:column;justify-content:center}.eyebrow{font-size:24px;letter-spacing:7px;color:#79e2bd;font-weight:700;margin-bottom:35px}h1{font-size:78px;line-height:1.08;max-width:1450px;margin:0 0 35px}p{font-size:32px;line-height:1.45;color:#cfdaea;max-width:1370px}.line{height:7px;width:220px;background:#36b37e;margin:45px 0}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:28px;margin-top:48px}.card{background:#102b47;border:1px solid #3a5773;border-radius:18px;padding:32px}.card strong{display:block;color:#79e2bd;font-size:29px;margin-bottom:13px}.card span{font-size:22px;color:#d4e2ef;line-height:1.4}.hash{font-family:monospace;font-size:20px;color:#a9bad0;margin-top:38px}</style>`;
const hook = `<!doctype html><html><head>${base}</head><body><section class="scene"><div class="eyebrow">JIRA AUDIT EVIDENCE, WITHOUT DATA EGRESS</div><h1>When an AI agent crosses a policy line,<br>can you prove what happened?</h1><div class="line"></div><p>ForgeGuard turns Jira issue activity into deterministic findings and tamper-evident compliance evidence.</p></section></body></html>`;
const trust = `<!doctype html><html><head>${base}</head><body><section class="scene"><div class="eyebrow">FORGEGUARD TRUST CARD</div><h1>Compliance evidence that stays<br>inside Atlassian.</h1><div class="grid"><div class="card"><strong>Runs on Atlassian</strong><span>Zero external egress.<br>Forge Compute on nodejs22.x.<br>No remotes. No external fetch.</span></div><div class="card"><strong>Only 2 scopes</strong><span>storage:app<br>read:jira-work<br>No write scopes.</span></div><div class="card"><strong>Verifiable by design</strong><span>SHA-256 entry chain.<br>Signed JSON + complete CSV.</span></div></div><div class="hash">ISO 27001 · SOC 2 · NIS2 mappings &nbsp;|&nbsp; Deterministic rules &nbsp;|&nbsp; Customer-controlled retention</div></section></body></html>`;

const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
try {
  const page = await browser.newPage({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 1 });
  for (const [name, html] of [["hook", hook], ["trust", trust]]) {
    await page.setContent(html, { waitUntil: "load" });
    await page.screenshot({ path: path.join(outputDir, `${name}.png`), fullPage: false });
  }
} finally {
  await browser.close();
}
console.log(path.join(outputDir, "hook.png"));
console.log(path.join(outputDir, "trust.png"));
