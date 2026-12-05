#!/usr/bin/env node
/*
 * Takes a new website from App creation to a working snippet using only the console's screens, in headless Chrome against
 * a running TEST instance: the Admin creates the App, the DPO links purposes, sets up, previews and activates the widget,
 * and the snippet from the page is then used by the example website. Also what the other roles get. Node 22+ and Chrome.
 *
 * Required: CMS_URL, SITE_URL (e.g. http://localhost:3556; the example server is started here on its port),
 *   FIDUCIARY_ID, POLICY_ID and CUSTOMER_POLICY_ID (active copies of examples/policy/website/website_visitor_v1.json and
 *   website_customer_v1.json of that fiduciary, with the personas visitor and customer on its list),
 *   ADMIN_EMAIL, DPO_EMAIL, OPERATOR_EMAIL, PASSWORD (accounts without MFA),
 *   PSQL (command running SQL from stdin)
 * Optional: CHROME (default google-chrome); SHOTS: folder for screenshots
 */
import { spawn, execSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const env = process.env;
for (const name of ['CMS_URL', 'SITE_URL', 'FIDUCIARY_ID', 'POLICY_ID', 'CUSTOMER_POLICY_ID', 'ADMIN_EMAIL', 'DPO_EMAIL', 'OPERATOR_EMAIL', 'PASSWORD', 'PSQL'])
  if (!env[name]) { console.error('set ' + name + ' (see the top of this file)'); process.exit(2); }
const CMS = env.CMS_URL.replace(/\/$/, ''), SITE = env.SITE_URL.replace(/\/$/, '');
const customerTitle = JSON.parse(fs.readFileSync(new URL('../examples/policy/website/website_customer_v1.json', import.meta.url))).en.title;
const APP_NAME = 'Console walk ' + Date.now().toString(36);
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'console-chrome-'));
const port = 9300 + Math.floor(Math.random() * 600);
const chrome = spawn(env.CHROME || 'google-chrome', ['--headless=new', '--remote-debugging-port=' + port, '--user-data-dir=' + profile,
  '--window-size=1300,950', '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sql = q => execSync(env.PSQL, { input: q }).toString().trim();

let passes = 0, fails = 0, site;
const check = (ok, what, detail) => { if (ok) { passes++; console.log('  PASS  ' + what); } else { fails++; console.log('  FAIL  ' + what + (detail === undefined ? '' : ': ' + JSON.stringify(detail))); } };
const section = name => console.log('== ' + name);

const errors = [], dialogs = [], requests = [];
/** One debugging connection: the page, or the preview frame, which Chrome runs apart. */
async function attach(url) {
  const ws = new WebSocket(url), waiting = new Map();
  let seq = 0;
  await new Promise(r => { ws.onopen = r; });
  const t = {
    ws,
    send(method, params = {}) {
      return new Promise((resolve, reject) => {
        const id = ++seq, timer = setTimeout(() => reject(new Error('no answer to ' + method)), 20000);
        waiting.set(id, m => { clearTimeout(timer); resolve(m.result || {}); });
        ws.send(JSON.stringify({ id, method, params }));
      });
    },
    async js(expression) { return (await t.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })).result?.value; },
    async until(expression, ms = 10000) {
      for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) {
        try { if (await t.js(expression)) return true; } catch { /* page changing */ }
      }
      return false;
    },
    seen: []
  };
  ws.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.id && waiting.has(m.id)) { waiting.get(m.id)(m); waiting.delete(m.id); }
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description?.split('\n')[0]);
    if (m.method === 'Network.requestWillBeSent') t.seen.push(m.params.request.url);
    if (m.method === 'Page.javascriptDialogOpening') { dialogs.push(m.params.message); t.send('Page.handleJavaScriptDialog', { accept: true }).catch(() => {}); }
  };
  for (const domain of ['Page', 'Runtime', 'Network']) await t.send(domain + '.enable');
  return t;
}
const targets = async () => (await fetch(`http://127.0.0.1:${port}/json`)).json();
let page;
async function open(url) { await page.send('Page.navigate', { url }); await sleep(400); await page.until('document.readyState === "complete"'); }
async function shot(name) {
  if (!env.SHOTS) return;
  const r = await page.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
  fs.writeFileSync(path.join(env.SHOTS, name + '.png'), Buffer.from(r.data, 'base64'));
}
const set = (selector, value) => page.js(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); e.value = ${JSON.stringify(value)};
  e.dispatchEvent(new Event('input', { bubbles: true })); e.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`);
const click = selector => page.js(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); if (!e) return false; e.click(); return true; })()`);
const text = selector => page.js(`document.querySelector(${JSON.stringify(selector)})?.textContent`);

async function login(email) {
  await open(CMS + '/index.html');
  await page.js('localStorage.clear()');
  await page.send('Network.clearBrowserCookies');
  await open(CMS + '/index.html');
  await set('#email', email);
  await set('#password', env.PASSWORD);
  await click('form[onsubmit="handleLogin(event)"] button[type=submit]');
  return page.until('location.pathname.includes("/console/") && document.readyState === "complete"', 15000);
}

/** The preview frame, once its widget has drawn what is asked for. */
async function previewFrame(wanted) {
  for (const end = Date.now() + 12000; Date.now() < end; await sleep(300)) {
    for (const f of (await targets()).filter(t => t.type === 'iframe')) {
      const t = await attach(f.webSocketDebuggerUrl);
      if (await t.until(wanted, 1500)) return t;
      t.ws.close();
    }
  }
  return null;
}
const inShadow = body => `(() => { const r = document.querySelector('[data-dpdp-consent]')?.shadowRoot; if (!r) return null; ${body} })()`;
const counts = () => sql(`SELECT (SELECT count(*) FROM data_principal WHERE fiduciary_id='${env.FIDUCIARY_ID}') || '/' || (SELECT count(*) FROM consent_records WHERE fiduciary_id='${env.FIDUCIARY_ID}');`);

async function run() {
  let first;
  for (let i = 0; i < 60 && !first; i++) { await sleep(250); try { first = (await targets()).find(t => t.type === 'page'); } catch { /* not yet */ } }
  page = await attach(first.webSocketDebuggerUrl);

  section('Admin: creates the website App');
  check(await login(env.ADMIN_EMAIL), 'the Admin signs in');
  await open(CMS + '/console/admin/apps.html');
  await page.until('document.querySelectorAll("#fiduciary-select option").length > 0');
  await click('#add-app-btn');
  await page.until(`!!document.querySelector('#fiduciary-select option[value="${env.FIDUCIARY_ID}"]')`);
  await set('#fiduciary-select', env.FIDUCIARY_ID);
  await set('#app-name', APP_NAME);
  await set('#app-email', 'web@example.test');
  await set('#app-phone', '1');
  await set('#app-type', 'website');
  await set('#web-addresses', 'https://placeholder.example.test');
  await set('#processing-purpose', 'Public website');
  await set('#dpa-reference', 'DPA-1');
  await click('#save-app-btn');
  await page.until(`document.querySelector('#app-table-body')?.textContent.includes(${JSON.stringify(APP_NAME)})`);
  const appId = sql(`SELECT id FROM apps WHERE name='${APP_NAME}';`);
  check(!!appId, 'the App is created from the Apps screen');

  // Editing an App, for example to correct its address.
  const before = errors.length;
  await page.js(`editApp(${JSON.stringify(appId)}, ${JSON.stringify(env.FIDUCIARY_ID)})`);
  await page.until('document.querySelector("#web-addresses").value.includes("placeholder")');
  await set('#web-addresses', SITE);
  await click('#save-app-btn');
  await sleep(1500);
  check(sql(`SELECT string_agg(origin, ',') FROM app_origins WHERE app_id='${appId}';`) === SITE, 'its web address can be changed on the same screen', [sql(`SELECT origin FROM app_origins WHERE app_id='${appId}';`), dialogs]);
  check(errors.length === before, 'without a script error', errors.slice(before));
  check(sql(`SELECT status FROM apps WHERE id='${appId}';`).toUpperCase() === 'ACTIVE', 'and the App stays active');

  // A second language that has no interface labels yet.
  sql(`UPDATE consent_policies SET policy_content = jsonb_set(policy_content, '{ta}', ((policy_content->'en') - 'buttons' - 'widget_labels') || '{"title":"Tamil test notice"}') WHERE id='${env.POLICY_ID}';`);

  section('DPO: links purposes and opens the widget setup');
  check(await login(env.DPO_EMAIL), 'the DPO signs in');
  await open(CMS + '/console/dpo/apps.html');
  await page.until(`!!document.querySelector('[data-edit="${appId}"]')`);
  check(await page.until(`document.querySelector('[data-widget="${appId}"]')?.textContent === 'Not active'`), 'App Purposes shows the widget as not active');
  await click(`[data-edit="${appId}"]`);
  await page.until('!!document.querySelector("[data-policy=visitor]")');
  await set('[data-policy=visitor]', env.POLICY_ID);
  for (const p of ['purpose_site_essential', 'purpose_analytics', 'purpose_marketing']) await click(`[data-audience=visitor][data-purpose="${p}"]`);
  await set('[data-policy=signed_in]', env.CUSTOMER_POLICY_ID);
  for (const p of ['customer_account', 'customer_analytics', 'customer_marketing']) await click(`[data-audience=signed_in][data-purpose="${p}"]`);
  await set('[data-pair=customer_analytics]', 'purpose_analytics');
  await set('[data-pair=customer_marketing]', 'purpose_marketing');
  await click('#save-link');
  await page.until(`document.querySelector('#app-rows').textContent.includes(${JSON.stringify(env.POLICY_ID)})`);
  await click(`a[href="widget.html?app=${appId}"]`);
  check(await page.until(`document.querySelector('#page-title')?.textContent.includes(${JSON.stringify(APP_NAME)})`), 'the setup page opens from App Purposes');
  check((await text('#status')) === 'Not active', 'and says the widget is not active');
  check((await text('#audiences')).includes(env.POLICY_ID), 'it shows the linked policy');
  const pairs = await text('#audiences');
  check(pairs.includes(env.CUSTOMER_POLICY_ID) && pairs.includes('Visitor is told') && pairs.includes('Signed-in user is told'), 'and the matching purposes with both descriptions');

  section('DPO: settings and languages');
  check((await text('#problems')).includes("'ta'"), 'a language without labels is listed as stopping activation', await text('#problems'));
  const wanted = await page.js('document.querySelectorAll("[data-language=ta]").length');
  check(wanted === 16, 'with a field for each label it lacks', wanted);
  await page.js('document.querySelectorAll("[data-language=ta]").forEach(i => { i.value = "ta " + i.dataset.label; i.dispatchEvent(new Event("input", { bubbles: true })); }); true');
  await click('[data-serve=signed_in]');
  await set('#accent_color', 'red');
  await click('#save');
  check(await page.until('document.querySelector("#save-state").textContent.startsWith("Not saved.")'), 'a setting the CMS refuses is reported', await text('#save-state'));
  await set('#accent_color', '#7c3aed');
  await set('#position', 'bottom-right');
  await set('[data-clean=purpose_analytics][data-kind=cookies]', 'demo_analytics');
  await set('[data-clean=purpose_marketing][data-kind=cookies]', 'demo_marketing\n');
  await set('#retention', '100');
  await click('#save');
  check(await page.until('document.querySelector("#save-state").textContent.includes("365")'), 'retention under 365 days is refused', await text('#save-state'));

  section('DPO: preview');
  await set('#retention', '');
  const untouched = counts(), saved = sql(`SELECT count(*) FROM widget_settings WHERE app_id='${appId}';`);
  await click('#preview');
  let frame = await previewFrame(inShadow('return !!r.getElementById("accept")'));
  check(!!frame, 'the preview shows the banner');
  if (frame) {
    check(await frame.js('window.origin') === 'null', 'in a frame without the console\'s origin');
    check(await frame.js(inShadow('return !!r.querySelector(".bar.bottom-right")')), 'with the unsaved position');
    check(await page.js('(() => { const f = document.querySelector("#preview-frame").getBoundingClientRect(), c = document.querySelector("#preview-section").getBoundingClientRect(); return f.right <= c.right && Math.round(f.width) > 600; })()'), 'at a desktop width fitted into the page');
    await page.js('document.querySelector("#preview-frame").scrollIntoView({ block: "center" })');
    await sleep(800);
    if (env.SHOTS) fs.writeFileSync(path.join(env.SHOTS, 'console-preview-desktop.png'), Buffer.from((await page.send('Page.captureScreenshot', { format: 'png' })).data, 'base64'));
    await frame.js(inShadow('r.getElementById("accept").click(); return true'));
    await sleep(1500);
    check(!await frame.js(inShadow('return !!r.getElementById("accept")')), 'a choice closes the banner');
    check(!frame.seen.some(u => u.includes('/api/')), 'and the frame asks the CMS nothing', frame.seen);
    frame.ws.close();
  }
  await shot('console-preview-banner');
  await set('#preview-width', 'mobile');
  await set('#preview-view', 'centre');
  await sleep(1200);
  frame = await previewFrame(inShadow('return !!r.querySelector("[data-purpose=purpose_analytics]")'));
  check(!!frame, 'the preview shows the preference centre');
  if (frame) {
    check(await frame.js('window.innerWidth') === 375, 'at a mobile width', await frame.js('window.innerWidth'));
    frame.ws.close();
  }
  await shot('console-preview-mobile');
  check(counts() === untouched, 'the preview records nothing', [untouched, counts()]);
  check(sql(`SELECT count(*) FROM widget_settings WHERE app_id='${appId}';`) === saved, 'and saves nothing');

  await set('#preview-view', 'banner');
  await set('#preview-width', 'desktop');
  await set('#preview-language', 'ta');
  await sleep(1200);
  frame = await previewFrame(inShadow('return r.querySelector("#bar-title")?.textContent === "Tamil test notice" && r.getElementById("accept")?.textContent === "ta buttons.accept_all"'));
  check(!!frame, 'in another language, with the labels just typed');
  if (frame) frame.ws.close();
  await set('#preview-language', 'en');
  await set('#preview-audience', 'signed_in');
  await sleep(1200);
  frame = await previewFrame(inShadow(`return r.querySelector("#bar-title")?.textContent === ${JSON.stringify(customerTitle)}`));
  check(!!frame, 'and for signed-in users');
  if (frame) frame.ws.close();
  check(counts() === untouched, 'still nothing is recorded');

  section('DPO: save, activate, embed');
  await set('#retention', '400');
  const asked = dialogs.length;
  await click('#save');
  check(await page.until('document.querySelector("#save-state").textContent === "Saved."'), 'the settings save', await text('#save-state'));
  check(dialogs.slice(asked).some(d => d.includes('400 days') && d.includes('cannot be undone')), 'after a warning about deletion', dialogs.slice(asked));
  check(sql(`SELECT jsonb_array_length(audiences) || ' ' || anonymous_retention_days || ' ' || (cleanup->'purpose_analytics'->'cookies'->>0) || ' ' || (branding->>'position') FROM widget_settings WHERE app_id='${appId}';`) === '2 400 demo_analytics bottom-right', 'as entered');
  check(await page.js('!document.querySelector("#signin-help").classList.contains("hidden")'), 'the signed-in instructions appear');
  await click('#activate');
  await sleep(500);
  check(dialogs[dialogs.length - 1].includes('declaration'), 'activation asks for the declaration');
  await click('#not-children');
  await click('#activate');
  check(await page.until('document.querySelector("#status").textContent === "Active"'), 'the widget activates', await text('#problems'));
  const snippet = await page.js('document.querySelector("#snippet").value');
  check(snippet === `<script src="${CMS}/widget/v1/consent.js" data-app-id="${appId}" defer></script>`, 'the script tag is for this CMS and App', snippet);
  await shot('console-widget-active');
  await open(CMS + '/console/dpo/apps.html');
  check(await page.until(`document.querySelector('[data-widget="${appId}"]')?.textContent === 'Active'`), 'App Purposes shows it as active');

  section('The website');
  const server = path.join(path.dirname(fileURLToPath(import.meta.url)), '../examples/integration/website-widget/server.py');
  site = spawn('python3', ['-I', server], { env: { PATH: env.PATH, CMS_URL: CMS, APP_ID: appId, PORT: new URL(SITE).port }, stdio: 'ignore' });
  for (let i = 0; i < 40; i++) { await sleep(250); try { if ((await fetch(SITE + '/')).ok) break; } catch { /* not yet */ } }
  await open(SITE + '/');
  check(await page.until(inShadow('return !!r.getElementById("accept")')), 'the site with that App ID shows the banner');
  await page.js(inShadow('r.getElementById("accept").click(); return true'));
  let recorded = false;
  for (let i = 0; i < 30 && !recorded; i++) { await sleep(300); recorded = sql(`SELECT count(*) FROM consent_records WHERE app_id='${appId}';`) === '1'; }
  check(recorded, 'and a visitor\'s choice is recorded');

  section('DPO and Operator: the dashboard');
  const [people, visitors] = sql(`SELECT count(*) FILTER (WHERE principal_type <> 'ANONYMOUS') || '/' || count(*) FILTER (WHERE principal_type = 'ANONYMOUS') FROM data_principal WHERE fiduciary_id='${env.FIDUCIARY_ID}';`).split('/');
  for (const [role, email] of [['DPO', env.DPO_EMAIL], ['Operator', env.OPERATOR_EMAIL]]) {
    check(await login(email), `the ${role} signs in`);
    await open(CMS + '/console/dpo/dashboard.html');
    check(await page.until(`document.querySelector('#metric-visitors')?.textContent === '${visitors}'`) && (await text('#metric-principals')) === people,
      `the ${role} sees visitors (${visitors}) apart from data principals (${people})`, [await text('#metric-visitors'), await text('#metric-principals')]);
  }
  await shot('console-dashboard');
  check(await page.js('!document.querySelector(\'a[href="apps.html"]\')'), 'the Operator has no App Purposes link');
  await open(CMS + '/console/dpo/widget.html?app=' + appId);
  check(await page.until('location.pathname.endsWith("dashboard.html")'), 'and is sent back from the setup page');

  section('DPO: deactivate');
  await login(env.DPO_EMAIL);
  await open(CMS + '/console/dpo/widget.html?app=' + appId);
  await page.until('document.querySelector("#status")?.textContent === "Active"');
  check(await page.js('document.querySelector("#retention").value === "400" && document.querySelector("#accent_color").value === "#7c3aed"'), 'saved settings are shown again');
  await click('#deactivate');
  check(await page.until('document.querySelector("#status").textContent === "Not active"'), 'the widget deactivates');
}

try { await run(); }
catch (e) { fails++; console.log('  FAIL  stopped: ' + e.stack); }
finally {
  if (errors.length) console.log('script errors seen: ' + JSON.stringify(errors));
  console.log(`${passes} passed, ${fails} failed`);
  chrome.kill(); if (site) site.kill();
  await sleep(500);
  fs.rmSync(profile, { recursive: true, force: true });
  process.exit(fails ? 1 : 0);
}
