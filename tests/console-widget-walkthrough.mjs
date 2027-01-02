#!/usr/bin/env node
/*
 * Takes a new website from App creation to a working snippet using only the console's screens, in headless Chrome against
 * a running TEST instance: the Admin creates the App, the DPO sets up, previews and activates the widget,
 * and the snippet from the page is then used by the example website. Also linking purposes for
 * an App that is not a website, and what the other roles get. Node 22+ and Chrome.
 *
 * Required: CMS_URL, SITE_URL (e.g. http://localhost:3556; the example server is started here on its port),
 *   FIDUCIARY_ID, POLICY_ID and CUSTOMER_POLICY_ID (active copies of examples/policy/website/website_visitor_v1.json and
 *   website_customer_v1.json of that fiduciary),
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
  check(!!appId, 'the App is created from the Apps screen', dialogs);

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

  section('DPO: opens the widget setup');
  check(await login(env.DPO_EMAIL), 'the DPO signs in');
  await open(CMS + '/console/dpo/apps.html');
  await page.until(`!!document.querySelector('[data-manage="${appId}"]')`);
  check((await text(`[data-manage="${appId}"]`)) === 'Manage' && !(await page.js(`!!document.querySelector('[data-setup="${appId}"], [data-own], [data-edit="${appId}"]')`)), 'a website App has one action on the list: Manage');
  const widgetState = () => text(`[data-widget-state="${appId}"]`);
  const visibleSteps2 = () => page.js('[...new Set([...document.querySelectorAll("#own [data-step]:not(.hidden)")].map(e => e.dataset.step))].join()');
  const ownState = () => text(`[data-own-state="${appId}"]`);
  check(await page.until(`document.querySelector('[data-widget-state="${appId}"]')?.textContent === 'Not set up'`) && (await ownState()) === 'Not activated', 'its row shows one line: the widget not set up, the own banner not activated', [await widgetState(), await ownState()]);

  // Guided: one step at a time, starting with the notice, which is the online_visitor policy in full.
  const title = () => text('#wizard-title');
  const visibleSteps = () => page.js('[...new Set([...document.querySelectorAll("[data-step]:not(.wizard-off)")].map(e => e.dataset.step))].join()');
  const help = async (name, word) => {
    await click('#help-open');
    check(await page.js(`document.querySelector('#help').open && document.querySelector('#help-title').textContent === '${name}' && document.querySelector('#help-body').textContent.includes('${word}')`), `${name} has its own help`, await text('#help-title'));
    await shot('console-help-' + name.toLowerCase());
    await click('#help button');
  };
  const next = async (expected) => { await click('#next'); return page.until(`document.querySelector("#wizard-title").textContent.startsWith(${JSON.stringify(expected)})`); };

  // Without a visitor policy the DPO is told to publish one and cannot go on.
  sql(`UPDATE consent_policies SET status='ARCHIVED' WHERE id='${env.POLICY_ID}';`);
  await click(`[data-manage="${appId}"]`);
  await page.until('location.pathname.endsWith("website.html") && !document.querySelector("#hub").classList.contains("hidden")');
  const hubText = await text('#hub');
  check(hubText.includes('How will this website collect consent?') && hubText.includes('Hosted widget') && hubText.includes('Own banner (API)'), 'Manage opens a first screen offering the two routes', hubText.slice(0, 120));
  check((await text('#w-state')) === 'Not set up' && (await text('#o-state')) === 'Not activated', 'each with its own status');
  await shot('console-website-hub');
  await click('#w-main');
  await page.until('location.pathname.endsWith("widget.html") && !!document.querySelector("#wizard-title")?.textContent');
  check((await text('#notice')).includes('Define the visitor policy first') && await page.js('!!document.querySelector("#notice a[href=\\"policies.html\\"]")'), 'without a visitor policy the DPO is asked to publish one', await text('#notice'));
  check(await page.js('document.querySelector("#next").classList.contains("hidden") && [...document.querySelectorAll("#wizard-steps button")].slice(1).every(b => b.disabled)'), 'and cannot go further');
  sql(`UPDATE consent_policies SET status='ACTIVE' WHERE id='${env.POLICY_ID}';`);

  await open(CMS + '/console/dpo/widget.html?app=' + appId);
  await page.until('!!document.querySelector("#wizard-title")?.textContent');
  check((await title()) === 'Step 1 of 7 - Notice', 'with the policy published, step 1 is the notice', await title());
  check(await visibleSteps() === 'notice', 'and only that is shown', await visibleSteps());
  check(await page.js('document.querySelector("#back").classList.contains("hidden")'), 'with no Back on the first step');
  const purposes = Number(sql(`SELECT jsonb_array_length(policy_content->'en'->'data_processing_purposes') FROM consent_policies WHERE id='${env.POLICY_ID}' AND status='ACTIVE';`));
  check((await text('#notice')).includes(env.POLICY_ID) && await page.js('document.querySelectorAll("#notice li").length') === purposes, `it shows the policy and all ${purposes} purposes`, await text('#notice'));
  check(await page.js('document.querySelectorAll("#notice input, #notice select").length === 0'), 'with nothing to choose');
  await shot('console-widget-notice');
  await help('Notice', 'online_visitor');
  check(await next('Step 2 of 7 - Website details'), 'step 2: Website details, for what the web team knows');
  check(await page.js('document.querySelector("#back").classList.contains("hidden") === false'), 'Back is now offered');
  check((await text('#status')) === 'Not active', 'the widget is still not active');

  section('DPO: settings and languages');
  await help('Website details', 'questionnaire');
  const asks = await page.js('questionnaire()');
  check(asks.includes(APP_NAME) && asks.includes('Accent colour') && asks.includes('Website Analytics') && asks.includes(appId), 'the questionnaire names the website, asks about look and cookies and carries the script tag');
  check(!asks.includes('<script src='), 'with the tag written out as text, not as a script');
  if (env.SHOTS) fs.writeFileSync(path.join(env.SHOTS, 'questionnaire.doc'), asks);
  const errorsBefore = errors.length;
  await click('#questionnaire');
  await sleep(500);
  check(errors.length === errorsBefore && (await title()).startsWith('Step 2'), 'and downloads without leaving the step', errors.slice(errorsBefore));
  await set('#accent_color', 'red');
  await click('#next');
  check(await page.until('document.querySelector("#save-state").textContent.startsWith("Not saved.")'), 'a setting the CMS refuses is reported', await text('#save-state'));
  check((await title()).startsWith('Step 2 of 7'), 'and the step stays', await title());
  await set('#accent_color', '#7c3aed');
  await set('#position', 'bottom-right');
  await set('[data-clean=purpose_analytics][data-kind=cookies]', 'demo_analytics');
  await set('[data-clean=purpose_marketing][data-kind=cookies]', 'demo_marketing, demo_pasted\n'); // as pasted from the web team
  const gTitle = 'Step 3 of 7 - Google tags';
  check(await next(gTitle), 'step 3: Google tags, which a site that uses none can skip');
  check(await visibleSteps() === 'google' && await page.js('document.querySelector("#g-body").classList.contains("hidden")'), 'it shows only a question until the site says it uses Google tags');
  await help('Google tags', 'Consent Mode');
  await click('#g-on');
  const nConsent = await page.js('Widget.notice.purposes.filter(p => p.consent_based).length');
  check(!(await page.js('document.querySelector("#g-body").classList.contains("hidden")')) && await page.js('document.querySelectorAll("#g-map tr").length') === nConsent + 1, `the table has a row for each of the ${nConsent} purposes that can be switched off`);
  check(await page.js('document.querySelectorAll("#g-map input:checked").length') === 0, 'with nothing ticked for the DPO');
  check((await text('#g-warn')).includes('Not decided yet') && (await text('#g-warn')).includes('Website Analytics'), 'purposes not decided are pointed out', await text('#g-warn'));
  const row = name => page.js(`(() => { const r = [...document.querySelectorAll('#g-preview tr')].find(t => t.cells[0].textContent === ${JSON.stringify(name)}); return r ? [...r.cells].slice(1).map(c => c.textContent).join() : null; })()`);
  check((await row('Reject all (essential only)')) === 'denied,denied,denied,denied,denied,denied,granted', 'with nothing mapped, rejecting leaves only security storage allowed', await row('Reject all (essential only)'));
  await click('[data-g-purpose=purpose_analytics][data-g-type=analytics_storage]');
  for (const t of ['ad_storage', 'ad_user_data', 'ad_personalization']) await click(`[data-g-purpose=purpose_marketing][data-g-type=${t}]`);
  check((await row('Accept all')) === 'granted,granted,granted,granted,denied,denied,granted', 'the preview shows what Google would be told for Accept all', await row('Accept all'));
  check((await row('Only "Website Analytics"')) === 'granted,denied,denied,denied,denied,denied,granted', 'and for analytics only', await row('Only "Website Analytics"'));
  await click('[data-g-purpose=purpose_newsletter][data-g-none]');
  await click('[data-g-purpose=purpose_contact_enquiry][data-g-none]');
  await click('[data-g-purpose=purpose_site_essential][data-g-none]');
  await click('[data-g-purpose=purpose_newsletter][data-g-type=ad_storage]');
  check(await page.js('document.querySelector("[data-g-purpose=purpose_newsletter][data-g-none]").checked === false'), 'ticking a Google type clears "No Google signal" on that row');
  await click('[data-g-purpose=purpose_newsletter][data-g-none]');
  check(await page.js('document.querySelector("[data-g-purpose=purpose_newsletter][data-g-type=ad_storage]").checked === false'), 'and the other way round');
  check(!(await text('#g-warn')).includes('Not decided yet'), 'once every purpose is decided the warning goes', await text('#g-warn'));
  await shot('console-widget-google');
  check(await next('Step 4 of 7 - Languages'), 'saving moves on to step 4: Languages');
  check(sql(`SELECT (integrations->'google_consent_mode'->>'enabled') || ' ' || (integrations->'google_consent_mode'->'map'->'purpose_analytics'->>0) || ' ' || jsonb_array_length(integrations->'google_consent_mode'->'map'->'purpose_marketing') || ' ' || jsonb_array_length(integrations->'google_consent_mode'->'map'->'purpose_newsletter') FROM widget_settings WHERE app_id='${appId}';`) === 'true analytics_storage 3 0', 'the mapping is saved, with an empty list for "No Google signal"');
  check((await page.js('JSON.stringify(Widget.problems)')).includes("'ta'"), 'a language without labels is a problem for activation', await page.js('JSON.stringify(Widget.problems)'));
  await help('Languages', 'translation');
  const wanted = await page.js('document.querySelectorAll("[data-language=ta]").length');
  check(wanted === 15, 'with a field for each label it lacks', wanted);
  await page.js('document.querySelectorAll("[data-language=ta]").forEach(i => { i.value = "ta " + i.dataset.label; i.dispatchEvent(new Event("input", { bubbles: true })); }); true');
  check(await next('Step 5 of 7 - Retention'), 'step 5: Retention');
  await help('Retention', 'anonymous visitor');
  await set('#retention', '100');
  await click('#next');
  check(await page.until('document.querySelector("#save-state").textContent.includes("365")'), 'retention under 365 days is refused', await text('#save-state'));
  check(!(await page.js('JSON.stringify(Widget.problems)')).includes("'ta'"), 'and the labels just typed were saved with the earlier steps');
  await set('#retention', '');

  section('DPO: preview');
  check(await next('Step 6 of 7 - Preview'), 'step 6: Preview');
  check(await visibleSteps() === 'preview', 'which shows only the preview', await visibleSteps());
  await help('Preview', 'Nothing is recorded');
  const untouched = counts(), saved = sql(`SELECT count(*) FROM widget_settings WHERE app_id='${appId}';`);
  await click('#preview');
  let frame = await previewFrame(inShadow('return !!r.getElementById("accept")'));
  check(!!frame, 'the preview shows the banner');
  if (frame) {
    check(await frame.js('window.origin') === 'null', 'in a frame without the console\'s origin');
    check(await frame.js(inShadow('return !!r.querySelector(".bar.bottom-right")')), 'with the chosen position');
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
  check(counts() === untouched, 'still nothing is recorded');

  section('DPO: save, activate, embed');
  await click('[data-go="4"]');
  await page.until('document.querySelector("#wizard-title").textContent.startsWith("Step 5")');
  await set('#retention', '400');
  const asked = dialogs.length;
  check(await next('Step 6 of 7 - Preview'), 'the settings save as the DPO moves on', await text('#save-state'));
  check(dialogs.slice(asked).some(d => d.includes('400 days') && d.includes('cannot be undone')), 'after a warning about deletion', dialogs.slice(asked));
  check(sql(`SELECT anonymous_retention_days || ' ' || (cleanup->'purpose_analytics'->'cookies'->>0) || ' ' || (branding->>'position') FROM widget_settings WHERE app_id='${appId}';`) === '400 demo_analytics bottom-right', 'as entered');
  check(await next('Step 7 of 7 - Activate'), 'step 7: Activate');
  check(await visibleSteps() === 'activate', 'with the declaration and the embed code', await visibleSteps());
  check(await page.js('document.querySelector("#next").classList.contains("hidden")'), 'and nothing further to continue to');
  check(sql(`SELECT cleanup->'purpose_marketing'->>'cookies' FROM widget_settings WHERE app_id='${appId}';`) === '["demo_marketing", "demo_pasted"]', 'names pasted with commas are saved one by one');
  check((await text('#no-cleanup')).includes('Newsletter') && !(await text('#no-cleanup')).includes('Website Analytics'), 'purposes with no cookie names are pointed out', await text('#no-cleanup'));
  await help('Activate', 'declaration');
  check(!(await page.js('document.querySelector("#help").open')), 'and Close shuts it');
  await click('#activate');
  await sleep(500);
  check(dialogs[dialogs.length - 1].includes('declaration'), 'activation asks for the declaration');
  await click('#not-children');
  await click('#activate');
  check(await page.until(`location.pathname.endsWith('website.html') && document.querySelector('#done-note')?.textContent.includes(${JSON.stringify(APP_NAME)})`), 'the widget activates and the DPO is back on the website\'s first screen, told so', [await page.js('location.pathname'), await text('#done-note')]);
  await shot('console-website-widget-active');
  await click('#done-note a');
  check(await page.until('location.pathname.endsWith("widget.html") && document.querySelector("#wizard-title")?.textContent.startsWith("Step 7") && !!document.querySelector("#snippet").value'), 'a link there leads straight to the embed code');
  check((await text('#status')) === 'Active', 'with the widget shown as active');
  await click('[data-go="1"]');
  await set('#accent_color', '#0f766e');
  await click('#next');
  check(await page.until('document.querySelector("#wizard-title").textContent.startsWith("Step 3")') && sql(`SELECT branding->>'accent_color' FROM widget_settings WHERE app_id='${appId}';`) === '#0f766e', 'website details can be changed while the widget is active', await text('#save-state'));
  await click('[data-go="6"]');
  check(await page.js('!document.querySelector("#done").classList.contains("hidden")'), 'the last step offers Done');
  await click('#done');
  check(await page.until('location.pathname.endsWith("website.html")'), 'which returns to the website\'s first screen');
  await open(CMS + '/console/dpo/widget.html?app=' + appId + '&step=activate');
  await page.until('!!document.querySelector("#snippet")?.value');
  const snippet = await page.js('document.querySelector("#snippet").value');
  check(snippet === `<script src="${CMS}/widget/v1/consent.js" data-app-id="${appId}" defer></script>`, 'the script tag is for this CMS and App', snippet);
  await shot('console-widget-active');
  check(!(await page.js('document.querySelector("#google-embed").classList.contains("hidden")')), 'with Google tags set up, the embed code step adds the Tag Manager instructions');
  check((await page.js('document.querySelector("#g-template").getAttribute("href")')) === `${CMS}/widget/v1/gtm/dpdp-consent-template.tpl` && (await text('#g-appid')) === appId && (await text('#g-cms')) === CMS, 'with the template, the CMS address and the App id', [await text('#g-cms'), await text('#g-appid')]);
  const withAdapter = await page.js('document.querySelector("#g-script").value');
  check(withAdapter.indexOf('adapters/google.js') > -1 && withAdapter.indexOf('adapters/google.js') < withAdapter.indexOf('consent.js'), 'and the page-edit route puts the adapter before the widget', withAdapter);
  const template = await (await fetch(CMS + '/widget/v1/gtm/dpdp-consent-template.tpl')).text();
  check(template.includes('___SANDBOXED_JS_FOR_WEB_TEMPLATE___') && template.includes('setDefaultConsentState'), 'the template downloads from the CMS');
  check((await page.js('questionnaire()')).includes('Google Tag Manager'), 'the web team questionnaire asks about Google tags');
  const hub = async () => { await open(CMS + '/console/dpo/website.html?app=' + appId); await page.until('!document.querySelector("#hub").classList.contains("hidden")'); };
  const dbState = () => sql(`SELECT dpo_activation FROM apps WHERE id='${appId}';`);
  await hub();
  check((await text('#w-state')) === 'Active' && (await text('#w-main')) === 'Edit widget setup', 'the first screen shows the widget as active, with Edit widget setup', [await text('#w-state'), await text('#w-main')]);
  check((await text('#o-state')) === 'Not activated' && await dbState() === 'NOT_ACTIVATED', 'and the own banner (the API key) is not switched on by it', await text('#o-state'));
  check((await text('#w-google')).includes('5 purpose(s) mapped'), 'and its card shows the Google tags set up', await text('#w-google'));
  await open(CMS + '/console/dpo/apps.html');
  check(await page.until(`document.querySelector('[data-widget-state="${appId}"]')?.textContent === 'Active'`) && (await ownState()) === 'Not activated', 'the list row agrees', [await widgetState(), await ownState()]);

  section('DPO: switches the website between the widget and its own banner');
  await hub();
  await click('#o-main');
  await page.until('!document.querySelector("#own").classList.contains("hidden")');
  check((await text('#wizard-title')).startsWith('Step 1 of 3') && (await visibleSteps2()) === 'what', 'the own banner has its own three-step wizard', await text('#wizard-title'));
  await click('#next');
  check((await text('#wizard-title')).startsWith('Step 2 of 3') && (await text('#policies')).length > 0, 'step 2 lists the policies it can use', await text('#policies'));
  check(await page.js('document.querySelectorAll("#own input, #own select, #own textarea").length === 0'), 'and is read-only: nothing to choose or edit');
  await click('#next');
  check((await text('#wizard-title')).startsWith('Step 3 of 3') && await page.js('!document.getElementById("activate").classList.contains("hidden") && document.getElementById("deactivate").classList.contains("hidden")'), 'step 3 offers Activate only');
  await click('#activate');
  check(await page.until(`!document.querySelector('#hub').classList.contains('hidden') && document.querySelector('#o-state')?.textContent === 'Active'`) && await dbState() === 'ACTIVE', 'activating returns to the first screen with the own banner active', dialogs.slice(-1));
  check((await text('#w-state')) === 'Active' && await page.js('!document.getElementById("both").classList.contains("hidden")'), 'the widget stays active, and a note says both routes are on');
  await shot('console-website-both');
  await click('#o-off');
  check(await page.until(`document.querySelector('#o-state')?.textContent === 'Deactivated'`) && await dbState() === 'DEACTIVATED', 'each route can be deactivated: the own banner goes off', dialogs.slice(-1));
  check((await text('#w-state')) === 'Active', 'while the widget stays active');
  await click('#o-main');
  await click('#next'); await click('#next'); await click('#activate');
  await page.until(`document.querySelector('#o-state')?.textContent === 'Active' && !document.querySelector('#hub').classList.contains('hidden')`);
  await click('#w-off');
  check(await page.until(`document.querySelector('#w-state')?.textContent === 'Off'`) && await dbState() === 'ACTIVE', 'and the widget goes off, leaving the own banner active (the website has moved over)', dialogs.slice(-1));
  check(sql(`SELECT status FROM widget_settings WHERE app_id='${appId}';`) === 'INACTIVE' && sql(`SELECT branding->>'accent_color' FROM widget_settings WHERE app_id='${appId}';`) === '#0f766e', 'its settings are kept');
  await click('#w-main');
  await page.until('location.pathname.endsWith("widget.html")');
  await open(CMS + '/console/dpo/widget.html?app=' + appId + '&step=activate');
  await page.until('!document.getElementById("activate-block").classList.contains("hidden")');
  await click('#not-children');
  await click('#activate');
  check(await page.until(`location.pathname.endsWith('website.html') && document.querySelector('#w-state')?.textContent === 'Active'`) && await dbState() === 'ACTIVE', 'and the widget can be switched back on, with the own banner unchanged');

  section('DPO: gives a walk-in desk the go-ahead');
  const addApp = (name, type) => sql(`INSERT INTO apps (id, fiduciary_id, name, app_type) VALUES (gen_random_uuid(), '${env.FIDUCIARY_ID}', '${name}', '${type}') RETURNING id;`).split('\n')[0];
  const state = id => `document.querySelector('[data-state="${id}"]')?.textContent`;
  const activation = id => sql(`SELECT dpo_activation FROM apps WHERE id='${id}';`);
  const hidden = id => page.js(`document.getElementById('${id}').classList.contains('hidden')`);
  const desk = addApp(APP_NAME + ' desk', 'walkin_desk');
  const review = async id => { await open(CMS + '/console/dpo/apps.html'); await page.until(`!!document.querySelector('[data-review="${id}"]')`); await click(`[data-review="${id}"]`); await page.until(`location.pathname.endsWith('app.html') && document.getElementById('page')?.classList.contains('hidden') === false`); };
  await open(CMS + '/console/dpo/apps.html');
  check(await page.until(`${state(desk)} === 'Not activated'`), 'it starts as not activated');
  check(await page.until(`document.querySelector('[data-uses="${desk}"]')?.textContent === 'No offline visitor policy yet'`), 'and says there is no offline visitor policy yet');
  await review(desk);
  check((await text('#wizard-title')).includes('Step 1 of 2'), 'Review opens its own two-step page', await text('#wizard-title'));
  await click('#next');
  check((await text('#problems')).includes('offline_visitor') && await page.js(`document.getElementById('activate').disabled`), 'activation is blocked until one is published', await text('#problems'));
  sql(`INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES ('walkin-${desk.slice(0, 8)}', '1.0', '${env.FIDUCIARY_ID}', NOW() - interval '1 day', 'ACTIVE', 'IN', '{"en":{"title":"Walk-in notice","data_subject_categories":["offline_visitor"],"data_processing_purposes":[{"id":"w1","name":"Visitor register","description":"Sign in at reception","legal_basis_type":"consent","retention_duration_value":30,"retention_duration_unit":"DAYS"}]}}'::jsonb, NOW(), NOW());`);
  await open(CMS + '/console/dpo/apps.html');
  check(await page.until(`document.querySelector('[data-uses="${desk}"]')?.textContent === 'Offline visitor policy v1.0'`), 'once published, the list names its version');
  await review(desk);
  check((await text('#choose')).includes('30 days') && await page.js(`!document.querySelector('[data-purpose]')`), 'the first step shows what is collected and how long it is kept, with nothing to choose', await text('#choose'));
  await click('#next');
  await shot('console-app-walkin');
  await click('#activate');
  check(await page.until(`location.pathname.endsWith('apps.html') && document.querySelector('#activated')?.textContent.includes('is active')`), 'activating returns to the Apps list, which says so', dialogs.slice(-1));
  check(await page.until(`${state(desk)} === 'Active'`) && activation(desk) === 'ACTIVE', 'and shows it active');
  await review(desk);
  check(await page.js(`!document.getElementById('deactivate').classList.contains('hidden') && !document.body.textContent.includes('Remove link')`), 'Deactivate is offered from the first step, and there is no link to remove');
  await click('#deactivate');
  check(await page.until(`document.querySelector('#status').textContent === 'Deactivated'`), 'and can deactivate it');
  check(dialogs[dialogs.length - 1].includes('Withdrawals'), 'told what keeps working', dialogs.slice(-1));
  await click('#done');
  check(await page.until('location.pathname.endsWith("apps.html")'), 'Back to Apps returns to the list');

  section('DPO: reviews an App that is not a website');
  const other = addApp(APP_NAME + ' mobile', 'mobile');
  await review(other);
  await click('#next');
  check((await text('#wizard-title')).includes('Step 1') && dialogs[dialogs.length - 1].includes('Tick at least one purpose'), 'the next step waits for a choice');
  // One checkbox for each purpose, grouped by policy. Nothing is ticked for the DPO.
  const offered = await page.js('[...document.querySelectorAll("[data-purpose]")].map(b => b.dataset.policy)');
  check(offered.includes(env.CUSTOMER_POLICY_ID) && !offered.includes(env.POLICY_ID), 'visitor policies are not offered', offered);
  const ofCustomer = `[data-policy="${env.CUSTOMER_POLICY_ID}"]`;
  const boxes = await page.js(`[...document.querySelectorAll('${ofCustomer}')].map(b => b.checked)`);
  check(boxes.length > 1 && !boxes.some(Boolean), 'no purpose starts selected', boxes);
  // Tick all but the first.
  await page.js(`document.querySelectorAll('${ofCustomer}').forEach((b, i) => { if (i) b.click(); }); true`);
  await click('#next');
  check(sql(`SELECT count(*) FROM app_purposes WHERE app_id='${other}';`) === '0', 'nothing is saved before the final button');
  await shot('console-app-review');
  await click('#activate');
  check(await page.until(`location.pathname.endsWith('apps.html') && ${state(other)} === 'Active'`), 'activating saves the choice, activates and returns', dialogs.slice(-1));
  const linked = sql(`SELECT count(*) FROM app_purposes WHERE app_id='${other}';`);
  check(linked === String(boxes.length - 1) && activation(other) === 'ACTIVE', 'the ticked purposes are the link', [linked, activation(other)]);
  check(await page.until(`document.querySelector('[data-uses="${other}"]')?.textContent.includes('${boxes.length - 1} purpose')`), 'and the list says how many');
  await review(other);
  await click(ofCustomer); // the one left out
  await click('#next');
  await click('#save');
  check(await page.until(`location.pathname.endsWith('apps.html') && document.querySelector('#activated')?.textContent.startsWith('Saved')`), 'a later change is saved from the same page', dialogs.slice(-1));
  check(sql(`SELECT count(*) FROM app_purposes WHERE app_id='${other}';`) === String(boxes.length), 'with the purpose added back');

  section('The website');
  // The example site is run from a copy whose embed code is reset to the placeholders the server fills in, so that an embed
  // pasted into the original index.html (as the README asks) does not point the test at another CMS or App.
  const siteDir = fs.mkdtempSync(path.join(os.tmpdir(), 'console-site-'));
  fs.cpSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '../examples/website/widget'), siteDir, { recursive: true });
  const index = path.join(siteDir, 'index.html');
  fs.writeFileSync(index, fs.readFileSync(index, 'utf8').replace(/<script src="[^"]*\/widget\/v1\/consent\.js" data-app-id="[^"]*"/, '<script src="https://cms.example.com/widget/v1/consent.js" data-app-id="YOUR-APP-ID"'));
  const server = path.join(siteDir, 'server.py');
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
  check(await page.js('!document.querySelector(\'a[href="apps.html"]\')'), 'the Operator has no Apps link');
  await open(CMS + '/console/dpo/widget.html?app=' + appId);
  check(await page.until('location.pathname.endsWith("dashboard.html")'), 'and is sent back from the setup page');

  section('DPO: deactivate');
  await login(env.DPO_EMAIL);
  await open(CMS + '/console/dpo/widget.html?app=' + appId);
  await page.until('document.querySelector("#status")?.textContent === "Active"');
  check(await page.js('document.querySelector("#retention").value === "400" && document.querySelector("#accent_color").value === "#0f766e"'), 'saved settings are shown again');
  await click('#deactivate');
  check(await page.until('document.querySelector("#status").textContent === "Not active"'), 'the widget deactivates');
}

try { await run(); }
catch (e) { fails++; console.log('  FAIL  stopped: ' + e.stack); }
finally {
  if (errors.length) console.log('script errors seen: ' + JSON.stringify(errors));
  console.log(`${passes} passed, ${fails} failed`);
  chrome.kill(); if (site) site.kill();
  for (const d of fs.readdirSync(os.tmpdir()).filter(n => n.startsWith('console-site-'))) fs.rmSync(path.join(os.tmpdir(), d), { recursive: true, force: true });
  await sleep(500);
  fs.rmSync(profile, { recursive: true, force: true });
  process.exit(fails ? 1 : 0);
}
