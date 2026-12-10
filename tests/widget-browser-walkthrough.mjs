#!/usr/bin/env node
/*
 * Walks the hosted consent widget through a real browser (headless Chrome over its debugging port), against a running
 * TEST instance and the example website in examples/integration/website-widget. No packages needed: Node 22+ and Chrome.
 *
 * Set-up: a website App whose address is SITE_URL, widget activated, with the cookies demo_analytics and demo_marketing
 * listed for clearing, and the sample website policy (examples/policy/website/website_visitor_v1.json) as the live
 * online_visitor policy. Raise the widget limits on the test instance (WIDGET_ADDRESS_PER_MINUTE=1000).
 *
 * Required: CMS_URL, SITE_URL (e.g. http://localhost:3555), APP_ID
 * Optional (a part whose inputs are missing is reported as SKIP):
 *   OTHER_SITE_URL            the same site under an address the App does not list, e.g. http://127.0.0.1:3555
 *   ADMIN_TOKEN, CONSOLE_ORIGIN   DPO console token (deactivating the widget)
 *   PSQL, POLICY_ID, FIDUCIARY_ID command running SQL from stdin, to publish new policy versions
 *   CMS_STOP, CMS_START       shell commands that really stop and start the CMS
 *   CHROME                    browser command (default google-chrome); SHOTS: folder for screenshots
 */
import { spawn, execSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const env = process.env;
for (const name of ['CMS_URL', 'SITE_URL', 'APP_ID']) if (!env[name]) { console.error('set ' + name + ' (see the top of this file)'); process.exit(2); }
const SITE = env.SITE_URL.replace(/\/$/, ''), API = env.CMS_URL.replace(/\/$/, '') + '/api/v1/widget/' + env.APP_ID;
const KEY = 'dpdp_widget_' + env.APP_ID;
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'widget-chrome-'));
const port = 9300 + Math.floor(Math.random() * 600);
const chrome = spawn(env.CHROME || 'google-chrome', ['--headless=new', '--remote-debugging-port=' + port, '--user-data-dir=' + profile,
  '--window-size=1200,900', '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));

let passes = 0, fails = 0, skips = 0;
const check = (ok, what, detail) => { if (ok) { passes++; console.log('  PASS  ' + what); } else { fails++; console.log('  FAIL  ' + what + (detail === undefined ? '' : ': ' + JSON.stringify(detail))); } };
const skip = what => { skips++; console.log('  SKIP  ' + what); };
const section = name => console.log('== ' + name);

let ws, seq = 0, paused = [], holdMs = 0;
const waiting = new Map(), violations = [], errors = [];
function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++seq;
    const timer = setTimeout(() => reject(new Error('no answer to ' + method)), 20000);
    waiting.set(id, m => { clearTimeout(timer); resolve(m.result || {}); });
    ws.send(JSON.stringify({ id, method, params }));
  });
}
async function connect() {
  let page;
  for (let i = 0; i < 60 && !page; i++) {
    await sleep(250);
    try { page = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t => t.type === 'page'); } catch { /* not yet */ }
  }
  ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => { ws.onopen = r; });
  ws.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.id && waiting.has(m.id)) { waiting.get(m.id)(m); waiting.delete(m.id); }
    if (m.method === 'Log.entryAdded' && /Content Security Policy/i.test(m.params.entry.text)) violations.push(m.params.entry.text.slice(0, 200));
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description?.split('\n')[0]);
    if (m.method === 'Fetch.requestPaused') setTimeout(() => send('Fetch.continueRequest', { requestId: m.params.requestId }).catch(() => {}), holdMs);
  };
  for (const domain of ['Page', 'Runtime', 'Log', 'Network']) await send(domain + '.enable');
}

const js = async expression => (await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })).result?.value;
async function until(expression, ms = 8000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) {
    try { if (await js(expression)) return true; } catch { /* page changing */ }
  }
  return false;
}
async function open(url) { await send('Page.navigate', { url }); await sleep(300); await until('document.readyState === "complete"'); }
const reload = () => open(SITE + '/');
const shadow = `document.querySelector('[data-dpdp-consent]')?.shadowRoot`;
const inShadow = (body) => `(() => { const r = ${shadow}; if (!r) return null; ${body} })()`;
const barShown = () => js(inShadow(`return !!r.querySelector('.bar')`));
const ran = name => js(`!!(window.demoRan && window.demoRan.${name})`);
const cookie = name => js(`document.cookie.includes('demo_${name}=1')`);
const click = selector => js(inShadow(`const n = r.querySelector('${selector}'); if (!n) return false; n.click(); return true`));
const stored = () => js(`JSON.parse(localStorage.getItem('${KEY}') || '{}')`);
const toggle = id => click(`input[data-purpose="${id}"]`);
const openSettings = async () => { await js(`document.querySelector('[data-dpdp-open]').click()`); await until(inShadow(`return !!r.querySelector('.box')`)); };
const settled = () => until(`(JSON.parse(localStorage.getItem('${KEY}') || '{}').queue || []).length === 0 && !!JSON.parse(localStorage.getItem('${KEY}') || '{}').token`);
const block = on => send('Network.setBlockedURLs', { urls: on ? ['*/api/v1/widget/*'] : [] });

/** Calls the widget API from outside the browser, as another tab or device of the same visitor would. */
async function api(body, token) {
  const headers = { 'Content-Type': 'application/json', Origin: SITE };
  if (token) headers['X-Widget-Token'] = token;
  const r = await fetch(API, { method: 'POST', headers, body: JSON.stringify(body) });
  return { status: r.status, data: await r.json() };
}
async function onServer() {
  const { data } = await api({ _func: 'get_consent' }, (await stored()).token);
  return Object.fromEntries((data.choices || []).map(c => [c.purpose_id, c.granted]));
}
async function key(name, shift = false) {
  const keys = { Tab: [9, undefined], Enter: [13, '\r'], Escape: [27, undefined], ' ': [32, ' '] };
  const [code, text] = keys[name];
  const base = { key: name, code: name === ' ' ? 'Space' : name, windowsVirtualKeyCode: code, modifiers: shift ? 8 : 0 };
  await send('Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', text, ...base });
  await send('Input.dispatchKeyEvent', { type: 'keyUp', ...base });
  await sleep(60);
}
const focused = () => js(inShadow(`const a = r.activeElement; return a ? (a.getAttribute('data-purpose') || a.id || a.tagName.toLowerCase()) : null`));
async function tabTo(what, limit = 40) { for (let i = 0; i < limit; i++) { await key('Tab'); if (await focused() === what) return true; } return false; }
async function shot(name) {
  if (!env.SHOTS) return;
  const r = await send('Page.captureScreenshot');
  fs.writeFileSync(path.join(env.SHOTS, name + '.png'), Buffer.from(r.data, 'base64'));
}
const forget = async () => { await js(`localStorage.clear(); sessionStorage.clear()`); await send('Network.clearBrowserCookies'); };

async function walk() {
  await connect();

  section('first visit');
  await reload();
  check(await until(inShadow(`return !!r.querySelector('.bar')`)), 'the banner is shown');
  check(await until(`!!(window.demoRan && window.demoRan.essential)`), 'the script of an always-on purpose (mandatory, or not based on consent) runs');
  check(!(await ran('analytics')) && !(await ran('marketing')), 'optional scripts do not run');
  check(await js(inShadow(`return getComputedStyle(r.querySelector('.bar')).position === 'fixed'`)), 'the widget is styled under the page\'s Content Security Policy');
  check(await js(inShadow(`const a = r.querySelector('#accept'), b = r.querySelector('#essential'); const s = n => { const c = getComputedStyle(n); return [c.backgroundColor, c.color, c.fontSize, c.padding, c.borderColor].join('|'); }; return s(a) === s(b)`)), 'accept and essential-only look the same');
  check(!(await stored()).token, 'nothing is recorded before a choice');
  await shot('banner');

  section('keyboard only');
  check(await tabTo('manage', 8), 'Tab reaches the banner first');
  await key('Enter');
  check(await until(inShadow(`return !!r.querySelector('.box') && !!r.activeElement`)), 'Enter opens the preference centre with focus inside');
  let kept = true;
  for (let i = 0; i < 25; i++) { await key('Tab'); kept = kept && await js(inShadow(`return !!(r.activeElement && r.querySelector('.box').contains(r.activeElement))`)); }
  for (let i = 0; i < 5; i++) { await key('Tab', true); kept = kept && await js(inShadow(`return !!(r.activeElement && r.querySelector('.box').contains(r.activeElement))`)); }
  check(kept, 'focus stays in the dialog, forwards and backwards');
  check(await js(inShadow(`return [...r.querySelectorAll('input[type=checkbox]')].every(b => !b.checked)`)), 'optional purposes are off by default');
  await key('Escape');
  check(await until(inShadow(`return !r.querySelector('.box') && r.activeElement && r.activeElement.id === 'manage'`)), 'Escape closes it and returns focus');
  await key('Enter');
  await until(inShadow(`return !!r.querySelector('.box')`));
  check(await tabTo('purpose_analytics'), 'Tab reaches a purpose'); await key(' ');
  check(await tabTo('purpose_marketing'), 'Tab reaches the next purpose'); await key(' ');
  await shot('preferences');
  check(await tabTo('save'), 'Tab reaches Save'); await key('Enter');
  check(await until(`!!(window.demoRan && window.demoRan.analytics && window.demoRan.marketing)`), 'once recorded, both scripts run');
  await settled();
  let server = await onServer();
  check(server.purpose_analytics === true && server.purpose_marketing === true, 'the CMS holds both', server);

  section('returning visit and withdrawal');
  await reload();
  check(await until(`!!(window.demoRan && window.demoRan.analytics)`), 'recorded choices apply on the next page');
  check(!(await barShown()), 'no banner again');
  check(await cookie('marketing'), 'the marketing test cookie is there');
  await openSettings(); await toggle('purpose_marketing'); await click('#save');
  check(await until(`document.readyState === 'complete' && window.demoRan && window.demoRan.analytics && !window.demoRan.marketing`), 'switching off reloads the page and the script stays off');
  check(!(await cookie('marketing')), 'its listed cookie is cleared');
  await settled();
  server = await onServer();
  check(server.purpose_marketing === false && server.purpose_analytics === true, 'the CMS holds the withdrawal', server);

  section('the CMS cannot be reached');
  await block(true);
  await reload();
  check(await until(`!!(window.demoRan && window.demoRan.analytics)`), 'a copy confirmed within 24 hours is used');
  await openSettings(); await toggle('purpose_analytics'); await toggle('purpose_marketing'); await click('#save');
  check(await until(`document.readyState === 'complete' && window.demoRan && window.demoRan.essential && !window.demoRan.analytics`), 'the "off" applies at once');
  await sleep(1000);
  check(!(await ran('marketing')), 'the "on" runs no script while unrecorded');
  check(await until(inShadow(`const t = r.querySelector('.toast'); return !!t && !t.hidden`)), 'the visitor is told the save is pending');
  check((await stored()).queue.length > 0, 'the save is queued');
  await block(false);
  await reload();
  check(await until(`!!(window.demoRan && window.demoRan.marketing)`), 'back again: the queued "on" arrives and its script runs');
  await settled();
  server = await onServer();
  check(server.purpose_marketing === true && server.purpose_analytics === false, 'both changes arrived', server);

  section('an old copy');
  await block(true);
  await js(`(() => { const s = JSON.parse(localStorage.getItem('${KEY}')); s.confirmedAt = Date.now() - 25 * 3600 * 1000; localStorage.setItem('${KEY}', JSON.stringify(s)); })()`);
  await reload();
  check(await until(`!!(window.demoRan && window.demoRan.essential)`), 'an always-on purpose still runs');
  await sleep(1500);
  check(!(await ran('marketing')), 'a copy older than 24 hours runs no optional script');
  await block(false);
  await reload();
  check(await until(`!!(window.demoRan && window.demoRan.marketing)`), 'confirmed again, it runs');

  section('a slow CMS');
  holdMs = 6000;
  await send('Fetch.enable', { patterns: [{ urlPattern: '*/api/v1/widget/*', requestStage: 'Request' }] });
  const began = Date.now();
  await send('Page.navigate', { url: SITE + '/' });
  await sleep(300);
  check(await until(`!!(window.demoRan && window.demoRan.marketing)`, 5000) && Date.now() - began < 5500, 'after about 2 seconds the saved copy is used', Date.now() - began);
  await sleep(6500);
  await send('Fetch.disable'); holdMs = 0;

  section('a choice changed elsewhere');
  await reload(); await until(`!!(window.demoRan && window.demoRan.marketing)`);
  const token = (await stored()).token, version = (await stored()).version;
  const off = await api({ _func: 'record_consent', choices: [{ purpose_id: 'purpose_marketing', granted: false }], policy_version: version, action: 'preferences', language: 'en', request_id: 'walkthrough-elsewhere-' + Date.now() }, token);
  check(off.status === 200, 'switched off from elsewhere', off);
  await reload();
  check(await until(`!!(window.demoRan && window.demoRan.essential)`), 'the page loads');
  await sleep(800);
  check(!(await ran('marketing')) && !(await cookie('marketing')), 'the next page load does not run its script, and clears its cookie');

  section('languages');
  await reload(); await openSettings();
  const codes = await js(inShadow(`return [...r.querySelectorAll('.box #language option')].map(o => o.value)`));
  check(codes && codes.length > 1, 'a language switcher is shown', codes);
  const config = (await api({ _func: 'get_config' })).data.policy.content;
  for (const code of codes || []) {
    await js(inShadow(`const s = r.querySelector('.box #language'); s.value = '${code}'; s.onchange(); return true`));
    const wanted = [config[code].title, config[code].buttons.save_preferences, config[code].widget_labels.close, ...config[code].data_processing_purposes.map(p => p.name)];
    const text = await js(inShadow(`return r.querySelector('.box').textContent`));
    check(wanted.every(w => text.includes(w)), code + ': title, purposes and buttons are in the language', wanted.filter(w => !text.includes(w)));
    const dir = await js(inShadow(`return r.querySelector('[dir]').getAttribute('dir')`));
    check(dir === (['ur', 'ks', 'sd'].includes(code) ? 'rtl' : 'ltr'), code + ': direction ' + dir);
    await shot('preferences-' + code);
  }
  await open(SITE + '/privacy.html');
  for (const code of codes || []) {
    await until(`document.querySelector('#notice select')`);
    await js(`(() => { const s = document.querySelector('#notice select'); s.value = '${code}'; s.onchange(); })()`);
    const text = await js(`document.getElementById('notice').textContent`);
    const b = config[code];
    const wanted = [b.title, b.introduction, b.grievance_redressal_info, ...b.data_processing_purposes.flatMap(p => [p.name, p.description, p.retention_policy])].filter(Boolean);
    check(wanted.every(w => text.includes(w)), code + ': the privacy notice is complete', wanted.filter(w => !text.includes(w)).map(w => w.slice(0, 40)));
  }
  await js(`(() => { const s = document.querySelector('#notice select'); s.value = 'en'; s.onchange(); })()`);

  section('a page with no settings link of its own');
  const strip = await send('Page.addScriptToEvaluateOnNewDocument', { source: `new MutationObserver(() => document.querySelectorAll('[data-dpdp-open]').forEach(n => n.removeAttribute('data-dpdp-open'))).observe(document, { childList: true, subtree: true })` });
  await reload();
  check(await until(inShadow(`const g = r.querySelector('.gear'); return !!g && !g.hidden`)), 'the widget shows its own settings button');
  await click('.gear');
  check(await until(inShadow(`return !!r.querySelector('.box')`)), 'which opens the preference centre');
  await send('Page.removeScriptToEvaluateOnNewDocument', { identifier: strip.identifier });

  section('new policy versions');
  if (env.PSQL && env.POLICY_ID && env.FIDUCIARY_ID) {
    const sql = q => execSync(env.PSQL, { input: q });
    const publish = (version, changeSql, askAll) => sql(`UPDATE consent_policies SET status = 'ARCHIVED' WHERE id = '${env.POLICY_ID}' AND fiduciary_id = '${env.FIDUCIARY_ID}' AND status = 'ACTIVE';
      INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at, went_live_at, ask_everyone_again, ask_again_reason)
      SELECT id, '${version}', fiduciary_id, NOW() - interval '1 minute', 'ACTIVE', jurisdiction, ${changeSql}, NOW(), NOW(), clock_timestamp(), ${askAll}, ${askAll ? "'We have a new processor.'" : 'NULL'}
      FROM consent_policies WHERE id = '${env.POLICY_ID}' AND fiduciary_id = '${env.FIDUCIARY_ID}' ORDER BY created_at DESC LIMIT 1;`);
    await reload(); await openSettings(); await toggle('purpose_analytics'); await toggle('purpose_marketing'); await click('#save'); await settled();
    await reload(); await until(`!!(window.demoRan && window.demoRan.analytics && window.demoRan.marketing)`);
    publish('90.1', `jsonb_set(policy_content, '{en,data_processing_purposes}', (SELECT jsonb_agg(CASE WHEN p->>'id' = 'purpose_analytics' THEN p || '{"description":"Changed for this walk-through."}'::jsonb ELSE p END) FROM jsonb_array_elements(policy_content->'en'->'data_processing_purposes') p))`, false);
    await reload();
    check(await until(inShadow(`return !!r.querySelector('.bar')`)), 'a changed purpose brings the banner back');
    await until(`!!(window.demoRan && window.demoRan.marketing)`);
    check(!(await ran('analytics')) && await ran('marketing'), 'the changed purpose waits; the unchanged one continues');
    await click('#accept');
    check(await until(`!!(window.demoRan && window.demoRan.analytics)`), 'answered, it runs');
    await settled();
    publish('90.2', 'policy_content', true);
    await reload();
    check(await until(inShadow(`return !!r.querySelector('.bar') && r.querySelector('.bar').textContent.includes('We have a new processor.')`)), 'ask everyone again: the banner gives the reason');
    check(await until(`!!(window.demoRan && window.demoRan.analytics && window.demoRan.marketing)`), 'unchanged purposes continue until answered');
    await click('#essential');
    check(await until(`document.readyState === 'complete' && window.demoRan && window.demoRan.essential && !window.demoRan.analytics`), '"Essential only" switches the others off');
    await settled();
    await reload();
    check(!(await barShown()), 'answered: no banner');

    section('a tab left open on an old notice');
    publish('90.3', 'policy_content', false);
    await openSettings(); await toggle('purpose_marketing'); await click('#save');
    check(await until(inShadow(`return !!r.querySelector('.bar')`)), 'a "yes" on an old notice is not taken, and the question is put again');
    check(!(await ran('marketing')), 'its script has not run');
    await click('#accept');
    check(await until(`!!(window.demoRan && window.demoRan.marketing)`), 'answered on the new notice, it runs');
  } else skip('new policy versions (PSQL, POLICY_ID, FIDUCIARY_ID)');

  section('refusals');
  if (env.OTHER_SITE_URL) {
    await open(env.OTHER_SITE_URL);
    await sleep(3500);
    check(!(await js(`!!(${shadow})`)) && !(await ran('analytics')) && !(await ran('essential')), 'an address the App does not list gets no widget and runs nothing');
  } else skip('another address (OTHER_SITE_URL)');
  if (env.ADMIN_TOKEN) {
    const admin = body => fetch(env.CMS_URL + '/api/v1/admin/widget', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + env.ADMIN_TOKEN, Origin: env.CONSOLE_ORIGIN || env.CMS_URL }, body: JSON.stringify(body) });
    await admin({ _func: 'deactivate_widget', app_id: env.APP_ID });
    await reload(); await forget(); await reload();
    await sleep(3500);
    check(!(await js(`!!(${shadow})`)) && !(await ran('analytics')), 'a deactivated widget shows nothing to a new visitor');
    const on = await admin({ _func: 'activate_widget', app_id: env.APP_ID, not_directed_at_children: true });
    check(on.status === 200, 'activated again');
  } else skip('deactivated widget (ADMIN_TOKEN)');

  section('the CMS really stopped');
  if (env.CMS_STOP && env.CMS_START) {
    await forget(); await reload(); await until(inShadow(`return !!r.querySelector('.bar')`)); await click('#accept'); await settled();
    await reload(); await until(`!!(window.demoRan && window.demoRan.marketing)`);
    execSync(env.CMS_STOP, { stdio: 'ignore' });
    try {
      await reload();
      check(await until(`!!(window.demoRan && window.demoRan.marketing)`), 'the script comes from the browser cache and the saved copy is used');
      await openSettings(); await toggle('purpose_marketing'); await click('#save');
      check(await until(`document.readyState === 'complete' && window.demoRan && window.demoRan.analytics && !window.demoRan.marketing`), 'an "off" applies with the CMS down');
    } finally {
      execSync(env.CMS_START, { stdio: 'ignore' });
    }
    await reload(); await settled();
    check((await onServer()).purpose_marketing === false, 'the "off" is delivered once the CMS is back');
  } else skip('real outage (CMS_STOP, CMS_START)');

  section('page health');
  check(violations.length === 0, 'no Content Security Policy violations', violations.slice(0, 3));
  check(errors.length === 0, 'no script errors', errors.slice(0, 3));
}

try { await walk(); } catch (e) { fails++; console.log('  FAIL  the walk-through stopped: ' + e.stack); }
console.log(`\n${passes} passed, ${fails} failed, ${skips} skipped`);
try { ws.close(); } catch { /* closed */ }
chrome.kill();
await sleep(500);
fs.rmSync(profile, { recursive: true, force: true });
process.exit(fails ? 1 : 0);
