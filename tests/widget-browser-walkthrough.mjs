#!/usr/bin/env node
/*
 * Walks the hosted consent widget through a real browser (headless Chrome over its debugging port), against a running
 * TEST instance and the example website in examples/integration/website-widget. No packages needed: Node 22+ and Chrome.
 *
 * Set-up: a website App whose address is SITE_URL, linked (visitor) to purpose_site_essential, purpose_analytics and
 * purpose_marketing of the sample website policy, widget activated, with the cookies demo_analytics and demo_marketing
 * listed for clearing. For signing in, the App also has a signed-in link to the sample customer policy
 * (examples/policy/website/website_customer_v1.json), all four purposes, with customer_analytics paired with
 * purpose_analytics and customer_marketing with purpose_marketing, the widget serves both audiences, and the example
 * server is started with the App's API_KEY and API_SECRET. Raise the widget limits on the test instance (WIDGET_ADDRESS_PER_MINUTE=1000).
 *
 * Required: CMS_URL, SITE_URL (e.g. http://localhost:3555), APP_ID
 * Optional (a part whose inputs are missing is reported as SKIP):
 *   OTHER_SITE_URL            the same site under an address the App does not list, e.g. http://127.0.0.1:3555
 *   ADMIN_TOKEN, CONSOLE_ORIGIN   DPO console token (deactivating the widget)
 *   PSQL, POLICY_ID, FIDUCIARY_ID command running SQL from stdin, to publish new policy versions
 *   CMS_STOP, CMS_START       shell commands that really stop and start the CMS
 *   API_KEY, API_SECRET       the App's key (signing in, and changes made through the client API)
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

async function signingIn() {
  section('signing in');
  if (!(env.API_KEY && env.API_SECRET)) { skip('signing in (API_KEY, API_SECRET)'); return; }
  const USER_KEY = 'dpdp_widget_user_' + env.APP_ID;
  const client = async body => {
    const r = await fetch(env.CMS_URL + '/api/v1/client/consent', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': env.API_KEY, 'X-API-Secret': env.API_SECRET }, body: JSON.stringify(body) });
    return { status: r.status, data: await r.json() };
  };
  const run = Date.now().toString(36);
  const record = async user => (await client({ _func: 'get_active_consent', user_id: 'demo-' + user })).data;
  const holds = async user => Object.fromEntries(((await record(user)).data_point_consents || []).map(e => [e.data_point_id, e.consent_granted]));
  const userStore = () => js(`JSON.parse(localStorage.getItem('${USER_KEY}') || 'null')`);
  const userSettled = () => until(`(() => { const s = JSON.parse(localStorage.getItem('${USER_KEY}') || 'null'); return !!s && !!s.confirmedAt && s.queue.length === 0; })()`);
  const account = () => open(SITE + '/account.html');
  const signIn = async user => {
    await open(SITE + '/signin.html');
    await js(`(() => { document.querySelector('input[name=user]').value = '${user}'; document.querySelector('form').requestSubmit(); })()`);
    await until(`location.pathname === '/account.html' && document.readyState === 'complete'`);
    await userSettled();
  };
  const signOut = async () => {
    await js(`document.getElementById('signout').click()`);
    await until(`location.pathname === '/' && document.readyState === 'complete' && !location.search`);
    await sleep(500);
  };
  const asking = () => js(inShadow(`return [...r.querySelectorAll('#asking li')].map(n => n.textContent)`));
  const fresh = async () => { await reload(); await forget(); await reload(); await until(inShadow(`return !!r.querySelector('.bar')`)); };
  const choose = async (...ids) => { await click('#manage'); await until(inShadow(`return !!r.querySelector('.box')`)); for (const id of ids) await toggle(id); await click('#save'); await settled(); };

  const ann = 'ann-' + run;
  await fresh();
  await choose('purpose_analytics');                       // analytics on, marketing left off
  await until(`!!(window.demoRan && window.demoRan.analytics)`);
  const visitorToken = (await stored()).token;
  await signIn(ann);
  check(await until(`!!(window.demoRan && window.demoRan.analytics && window.demoRan.essential)`), 'the visitor\'s "yes" runs the same tag for the signed-in user, and what needs no consent runs');
  check(!(await ran('marketing')), 'what the visitor left off stays off');
  check(await until(inShadow(`return !!r.querySelector('#asking')`)), 'a banner asks the user something');
  let list = await asking();
  check(list.length === 1 && list[0] === 'Recommendations for You', 'only the unanswered purpose is asked', list);
  await shot('signed-in');
  let held = await holds(ann);
  check(held.customer_analytics === true && held.customer_marketing === false && !('customer_recommendations' in held), 'the choices are on the user\'s record', held);
  check((await record(ann)).capture_mechanism === 'TRANSFERRED_FROM_VISITOR', 'marked as copied from the visitor');
  check(!(await stored()).token, 'the visitor token is gone from the browser');
  check((await api({ _func: 'get_consent' }, visitorToken)).status === 401, 'and the CMS refuses it');
  await click('#accept'); await userSettled(); await sleep(300);
  held = await holds(ann);
  check(held.customer_recommendations === true && held.customer_marketing === false, '"Accept all" answers only what was asked', held);
  await account();
  await until(`!!(window.demoRan && window.demoRan.analytics)`); await sleep(500);
  check(!(await barShown()), 'nothing left to ask');

  await client({ _func: 'withdraw_consent', user_id: 'demo-' + ann, policy_id: (await record(ann)).policy_id, purpose_ids: ['customer_analytics'] });
  await account(); await userSettled(); await sleep(800);
  check(await ran('essential') && !(await ran('analytics')), 'switched off through the client API: the next page does not run its script');

  await openSettings(); await toggle('customer_marketing'); await click('#save');
  check(await until(`!!(window.demoRan && window.demoRan.marketing)`), 'switched on by the signed-in user, it runs once recorded');
  await userSettled();
  await block(true);
  await account();
  check(await until(`!!(window.demoRan && window.demoRan.marketing)`), 'with the CMS unreachable, the user\'s copy confirmed within 24 hours is used');
  await openSettings(); await toggle('customer_marketing'); await click('#save');
  check(await until(`document.readyState === 'complete' && window.demoRan && window.demoRan.essential && !window.demoRan.marketing`), 'the user\'s "off" applies at once');
  await block(false);
  await account(); await userSettled(); await sleep(500);
  check((await holds(ann)).customer_marketing === false, 'and arrives once the CMS is back');

  await client({ _func: 'record_consent', user_id: 'demo-' + ann, policy_id: (await record(ann)).policy_id, data_point_consents: [{ data_point_id: 'customer_analytics', consent_granted: true, purpose_agreed_to: 'Analytics', timestamp_updated: new Date().toISOString() }] });
  await account(); await userSettled();
  await until(`!!(window.demoRan && window.demoRan.analytics)`);
  await signOut();
  check(!(await userStore()), 'sign-out forgets the user');
  check(await until(inShadow(`return !!r.querySelector('.bar')`)) && !(await ran('analytics')) && !(await cookie('analytics')), 'the browser starts again as a new visitor, with the cookies cleared');

  await click('#essential'); await settled();
  await signIn(ann); await sleep(500);
  check((await holds(ann)).customer_analytics === true && await ran('analytics'), '"Essential only" as a visitor leaves the user\'s "yes"');
  await signOut();
  await until(inShadow(`return !!r.querySelector('.bar')`));
  await click('#accept'); await settled();
  await sleep(300);
  await openSettings(); await toggle('purpose_analytics'); await click('#save'); await sleep(500); await settled();
  await signIn(ann); await sleep(800);
  held = await holds(ann);
  check(held.customer_analytics === false && !(await ran('analytics')), 'one purpose switched off as a visitor is withdrawn at sign-in', held);
  check(held.customer_marketing === false, 'a visitor "yes" does not switch on what the user has off', held);
  await signOut();

  const bob = 'bob-' + run;
  await signIn(bob);
  check(await until(inShadow(`return !!r.querySelector('#asking')`)), 'another user of the browser is asked');
  list = await asking();
  check(list.length === 3 && !(await ran('analytics')), 'about everything, having nothing from the user before', list);

  // Signing in within a page that was not rendered for a signed-in user.
  const cal = 'cal-' + run;
  const policyId = (await record(ann)).policy_id;
  await client({ _func: 'record_consent', user_id: 'demo-' + cal, policy_id: policyId, data_point_consents: [{ data_point_id: 'customer_marketing', consent_granted: false, purpose_agreed_to: 'Marketing', timestamp_updated: new Date().toISOString() }] });
  await signOut(); await fresh(); await click('#accept'); await settled(); await reload();
  await until(`!!(window.demoRan && window.demoRan.marketing)`);
  const token = (await client({ _func: 'issue_widget_token', user_id: 'demo-' + cal })).data.widget_token;
  await js(`window.beforeIdentify = true; window.DPDPConsent.identify('${token}')`);
  check(await until(`!window.beforeIdentify && document.readyState === 'complete'`), 'a script that ran as a visitor and is off for the user makes the page load again');
  await sleep(4000);
  await js(`window.settledPage = true`); await sleep(3000);
  check(await js(`window.settledPage === true`), 'once, not over and over');
  check((await holds(cal)).customer_marketing === false, 'the user\'s "no" stands');
  await js(`window.DPDPConsent.reset()`); await sleep(1500);

  if (env.PSQL && env.FIDUCIARY_ID) {
    const kid = 'kid-' + run;
    await client({ _func: 'record_consent', user_id: 'demo-' + kid, policy_id: policyId, data_point_consents: [{ data_point_id: 'customer_marketing', consent_granted: true, purpose_agreed_to: 'Marketing', timestamp_updated: new Date().toISOString() }] });
    execSync(env.PSQL, { input: `UPDATE data_principal SET age_category = 'MINOR' WHERE fiduciary_id = '${env.FIDUCIARY_ID}' AND user_id = 'demo-${kid}';` });
    await fresh();
    await signIn(kid);
    check(await until(inShadow(`return !!r.querySelector('#dismiss') && !r.querySelector('#accept')`)), 'a child is not offered "Accept all"');
    check(await js(inShadow(`return r.querySelector('.bar').textContent.includes('parent or guardian')`)), 'and is told about the guardian');
    await openSettings();
    check(await js(inShadow(`return r.querySelector('input[data-purpose="customer_analytics"]').disabled && !r.querySelector('input[data-purpose="customer_marketing"]').disabled`)), 'only what is on can be changed');
    await shot('guardian');
    await toggle('customer_marketing'); await click('#save'); await userSettled(); await sleep(500);
    check((await holds(kid)).customer_marketing === false, 'and a withdrawal is taken');
    await signOut();
  } else skip('a child signed in (PSQL, FIDUCIARY_ID)');
}

async function walk() {
  await connect();

  section('first visit');
  await reload();
  check(await until(inShadow(`return !!r.querySelector('.bar')`)), 'the banner is shown');
  check(await until(`!!(window.demoRan && window.demoRan.essential)`), 'the script of a purpose not based on consent runs');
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
  check(await until(`!!(window.demoRan && window.demoRan.essential)`), 'what needs no consent still runs');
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

  await signingIn();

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
