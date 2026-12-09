#!/usr/bin/env node
/*
 * Checks, in a real browser (headless Chrome over its debugging port), what the hosted widget's Google adapter tells
 * Google: Consent Mode defaults and updates in the dataLayer, for a first visit, accept all, essential only, a return visit,
 * a withdrawal, the Tag Manager template's way in (the App id on the script address), a CMS that cannot be reached, a
 * mapping that is switched off, and a page without the adapter. Against a running TEST instance; no packages: Node 22+ and
 * Chrome. A real Tag Manager container is not needed: its tags read exactly these dataLayer entries.
 *
 * Set-up: a website App whose address is SITE_URL, widget activated, and an online_visitor policy with at least two
 * purposes based on consent (for example examples/policy/website/website_visitor_v1.json). The widget limits
 * (WIDGET_ADDRESS_PER_MINUTE) should be raised on the test instance.
 *
 * Required: CMS_URL, SITE_URL (e.g. http://localhost:3560; a page server is started here on that port), APP_ID,
 *   PSQL (a command that runs SQL from stdin against the instance's database)
 * Optional: CHROME (default google-chrome); GTM_CONTAINER_ID (a real Google Tag Manager container, for example a free one: the
 *   walk-through then also loads it behind the adapter and asks Google's own tag code what Consent Mode state it received. It
 *   needs the internet. What the container's tags then do is set in Tag Manager, and is not tested here.)
 */
import { spawn, execSync } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const env = process.env;
for (const name of ['CMS_URL', 'SITE_URL', 'APP_ID', 'PSQL']) if (!env[name]) { console.error('set ' + name + ' (see the top of this file)'); process.exit(2); }
const CMS = env.CMS_URL.replace(/\/$/, ''), SITE = env.SITE_URL.replace(/\/$/, ''), APP = env.APP_ID;
const sql = q => execSync(env.PSQL, { input: q }).toString().trim();
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'gcm-chrome-'));
const port = 9300 + Math.floor(Math.random() * 600);
const chrome = spawn(env.CHROME || 'google-chrome', ['--headless=new', '--remote-debugging-port=' + port, '--user-data-dir=' + profile,
  '--window-size=1200,900', '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
let passes = 0, fails = 0;
const check = (ok, what, detail) => { if (ok) { passes++; console.log('  PASS  ' + what); } else { fails++; console.log('  FAIL  ' + what + (detail === undefined ? '' : ': ' + JSON.stringify(detail))); } };
const section = name => console.log('== ' + name);

// ---- the pages: a site with the adapter, one that loads things as the template does, and one with no adapter ----
const widgetTag = `<script src="${CMS}/widget/v1/consent.js" data-app-id="${APP}" defer></script>`;
const pages = {
  '/adapter.html': `<!doctype html><title>adapter</title><script src="${CMS}/widget/v1/adapters/google.js"></script>${widgetTag}
    <script>window.__seen = (window.dataLayer || []).length; // a stand-in for the Tag Manager snippet: what is already there when it starts</script><p>site</p>`,
  // The template cannot set attributes on a script, so it sets the defaults itself and injects the adapter and the widget in turn.
  '/template.html': `<!doctype html><title>template</title><script>
    window.dataLayer = window.dataLayer || []; function gtag() { dataLayer.push(arguments); }
    gtag('consent', 'default', { ad_storage: 'denied', ad_user_data: 'denied', ad_personalization: 'denied', analytics_storage: 'denied', functionality_storage: 'denied', personalization_storage: 'denied', security_storage: 'granted', wait_for_update: 500 });
    function inject(url, next) { var s = document.createElement('script'); s.src = url; s.onload = next; document.head.appendChild(s); }
    inject('${CMS}/widget/v1/adapters/google.js?defaults=off', function () { inject('${CMS}/widget/v1/consent.js?app_id=${APP}'); });
    </script><p>site</p>`,
  '/container.html': `<!doctype html><title>container</title><script src="${CMS}/widget/v1/adapters/google.js"></script>${widgetTag}
    <script>(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':new Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0],j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);})(window,document,'script','dataLayer','${env.GTM_CONTAINER_ID || ''}');</script><p>site</p>`,
  '/plain.html': `<!doctype html><title>plain</title>${widgetTag}<p>site</p>`
};
const url = new URL(SITE);
const server = http.createServer((req, res) => {
  const body = pages[req.url.split('?')[0]];
  res.writeHead(body ? 200 : 404, { 'Content-Type': 'text/html; charset=utf-8' }); res.end(body || 'no');
}).listen(Number(url.port));

// ---- a debugging connection ----
const errors = [];
let ws, seq = 0, failApi = false;
const waiting = new Map();
const send = (method, params = {}) => new Promise((resolve, reject) => {
  const id = ++seq, timer = setTimeout(() => reject(new Error('no answer to ' + method)), 20000);
  waiting.set(id, m => { clearTimeout(timer); resolve(m.result || {}); });
  ws.send(JSON.stringify({ id, method, params }));
});
const js = async expression => (await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })).result?.value;
async function until(expression, ms = 10000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) { try { if (await js(expression)) return true; } catch { /* page changing */ } }
  return false;
}
async function connect() {
  for (let i = 0; i < 50; i++) { try { const t = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(x => x.type === 'page'); if (t) { ws = new WebSocket(t.webSocketDebuggerUrl); break; } } catch { /* starting */ } await sleep(200); }
  await new Promise(r => { ws.onopen = r; });
  ws.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.id && waiting.has(m.id)) { waiting.get(m.id)(m); waiting.delete(m.id); }
    if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description?.split('\n')[0]);
    if (m.method === 'Fetch.requestPaused') send(failApi ? 'Fetch.failRequest' : 'Fetch.continueRequest', failApi ? { requestId: m.params.requestId, errorReason: 'Failed' } : { requestId: m.params.requestId }).catch(() => {});
  };
  for (const d of ['Page', 'Runtime']) await send(d + '.enable');
  await send('Fetch.enable', { patterns: [{ urlPattern: '*/api/v1/widget/*' }] });
}
async function open(p) { await send('Page.navigate', { url: SITE + p }); await sleep(300); await until('document.readyState === "complete"'); }

const shadow = body => `(() => { const r = document.querySelector('[data-dpdp-consent]')?.shadowRoot; if (!r) return null; ${body} })()`;
const clickIn = selector => js(shadow(`const e = r.querySelector(${JSON.stringify(selector)}); if (!e) return false; e.click(); return true;`));
const banner = () => until(shadow(`return !!r.querySelector('#accept')`), 8000);
/** The dataLayer as plain data: gtag() pushes arguments objects, events are plain objects. */
const layer = () => js(`JSON.stringify((window.dataLayer || []).map(x => Object.prototype.toString.call(x) === '[object Arguments]' ? Array.from(x) : x))`).then(t => JSON.parse(t || '[]'));
const updates = async () => (await layer()).filter(x => Array.isArray(x) && x[0] === 'consent' && x[1] === 'update').map(x => x[2]);
const events = async () => (await layer()).filter(x => x && x.event === 'dpdp_consent_update');
const last = async () => (await updates()).at(-1);
/** What Google ends up with: the default, then each update over it. */
const effective = async () => (await layer()).filter(x => Array.isArray(x) && x[0] === 'consent').reduce((state, x) => Object.assign(state, x[2]), {});
const grantedTypes = u => Object.entries(u || {}).filter(([, v]) => v === 'granted').map(([k]) => k).sort();
const wipe = async () => { await js('localStorage.clear(); sessionStorage.clear(); true'); };
const setMapping = (m, enabled = true) => sql(`UPDATE widget_settings SET integrations = '${JSON.stringify({ google_consent_mode: { enabled, map: m } })}'::jsonb WHERE app_id = '${APP}';`);

async function run() {
  await connect();

  section('The mapping');
  await open('/plain.html');
  const found = await js(`fetch(${JSON.stringify(CMS + '/api/v1/widget/' + APP)}, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ _func: 'get_config' }) })
    .then(r => r.json()).then(c => { const l = Object.values(c.policy.content).find(v => v && typeof v === 'object'); return l.data_processing_purposes.filter(p => !p.legal_basis_type || p.legal_basis_type === 'consent').map(p => p.id); })`);
  check(Array.isArray(found) && found.length >= 2, 'the notice has two purposes based on consent', found);
  if (!Array.isArray(found) || found.length < 2) return;
  const [analytics, ads] = found;
  const MAP = { [analytics]: ['analytics_storage'], [ads]: ['ad_storage', 'ad_user_data', 'ad_personalization'] };
  setMapping(MAP);
  await wipe();

  section('A site with the adapter before the widget');
  await open('/adapter.html');
  const first = (await layer())[0];
  check(first && first[0] === 'consent' && first[1] === 'default', 'the first dataLayer entry is the Consent Mode default', first);
  check(grantedTypes(first && first[2]).join() === 'security_storage' && first[2].analytics_storage === 'denied' && first[2].ad_storage === 'denied', 'everything is denied except security storage', first && first[2]);
  check(await js('window.__seen >= 1'), 'the default is there before the Tag Manager snippet would start');
  check(await banner(), 'the widget asks the visitor');
  check(grantedTypes(await last()).filter(t => t !== 'security_storage').length === 0, 'before a choice, nothing is granted', await last());
  const unanswered = await events();
  check(unanswered.length === 1 && Object.values(unanswered[0].dpdp_consent).every(v => v === false), 'the dpdp_consent_update event reports every purpose off', unanswered);

  section('Accept all');
  await clickIn('#accept');
  check(await (async () => { for (const end = Date.now() + 8000; Date.now() < end; await sleep(150)) if (grantedTypes(await last()).includes('analytics_storage')) return true; return false; })(), 'analytics is granted once the choice is recorded');
  let u = await last();
  const state = await effective();
  check(grantedTypes(state).join() === ['ad_personalization', 'ad_storage', 'ad_user_data', 'analytics_storage', 'security_storage'].join(), 'the mapped types are granted and no others', state);
  check(u.functionality_storage === 'denied' && u.personalization_storage === 'denied', 'types no purpose controls stay denied', u);
  const ev = (await events()).at(-1);
  check(ev && ev.dpdp_consent[analytics] === true && ev.dpdp_consent[ads] === true, 'the event reports both purposes on', ev);

  section('A return visit');
  await open('/adapter.html');
  check(await (async () => { for (const end = Date.now() + 8000; Date.now() < end; await sleep(150)) if (grantedTypes(await last()).includes('analytics_storage')) return true; return false; })(), 'the saved choice is applied without asking again');
  check(!(await js(shadow(`return !!r.querySelector('#accept')`))), 'the visitor is not asked again');

  section('Withdrawing one purpose');
  await js('window.DPDPConsent.open(); true');
  check(await until(shadow(`return !!r.querySelector('input[data-purpose]')`)), 'the preference centre opens');
  await js(shadow(`r.querySelector('input[data-purpose=${JSON.stringify(ads)}]').click(); return true;`));
  await clickIn('#save');
  check(await (async () => { for (const end = Date.now() + 8000; Date.now() < end; await sleep(150)) { const x = await last(); if (x && x.ad_storage === 'denied') return true; } return false; })(), 'advertising types are denied at once');
  u = await last();
  check(u.analytics_storage === 'granted' && u.ad_user_data === 'denied' && u.ad_personalization === 'denied', 'analytics is still granted', u);

  section('Essential only');
  await wipe(); await open('/adapter.html'); await banner();
  await clickIn('#essential');
  await sleep(1500);
  check(grantedTypes(await effective()).join() === 'security_storage', 'only security storage is granted', await effective());

  section('The Tag Manager template\'s way in');
  await wipe(); await open('/template.html');
  check(await banner(), 'the widget starts from ?app_id= on its script address');
  const defaults = (await layer()).filter(x => Array.isArray(x) && x[0] === 'consent' && x[1] === 'default');
  check(defaults.length === 1, 'the defaults are set once (by the template, not again by the adapter)', defaults.length);
  await clickIn('#accept');
  check(await (async () => { for (const end = Date.now() + 8000; Date.now() < end; await sleep(150)) if (grantedTypes(await last()).includes('analytics_storage')) return true; return false; })(), 'accepting grants the mapped types');

  section('The CMS cannot be reached');
  await wipe(); failApi = true; await open('/adapter.html'); await sleep(3500);
  check(!(await js(shadow(`return !!r.querySelector('#accept')`))), 'the widget has nothing to show');
  check(grantedTypes(await last()).filter(t => t !== 'security_storage').length === 0, 'nothing is granted', await last());
  failApi = false;

  section('Switched off, and no adapter');
  setMapping(MAP, false); await wipe(); await open('/adapter.html'); await banner(); await clickIn('#accept'); await sleep(2000);
  check((await updates()).length === 0 && (await events()).length === 0, 'with the integration switched off the adapter sends nothing');
  setMapping(MAP);
  await wipe(); await open('/plain.html');
  check(await banner(), 'a site without the adapter still gets its widget');
  check(await js('window.dataLayer === undefined && typeof window.gtag === "undefined"'), 'and nothing of Google is set up');

  if (env.GTM_CONTAINER_ID) {
    section('A real Tag Manager container behind the adapter');
    const ics = () => js(`(() => { const e = window.google_tag_data && window.google_tag_data.ics && window.google_tag_data.ics.entries; return e ? JSON.stringify(Object.fromEntries(Object.entries(e).map(([k, v]) => [k, v.update === undefined ? v.default : v.update]))) : null; })()`).then(t => t && JSON.parse(t));
    await wipe(); await open('/container.html'); await banner();
    check(await until(`!!(window.google_tag_manager && window.google_tag_manager[${JSON.stringify(env.GTM_CONTAINER_ID)}])`, 15000), 'the container loads');
    let before = await ics();
    check(before && before.analytics_storage === false && before.ad_storage === false, "Google's own tag code holds analytics and ad storage as denied before a choice", before);
    await clickIn('#accept');
    let after = null;
    for (const end = Date.now() + 10000; Date.now() < end; await sleep(200)) { after = await ics(); if (after && after.analytics_storage === true) break; }
    check(after && after.analytics_storage === true && after.ad_storage === true && after.functionality_storage === false, 'after Accept all it holds the mapped types as granted and the rest as denied', after);
    const hit = await js(`performance.getEntriesByType('resource').some(r => r.name.includes('googletagmanager.com/gtm.js'))`);
    check(hit, 'the container script came from Google');
  }

  section('Errors');
  check(errors.length === 0, 'no script errors on any page', errors);
}

try { await run(); } catch (e) { fails++; console.log('  FAIL  ' + (e && e.stack || e)); }
console.log(`\n${passes} passed, ${fails} failed`);
chrome.kill(); server.close(); await sleep(800);
try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 }); } catch { /* Chrome is still closing; the folder is in the temp directory */ }
process.exit(fails ? 1 : 0);
