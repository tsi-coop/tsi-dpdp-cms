/**
 * TSI DPDP CMS - Hosted Website Consent Widget, v1
 *
 * Served by the CMS. A website adds one tag and needs no backend and no API key:
 *
 *   <script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>
 *
 * data-lang (optional) sets the language to start in. The notice is the organisation's online_visitor policy, in full.
 * The widget serves visitors only: choices of signed-in users are handled by the website itself.
 *
 * Hold a script back until its purpose may run:
 *   <script type="text/plain" data-consent-category="purpose_analytics" src="..."></script>
 *
 * Any element with a data-dpdp-open attribute opens the preference centre. Without one, the widget shows its own
 * settings button, so that choices can always be changed.
 *
 * window.DPDPConsent: open(), getPreferences(), hasConsent(purposeId), onChange(fn), renderNotice(element),
 * integration(name), isReady(). The DOM event "dpdp:consent" fires on document when what may run changes; its detail maps each
 * purpose id to true or false. Adapters (see adapters/google.js) listen for it and know nothing else of the widget.
 * The App id may also be given as ?app_id= on the script address instead of data-app-id.
 *
 * Rules the widget keeps:
 *  - a "yes" takes effect only once the CMS has recorded it; an "off" applies at once, and is retried until recorded;
 *  - current choices are fetched before gated scripts run; if the CMS does not answer in about 2 seconds, a copy it
 *    confirmed within the last 24 hours is used, and otherwise optional scripts stay blocked.
 *
 * No dependencies. The interface is built in a Shadow DOM from text only (no HTML strings), and styled through a
 * constructed style sheet, so a Content Security Policy needs the CMS in script-src and connect-src and nothing unsafe.
 */
(function () {
  'use strict';

  var script = document.currentScript;
  if (!script || window.DPDPConsent) return;
  // The App id comes from the tag's data-app-id, or from ?app_id= on the script address (for Google Tag Manager, whose
  // templates can inject a script address but cannot set attributes on it).
  var appId = script.getAttribute('data-app-id');
  if (!appId) { try { appId = new URL(script.src).searchParams.get('app_id'); } catch (e) { appId = null; } }
  if (!appId) { console.error('DPDP consent: data-app-id (or ?app_id= on the script address) is required'); return; }

  // The console's preview: this same script, in a frame without an origin, shown a configuration by the page around it.
  // It asks the CMS nothing and records nothing. On any other page a data-preview tag does nothing at all.
  var PREVIEW = script.hasAttribute('data-preview');
  if (PREVIEW && !(window.parent !== window && window.origin === 'null')) return;

  var API = new URL('../../api/v1/widget/' + encodeURIComponent(appId), script.src).href;
  var KEY = 'dpdp_widget_' + appId, CACHE_KEY = 'dpdp_widget_cfg_' + appId;
  var DAY = 24 * 60 * 60 * 1000;
  var WAIT_MS = 2000, GIVE_UP_MS = 15000, REFOCUS_MS = 30000;
  var RETRY_MS = [5000, 15000, 60000, 300000];
  var RTL = ['ur', 'ks', 'sd'];
  var STILL_RUNS = 'ASK_EVERYONE_AGAIN'; // asked again, but unchanged: it continues until answered

  var state = {
    cfg: null,          // {branding, cleanup, policy, powered_by}
    ready: false,       // true once gated scripts may be judged
    lang: null,
    ran: {},            // purposes whose scripts this page has started
    listeners: [],
    notices: [],        // elements given to renderNotice
    lastSync: 0,
    syncing: null,
    flushing: null,
    retries: 0,
    retryTimer: null,
    pending: false,     // a save could not be delivered
    reloading: false,
    openWanted: false,
    shown: null         // last effective choices announced
  };

  // ---------------------------------------------------------------- storage

  var memory = {};
  function read(key) {
    try { var v = localStorage.getItem(key); return v === null ? null : JSON.parse(v); } catch (e) { return memory[key] || null; }
  }
  function write(key, value) {
    memory[key] = value;
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) { /* storage blocked: this page only */ }
  }
  /** The saved copy, read afresh each time because other tabs change it. */
  function load() {
    var s = read(KEY) || {};
    s.choices = s.choices || {};
    s.needs = s.needs || [];
    s.queue = s.queue || [];
    s.ran = s.ran || {};
    s.clean = s.clean || {};
    return s;
  }
  function change(fn) { var s = load(); fn(s); write(KEY, s); return s; }
  function forgetVisitor(s) {
    delete s.token; delete s.version; delete s.confirmedAt; delete s.reason; delete s.again;
    s.choices = {}; s.needs = []; s.queue = [];
  }

  // ---------------------------------------------------------------- purposes

  function languages() {
    var content = state.cfg && state.cfg.policy && state.cfg.policy.content;
    return content ? Object.keys(content).filter(function (k) { return content[k] && typeof content[k] === 'object'; }) : [];
  }
  function matchLanguage(have, want) {
    if (!want) return null;
    var w = String(want).toLowerCase(), i;
    for (i = 0; i < have.length; i++) if (have[i].toLowerCase() === w) return have[i];
    for (i = 0; i < have.length; i++) if (have[i].toLowerCase().split('-')[0] === w.split('-')[0]) return have[i];
    return null;
  }
  function pickLanguage() {
    var have = languages();
    var wanted = [load().lang, script.getAttribute('data-lang'), document.documentElement.lang]
      .concat(navigator.languages || [navigator.language], 'en');
    for (var i = 0; i < wanted.length; i++) { var m = matchLanguage(have, wanted[i]); if (m) return m; }
    return have[0] || 'en';
  }
  function block() {
    var content = state.cfg.policy.content;
    return content[state.lang] || content[languages()[0]];
  }
  function purposes() {
    return state.cfg && state.cfg.policy ? (block().data_processing_purposes || []) : [];
  }
  function purpose(id) { return purposes().filter(function (p) { return p.id === id; })[0] || null; }
  /** Not resting on consent: shown for information, never recorded. */
  function isInfo(p) { return !!p.legal_basis_type && p.legal_basis_type !== 'consent'; }
  function isClosed(id) { return (state.cfg.policy.closed_purposes || []).indexOf(id) > -1; }
  /** The purposes that can be answered. */
  function choosable() { return purposes().filter(function (p) { return !isInfo(p) && !isClosed(p.id); }); }
  function need(s, id) { return s.needs.filter(function (n) { return n.purpose_id === id; })[0] || null; }
  function queued(s, id) {
    var values = [];
    s.queue.forEach(function (item) {
      item.choices.forEach(function (c) { if (c.purpose_id === id) values.push(c.granted); });
    });
    return values;
  }

  /** True if the purpose is off for a reason that will not pass by itself (as opposed to a copy that has grown old). */
  function isOff(s, id) {
    var p = purpose(id);
    if (!p || isClosed(id)) return true;
    if (isInfo(p)) return false;
    var n = need(s, id);
    return s.choices[id] !== true || queued(s, id).indexOf(false) > -1 || !!(n && n.why !== STILL_RUNS);
  }

  /** May the scripts of this purpose run now? */
  function allowed(id) {
    if (!state.ready || !state.cfg || !state.cfg.policy) return false;
    var p = purpose(id), s = load();
    if (isOff(s, id)) return false;
    if (isInfo(p) || p.is_mandatory_for_service) return true;
    var age = Date.now() - (s.confirmedAt || 0);
    return age >= 0 && age < DAY;
  }

  function answered(s) { return s.queue.length > 0 || !!s.token; }
  function mustAsk(s) {
    var open = choosable();
    if (!open.length || s.queue.length) return false;
    if (!s.token || s.again) return true;
    return s.needs.some(function (n) { return open.some(function (p) { return p.id === n.purpose_id; }); });
  }

  // ---------------------------------------------------------------- scripts and cleanup

  function gated() { return document.querySelectorAll('script[type="text/plain"][data-consent-category]'); }

  function startScripts() {
    Array.prototype.forEach.call(gated(), function (old) {
      var id = old.getAttribute('data-consent-category');
      if (!allowed(id)) return;
      var s = document.createElement('script');
      Array.prototype.forEach.call(old.attributes, function (a) {
        if (a.name !== 'type' && a.name !== 'data-consent-category' && a.name !== 'nonce') s.setAttribute(a.name, a.value);
      });
      if (old.nonce) s.nonce = old.nonce;
      if (!old.hasAttribute('async')) s.async = false; // keep the page's order
      s.text = old.text;
      state.ran[id] = true;
      change(function (saved) { saved.ran[id] = true; });
      old.parentNode.replaceChild(s, old);
    });
  }

  function clearData(id) {
    var list = state.cfg && state.cfg.cleanup && state.cfg.cleanup[id];
    if (!list) return;
    var host = location.hostname, parts = host.split('.'), domains = ['', host];
    for (var i = 0; i < parts.length - 1; i++) domains.push('.' + parts.slice(i).join('.'));
    (list.cookies || []).forEach(function (name) {
      ['/', location.pathname].forEach(function (path) {
        domains.forEach(function (domain) {
          document.cookie = name + '=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; path=' + path + (domain ? '; domain=' + domain : '');
        });
      });
    });
    (list.storage_keys || []).forEach(function (key) {
      if (key.indexOf('dpdp_widget_') === 0) return;
      try { localStorage.removeItem(key); sessionStorage.removeItem(key); } catch (e) { /* storage blocked */ }
    });
  }

  /** Brings the page into line with the choices: stops what is off, starts what may run. */
  function apply() {
    if (!state.ready || state.reloading || !state.cfg || !state.cfg.policy) return;
    var s = load(), reload = false, stopped = [];
    Object.keys(s.ran).forEach(function (id) { if (isOff(s, id)) stopped.push(id); });
    Object.keys(state.ran).forEach(function (id) {
      if (!isOff(s, id)) return;
      reload = true;
      if (stopped.indexOf(id) < 0) stopped.push(id);
    });
    stopped.forEach(clearData);
    if (stopped.length) {
      change(function (saved) {
        stopped.forEach(function (id) { delete saved.ran[id]; if (reload) saved.clean[id] = true; });
      });
    }
    if (reload) { // a script that has run can only be stopped by loading the page again
      state.reloading = true;
      location.reload();
      return;
    }
    startScripts();
    announce();
  }

  function preferences() {
    var out = {};
    purposes().forEach(function (p) { out[p.id] = allowed(p.id); });
    return out;
  }
  function announce() {
    var now = preferences(), text = JSON.stringify(now);
    if (text === state.shown) return;
    state.shown = text;
    state.listeners.forEach(function (fn) { try { fn(now); } catch (e) { console.error(e); } });
    document.dispatchEvent(new CustomEvent('dpdp:consent', { detail: now }));
  }

  // ---------------------------------------------------------------- the CMS

  /** @return a promise of {status, data}; status 0 means no readable answer */
  function call(body, token, keepalive) {
    var headers = { 'Content-Type': 'application/json' };
    if (token) headers['X-Widget-Token'] = token;
    var abort = window.AbortController ? new AbortController() : null;
    var timer = abort && setTimeout(function () { abort.abort(); }, GIVE_UP_MS);
    return fetch(API, {
      method: 'POST', headers: headers, body: JSON.stringify(body), mode: 'cors', credentials: 'omit', cache: 'no-store',
      keepalive: !!keepalive, signal: abort ? abort.signal : undefined
    }).then(function (r) {
      return r.json().catch(function () { return null; }).then(function (data) { return { status: data ? r.status : 0, data: data }; });
    }).catch(function () { return { status: 0, data: null }; }).then(function (answer) {
      clearTimeout(timer);
      return answer;
    });
  }

  function asMap(choices) {
    var out = {};
    (choices || []).forEach(function (c) { out[c.purpose_id] = c.granted === true; });
    return out;
  }

  /** Delivers the queued saves, in order. @return a promise of true if the notice should be fetched again */
  function flush() {
    if (state.flushing) return state.flushing;
    var again = false;
    function next() {
      var s = load(), item = s.queue[0];
      if (!item) { state.pending = false; state.retries = 0; return Promise.resolve(again); }
      var body = { _func: 'record_consent', choices: item.choices, policy_version: item.policy_version, action: item.action,
        language: item.language, request_id: item.request_id };
      return call(body, s.token, true).then(function (a) {
        var data = a.data, handled = true;
        change(function (saved) {
          var rest = saved.queue.filter(function (q) { return q.request_id !== item.request_id; });
          if (a.status === 401) {                              // this visitor is over: start again as a new one
            forgetVisitor(saved); again = true;
          } else if (data && data.choices) {                   // recorded, in full or only the offs
            saved.queue = rest;
            if (data.visitor_token) saved.token = data.visitor_token;
            saved.choices = asMap(data.choices);
            saved.confirmedAt = Date.now();
            saved.rev = (saved.rev || 0) + 1;
            if (data.success) {
              saved.version = data.policy_version;
              saved.needs = saved.needs.filter(function (n) {
                return !item.choices.some(function (c) { return c.purpose_id === n.purpose_id; });
              });
            } else {
              again = true;
              saved.again = true;                              // a "yes" was not taken: put the question again
            }
          } else if (a.status === 400 || a.status === 403 || a.status === 409 || a.status === 413 || a.status === 415) {
            saved.queue = rest; again = true;                  // refused for good: ask again from the current notice
            saved.again = true;
          } else {
            handled = false;                                   // unreachable, busy or failing: keep it
          }
        });
        if (!handled) { state.pending = true; retryLater(); return again; }
        return next();
      });
    }
    state.flushing = next().then(function (r) { state.flushing = null; return r; });
    return state.flushing;
  }

  function retryLater() {
    if (state.retryTimer) return;
    var wait = RETRY_MS[Math.min(state.retries++, RETRY_MS.length - 1)];
    state.retryTimer = setTimeout(function () { state.retryTimer = null; sync(); }, wait);
  }

  function fetchConfig(second) {
    var before = load();
    return call({ _func: 'get_config' }, before.token).then(function (a) {
      if (a.status === 401 && before.token && !second) {
        change(forgetVisitor);
        return fetchConfig(true);
      }
      if (a.status !== 200) return false;
      var d = a.data;
      state.cfg = { branding: d.branding || {}, cleanup: d.cleanup || {}, integrations: d.integrations || {}, policy: d.policy || null, powered_by: d.powered_by || '' };
      write(CACHE_KEY, state.cfg);
      // A save was recorded while this was on its way: what it says about the choices may be out of date.
      if ((load().rev || 0) !== (before.rev || 0)) return second ? true : fetchConfig(true);
      change(function (s) {
        var v = d.visitor;
        if (v) {
          if (v.visitor_token) s.token = v.visitor_token;
          s.choices = asMap(v.choices);
          s.version = v.recorded_policy_version;
          s.needs = v.needs_answer || [];
          s.reason = v.ask_again_reason;
          s.confirmedAt = Date.now();
        } else if (!s.token) {
          s.choices = {}; s.needs = []; delete s.confirmedAt;
        }
      });
      return true;
    });
  }

  /** Sends what is waiting, then fetches the current choices. */
  function sync() {
    if (state.syncing) return state.syncing;
    state.lastSync = Date.now();
    state.syncing = flush().then(function () { return fetchConfig(false); }).then(function (ok) {
      state.syncing = null;
      if (ok) proceed(); else { fallBack(); retryLater(); render(); }
    }).catch(function (e) {
      state.syncing = null;
      console.warn('DPDP consent:', e);
      fallBack();
    });
    return state.syncing;
  }

  /** The CMS has not answered: judge by the saved copy. */
  function fallBack() {
    if (state.ready) return;
    var cached = read(CACHE_KEY);
    if (!cached) return; // nothing is known, so nothing optional runs; the website works as it is
    state.cfg = cached;
    proceed();
  }

  function proceed() {
    state.ready = true;
    state.lang = pickLanguage();
    apply();
    if (state.reloading) return;
    render();
    state.notices.forEach(drawNotice);
    if (state.openWanted) { state.openWanted = false; openCentre(); }
  }

  // ---------------------------------------------------------------- saving

  function requestId() {
    var bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  }

  /** @param saves [{action, choices: [{purpose_id, granted}]}] */
  function submit(saves) {
    saves = saves.filter(function (x) { return x.choices.length; });
    var fromCentre = !!ui.box;
    closeCentre();
    function show() { render(); if (fromCentre) restoreFocus(); }
    if (!saves.length) { show(); return; }
    if (PREVIEW) {                                             // shown as chosen, on this screen only
      change(function (s) {
        s.token = 'preview';
        saves.forEach(function (x) { x.choices.forEach(function (c) { s.choices[c.purpose_id] = c.granted; }); });
      });
      show();
      return;
    }
    change(function (s) {
      delete s.again;
      saves.forEach(function (x) {
        s.queue.push({ request_id: requestId(), choices: x.choices, action: x.action,
          policy_version: state.cfg.policy.version, language: state.lang });
        x.choices.forEach(function (c) { if (!c.granted) s.choices[c.purpose_id] = false; });
      });
    });
    apply(); // an "off" applies now
    if (state.reloading) return; // the queue is delivered by the next page
    show();
    flush().then(function (again) { return again ? fetchConfig(false) : true; }).then(function () {
      apply();
      if (!state.reloading) render();
    });
  }

  function bulk(action) {
    submit([{ action: action, choices: choosable().map(function (p) {
      return { purpose_id: p.id, granted: action === 'accept_all' || !!p.is_mandatory_for_service };
    }) }]);
  }

  /** What a toggle shows: the latest choice made, and off for anything that has to be answered again. */
  function shownValue(s, id) {
    var q = queued(s, id);
    if (q.length) return q[q.length - 1];
    return !need(s, id) && s.choices[id] === true;
  }

  function savePreferences() {
    var s = load(), switched = [], leftOff = [];
    choosable().forEach(function (p) {
      var box = ui.toggles[p.id];
      var wanted = p.is_mandatory_for_service ? true : !!(box && box.checked);
      var was = ui.initial[p.id];
      if (!wanted && !was) {
        // Not something the visitor switched off. Say nothing if it is already answered; if the CMS still holds a "yes"
        // for it (it is being asked again), answer "no" without marking it as switched off one by one.
        if (p.id in s.choices && !need(s, p.id)) return;
        if (s.choices[p.id] === true) { leftOff.push({ purpose_id: p.id, granted: false }); return; }
      }
      switched.push({ purpose_id: p.id, granted: wanted });
    });
    submit([{ action: 'preferences', choices: switched }, { action: 'essential_only', choices: leftOff }]);
  }

  // ---------------------------------------------------------------- interface

  function css(branding) {
    var colour = /^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/.test(branding.accent_color || '') ? branding.accent_color : '#006A67';
    return [
      ':host{all:initial;--c:' + colour + '}',
      '*{box-sizing:border-box;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif}',
      '[hidden]{display:none!important}',
      '.bar{position:fixed;z-index:2147483000;bottom:16px;background:#fff;color:#222;border:1px solid #ddd;border-radius:10px;box-shadow:0 6px 28px rgba(0,0,0,.18);padding:16px 18px;font-size:14px;line-height:1.5;max-height:calc(100vh - 32px);overflow:auto}',
      '.bar.bottom{left:50%;transform:translateX(-50%);width:calc(100% - 32px);max-width:760px}',
      '.bar.bottom-left{left:16px;width:calc(100% - 32px);max-width:480px}',
      '.bar.bottom-right{right:16px;width:calc(100% - 32px);max-width:480px}',
      'h2{margin:0 0 6px;font-size:16px}h3{margin:0;font-size:14px}p{margin:6px 0 0}',
      '.head{display:flex;justify-content:space-between;align-items:flex-start;gap:12px}',
      '.logo{max-height:32px;max-width:140px;display:block;margin-bottom:8px}',
      '.row{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}',
      'button{font:inherit;cursor:pointer;border-radius:6px;padding:8px 14px;border:1px solid var(--c);background:var(--c);color:#fff}',
      'button.plain{background:#fff;color:var(--c)}',
      'button.link{border:0;background:none;color:var(--c);text-decoration:underline;padding:8px 4px}',
      'select{font:inherit;padding:4px 6px;border-radius:6px;border:1px solid #bbb;background:#fff;color:#222}',
      'button:focus-visible,select:focus-visible,summary:focus-visible,input:focus-visible,a:focus-visible{outline:3px solid #f59e0b;outline-offset:2px}',
      'a{color:var(--c)}',
      '.shade{position:fixed;inset:0;z-index:2147483001;background:rgba(0,0,0,.55);display:flex;align-items:center;justify-content:center;padding:16px}',
      '.box{background:#fff;color:#222;border-radius:12px;max-width:640px;width:100%;max-height:90vh;overflow:auto;padding:20px 22px;font-size:14px;line-height:1.5}',
      '.card{border:1px solid #e5e5e5;border-radius:8px;padding:12px 14px;margin:10px 0;background:#fafafa}',
      '.card .top{display:flex;justify-content:space-between;align-items:center;gap:12px}',
      '.badge{font-size:11px;font-weight:700;color:#15803d;white-space:nowrap}',
      '.note{color:#555;font-size:13px}',
      'details{margin-top:6px;font-size:13px;color:#444}summary{cursor:pointer;color:var(--c)}',
      'dl{margin:6px 0 0}dt{font-weight:600}dd{margin:0 0 4px}',
      'ul{margin:6px 0 0;padding-inline-start:20px}',
      'input[type=checkbox]{width:22px;height:22px;flex:none;accent-color:var(--c);cursor:pointer}',
      '.foot{display:flex;justify-content:flex-end;gap:8px;margin-top:14px;flex-wrap:wrap}',
      '.gear{position:fixed;z-index:2147482999;bottom:12px;left:12px;font-size:13px;box-shadow:0 2px 10px rgba(0,0,0,.2)}',
      '.toast{position:fixed;z-index:2147483002;top:12px;left:50%;transform:translateX(-50%);background:#222;color:#fff;border-radius:6px;padding:8px 14px;font-size:13px}',
      '.notice{white-space:pre-line}',
      '.by{margin-top:10px;font-size:11px;color:#666;text-align:end}'
    ].join('\n');
  }

  var ui = null;

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (attrs[k] === undefined || attrs[k] === null || attrs[k] === false) return;
      if (k === 'text') node.textContent = attrs[k];
      else if (k === 'onclick' || k === 'onchange') node[k] = attrs[k];
      else if (k === 'checked' || k === 'hidden' || k === 'value') node[k] = attrs[k];
      else node.setAttribute(k, attrs[k] === true ? '' : attrs[k]);
    });
    (children || []).forEach(function (c) { if (c) node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
    return node;
  }

  function label(group, key) {
    var b = block();
    return (b[group] && b[group][key]) || key;
  }
  function words(key) { return label('widget_labels', key); }
  function button(key) { return label('buttons', key); }
  function direction() { return RTL.indexOf(state.lang.toLowerCase().split('-')[0]) > -1 ? 'rtl' : 'ltr'; }

  // Own names for Eighth Schedule languages that browsers often lack, or give only in English.
  var OWN_NAMES = { brx: 'बड़ो', doi: 'डोगरी', kok: 'कोंकणी', mai: 'मैथिली', mni: 'ꯃꯩꯇꯩꯂꯣꯟ', sat: 'ᱥᱟᱱᱛᱟᱲᱤ' };
  function languageName(code) {
    var own = OWN_NAMES[code.toLowerCase().split('-')[0]];
    if (own) return own;
    try { return new Intl.DisplayNames([code], { type: 'language' }).of(code) || code; } catch (e) { return code; }
  }

  function languageSwitch() {
    var have = languages();
    if (have.length < 2) return null;
    var select = el('select', { 'aria-label': words('language'), id: 'language', onchange: function () { setLanguage(select.value); } },
      have.map(function (code) { return el('option', { value: code, lang: code, text: languageName(code) }); }));
    select.value = state.lang;
    return select;
  }

  function setLanguage(code) {
    var ticks = {};
    if (ui.box) Object.keys(ui.toggles).forEach(function (id) { ticks[id] = ui.toggles[id].checked; });
    state.lang = code;
    change(function (s) { s.lang = code; });
    render();
    if (ui.box) {
      drawCentre();
      Object.keys(ticks).forEach(function (id) { if (ui.toggles[id]) ui.toggles[id].checked = ticks[id]; });
    }
    var again = ui.root.getElementById('language');
    if (again) again.focus();
    state.notices.forEach(drawNotice);
  }

  function safeLink(href) {
    if (!href) return null;
    try {
      var url = new URL(href, state.base || location.href);
      return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : null;
    } catch (e) { return null; }
  }
  function privacyLink() {
    var links = block().links || {};
    var href = safeLink((state.cfg.branding || {}).privacy_url || links.full_privacy_policy_url);
    return href ? el('p', {}, [el('a', { href: href, text: words('privacy_link') })]) : null;
  }

  function text(value, cls) { return value ? el('p', { text: String(value), 'class': cls }) : null; }

  /** How to withdraw consent, with the policy's link shown as its own address (DPDP Rules r.3(c)). */
  function withdrawalRoute(b) {
    var href = safeLink((b.links || {}).withdraw_consent_url);
    if (!b.withdrawal_info && !href) return null;
    var p = el('p', { text: b.withdrawal_info ? String(b.withdrawal_info) + (href ? ' ' : '') : '' });
    if (href) p.appendChild(el('a', { href: href, text: href, rel: 'noopener', target: '_blank' }));
    return p;
  }

  function dataNames(ids) {
    var known = {};
    (block().data_categories_details || []).forEach(function (d) { known[d.id] = d.name; });
    return (ids || []).map(function (id) { return known[id] || id; }).join(', ');
  }

  function purposeFacts(p) {
    var rows = [];
    function row(key, value) { if (value) rows.push(el('dt', { text: words(key) }), el('dd', { text: value })); }
    row('legal_basis', p.legal_basis);
    row('data_used', dataNames(p.data_categories_involved));
    row('shared_with', (p.recipients_or_third_parties || []).join(', '));
    row('retention', p.retention_policy);
    return rows.length ? el('dl', {}, rows) : null;
  }

  /** The rest of the notice, as the policy words it. */
  function noticeText() {
    var b = block(), parts = [];
    parts.push(text(b.general_purpose_description), text(b.security_measures));
    var processors = (b.processors || []).map(function (x) { return [x.name, x.role, x.country, x.contact].filter(Boolean).join(' - '); });
    var transfers = (b.cross_border_transfers || []).map(function (x) { return [x.processor, x.destination_country, x.safeguard].filter(Boolean).join(' - '); });
    [processors, transfers].forEach(function (list) {
      if (list.length) parts.push(el('ul', {}, list.map(function (x) { return el('li', { text: x }); })));
    });
    parts.push(text(b.important_note), text(b.data_principal_rights_summary), withdrawalRoute(b), text(b.board_complaint_info),
      text(b.grievance_redressal_info, 'notice'));
    return parts.filter(Boolean);
  }

  function build() {
    var host = el('div', { 'data-dpdp-consent': true });
    var root = host.attachShadow({ mode: 'open' });
    ui = { host: host, root: root, sheet: null, styled: '', bar: null, box: null, toggles: {}, initial: {}, opener: null };
    ui.holder = el('div', {});
    ui.barSlot = el('div', {}); ui.boxSlot = el('div', {});
    ui.gear = el('button', { type: 'button', 'class': 'gear plain', hidden: true, onclick: openCentre });
    ui.toast = el('div', { 'class': 'toast', role: 'status', hidden: true });
    ui.holder.appendChild(ui.barSlot); ui.holder.appendChild(ui.gear); ui.holder.appendChild(ui.boxSlot); ui.holder.appendChild(ui.toast);
    root.appendChild(ui.holder);
    // First in the body, so that the keyboard reaches the banner before the page.
    document.body.insertBefore(host, document.body.firstChild);
    root.addEventListener('keydown', keys);
  }

  function style() {
    var wanted = css(state.cfg.branding || {});
    if (wanted === ui.styled) return;
    ui.styled = wanted;
    if ('adoptedStyleSheets' in ui.root && 'replaceSync' in CSSStyleSheet.prototype) {
      ui.sheet = ui.sheet || new CSSStyleSheet();
      ui.sheet.replaceSync(wanted);
      ui.root.adoptedStyleSheets = [ui.sheet];
    } else {
      ui.sheet = ui.sheet || ui.root.appendChild(document.createElement('style'));
      ui.sheet.textContent = wanted;
    }
  }

  function logo() {
    var url = (state.cfg.branding || {}).logo_url;
    return url && url.indexOf('https://') === 0 ? el('img', { src: url, alt: '', 'class': 'logo' }) : null;
  }

  /** The CMS's brand (BRAND_NAME), as its settings give it. */
  function poweredBy() {
    var name = state.cfg.powered_by;
    return name ? el('p', { 'class': 'by', lang: 'en', dir: 'ltr', text: 'Powered by ' + name }) : null;
  }

  function drawBar(s) {
    var b = block(), position = (state.cfg.branding || {}).position;
    if (['bottom', 'bottom-left', 'bottom-right'].indexOf(position) < 0) position = 'bottom';
    var manage = el('button', { type: 'button', id: 'manage', 'class': 'link', text: button('manage_preferences'), onclick: openCentre });
    return el('div', { 'class': 'bar ' + position, role: 'region', 'aria-labelledby': 'bar-title' }, [
      logo(),
      el('div', { 'class': 'head' }, [el('h2', { id: 'bar-title', text: b.title || '' }), languageSwitch()]),
      text(b.general_purpose_description || b.introduction),
      s.needs.length ? text(s.reason) : null,
      el('div', { 'class': 'row' }, [
        el('button', { type: 'button', id: 'accept', text: button('accept_all'), onclick: function () { bulk('accept_all'); } }),
        el('button', { type: 'button', id: 'essential', text: button('reject_all_non_essential'), onclick: function () { bulk('essential_only'); } }),
        manage
      ]),
      poweredBy()
    ]);
  }

  function render() {
    if (!state.ready || !state.cfg || !state.cfg.policy) {
      if (ui) { ui.barSlot.textContent = ''; ui.barSignature = ''; ui.gear.hidden = true; ui.toast.hidden = true; closeCentre(); }
      return;
    }
    if (!ui) build();
    style();
    var s = load(), asking = mustAsk(s);
    ui.holder.setAttribute('dir', direction());
    ui.holder.setAttribute('lang', state.lang);
    // Redrawn only when it would differ, so that a refresh in the background does not move the keyboard focus.
    var signature = asking && !ui.box ? JSON.stringify([state.lang, state.cfg.policy.version, state.cfg.branding, s.needs, s.reason]) : '';
    if (signature !== ui.barSignature) {
      ui.barSignature = signature;
      ui.barSlot.textContent = '';
      if (signature) ui.barSlot.appendChild(drawBar(s));
    }
    ui.gear.textContent = button('manage_preferences');
    ui.gear.hidden = asking || !!ui.box || !choosable().length || !!document.querySelector('[data-dpdp-open]');
    ui.toast.textContent = words('save_pending');
    ui.toast.hidden = !(state.pending && s.queue.length);
    if (ui.box && ui.drawnVersion !== state.cfg.policy.version) drawCentre();
  }

  function drawCentre() {
    var b = block(), s = load();
    ui.toggles = {};
    ui.drawnVersion = state.cfg.policy.version;
    var cards = purposes().filter(function (p) { return !isClosed(p.id); }).map(function (p) {
      var control;
      if (isInfo(p)) control = el('span', { 'class': 'badge', text: words('for_information') });
      else if (p.is_mandatory_for_service) control = el('span', { 'class': 'badge', text: words('always_on') });
      else {
        var value = shownValue(s, p.id);
        ui.initial[p.id] = value;
        control = ui.toggles[p.id] = el('input', { type: 'checkbox', 'aria-labelledby': 'name-' + p.id, checked: value, 'data-purpose': p.id });
      }
      var facts = purposeFacts(p);
      var note = text(p.description, 'note');
      if (note) { note.id = 'note-' + p.id; if (control.setAttribute && control.tagName === 'INPUT') control.setAttribute('aria-describedby', note.id); }
      return el('div', { 'class': 'card', role: 'group', 'aria-labelledby': 'name-' + p.id }, [
        el('div', { 'class': 'top' }, [el('h3', { id: 'name-' + p.id, text: p.name }), control]),
        note,
        facts ? el('details', {}, [el('summary', { text: words('details') }), facts]) : null
      ]);
    });
    var content = el('div', { 'class': 'box', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'centre-title' }, [
      logo(),
      el('div', { 'class': 'head' }, [el('h2', { id: 'centre-title', text: b.title || '' }), languageSwitch()]),
      text(b.introduction),
      mustAsk(s) && s.needs.length ? text(s.reason) : null
    ].concat(cards, [
      el('details', {}, [el('summary', { text: words('details') })].concat(noticeText())),
      privacyLink(),
      el('div', { 'class': 'foot' }, [
        el('button', { type: 'button', 'class': 'plain', id: 'close', text: words('close'), onclick: function () { closeCentre(); render(); restoreFocus(); } }),
        choosable().length ? el('button', { type: 'button', id: 'save', text: button('save_preferences'), onclick: savePreferences }) : null
      ]),
      poweredBy()
    ]));
    var shade = el('div', { 'class': 'shade', onclick: function (e) { if (e.target === shade) { closeCentre(); render(); restoreFocus(); } } }, [content]);
    ui.boxSlot.textContent = '';
    ui.boxSlot.appendChild(shade);
    ui.box = content;
  }

  function openCentre() {
    if (!state.ready || !state.cfg || !state.cfg.policy) { state.openWanted = true; return; }
    if (!ui) build();
    ui.opener = ui.root.activeElement ? null : document.activeElement;
    style();
    ui.initial = {};
    drawCentre();
    render();
    var first = ui.box.querySelector('input:not([disabled]),select,button,summary,a[href]');
    if (first) first.focus();
  }

  function closeCentre() {
    if (!ui || !ui.box) return;
    ui.boxSlot.textContent = '';
    ui.box = null;
    ui.toggles = {};
  }

  function restoreFocus() {
    if (ui.opener && ui.opener.isConnected && ui.opener.focus) ui.opener.focus();
    else { var back = ui.root.getElementById('manage') || (ui.gear.hidden ? null : ui.gear); if (back) back.focus(); }
  }

  function keys(e) {
    if (!ui.box) return;
    if (e.key === 'Escape') { e.preventDefault(); closeCentre(); render(); restoreFocus(); return; }
    if (e.key !== 'Tab') return;
    var list = Array.prototype.filter.call(ui.box.querySelectorAll('input:not([disabled]),select,button,summary,a[href]'), function (n) { return n.getClientRects().length > 0; });
    if (!list.length) return;
    var first = list[0], last = list[list.length - 1], at = ui.root.activeElement;
    if (e.shiftKey && (at === first || !at)) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && (at === last || !at)) { e.preventDefault(); first.focus(); }
  }

  /** The full notice, written into an element of the website's own page. */
  function drawNotice(target) {
    if (!state.ready || !state.cfg || !state.cfg.policy) return;
    var b = block();
    target.textContent = '';
    target.setAttribute('dir', direction());
    target.setAttribute('lang', state.lang);
    var parts = [el('h1', { text: b.title || '' }), languages().length > 1 ? noticeLanguages() : null, text(b.introduction)];
    purposes().forEach(function (p) {
      var flag = isInfo(p) ? words('for_information') : p.is_mandatory_for_service ? words('always_on') : null;
      parts.push(el('h2', { text: p.name + (flag ? ' (' + flag + ')' : '') }), text(p.description), purposeFacts(p));
    });
    parts = parts.concat(noticeText(), [privacyLink(),
      el('p', {}, [el('a', { href: '#', 'data-dpdp-open': true, text: button('manage_preferences') })])]);
    parts.forEach(function (n) { if (n) target.appendChild(n); });
  }
  function noticeLanguages() {
    var select = el('select', { 'aria-label': words('language'), onchange: function () { if (!ui) build(); setLanguage(select.value); } },
      languages().map(function (code) { return el('option', { value: code, lang: code, text: languageName(code) }); }));
    select.value = state.lang;
    return select;
  }

  // ---------------------------------------------------------------- start

  window.DPDPConsent = {
    open: function () { openCentre(); },
    getPreferences: function () { return state.ready && state.cfg && state.cfg.policy && answered(load()) ? preferences() : null; },
    hasConsent: function (id) { return allowed(id); },
    onChange: function (fn) { state.listeners.push(fn); },
    /** The App's saved settings for an integration (for example 'google_consent_mode'), or null. Used by adapters. */
    /** True once the first choices are known (from the CMS, or a copy it confirmed within 24 hours). */
    isReady: function () { return !!state.ready; },
    integration: function (name) { return state.cfg && state.cfg.integrations && state.cfg.integrations[name] || null; },
    renderNotice: function (target) { state.notices.push(target); drawNotice(target); }
  };

  function preview() {
    window.addEventListener('message', function (e) {
      var d = e.source === window.parent && e.data && e.data.dpdpPreview;
      if (!d) return;
      state.cfg = d.config;
      state.base = d.base;
      state.ready = true;
      state.lang = matchLanguage(languages(), d.language) || pickLanguage();
      render();
      if (d.view === 'centre') openCentre();
    });
    document.addEventListener('click', function (e) {           // links lead nowhere in a preview
      if (e.composedPath().some(function (n) { return n.tagName === 'A'; })) e.preventDefault();
    }, true);
    window.parent.postMessage({ dpdpPreviewReady: true }, '*');
  }

  function start() {
    if (PREVIEW) { preview(); return; }
    document.addEventListener('click', function (e) {
      var t = e.target.closest && e.target.closest('[data-dpdp-open]');
      if (t) { e.preventDefault(); openCentre(); }
    });
    window.addEventListener('storage', function (e) {
      if (e.key !== KEY || !state.ready) return;
      apply();
      if (!state.reloading) render();
    });
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible' && Date.now() - state.lastSync > REFOCUS_MS) sync();
    });
    window.addEventListener('online', function () { sync(); });

    // Clear once more what a script may have written while the page was going away.
    var cached = read(CACHE_KEY), s = load();
    if (cached && Object.keys(s.clean).length) {
      state.cfg = cached;
      state.lang = pickLanguage();
      Object.keys(s.clean).forEach(clearData);
      change(function (saved) { saved.clean = {}; });
      state.cfg = null;
    }
    setTimeout(fallBack, WAIT_MS);
    sync();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
