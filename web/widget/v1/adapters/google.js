/**
 * TSI DPDP CMS - Google Consent Mode adapter for the hosted consent widget.
 *
 * Tells Google tags (Google Tag Manager, Google Analytics, Google Ads) what the visitor has chosen. The widget knows
 * nothing of Google: this file listens for its "dpdp:consent" event and asks it for the App's saved mapping of
 * purposes to Google consent types (set by the DPO in the console, under Google tags).
 *
 * Put it BEFORE the Google Tag Manager snippet and the widget:
 *   <script src="https://cms.example.com/widget/v1/adapters/google.js"></script>
 *   <script src="https://cms.example.com/widget/v1/consent.js" data-app-id="<app id>" defer></script>
 *   ... the site's Google Tag Manager snippet ...
 * (Sites that use the Tag Manager template do not add this by hand: the template loads it, as google.js?defaults=off,
 * because the template sets the defaults itself, earlier still.)
 *
 *  - At once: every Google consent type is denied (security_storage is granted: it is strictly necessary).
 *  - When the widget knows the choices, and each time they change: a Consent Mode "update", and the dataLayer event
 *    "dpdp_consent_update" with {dpdp_consent: {<purpose id>: true|false}}. Give each tag a Custom Event trigger on that
 *    event as well as its consent settings: a tag that was blocked when the page loaded is not tried again by itself.
 *  - A type is granted only if every purpose mapped to it is on. A type no purpose is mapped to stays denied.
 *  - The widget keeps its rules: a "yes" arrives here only after the CMS has recorded it, and if the CMS cannot be
 *    reached and no recent copy exists, nothing is granted.
 *
 * No dependencies, no inline script, and nothing is stored or sent anywhere by this file.
 */
(function () {
  'use strict';
  if (window.__dpdpGoogleAdapter) return;
  window.__dpdpGoogleAdapter = true;

  var TYPES = ['ad_storage', 'ad_user_data', 'ad_personalization', 'analytics_storage', 'functionality_storage',
    'personalization_storage', 'security_storage'];
  var GROUP = 'google_consent_mode';

  var tag = document.currentScript, defaultsOff = false;
  try { defaultsOff = new URL(tag.src).searchParams.get('defaults') === 'off'; } catch (e) { /* no address: defaults on */ }

  window.dataLayer = window.dataLayer || [];
  // Google's tags read the arguments object itself, so this must not be written as a rest-parameter function.
  var gtag = typeof window.gtag === 'function' ? window.gtag : (window.gtag = function () { window.dataLayer.push(arguments); });

  if (!defaultsOff) {
    var denied = { wait_for_update: 500 };
    TYPES.forEach(function (t) { denied[t] = t === 'security_storage' ? 'granted' : 'denied'; });
    gtag('consent', 'default', denied);
  }

  var last = null;

  /** @param prefs {purpose id: true|false}, as the widget reports them */
  function apply(prefs) {
    var widget = window.DPDPConsent, cfg = widget && widget.integration && widget.integration(GROUP);
    if (!cfg || cfg.enabled !== true || !cfg.map) return;
    var claimed = {}, on = {};
    Object.keys(cfg.map).forEach(function (id) {
      (cfg.map[id] || []).forEach(function (t) {
        if (TYPES.indexOf(t) < 0) return;
        claimed[t] = true;
        on[t] = (on[t] === undefined ? true : on[t]) && prefs[id] === true;
      });
    });
    var update = {}, seen = {};
    TYPES.forEach(function (t) {
      if (t === 'security_storage' && !claimed[t]) return;       // left as granted
      update[t] = claimed[t] && on[t] ? 'granted' : 'denied';
    });
    Object.keys(cfg.map).forEach(function (id) { seen[id] = prefs[id] === true; });
    var text = JSON.stringify([update, seen]);
    if (text === last) return;
    last = text;
    gtag('consent', 'update', update);
    window.dataLayer.push({ event: 'dpdp_consent_update', dpdp_consent: seen });
  }

  document.addEventListener('dpdp:consent', function (e) { apply(e.detail || {}); });

  // The widget may have been ready before this file arrived (a template can load them in either order).
  var widget = window.DPDPConsent;
  if (widget && widget.isReady && widget.isReady()) {
    var cfg = widget.integration(GROUP), now = {};
    if (cfg && cfg.map) Object.keys(cfg.map).forEach(function (id) { now[id] = widget.hasConsent(id); });
    apply(now);
  }
})();
