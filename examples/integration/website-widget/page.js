// Demo only: shows which test scripts have run, and fills the privacy page. A real site needs none of this.
(function () {
  window.demoRan = window.demoRan || {};
  function show() {
    ['essential', 'analytics', 'marketing'].forEach(function (name) {
      var cell = document.getElementById('run-' + name);
      if (cell) cell.textContent = window.demoRan[name] ? 'running' : 'blocked';
    });
  }
  document.addEventListener('demo:ran', show);
  // The example's server sends the browser here after signing out.
  if (location.search.indexOf('signed_out') > -1 && window.DPDPConsent) {
    window.DPDPConsent.reset();
    history.replaceState(null, '', location.pathname);
  }
  // Static mode: tell the person if the embed code has not been pasted yet, and offer the mock sign-in only when the
  // example server provides it.
  var tag = document.querySelector('script[data-app-id]');
  var note = document.getElementById('setup-note');
  if (note && tag && /YOUR-APP-ID|cms\.example\.com/.test(tag.outerHTML)) note.hidden = false;
  var signin = document.getElementById('signin-link');
  if (signin && window.fetch) fetch('index.html', { method: 'HEAD' }).then(function (r) { if (r.headers.get('X-Demo-Signin')) signin.hidden = false; }, function () {});
  var notice = document.getElementById('notice');
  if (notice && window.DPDPConsent) window.DPDPConsent.renderNotice(notice);
  show();
})();
