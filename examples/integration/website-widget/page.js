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
  var notice = document.getElementById('notice');
  if (notice && window.DPDPConsent) window.DPDPConsent.renderNotice(notice);
  show();
})();
