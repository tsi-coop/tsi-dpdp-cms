// What a website adds for a signed-in user: hand the widget the token its server obtained from the CMS.
(function () {
  var token = document.querySelector('meta[name="dpdp-user-token"]').content;
  if (token) window.DPDPConsent.identify(token);
  // The token lasts 30 minutes. This page simply loads again for a fresh one.
  document.addEventListener('dpdp:identify', function () { location.reload(); });
})();
