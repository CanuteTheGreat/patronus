/* Sign-in: one screen for password and two-factor code, and a plain sentence for every way it can fail. */
(function () {
  'use strict';
  var P = PK, $ = P.$; P.shell.init();
  // What another firmware served at this address before Patronus may still live in the browser: remove it.
  try { if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) navigator.serviceWorker.getRegistrations().then(function (r) { r.forEach(function (x) { x.unregister(); }); }).catch(function () {}); if (window.caches && caches.keys) caches.keys().then(function (k) { k.forEach(function (n) { caches.delete(n); }); }).catch(function () {}); } catch (e) {}
  var f = $('#loginform'), err = $('#err'), go = $('#go'), u = $('#u'), p = $('#p'), t = $('#t');
  function show(title, text, field) {
    $('#errtitle', err).textContent = title; $('#errtext', err).textContent = text; $('#erricon', err).innerHTML = P.ic('alert', 'sm'); err.classList.add('show');
    [u, p, t].forEach(function (x) { x.classList.remove('bad'); x.removeAttribute('aria-invalid'); });
    if (field) { field.classList.add('bad'); field.setAttribute('aria-invalid', 'true'); field.focus(); field.select && field.select(); }
  }
  function clear() { err.classList.remove('show'); [u, p, t].forEach(function (x) { x.classList.remove('bad'); x.removeAttribute('aria-invalid'); }); }
  function dest() { var n = new URLSearchParams(location.search).get('next'); return n && n.charAt(0) === '/' && n.charAt(1) !== '/' ? n : '/'; }
  f.addEventListener('submit', function (e) {
    e.preventDefault(); clear();
    if (!u.value.trim()) { show('Enter your user name.', '', u); return; }
    if (!p.value) { show('Enter your password.', '', p); return; }
    var code = t.value.replace(/\s+/g, ''), body = { username: u.value.trim(), password: p.value }; if (code) body.totp_code = code;
    go.classList.add('busy'); go.setAttribute('aria-busy', 'true');
    P.api.json('/api/auth/login', { method: 'POST', body: body }).then(function (r) {
      if (r.ok) {
        return P.api.json('/api/auth/me').then(function (m) {
          if (m.ok) { location.href = dest(); return; }
          show('Signed in, but this browser did not keep the sign-in.', 'Data stored for this address by an older firmware may be in the way. Clear the cookies and site data for this address in the browser, then sign in again.');
        });
      }
      var d = r.data || {};
      if (r.network) show('The router did not answer.', 'Check that you are connected to the router’s network and that its address is right, then try again.');
      else if (r.status === 429) show('Too many wrong tries.', (d.error || '') + ' This protects the router from guessing.');
      else if (d.totp_required && !code) { show('Enter your two-factor code.', 'This account asks for a code from your authenticator app. Type it below and sign in again. A recovery code works too.', t); }
      else if (d.totp_required) show('That two-factor code is not right.', 'Codes change every 30 seconds and each works once. Wait for the next one and try again.', t);
      else if (r.status === 401) show('That user name or password is not right.', 'Check caps lock and try again. After five wrong tries in a row this address is locked out for 15 minutes.', p);
      else if (r.status === 403) show('This account cannot sign in.', (d.error || 'It is disabled.') + ' Ask an administrator.');
      else show('The router could not sign you in (error ' + r.status + ').', 'Try again. If it keeps happening, look at the router’s log over ssh or on its console.');
    }).then(function () { go.classList.remove('busy'); go.removeAttribute('aria-busy'); });
  });
  [u, p, t].forEach(function (x) { x.addEventListener('input', function () { if (err.classList.contains('show')) clear(); }); });
})();
