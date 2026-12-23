/* First run: create the administrator. Says what is wrong with each field before sending. */
(function () {
  'use strict';
  var P = PK, $ = P.$; P.shell.init();
  var f = $('#frform'), err = $('#err'), go = $('#go'); if (!f || !go) return;
  var el = function (id) { return document.getElementById(id); };
  function show(title, text, field) { $('#errtitle', err).textContent = title; $('#errtext', err).textContent = text ? ' ' + text : ''; err.classList.add('show'); ['setup_code', 'username', 'password', 'confirm', 'country'].forEach(function (i) { el(i).classList.remove('bad'); }); if (field) { el(field).classList.add('bad'); el(field).focus(); } }
  el('password').addEventListener('input', function () {
    var n = this.value.length, pct = Math.min(100, n / 20 * 100), bar = $('#pwbar i'), tx = el('pwtxt');
    bar.style.width = pct + '%'; bar.style.background = n >= 16 ? 'var(--good)' : n >= 12 ? 'var(--accent)' : 'var(--warn)';
    tx.className = 'st ' + (n >= 16 ? 'ok' : n >= 12 ? 'info' : 'warn'); tx.textContent = n >= 16 ? 'Long' : n >= 12 ? 'Long enough' : (12 - n) + ' more characters';
  });
  f.addEventListener('submit', function (e) {
    e.preventDefault(); err.classList.remove('show');
    var v = function (i) { return el(i).value; };
    if (!v('setup_code').trim()) return show('Enter the setup code.', 'It is on the router’s console.', 'setup_code');
    if (!/^[A-Za-z0-9._][A-Za-z0-9._-]*$/.test(v('username'))) return show('Choose a user name.', 'Letters, digits, dot, dash and underscore, up to 32.', 'username');
    if (v('password').length < 12) return show('The password is too short.', 'Use at least 12 characters. A few words in a row is easy to remember and hard to guess.', 'password');
    if (v('password') !== v('confirm')) return show('The two passwords differ.', 'Type the same password in both boxes.', 'confirm');
    if (v('country') && !/^[A-Za-z]{2}$/.test(v('country'))) return show('The Wi-Fi country is two letters.', 'For example US or DE, or leave it empty.', 'country');
    go.classList.add('busy');
    P.api.json('/api/first-run', { method: 'POST', body: { setup_code: v('setup_code'), username: v('username'), password: v('password'), confirm: v('confirm'), country: v('country') } }).then(function (r) {
      if (r.ok) { P.toast('Administrator created. Sign in with it.'); setTimeout(function () { location.href = '/login'; }, 700); return; }
      var m = (r.data && r.data.error) || '';
      if (r.network) show('The router did not answer.', 'Try again.');
      else if (r.status === 403) show('That setup code was not accepted.', m + ' Check it on the router’s console.', 'setup_code');
      else if (r.status === 409) { P.toast('An administrator already exists.'); setTimeout(function () { location.href = '/login'; }, 900); }
      else show('Could not create the administrator.', m, null);
    }).then(function () { go.classList.remove('busy'); });
  });
})();
