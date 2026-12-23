/* System > Power (lane F): reboot, shut down, reset to first-boot settings. Each asks first and says what happens. */
(function () {
  'use strict';
  var P = PK, $ = P.$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  function after(what) {
    var h = P.modal({ title: what, body: '<p>' + esc(what === 'Rebooting' ? 'The router is restarting. This page comes back by itself when it is up again.' : 'The router is powering off. You will need to switch it on again by hand.') + '</p>', buttons: [] });
    if (what === 'Rebooting') { var t = setInterval(function () { fetch('/api/auth/me', { credentials: 'same-origin' }).then(function (r) { if (r.ok || r.status === 401) { clearInterval(t); location.href = '/'; } }, function () {}); }, 4000); }
  }
  function power(kind, force) {
    var u = '/api/system/' + kind + (force ? '?force=true' : '');
    return fetch(u, { method: 'POST', credentials: 'same-origin' }).then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { return { ok: r.ok, status: r.status, data: j }; }); });
  }
  function ask(kind) {
    var re = kind === 'reboot';
    P.confirm({ title: (re ? 'Reboot' : 'Shut down') + ' this router?', body: re ? 'Everything behind it loses its connection for a minute or two. It reconnects by itself.' : 'The router powers off and stays off until someone switches it on at the device.', danger: true, ok: re ? 'Reboot' : 'Shut down' }).then(function (y) {
      if (!y) return;
      power(kind, false).then(function (r) {
        if (r.ok) return after(re ? 'Rebooting' : 'Shutting down');
        var msg = (r.data && (r.data.error || r.data.message)) || 'Refused (HTTP ' + r.status + ')';
        if (r.status === 409 || /standby|peer|ha|failover/i.test(msg)) {
          P.confirm({ title: 'The standby router is not ready', body: msg + ' Going down now could leave the network with no router. Do it anyway?', danger: true, ok: 'Do it anyway' }).then(function (z) { if (z) power(kind, true).then(function (q) { if (q.ok) after(re ? 'Rebooting' : 'Shutting down'); else SYS.fail(new Error((q.data && q.data.error) || 'Refused'), 'Not done'); }); });
        } else SYS.fail(new Error(msg), 'Not done');
      });
    });
  }
  function reset() {
    var h = SYS.drawer('Reset to first-boot settings',
      '<div class="banner bad">' + ic('alert', 'sm') + '<span><b>This replaces the configuration.</b> The rules, interfaces, VPNs and services go back to what a new router starts with. A backup of the current configuration is saved first, and the web accounts are kept so you can sign in again.</span></div>' +
      SYS.field('Your password', '<input class="in full" type="password" id="fr-p" autocomplete="current-password" data-testid="fr-pass">', '', 'fr-p') +
      SYS.field('Type RESET to confirm', '<input class="in" id="fr-c" autocomplete="off" data-testid="fr-confirm">', '', 'fr-c'),
      'Reset this router', function () {
        if (SYS.val(h.el, 'fr-c') !== 'RESET') throw new Error('Type RESET (capital letters) to confirm.');
        return SYS.send('POST', '/api/system/factory-reset', { password: SYS.val(h.el, 'fr-p'), confirm: 'RESET' }, 'the reset').then(function () { P.toast('Reset done. A backup of the old configuration was saved under Backups.'); });
      }, { testid: 'reset-drawer' });
  }
  function draw() {
    root.innerHTML = SYS.head('Power', 'Restart or turn off this router, or start over.') + SYS.denyNote() +
      SYS.card('refresh', 'Reboot', '', '<p class="muted">Restarts the router. Connections drop for a minute or two. Settings are kept.</p>', '<button class="btn" data-a="reboot" data-testid="reboot"' + SYS.dis + '>Reboot…</button>', 'reboot-card') + '<div style="height:12px"></div>' +
      SYS.card('power', 'Shut down', '', '<p class="muted">Powers the router off. It stays off until someone switches it on at the device, so do not do this from far away.</p>', '<button class="btn" data-a="shutdown" data-testid="shutdown"' + SYS.dis + '>Shut down…</button>', 'shutdown-card') + '<div style="height:12px"></div>' +
      SYS.card('alert', 'Reset to first-boot settings', '', '<p class="muted">Wipes the configuration back to a new router. A backup is made first, and you can undo it from Backups &amp; history.</p>', '<button class="btn danger" data-a="reset" data-testid="reset"' + SYS.dis + '>Reset…</button>', 'reset-card');
  }
  root.addEventListener('click', function (e) { var b = e.target.closest('[data-a]'); if (!b) return; if (b.dataset.a === 'reset') reset(); else ask(b.dataset.a); });
  SYS.actions([
    { title: 'Reboot this router', icon: 'refresh', words: 'restart reboot power', run: function () { location.href = '/system/power'; } },
    { title: 'Shut down this router', icon: 'power', words: 'power off halt shutdown', run: function () { location.href = '/system/power'; } }
  ]);
  SYS.loaded(root); draw();
})();
