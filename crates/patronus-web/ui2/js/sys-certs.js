/* System > Certificates (lane F). Until the certificate manager lands, the only certificate Patronus can honestly show
 * is the one the web interface itself serves. */
(function () {
  'use strict';
  var P = PK, $ = P.$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  function load() {
    SYS.loading(root);
    Promise.all([SYS.get('/api/system/web'), SYS.get('/api/v1/ui/system/web-cert').catch(function () { return null; })]).then(function (a) { SYS.loaded(root); draw(a[0], a[1]); }, function (e) { SYS.err(root, e, load); });
  }
  function when(t) { return SYS.when(t); }
  function certRows(c) {
    if (!c.parsed) return [['File', c.path]];
    var d = c.days_left, st = d > 36500 ? P.pill('info', 'No practical expiry') : d < 0 ? P.pill('bad', 'Expired ' + (-d) + ' days ago') : d < 30 ? P.pill('warn', 'Expires in ' + d + ' days') : P.pill('ok', 'Valid for ' + d + ' more days');
    return [['Name on it', c.subject || '—'], ['Issued by', c.self_signed ? c.issuer + ' (itself)' : c.issuer], ['Valid', when(c.not_before) + ' to ' + when(c.not_after) + ' ' + st, 'html'],
      ['Also valid for', (c.names || []).join(', ') || 'no extra names'], ['Fingerprint (SHA-256)', c.sha256], ['File', c.path]];
  }
  function draw(w, c) {
    var e = w.effective || {}, own = !!(e.tls_cert && e.tls_key);
    root.innerHTML = SYS.head('Certificates', 'The certificate people see when they open this router in a browser.') + SYS.denyNote() +
      SYS.card('lock', 'Web interface certificate', own ? P.pill('ok', 'Your own certificate') : P.pill('info', 'Made by this router'),
        '<div data-testid="cert-facts">' + SYS.kvs([
          ['Source', own ? 'A certificate you supplied' : 'A self-signed certificate this router made for itself'],
          ['Certificate file', own ? e.tls_cert : 'generated automatically'],
          ['Key file', own ? e.tls_key : 'generated automatically'],
          ['Served on', 'port ' + e.https_port + (e.extra_https_ports && e.extra_https_ports.length ? ' and ' + e.extra_https_ports.join(', ') : '')]
        ].concat(c ? certRows(c) : [])) + '</div>' + (c && c.readable && !c.parsed ? '<div class="banner warn">' + ic('alert', 'sm') + '<span>The certificate file is there but this page could not read it, so its dates are not shown.</span></div>' : '') + (c && !c.readable ? '<div class="banner warn" data-testid="cert-unreadable">' + ic('alert', 'sm') + '<span>The file ' + esc(c.path) + ' cannot be read. If the router started anyway, it is serving a certificate it made for itself.</span></div>' : '') + (own ? '' : '<p class="muted">Browsers warn about a self-signed certificate. Put your own certificate and key on this router, then give their file paths here.</p>'),
        SYS.canEdit ? '<button class="btn sm" id="cert-edit" data-testid="cert-edit">' + ic('edit', 'sm') + 'Change files…</button>' : '', 'cert-card') +
      '<div style="height:16px"></div>' + SYS.card('alert', 'Not here yet', '', '<p class="muted" data-testid="cert-gap">Certificates for other services (VPN, mail, proxies), automatic renewal and an internal authority are not available on this version, so nothing is listed for them. The web interface certificate above is the only one this page can show.</p>', '', 'cert-gap-card');
    var b = $('#cert-edit'); if (b) b.onclick = function () {
      var h = SYS.drawer('Web interface certificate',
        SYS.field('Certificate file (PEM)', '<input class="in full mono" id="c-c" value="' + esc(e.tls_cert || '') + '" placeholder="/etc/patronus/tls/cert.pem">', 'Leave both empty to use the one the router made.', 'c-c') +
        SYS.field('Key file (PEM)', '<input class="in full mono" id="c-k" value="' + esc(e.tls_key || '') + '" placeholder="/etc/patronus/tls/key.pem">', 'Both files must exist on this router.', 'c-k') +
        '<div class="banner warn">' + ic('alert', 'sm') + '<span>The new certificate is used after the web interface restarts. A wrong path stops it starting, so check the paths first.</span></div>',
        'Save', function () {
          return SYS.send('PUT', '/api/system/web', { tls_cert: SYS.val(h.el, 'c-c'), tls_key: SYS.val(h.el, 'c-k') }, 'the certificate paths').then(function () {
            P.toast('Saved. It is used after the web interface restarts.'); load();
          });
        }, { testid: 'cert-drawer' });
    };
  }
  SYS.actions([{ title: 'Show the web interface certificate', icon: 'lock', words: 'certificate tls https ssl key pem', href: '/system/certs' }]);
  load();
})();
