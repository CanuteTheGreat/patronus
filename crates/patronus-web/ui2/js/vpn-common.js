/* VPN pages: helpers shared by the lane's page scripts. Reads /api/v1/ui/vpn/overview; saves go through PK.api.json
 * (this build has no staged-apply API, so a save is live at once and the page says so). */
(function () {
  'use strict';
  var P = PK, esc = P.esc, ic = P.ic;
  var V = window.VPN = {};
  V.root = function () { return P.$('#vpn'); };
  V.canModify = function () { var r = V.root(); return !!r && r.dataset.canModify === 'true'; };
  V.url = '/api/v1/ui/vpn/overview';
  V.reachLabel = function (r) { return { 'home+internet': 'Home and the internet', home: 'Home only', internet: 'Internet only', none: 'Nothing yet' }[r] || r; };
  V.reachHelp = {
    'home+internet': 'All traffic goes through home, which is safe on public Wi-Fi. It reaches your devices at home too.',
    home: 'Only your home network goes through the router. Normal internet stays direct and fast.',
    internet: 'Safe public Wi-Fi: traffic leaves from home, but it cannot reach devices at home.'
  };
  /* "2 min ago", or the words for no contact. `secs` is the age of the last WireGuard handshake. */
  V.last = function (d) {
    if (d.last_secs == null) return d.in_kernel || d.enabled ? 'Never connected' : 'Switched off';
    return P.ago(d.last_secs * 1000) + ' ago';
  };
  V.lastTitle = function (d, now) { return d.last_secs == null ? '' : new Date(now - d.last_secs * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' }); };
  V.pill = function (d) {
    if (!d.enabled) return P.pill('', 'Switched off');
    if (d.status === 'connected') return P.pill('ok', 'Connected');
    if (d.status === 'idle') return P.pill('', 'Not connected');
    return P.pill('warn', 'Never connected');
  };
  V.err = function (r, what) { return (r.data && r.data.error) || (r.network ? 'The router did not answer. Check your connection and try again.' : what + ' (HTTP ' + r.status + ').'); };
  /* QR dialog: the image comes from the router (it holds the keys); nothing is drawn locally. */
  V.showQr = function (d) {
    var h = P.modal('<div class="dh"><h2>' + esc(d.name) + '</h2><span class="sp"></span><button class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div>' +
      '<div class="db center"><img class="qr" alt="QR code of the WireGuard configuration of ' + esc(d.name) + '" src="/api/v1/ui/vpn/phones/' + d.id + '/qr?t=' + Date.now() + '" width="260" height="260" style="background:#fff;padding:10px;border-radius:8px">' +
      '<div class="hint">Scan with the WireGuard app: Add tunnel, then Scan from QR code. Anyone who sees this code can connect as this device.</div>' +
      '<div style="margin-top:10px"><a class="btn sm" data-testid="download-config" href="/api/v1/ui/vpn/phones/' + d.id + '/config" download>' + ic('download', 'sm') + 'Download the config file</a></div></div>', { label: 'QR code for ' + d.name, testid: 'qr-dialog' });
    return h;
  };
  V.addAction = function () {
    P.palette.register({ id: 'vpn-add', group: 'Actions', title: 'Add a phone or laptop to the VPN', sub: 'QR code in a minute', icon: 'qr', href: '/vpn/add', words: 'wireguard vpn phone laptop qr tablet new device' });
    P.shortcuts.go('v', 'VPN', '/vpn');
  };
  V.addAction();
})();
