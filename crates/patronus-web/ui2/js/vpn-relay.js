/* Relay: for a router behind a carrier's NAT (no public address). A small server on the internet (a VPS) forwards ports
 * to this router through a WireGuard tunnel. This page shows whether the router is behind NAT and what the relay does now. */
(function () {
  'use strict';
  var P = PK, V = VPN, esc = P.esc, ic = P.ic, root = V.root(), st = null, ov = null;
  function field(id, label, val, hint, mono) { return '<div class="fg"><label class="lb" for="' + id + '">' + label + '</label><input class="in full' + (mono ? ' mono' : '') + '" id="' + id + '" data-testid="' + id + '" value="' + esc(val || '') + '" autocomplete="off"' + (V.canModify() ? '' : ' disabled') + '>' + (hint ? '<div class="hint">' + hint + '</div>' : '') + '</div>'; }
  function draw() {
    root.removeAttribute('aria-busy');
    var s = st.settings, wan = st.wan_ipv4 || {}, wans = Object.keys(wan).map(function (k) { return esc(k) + ' ' + esc((wan[k] || []).join(', ') || 'no address'); }).join(' · ');
    var nat = st.behind_nat ? P.banner('warn', ic('alert', 'sm') + '<span><b>This router has no public internet address</b> (' + (wans || 'no internet port found') + '). Phones and other sites cannot reach it directly. A relay fixes that.</span>') : P.banner('ok', ic('check', 'sm') + '<span>This router has a public internet address (' + wans + '), so it does not need a relay.</span>');
    var tunnels = ov.tunnels.map(function (t) { return '<option value="' + esc(t.name) + '"' + (t.name === s.interface ? ' selected' : '') + '>' + esc(t.name) + (t.description ? ' · ' + esc(t.description) : '') + '</option>'; }).join('');
    var pub = st.ddns_publishes_ipv4 ? '<div class="hint" data-testid="relay-publishes">Dynamic DNS publishes ' + esc(st.ddns_publishes_ipv4.address) + ' (' + (st.ddns_publishes_ipv4.source === 'relay' ? 'the relay' : 'this router') + ').</div>' : '';
    root.innerHTML = P.pageHead('Relay', 'Reach this router from outside when your provider gives it no public address.', '') + nat + pub +
      '<div class="card" style="margin-top:12px"><div class="ch">Relay settings</div><div class="cb"><div id="r-err"></div>' +
      '<div class="fg"><label class="lb" for="r-if">Tunnel to the relay</label><select class="in full" id="r-if" data-testid="r-if"' + (V.canModify() ? '' : ' disabled') + '><option value="">No relay</option>' + tunnels + '</select><div class="hint">A WireGuard tunnel whose other end is the relay host. Make it on the Phones &amp; laptops or Site-to-site page first.</div></div>' +
      field('r-pub', 'Relay public address', s.public_address, 'The address of the relay host on the internet. Dynamic DNS publishes it while this router has no public address of its own.', true) +
      '<div class="fg"><label class="lb" for="r-mode">Use the relay</label><select class="in full" id="r-mode" data-testid="r-mode"' + (V.canModify() ? '' : ' disabled') + '><option value="fallback"' + (s.mode === 'fallback' ? ' selected' : '') + '>Only when this router has no public address</option><option value="always"' + (s.mode === 'always' ? ' selected' : '') + '>Always</option></select></div>' +
      field('r-fw', 'Ports forwarded by the relay', s.forwards, 'For example udp/51820, tcp/443. Separate several with commas.', true) +
      '<details style="margin:8px 0"><summary class="muted" style="cursor:pointer">Relay host details</summary>' + field('r-hw', 'Relay host: its internet port', s.host_wan_interface, 'Empty means any.', true) + field('r-ht', 'Relay host: tunnel name', s.host_tunnel_interface, '', true) + '</details>' +
      (V.canModify() ? '<div class="row"><button class="btn pri" data-act="save" data-testid="r-save">Save</button><a class="btn" href="/api/vpn/relay/host-config" download data-testid="r-host">' + ic('download', 'sm') + 'Download the relay host\'s configuration</a></div>' : '') + '</div></div>';
  }
  function load() { return Promise.all([P.api.json('/api/vpn/relay'), P.api.json(V.url)]).then(function (a) { if (!a[0].ok || !a[1].ok) { root.innerHTML = P.errorState('The relay state could not be read', V.err(a[0].ok ? a[1] : a[0], 'The router refused'), '<a class="btn" href="">Try again</a>'); return; } st = a[0].data; ov = a[1].data; draw(); }); }
  root.addEventListener('click', function (e) {
    var b = e.target.closest('[data-act=save]'); if (!b) return; b.disabled = true;
    var body = { interface: P.$('#r-if').value, public_address: P.$('#r-pub').value.trim(), mode: P.$('#r-mode').value, forwards: P.$('#r-fw').value.trim(), host_wan_interface: P.$('#r-hw').value.trim(), host_tunnel_interface: P.$('#r-ht').value.trim() };
    P.api.json('/api/vpn/relay', { method: 'PUT', body: body }).then(function (r) { b.disabled = false; if (r.ok) { P.toast('Saved. The relay settings are live.'); load(); } else P.$('#r-err').innerHTML = P.banner('bad', ic('alert', 'sm') + '<span>' + esc(V.err(r, 'Not saved')) + '</span>'); });
  });
  load();
})();
