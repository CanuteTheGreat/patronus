/* Phones & laptops: every device on the WireGuard VPN, whether it has really connected, and when it last made contact.
 * The figures are what `wg show` says; nothing is estimated. */
(function () {
  'use strict';
  var P = PK, V = VPN, esc = P.esc, ic = P.ic, root = V.root(), last = null;
  function cards(d) {
    var t = d.tunnels[0], conn = d.devices.filter(function (x) { return x.status === 'connected' && x.enabled; }).length;
    var server = t ? '<div class="row"><i class="dot ' + (t.enabled ? 'online' : 'down') + '"></i><b>WireGuard · UDP ' + esc(t.port) + '</b></div><div class="hint">' + (t.enabled ? 'Listening on tunnel ' + esc(t.name) : 'Tunnel ' + esc(t.name) + ' is switched off') + '</div>'
      : '<b>Not set up yet</b><div class="hint">It is made for you when you add the first device.</div>';
    var at = (t && t.endpoint) || d.dial_default;
    var reach = at ? '<b class="mono" data-testid="reach-at">' + esc(at) + '</b>' + (t && t.endpoint ? '' : '<div class="hint">Phones will dial this address.</div>') : '<b>Unknown</b><div class="hint">No public address found: you will be asked for one.</div>';
    return '<div class="grid g3" style="margin-bottom:12px"><div class="card pad"><div class="muted">Server</div>' + server + '</div><div class="card pad"><div class="muted">Reach it at</div>' + reach + '</div><div class="card pad"><div class="muted">Connected now</div><b data-testid="connected-now">' + conn + ' of ' + d.devices.length + '</b><div class="hint">Connected = made contact in the last 3 minutes.</div></div></div>';
  }
  function warn(d) {
    var h = '';
    if (d.wan && d.wan.private) h += P.banner('warn', ic('alert', 'sm') + '<span><b>The internet address of this router (' + esc(d.wan.address) + ') is a private one.</b> A phone away from home cannot reach it directly: this router is probably behind another router or a carrier. Forward UDP from that router, or use the <a href="/vpn?ui=1">inbound relay</a>.</span>');
    if (d.wg_error) h += P.banner('bad', ic('alert', 'sm') + '<span>Live state is not available: ' + esc(d.wg_error) + '. The table shows what is configured, not who is connected.</span>');
    return h;
  }
  function row(d, now) {
    var acts = V.canModify() ? '<button class="btn sm icon ghost" data-act="qr" data-id="' + d.id + '" title="Show QR code" aria-label="QR code for ' + esc(d.name) + '" data-testid="qr-btn">' + ic('qr', 'sm') + '</button>' +
      '<button class="btn sm icon ghost" data-act="edit" data-id="' + d.id + '" title="Rename, change what it can reach" aria-label="Edit ' + esc(d.name) + '" data-testid="edit-btn">' + ic('edit', 'sm') + '</button>' +
      '<button class="btn sm icon ghost" data-act="del" data-id="' + d.id + '" title="Remove" aria-label="Remove ' + esc(d.name) + '" data-testid="del-btn">' + ic('trash', 'sm') + '</button>' : '';
    return '<tr data-testid="device-row" data-name="' + esc(d.name) + '"><td><b>' + ic('phone', 'sm') + ' ' + esc(d.name) + '</b></td><td>' + V.pill(d) + '</td><td class="mono">' + esc(d.address) + '</td><td class="hp">' + esc(V.reachLabel(d.reach)) + '</td>' +
      '<td class="hp" title="' + esc(V.lastTitle(d, now)) + '" data-testid="last-contact">' + esc(V.last(d)) + '</td><td class="hp num mono">' + esc(d.from_device || '-') + ' / ' + esc(d.to_device || '-') + '</td><td><div class="acts">' + acts + '</div></td></tr>';
  }
  function draw(d) {
    last = d; root.removeAttribute('aria-busy');
    var add = V.canModify() ? '<a class="btn pri" href="/vpn/add" data-testid="add-phone">' + ic('qr', 'sm') + 'Add a phone or laptop</a>' : '';
    var h = P.pageHead('Phones & laptops', 'Reach home from anywhere, or send a phone through your router when away.', add) + warn(d);
    if (d.error) { root.innerHTML = h + P.errorState('The VPN settings could not be read', d.error, '<a class="btn" href="">Try again</a>'); return; }
    if (!d.built.wireguard) { root.innerHTML = h + P.empty('lock', 'WireGuard is not part of this build', 'This Patronus was built without WireGuard, so phones cannot be added here.'); return; }
    h += cards(d);
    if (!d.devices.length) h += '<div class="card">' + P.empty('qr', 'No phones or laptops yet', 'Add one and scan a QR code with the WireGuard app. The router makes the keys, the address and the firewall rules for you.', V.canModify() ? '<a class="btn pri" href="/vpn/add">Add a phone or laptop</a>' : '') + '</div>';
    else h += '<div class="tw"><table class="stack" data-testid="devices"><thead><tr><th>Device</th><th>Status</th><th>VPN address</th><th class="hp">Can reach</th><th class="hp">Last contact</th><th class="hp num">Sent / received by the device</th><th></th></tr></thead><tbody>' + d.devices.map(function (x) { return row(x, d.now); }).join('') + '</tbody></table></div>';
    if (d.wg_sites.length) h += '<div class="hint" style="margin-top:10px">' + d.wg_sites.length + ' other WireGuard peer' + (d.wg_sites.length > 1 ? 's' : '') + ' (added with their own key, for example another router) are not listed here. They are old-screen items for now: <a href="/vpn?ui=1">open the previous VPN page</a>.</div>';
    h += '<div class="hint" style="margin-top:10px">Site-to-site tunnels, IPsec, OpenVPN, L2TP and the relay are on the <a href="/vpn?ui=1">previous VPN page</a> until their new pages land. Changes here are live at once.</div>';
    root.innerHTML = h; P.table.label(root);
  }
  function find(id) { return last && last.devices.filter(function (x) { return String(x.id) === String(id); })[0]; }
  function edit(d) {
    var reach = ['home+internet', 'home', 'internet'].map(function (r) { return '<label class="opt ' + (d.reach === r ? 'on' : '') + '"><input type="radio" name="er" value="' + r + '"' + (d.reach === r ? ' checked' : '') + '><div><b>' + V.reachLabel(r) + '</b><div class="hint">' + esc(V.reachHelp[r]) + '</div></div></label>'; }).join('');
    var h = P.modal('<div class="dh"><h2>' + esc(d.name) + '</h2><span class="sp"></span><button class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div><div class="db"><div id="ed-err"></div>' +
      '<div class="fg"><label class="lb" for="en">Name</label><input class="in full" id="en" value="' + esc(d.name) + '" maxlength="48"></div><label class="lb">What can it reach?</label>' + reach +
      '<label class="opt ' + (d.enabled ? 'on' : '') + '"><input type="checkbox" id="eon"' + (d.enabled ? ' checked' : '') + '><div><b>Allowed to connect</b><div class="hint">Switch off to lock the device out without deleting its keys.</div></div></label></div>' +
      '<div class="df"><button class="btn" data-close>Cancel</button><button class="btn pri" id="esave" data-testid="edit-save">Save</button></div>', { drawer: true, label: 'Edit ' + d.name, testid: 'edit-drawer' });
    P.$('#esave', h.el).onclick = function () {
      var body = { name: P.$('#en', h.el).value, enabled: P.$('#eon', h.el).checked }, r = P.$('input[name=er]:checked', h.el); if (r && r.value !== d.reach) body.reach = r.value;
      P.$('#esave', h.el).disabled = true;
      P.api.json('/api/v1/ui/vpn/phones/' + d.id, { method: 'PUT', body: body }).then(function (x) {
        if (!x.ok) { P.$('#esave', h.el).disabled = false; P.$('#ed-err', h.el).innerHTML = P.banner('bad', ic('alert', 'sm') + '<span>' + esc(V.err(x, 'The change was not saved')) + '</span>'); return; }
        h.close(); P.toast('Saved. The change is live now.'); poll();
      });
    };
  }
  function del(d) {
    P.confirm({ title: 'Remove ' + d.name + '?', body: 'Its keys stop working at once and the firewall rules made for it are removed. To use it again you add it again and scan a new QR code.', ok: 'Remove', danger: true }).then(function (ok) {
      if (!ok) return;
      P.api.json('/api/v1/ui/vpn/phones/' + d.id, { method: 'DELETE' }).then(function (x) { if (x.ok) { P.toast(d.name + ' was removed.'); poll(); } else P.toast(V.err(x, 'Could not remove it'), { kind: 'bad' }); });
    });
  }
  root.addEventListener('click', function (e) {
    var b = e.target.closest('[data-act]'); if (!b) return; var d = find(b.dataset.id); if (!d) return;
    if (b.dataset.act === 'qr') V.showQr(d); else if (b.dataset.act === 'edit') edit(d); else if (b.dataset.act === 'del') del(d);
  });
  function poll() { return P.api.json(V.url).then(function (r) { if (r.ok) draw(r.data); else if (!last) root.innerHTML = P.errorState('The VPN state could not be read', V.err(r, 'The router refused'), '<a class="btn" href="">Try again</a>'); }); }
  P.palette.provider(function (q) { q = q.toLowerCase(); return last ? last.devices.filter(function (x) { return x.name.toLowerCase().indexOf(q) >= 0; }).map(function (x) { return { group: 'VPN devices', title: x.name, sub: V.reachLabel(x.reach) + ' · ' + V.last(x), icon: 'phone', href: '/vpn' }; }) : []; });
  PK.live.start({ url: V.url, every: 4, onData: draw });
})();
