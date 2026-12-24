/* Site-to-site: join two networks. WireGuard (key exchange by hand, the page shows what to give the other router) and IPsec
 * IKEv2 with a shared secret. Both are listed with their real state; nothing is shown as up that the kernel does not say is. */
(function () {
  'use strict';
  var P = PK, V = VPN, esc = P.esc, ic = P.ic, root = V.root(), last = null;
  function wgRow(d, now) {
    var acts = V.canModify() ? '<button class="btn sm icon ghost" data-act="wgedit" data-id="' + d.id + '" title="Edit" aria-label="Edit ' + esc(d.name) + '" data-testid="site-edit">' + ic('edit', 'sm') + '</button><button class="btn sm icon ghost" data-act="wgoff" data-id="' + d.id + '" title="' + (d.enabled ? 'Switch off' : 'Switch on') + '" aria-label="' + (d.enabled ? 'Switch off ' : 'Switch on ') + esc(d.name) + '">' + ic(d.enabled ? 'x' : 'check', 'sm') + '</button><button class="btn sm icon ghost" data-act="wgdel" data-id="' + d.id + '" title="Remove" aria-label="Remove ' + esc(d.name) + '" data-testid="site-del">' + ic('trash', 'sm') + '</button>' : '';
    return '<tr data-testid="site-row" data-name="' + esc(d.name) + '"><td><b>' + ic('link', 'sm') + ' ' + esc(d.name) + '</b></td><td>WireGuard</td><td>' + V.pill(d) + '</td><td class="mono">' + esc(d.address) + '</td><td class="hp" title="' + esc(V.lastTitle(d, now)) + '">' + esc(V.last(d)) + '</td><td class="hp mono">' + esc(d.endpoint || 'waits for them') + '</td><td><div class="acts">' + acts + '</div></td></tr>';
  }
  function ipRow(c) {
    var pill = !c.enabled ? P.pill('', 'Switched off') : c.established ? P.pill('ok', 'Connected') : P.pill('warn', c.state === 'no SA' ? 'Not connected' : c.state.toLowerCase());
    var acts = V.canModify() ? '<button class="btn sm icon ghost" data-act="ipedit" data-id="' + c.id + '" title="Edit" aria-label="Edit ' + esc(c.name) + '" data-testid="site-edit">' + ic('edit', 'sm') + '</button><button class="btn sm icon ghost" data-act="ipoff" data-id="' + c.id + '" title="' + (c.enabled ? 'Switch off' : 'Switch on') + '" aria-label="' + (c.enabled ? 'Switch off ' : 'Switch on ') + esc(c.name) + '">' + ic(c.enabled ? 'x' : 'check', 'sm') + '</button><button class="btn sm icon ghost" data-act="ipdel" data-id="' + c.id + '" title="Remove" aria-label="Remove ' + esc(c.name) + '" data-testid="site-del">' + ic('trash', 'sm') + '</button>' : '';
    return '<tr data-testid="site-row" data-name="' + esc(c.name) + '"><td><b>' + ic('link', 'sm') + ' ' + esc(c.name) + '</b></td><td>IPsec (IKEv2)</td><td>' + pill + '</td><td class="mono">' + esc(c.remote_ts) + '</td><td class="hp">' + (c.established ? 'Connected now' : '—') + '</td><td class="hp mono">' + esc(c.remote) + '</td><td><div class="acts">' + acts + '</div></td></tr>';
  }
  function draw(d) {
    last = d; root.removeAttribute('aria-busy');
    var ip = (d.ipsec && d.ipsec.connections) || [], n = d.wg_sites.length + ip.length;
    var add = V.canModify() ? '<button class="btn pri" data-act="add" data-testid="add-site">' + ic('link', 'sm') + 'Add a tunnel</button>' : '';
    var h = P.pageHead('Site-to-site', 'Join two networks, like home and a relative\'s house, so devices see each other as if on one network.', add);
    if (d.ipsec && d.ipsec.unavailable) h += '<div id="ipsec-offer">' + P.banner('warn', ic('alert', 'sm') + '<span>IPsec tunnels need strongSwan, which is not installed on this router. WireGuard tunnels work without it. <button class="btn sm" data-act="ipsec-install" data-testid="ipsec-install">Install strongSwan</button></span>') + '</div>';
    if (!n) h += '<div class="card">' + P.empty('link', 'No site-to-site tunnels yet', 'Add a tunnel to join another router\'s network to this one. You need the other router\'s details; this page shows what to give it.', V.canModify() ? '<button class="btn pri" data-act="add">Add a tunnel</button>' : '') + '</div>';
    else h += '<div class="tw"><table class="stack" data-testid="sites"><thead><tr><th>Name</th><th>Type</th><th>Status</th><th>Their networks</th><th class="hp">Last contact</th><th class="hp">Their address</th><th></th></tr></thead><tbody>' + d.wg_sites.map(function (x) { return wgRow(x, d.now); }).join('') + ip.map(ipRow).join('') + '</tbody></table></div>';
    var t = d.tunnels[0];
    if (t) h += '<div class="card pad" style="margin-top:12px" data-testid="ours"><div class="muted">What the other router needs from this one (WireGuard)</div>' + P.kv([['Public key', t.public_key], ['Address to dial', (t.endpoint || d.dial_default || 'unknown') + ':' + t.port], ['Networks here', (d.home_networks || []).join(', ') || 'none found']]) + '</div>';
    root.innerHTML = h; P.table.label(root);
  }
  function find(list, id) { return list.filter(function (x) { return String(x.id) === String(id); })[0]; }
  function field(id, label, ph, val, hint, mono) { return '<div class="fg"><label class="lb" for="' + id + '">' + label + '</label><input class="in full' + (mono ? ' mono' : '') + '" id="' + id + '" data-testid="' + id + '" placeholder="' + esc(ph) + '" value="' + esc(val || '') + '" autocomplete="off">' + (hint ? '<div class="hint">' + hint + '</div>' : '') + '</div>'; }
  function add() {
    var d = last, ipok = d.built.ipsec, type = 'wg';
    var h = P.modal('<div class="dh"><h2>Add a tunnel</h2><span class="sp"></span><button class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div><div class="db"><div id="s-err"></div>' +
      '<div class="seg" role="radiogroup" aria-label="Type"><button class="btn sm" data-type="wg" aria-pressed="true" data-testid="type-wg">WireGuard</button>' + (ipok ? '<button class="btn sm" data-type="ipsec" aria-pressed="false" data-testid="type-ipsec">IPsec (IKEv2)</button>' : '') + '</div><div id="s-form"></div></div>' +
      '<div class="df"><button class="btn" data-close>Cancel</button><button class="btn pri" id="s-save" data-testid="site-save">Add the tunnel</button></div>', { drawer: true, label: 'Add a tunnel', testid: 'site-drawer' });
    function form() {
      P.$('#s-form', h.el).innerHTML = type === 'wg'
        ? '<p class="muted">The other router makes a key pair too. Paste its public key here; on the next screen you get what to give it.</p>' + field('s-name', 'Name', 'Cabin', '') + field('s-key', 'Their public key', 'base64 key, 44 characters', '', '', true) + field('s-nets', 'Their networks', '192.168.7.0/24', '', 'Separate several with commas.', true) + field('s-ep', 'Their address (optional)', 'cabin.example.org:51820', '', 'Leave empty if only they dial in.', true) + field('s-ours', 'Our address (optional)', d.dial_default || '', '', 'What they dial to reach this router. Found automatically when empty.', true)
        : '<p class="muted">Works with most routers and firewalls. A shared secret is made for you and shown once.</p>' + field('s-name', 'Name', 'Office', '') + field('s-remote', 'Their address', 'office.example.org', '', '', true) + field('s-rts', 'Their networks', '192.168.7.0/24', '', 'Separate several with commas.', true) + field('s-lts', 'Our networks', '', (d.home_networks || []).join(', '), 'Filled in from this router.', true);
      P.$$('[data-type]', h.el).forEach(function (b) { b.setAttribute('aria-pressed', b.dataset.type === type); });
    }
    form();
    P.$$('[data-type]', h.el).forEach(function (b) { b.onclick = function () { type = b.dataset.type; form(); }; });
    function v(id) { var e = P.$('#' + id, h.el); return e ? e.value.trim() : ''; }
    function fail(r, again) { var box = P.$('#s-err', h.el); if (V.offerInstall(r, box, again)) return; box.innerHTML = P.banner('bad', ic('alert', 'sm') + '<span>' + esc(V.err(r, 'The tunnel was not added')) + '</span>'); }
    function save() {
      var btn = P.$('#s-save', h.el); btn.disabled = true; P.$('#s-err', h.el).innerHTML = '';
      var req = type === 'wg' ? P.api.json('/api/v1/ui/vpn/sites/wireguard', { method: 'POST', body: { name: v('s-name'), public_key: v('s-key'), networks: v('s-nets'), endpoint: v('s-ep'), our_endpoint: v('s-ours') } })
        : P.api.json('/api/vpn/ipsec/connections', { method: 'POST', body: { name: v('s-name'), remote_address: v('s-remote'), remote_ts: v('s-rts'), local_ts: v('s-lts'), start_action: 'start', enabled: true } });
      req.then(function (r) {
        btn.disabled = false;
        if (!r.ok) { fail(r, save); return; }
        var body;
        if (type === 'wg') body = '<p><b>' + esc(v('s-name')) + '</b> is added and live. Now give the other router these:</p>' + P.kv([['Our public key', r.data.our_public_key], ['Our address', r.data.our_endpoint], ['Our networks', (r.data.our_networks || []).join(', ') || 'none found'], ['Their AllowedIPs should include', (r.data.our_networks || []).concat([r.data.tunnel_address.split('/')[0] + '/32']).join(', ')]]) + '<div class="hint">' + r.data.rules + ' firewall rule' + (r.data.rules === 1 ? '' : 's') + ' let their networks reach home. The status turns to Connected when they connect.</div>';
        else body = '<p><b>' + esc(v('s-name')) + '</b> is added.</p>' + (r.data.generated_psk ? '<div class="banner warn" role="status"><span>Shared secret (shown once, copy it now):<br><b class="mono" data-testid="psk">' + esc(r.data.generated_psk) + '</b></span></div>' : '') + '<div class="hint">Give the other router this secret, our address and our networks. The status turns to Connected when the tunnel comes up.</div>';
        P.$('.db', h.el).innerHTML = body; P.$('.df', h.el).innerHTML = '<span class="sp"></span><button class="btn pri" data-close data-testid="site-done">Done</button>'; P.$$('[data-close]', h.el).forEach(function (b) { b.onclick = function () { h.close(); poll(); }; });
      });
    }
    P.$('#s-save', h.el).onclick = save;
  }
  function edit(kind, item) {
    var wg = kind === 'wg', nets = wg ? (item.address || '') : (item.remote_ts || '');
    var h = P.modal('<div class="dh"><h2>' + esc(item.name) + '</h2><span class="sp"></span><button class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div><div class="db"><div id="x-err"></div>' +
      field('x-name', 'Name', '', item.name) + field('x-nets', 'Their networks', '192.168.7.0/24', nets, 'Separate several with commas.', true) +
      (wg ? field('x-ep', 'Their address and port (empty = they dial us)', 'office.example.org:51820', item.endpoint, '', true) + field('x-ka', 'Keepalive, seconds', '25', item.keepalive == null ? '' : item.keepalive)
          : field('x-remote', 'Their address', 'office.example.org', item.remote, '', true) + field('x-lts', 'Our networks', '192.168.50.0/24', item.local_ts, '', true) + field('x-psk', 'New shared secret (empty = keep the current one)', '', '', 'The other router needs the same secret.', true)) +
      '</div><div class="df"><button class="btn" data-close>Cancel</button><button class="btn pri" id="x-save" data-testid="site-edit-save">Save</button></div>', { drawer: true, label: 'Edit ' + item.name, testid: 'site-edit-drawer' });
    function v(id) { var e = P.$('#' + id, h.el); return e ? e.value.trim() : ''; }
    P.$('#x-save', h.el).onclick = function () {
      var btn = P.$('#x-save', h.el); btn.disabled = true;
      var fail = function (r) { btn.disabled = false; P.$('#x-err', h.el).innerHTML = P.banner('bad', ic('alert', 'sm') + '<span>' + esc(V.err(r, 'The change was not saved')) + '</span>'); };
      var done2 = function (r) { if (!r) return; if (!r.ok) return fail(r); h.close(); P.toast('Saved. The change is live now.'); poll(); };
      if (wg) {
        var body = { allowed_ips: v('x-nets'), endpoint: v('x-ep') }; if (v('x-ka') !== '') body.persistent_keepalive = +v('x-ka');
        var ren = v('x-name') && v('x-name') !== item.name ? P.api.json('/api/v1/ui/vpn/phones/' + item.id, { method: 'PUT', body: { name: v('x-name') } }) : Promise.resolve({ ok: true });
        ren.then(function (r) { return r.ok ? P.api.json('/api/vpn/wireguard/peers/' + item.id, { method: 'PUT', body: body }) : (fail(r), null); }).then(done2);
      } else {
        var b2 = { name: v('x-name'), remote_address: v('x-remote'), remote_ts: v('x-nets'), local_ts: v('x-lts') }; if (v('x-psk')) b2.psk = v('x-psk');
        P.api.json('/api/vpn/ipsec/connections/' + item.id, { method: 'PUT', body: b2 }).then(done2);
      }
    };
  }
  function act(a, id) {
    var wg = find(last.wg_sites, id), ip = find((last.ipsec && last.ipsec.connections) || [], id);
    if (a === 'add') return add();
    if (a === 'ipsec-install') { var r = { status: 424, data: { code: 'missing_program', component: 'strongswan', title: 'strongSwan is not installed', installable: true, error: last.ipsec.unavailable } }; return V.offerInstall(r, P.$('#ipsec-offer'), poll); }
    if (a === 'wgedit') return edit('wg', wg);
    if (a === 'ipedit') return edit('ip', ip);
    if (a === 'wgoff') return P.api.json('/api/v1/ui/vpn/phones/' + wg.id, { method: 'PUT', body: { enabled: !wg.enabled } }).then(done);
    if (a === 'ipoff') return P.api.json('/api/vpn/ipsec/connections/' + ip.id, { method: 'PUT', body: { enabled: !ip.enabled } }).then(done);
    var item = wg || ip;
    P.confirm({ title: 'Remove ' + item.name + '?', body: 'The tunnel is taken down and its firewall rules are removed. Devices on the other network can no longer reach this one.', ok: 'Remove', danger: true }).then(function (ok) {
      if (!ok) return;
      (wg ? P.api.json('/api/v1/ui/vpn/phones/' + wg.id, { method: 'DELETE' }) : P.api.json('/api/vpn/ipsec/connections/' + ip.id, { method: 'DELETE' })).then(function (x) { if (x.ok) { P.toast(item.name + ' was removed.'); poll(); } else P.toast(V.err(x, 'Could not remove it'), { kind: 'bad' }); });
    });
  }
  function done(x) { if (x.ok) { P.toast('Saved. The change is live now.'); poll(); } else P.toast(V.err(x, 'Not saved'), { kind: 'bad' }); }
  root.addEventListener('click', function (e) { var b = e.target.closest('[data-act]'); if (b) act(b.dataset.act, b.dataset.id); });
  function poll() { return P.api.json(V.url).then(function (r) { if (r.ok) draw(r.data); else if (!last) root.innerHTML = P.errorState('The VPN state could not be read', V.err(r, 'The router refused'), '<a class="btn" href="">Try again</a>'); }); }
  PK.live.start({ url: V.url, every: 5, onData: function (d) { if (!P.$('[data-testid=site-drawer]') && !P.$('[data-testid=site-edit-drawer]')) draw(d); else last = d; } });
})();
