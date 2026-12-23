/* Firewall > Port forwards and other NAT (lane B): port forwards, outbound NAT mode and rules, 1:1, NPTv6. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, FW = window.FW, root = $('#fw');
  var S = { nat: [], ifaces: [], out: null, tab: FW.qs('tab') || 'fwd' };
  var canEdit = JSON.parse($('#pk-boot').textContent).canModify;
  var TABS = [['fwd', 'Port forwards'], ['out', 'Outbound (masquerade)'], ['one', '1:1 NAT'], ['npt', 'NPTv6']];
  var OUTMODE = { automatic: 'Automatic: every network is hidden behind the address of the link it leaves on. This is what you almost always want.', hybrid: 'Hybrid: your own outbound rules first, then automatic.', manual: 'Manual: only the rules below. Networks without a rule cannot reach the internet.', disabled: 'Off: no outbound NAT at all. Only right if you route public addresses.' };
  var of = function (t) { return S.nat.filter(function (r) { return t === 'fwd' ? r.rule_type === 'DNAT' : t === 'out' ? (r.rule_type === 'MASQUERADE' || r.rule_type === 'SNAT') : t === 'one' ? r.rule_type === '1:1' : r.rule_type === 'NPTv6'; }); };
  var byId = function (id) { return S.nat.filter(function (r) { return r.id === id; })[0]; };
  var split = function (t) { var m = String(t || '').match(/^\[(.*)\]:(\d+)$/) || String(t || '').match(/^([^:]*):(\d+)$/); return m ? { host: m[1], port: m[2] } : { host: t || '', port: '' }; };
  var port = function (r) { return r.external_port && r.external_port !== 'any' ? r.external_port : 'any port'; };

  function load() {
    FW.loading(root, 'Reading the NAT rules…');
    return Promise.all([FW.get('/firewall/nat'), FW.get('/firewall/interfaces').catch(function () { return []; }), FW.get('/firewall/nat/outbound').catch(function () { return null; }), FW.boot()]).then(function (a) {
      S.nat = a[0]; S.ifaces = a[1]; S.out = a[2]; FW.loaded(root); draw(); FW.pollStaged();
      var e = FW.qs('edit'); if (e && byId(+e)) editor(byId(+e).rule_type, byId(+e));
    }, function (e) { FW.err(root, e, load); });
  }
  function draw() {
    var fw = of('fwd'), on = fw.filter(function (r) { return r.enabled; }).length;
    var acts = '<button class="btn pri" data-act="new" data-t="fwd" data-testid="add-forward"' + (canEdit ? '' : ' disabled') + '>' + ic('plus', 'sm') + 'Add port forward</button>';
    root.innerHTML = FW.head('Port forwards and NAT', on + ' port forward' + (on === 1 ? '' : 's') + ' active · what the outside world can reach', acts) +
      '<div class="tabs" role="tablist" aria-label="NAT" style="margin-top:-6px;border-bottom:0">' + TABS.map(function (t) { return '<button class="chip ' + (S.tab === t[0] ? 'on' : '') + '" data-act="tab" data-k="' + t[0] + '" style="margin:0 5px 8px 0" data-testid="nat-tab-' + t[0] + '">' + t[1] + '<span class="n">' + of(t[0]).length + '</span></button>'; }).join('') + '</div><div id="nbody"></div>' +
      '<div class="hint" style="margin-top:10px">Also here: <a href="/svc/upnp" style="color:var(--accent-text)">UPnP / NAT-PMP</a> lets devices open their own forwards, and <a href="/svc/nat64" style="color:var(--accent-text)">NAT64 / DNS64</a> serves IPv6-only networks.</div>';
    body();
  }
  function table(t) {
    var rs = of(t);
    if (t === 'out') return outBody(rs);
    if (!rs.length) return '<div class="card">' + P.empty('globe', t === 'fwd' ? 'No port forwards' : t === 'one' ? 'No 1:1 mappings' : 'No NPTv6 mappings', t === 'fwd' ? 'Nothing from the internet reaches a device inside right now. That is the safe default.' : t === 'one' ? '1:1 NAT gives one device its own public address. Most homes never need it.' : 'Prefix translation maps an internal IPv6 prefix to an external one.', canEdit ? '<button class="btn pri" data-act="new" data-t="' + t + '">Add</button>' : '') + '</div>';
    var head = t === 'fwd' ? '<th>On</th><th>Name</th><th>Arrives on</th><th>From the internet</th><th>Goes to</th><th class="hp">Reflection</th>' + (rs.some(function (r) { return r.hits; }) ? '<th class="num">Hits</th>' : '') : t === 'one' ? '<th>On</th><th>Name</th><th>Interface</th><th>Public address</th><th>Inside address</th>' : '<th>On</th><th>Name</th><th>Interface</th><th>External prefix</th><th>Internal prefix</th>';
    var hits = rs.some(function (r) { return r.hits; });
    return '<div class="tw"><table class="stack" data-testid="nat-table-' + t + '"><thead><tr>' + head + '<th></th></tr></thead><tbody>' + rs.map(function (r) {
      var g = split(r.target), cells = t === 'fwd' ? '<td><b>' + esc(r.name) + '</b>' + (r.description && r.description !== r.name ? '<div class="faint" style="font-size:12px">' + esc(r.description) + '</div>' : '') + '</td><td>' + esc(r.interface) + '</td><td class="mono">' + esc(String(r.protocol || 'any').toUpperCase()) + '/' + esc(port(r)) + (r.destination && r.destination !== 'any' ? '<div class="faint" style="font-size:12px">on ' + esc(r.destination) + '</div>' : '') + '</td><td>' + FW.chip(g.host) + (g.port ? ' <span class="mono faint">:' + esc(g.port) + '</span>' : '') + '</td><td class="hp muted">' + (r.reflection ? 'yes' : 'no') + '</td>' + (hits ? '<td class="num mono">' + (r.hits ? FW.n(r.hits.packets) : '–') + '</td>' : '')
        : t === 'one' ? '<td><b>' + esc(r.name) + '</b></td><td>' + esc(r.interface) + '</td><td class="mono">' + esc(r.external_address) + '</td><td class="mono">' + esc(r.target) + '</td>'
        : '<td><b>' + esc(r.name) + '</b></td><td>' + esc(r.interface) + '</td><td class="mono">' + esc(r.external_address) + '</td><td class="mono">' + esc(r.target) + '</td>';
      return '<tr class="' + (r.enabled ? '' : 'off') + '" data-nid="' + r.id + '" data-testid="nat-row"><td><button class="toggle ' + (r.enabled ? 'on' : '') + '" data-act="toggle" data-id="' + r.id + '" role="switch" aria-checked="' + r.enabled + '" aria-label="' + esc(r.name) + ' on or off" data-testid="nat-toggle"' + (r.origin === 'system' ? ' disabled' : '') + '></button></td>' + cells +
        '<td><div class="acts">' + (t === 'fwd' ? '<a class="btn sm icon ghost" href="/firewall?q=' + encodeURIComponent(r.name) + '" title="See the firewall rule behind it" aria-label="See the firewall rule behind ' + esc(r.name) + '">' + ic('shield', 'sm') + '</a>' : '') + '<button class="btn sm icon ghost" data-act="edit" data-id="' + r.id + '" aria-label="Edit ' + esc(r.name) + '" data-testid="nat-edit">' + ic('edit', 'sm') + '</button><button class="btn sm icon ghost" data-act="del" data-id="' + r.id + '" aria-label="Delete ' + esc(r.name) + '" data-testid="nat-del">' + ic('trash', 'sm') + '</button></div></td></tr>';
    }).join('') + '</tbody></table></div>';
  }
  function outBody(rs) {
    var m = S.out ? S.out.mode : null;
    var card = m ? '<div class="card pad" data-testid="outbound-mode"><div class="row wrap"><b>Outbound NAT</b><span class="st ' + (m === 'disabled' ? 'warn' : 'ok') + '">' + esc(m) + '</span><span class="sp"></span><select class="in" id="omode" aria-label="Outbound NAT mode"' + (canEdit ? '' : ' disabled') + '>' + FW.opts([['automatic', 'Automatic'], ['hybrid', 'Hybrid'], ['manual', 'Manual'], ['disabled', 'Off']], m) + '</select></div><div class="muted" style="margin:6px 0" id="omsg">' + esc(OUTMODE[m] || '') + '</div>' +
      (m !== 'manual' && m !== 'disabled' && S.out.automatic_interfaces && S.out.automatic_interfaces.length ? '<div class="hint">Hidden behind: ' + S.out.automatic_interfaces.map(function (i) { return '<span class="o mono">' + esc(i) + '</span>'; }).join(' ') + '</div>' : '') + '</div>' : P.errorState('Could not read the outbound NAT mode', 'The router did not answer this part. The rules below are still correct.');
    return card + '<div class="row" style="margin:14px 0 6px"><b>Your own outbound rules</b><span class="faint">(advanced)</span><span class="sp"></span><button class="btn sm" data-act="new" data-t="out"' + (canEdit ? '' : ' disabled') + ' data-testid="add-outbound">' + ic('plus', 'sm') + 'Add outbound rule</button></div>' +
      (rs.length ? '<div class="tw"><table class="stack" data-testid="nat-table-out"><thead><tr><th>On</th><th>Name</th><th>Type</th><th>From</th><th>To</th><th>Via</th><th></th></tr></thead><tbody>' + rs.map(function (r) {
        return '<tr class="' + (r.enabled ? '' : 'off') + '" data-testid="nat-row"><td><button class="toggle ' + (r.enabled ? 'on' : '') + '" data-act="toggle" data-id="' + r.id + '" role="switch" aria-checked="' + r.enabled + '" aria-label="' + esc(r.name) + ' on or off"></button></td><td><b>' + esc(r.name) + '</b></td><td>' + esc(r.rule_type === 'SNAT' ? 'Fixed address (SNAT)' : 'Masquerade') + '</td><td>' + FW.chip(r.source) + '</td><td>' + FW.chip(r.destination) + '</td><td>' + esc(r.interface) + (r.rule_type === 'SNAT' ? ' <span class="mono faint">as ' + esc(r.target) + '</span>' : '') + '</td><td><div class="acts"><button class="btn sm icon ghost" data-act="edit" data-id="' + r.id + '" aria-label="Edit ' + esc(r.name) + '">' + ic('edit', 'sm') + '</button><button class="btn sm icon ghost" data-act="del" data-id="' + r.id + '" aria-label="Delete ' + esc(r.name) + '">' + ic('trash', 'sm') + '</button></div></td></tr>';
      }).join('') + '</tbody></table></div>' : '<div class="card pad muted">No manual outbound rules. ' + (m === 'automatic' ? 'Automatic mode needs none.' : 'Add one, or the mode above decides alone.') + '</div>');
  }
  function body() {
    $('#nbody').innerHTML = table(S.tab); P.table.label(root);
    var om = $('#omode'); if (om) om.onchange = function () { setMode(om.value); };
  }
  function setMode(v) {
    FW.save({ method: 'PUT', path: '/firewall/nat/outbound', body: { mode: v }, what: 'the outbound NAT mode' }).then(function (res) { FW.saved(res, 'set outbound NAT to ' + v); return load(); }, function (e) { FW.fail(e, 'Not changed'); load(); });
  }

  /* ---- editor ---- */
  var PRESETS = [['Custom', ''], ['Web server (80)', '80'], ['Web server, secure (443)', '443'], ['SSH (22)', '22'], ['Minecraft (25565)', '25565'], ['Game console (3074)', '3074'], ['WireGuard (51820, UDP)', '51820']];
  function ifOpts(cur) { var l = S.ifaces.length ? S.ifaces : [{ value: '@wan', label: 'WAN' }, { value: '@lan', label: 'LAN' }]; if (cur && !l.some(function (o) { return o.value === cur; })) l = l.concat([{ value: cur, label: cur }]); return l.map(function (o) { return [o.value, o.label]; }); }
  function editor(t, r) {
    var isNew = !r; r = r || { name: '', interface_raw: t === 'out' ? '@wan' : '@wan', source: 'any', destination: 'any', target: '', protocol: 'tcp', external_port: '', external_address: '', reflection: true, description: '', enabled: true, rule_type: t === 'out' ? 'MASQUERADE' : t === 'one' ? '1:1' : t === 'npt' ? 'NPTv6' : 'DNAT' };
    var g = split(r.target); if (r.rule_type === 'MASQUERADE' || r.rule_type === '1:1' || r.rule_type === 'NPTv6') { if (r.rule_type !== 'DNAT') g = { host: r.rule_type === 'MASQUERADE' ? '' : r.target, port: '' }; }
    var f = '';
    var name = FW.field(t === 'fwd' ? 'Name' : 'Name', '<input class="in full" id="nf-name" maxlength="64" value="' + esc(r.name) + '" placeholder="' + (t === 'fwd' ? 'Example: Web server at home' : '') + '" data-testid="nf-name">');
    if (t === 'fwd') f = '<div class="card pad" style="background:var(--panel2);font-size:15px;margin-bottom:14px" id="nf-sent" aria-live="polite" data-testid="nf-sentence"></div>' + name +
      '<div class="grid g2">' + FW.field('Preset', '<select class="in full" id="nf-pre">' + PRESETS.map(function (p) { return '<option value="' + p[1] + '">' + esc(p[0]) + '</option>'; }).join('') + '</select>') + FW.field('Arriving on', '<select class="in full" id="nf-if" data-testid="nf-if">' + FW.opts(ifOpts(r.interface_raw), r.interface_raw) + '</select>') +
      FW.field('Port from the internet', '<input class="in full mono" id="nf-ext" value="' + esc(r.external_port === 'any' ? '' : r.external_port) + '" placeholder="25565 or 8000-8010" data-testid="nf-ext">') + FW.field('Protocol', '<select class="in full" id="nf-proto" data-testid="nf-proto">' + FW.opts([['tcp', 'TCP'], ['udp', 'UDP']].concat(isNew ? [['both', 'TCP and UDP']] : []), String(r.protocol).toLowerCase()) + '</select>') +
      FW.field('Send to this address', '<input class="in full mono" id="nf-host" list="nf-al" value="' + esc(g.host) + '" placeholder="192.168.10.50" data-testid="nf-host">', 'The inside address of the device. Give the device a fixed address in Network, DHCP so this forward does not break when its address changes.') + FW.field('Device port', '<input class="in full mono" id="nf-port" value="' + esc(g.port) + '" placeholder="same as above" data-testid="nf-port">') + '</div>' +
      '<label class="row" style="margin:6px 0"><input type="checkbox" id="nf-refl"' + (r.reflection ? ' checked' : '') + '> Let devices inside reach it by the public address too (NAT reflection)</label><label class="row" style="margin:6px 0"><input type="checkbox" id="nf-on"' + (r.enabled ? ' checked' : '') + '> Forward is on</label>' +
      '<details style="margin-top:8px"><summary class="muted" style="cursor:pointer">More options</summary>' + FW.field('Only for this public address', '<input class="in full mono" id="nf-dst" value="' + esc(r.destination === 'any' ? '' : r.destination) + '" placeholder="any address on the port">') + FW.field('Only from this source', '<input class="in full mono" id="nf-src" value="' + esc(r.source) + '">', 'Limit who may use it: an address, a network, or an alias like <code>$office</code>. Much safer than “any”.') + FW.field('Notes', '<input class="in full" id="nf-desc" value="' + esc(r.description === r.name ? '' : r.description) + '">') + '</details>' +
      '<div class="banner warn" style="margin-top:12px">' + ic('alert', 'sm') + '<span><b>Think first:</b> anything you forward can be found by scanners within minutes. Prefer a VPN for your own access, or limit the source above.</span></div><div class="hint" style="margin-top:8px">Saving also lets exactly this traffic through the firewall; you can see that rule from the list. This router cannot test the port from the outside.</div>';
    else if (t === 'out') f = name + '<div class="grid g2">' + FW.field('Type', '<select class="in full" id="nf-type">' + FW.opts([['MASQUERADE', 'Masquerade (use the link’s address)'], ['SNAT', 'Fixed address (SNAT)']], r.rule_type) + '</select>') + FW.field('Leaves through', '<select class="in full" id="nf-if">' + FW.opts(ifOpts(r.interface_raw), r.interface_raw) + '</select>') + FW.field('From', '<input class="in full mono" id="nf-src" value="' + esc(r.source) + '">') + FW.field('To', '<input class="in full mono" id="nf-dst" value="' + esc(r.destination) + '">') + FW.field('Show as (fixed address only)', '<input class="in full mono" id="nf-host" value="' + esc(r.rule_type === 'SNAT' ? r.target : '') + '" placeholder="203.0.113.5">') + FW.field('Notes', '<input class="in full" id="nf-desc" value="' + esc(r.description === r.name ? '' : r.description) + '">') + '</div><label class="row"><input type="checkbox" id="nf-on"' + (r.enabled ? ' checked' : '') + '> Rule is on</label>';
    else if (t === 'one') f = name + '<div class="grid g2">' + FW.field('Interface', '<select class="in full" id="nf-if">' + FW.opts(ifOpts(r.interface_raw), r.interface_raw) + '</select>') + FW.field('Public address', '<input class="in full mono" id="nf-ext2" value="' + esc(r.external_address) + '" placeholder="203.0.113.7">') + FW.field('Inside address', '<input class="in full mono" id="nf-host" value="' + esc(r.target) + '" placeholder="192.168.10.50">') + FW.field('Notes', '<input class="in full" id="nf-desc" value="' + esc(r.description === r.name ? '' : r.description) + '">') + '</div><label class="row"><input type="checkbox" id="nf-on"' + (r.enabled ? ' checked' : '') + '> Mapping is on</label><div class="hint" style="margin-top:8px">1:1 maps the public address to one inside host in both directions. Add a filter rule for what may come in.</div>';
    else f = name + '<div class="grid g2">' + FW.field('Interface', '<select class="in full" id="nf-if">' + FW.opts(ifOpts(r.interface_raw), r.interface_raw) + '</select>') + FW.field('External prefix', '<input class="in full mono" id="nf-ext2" value="' + esc(r.external_address) + '" placeholder="2001:db8:50::/64">') + FW.field('Internal prefix', '<input class="in full mono" id="nf-host" value="' + esc(r.target) + '" placeholder="fd00:50::/64">') + FW.field('Notes', '<input class="in full" id="nf-desc" value="' + esc(r.description === r.name ? '' : r.description) + '">') + '</div><label class="row"><input type="checkbox" id="nf-on"' + (r.enabled ? ' checked' : '') + '> Mapping is on</label><div class="hint" style="margin-top:8px">Both prefixes must have the same length; host bits are kept. Add a filter rule (forward) for what may come in.</div>';
    f += '<datalist id="nf-al">' + '</datalist><div class="formerr" id="nf-err" role="alert"><span></span><div><b>Could not save</b> <span id="nf-errt"></span></div></div>';
    var title = (isNew ? 'Add ' : 'Edit ') + (t === 'fwd' ? 'a port forward' : t === 'out' ? 'an outbound rule' : t === 'one' ? 'a 1:1 mapping' : 'an NPTv6 mapping');
    var d = FW.drawer(title, t === 'fwd' ? 'Let something from the internet reach one of your devices.' : '', f, (isNew ? '' : '') + '<span class="sp"></span><button class="btn" data-close>Cancel</button><button class="btn pri" data-save data-testid="nf-save">' + (isNew ? 'Add' : 'Save') + '</button>', { testid: 'nat-editor' }), el = d.el, v = function (i) { var e = $('#' + i, el); return e ? e.value.trim() : ''; };
    if (t === 'fwd') {
      var upd = function () { var p = v('nf-proto'); $('#nf-sent', el).innerHTML = '<span class="sent"><span class="v allow">Forward</span><span class="o">' + esc((p === 'both' ? 'TCP+UDP' : p.toUpperCase()) + '/' + (v('nf-ext') || '?')) + '</span><span class="faint">from the internet to</span>' + FW.chip(v('nf-host') || '?') + '<span class="o mono">:' + esc(v('nf-port') || v('nf-ext') || '?') + '</span></span>'; };
      el.addEventListener('input', upd); el.addEventListener('change', upd); $('#nf-pre', el).onchange = function (e) { if (e.target.value) { $('#nf-ext', el).value = e.target.value; if (/UDP/.test(e.target.selectedOptions[0].textContent)) $('#nf-proto', el).value = 'udp'; upd(); } }; upd();
    }
    $('[data-save]', el).onclick = function (ev) {
      var errEl = $('#nf-err', el); errEl.classList.remove('show');
      var base = { name: v('nf-name'), description: v('nf-desc'), enabled: $('#nf-on', el).checked }, calls = [];
      var one = function (b, label) { return FW.save({ method: isNew ? 'POST' : 'PUT', path: '/firewall/nat' + (isNew ? '' : '/' + r.id), body: b, what: label }); };
      var chk = function (m) { $('#nf-errt', el).textContent = m; errEl.classList.add('show'); return false; };
      if (!base.name) return chk('Give it a name so you can find it later.');
      var go;
      if (t === 'fwd') {
        if (!v('nf-ext')) return chk('Enter the port from the internet.'); if (!v('nf-host')) return chk('Enter the inside address to send it to.');
        var tg = v('nf-host'); var pp = v('nf-port'); if (pp) tg = (tg.indexOf(':') >= 0 ? '[' + tg + ']' : tg) + ':' + pp; else if (!/^\[?.*\]?:\d+$/.test(tg) && false) tg = tg;
        var mk = function (pr) { return Object.assign({}, base, { rule_type: 'DNAT', interface: v('nf-if'), source: v('nf-src') || 'any', destination: v('nf-dst') || 'any', target: tg, protocol: pr, external_port: v('nf-ext'), reflection: $('#nf-refl', el).checked }); };
        go = v('nf-proto') === 'both' ? function () { return FW.save({ method: 'POST', path: '/firewall/nat', body: mk('tcp'), what: 'the forward' }).then(function () { var b = mk('udp'); b.name = base.name + ' (UDP)'; return FW.save({ method: 'POST', path: '/firewall/nat', body: b, what: 'the forward' }); }); } : function () { return one(mk(v('nf-proto')), 'the forward'); };
      } else if (t === 'out') {
        var ty = v('nf-type'); if (ty === 'SNAT' && !v('nf-host')) return chk('A fixed-address rule needs the address to show.');
        go = function () { return one(Object.assign({}, base, { rule_type: ty, interface: v('nf-if'), source: v('nf-src') || 'any', destination: v('nf-dst') || 'any', target: ty === 'SNAT' ? v('nf-host') : 'masquerade' }), 'the rule'); };
      } else {
        if (!v('nf-ext2') || !v('nf-host')) return chk('Fill in both addresses.');
        go = function () { return one(Object.assign({}, base, { rule_type: t === 'one' ? '1:1' : 'NPT', interface: v('nf-if'), source: 'any', destination: 'any', target: v('nf-host'), external_address: v('nf-ext2') }), 'the mapping'); };
      }
      FW.busy(ev.currentTarget, go).then(function (res) { d.close(); FW.saved(res, (isNew ? 'added ' : 'saved ') + '“' + base.name + '”'); return load(); }, function (e) { chk(e.message); });
    };
  }

  root.addEventListener('click', function (e) {
    var a = e.target.closest('[data-act]'); if (!a) return; var k = a.dataset.act, id = +a.dataset.id, r = byId(id);
    if (k === 'tab') { S.tab = a.dataset.k; history.replaceState(null, '', '?tab=' + S.tab); draw(); }
    else if (k === 'new') editor(a.dataset.t || S.tab);
    else if (k === 'edit' && r) editor(S.tab, r);
    else if (k === 'toggle' && r) {
      var g = split(r.target), body = { name: r.name, rule_type: r.rule_type, interface: r.interface_raw, source: r.source, destination: r.destination, target: r.target, description: r.description, enabled: !r.enabled, protocol: r.protocol && r.protocol !== 'any' ? r.protocol : null, external_port: r.external_port && r.external_port !== 'any' ? r.external_port : null, external_address: r.external_address || null, reflection: !!r.reflection };
      if (r.rule_type === 'NPTv6') body.rule_type = 'NPT';
      FW.busy(a, function () { return FW.save({ method: 'PUT', path: '/firewall/nat/' + id, body: body, what: 'the rule' }); }).then(function (res) { FW.saved(res, (r.enabled ? 'switched off ' : 'switched on ') + '“' + r.name + '”'); return load(); }, function (er) { FW.fail(er, 'Not changed'); });
    } else if (k === 'del' && r) P.confirm({ title: 'Delete “' + r.name + '”?', danger: true, ok: 'Delete', body: r.rule_type === 'DNAT' ? 'The forward and the firewall rule that lets its traffic in are removed.' : 'It stops translating addresses at once.' }).then(function (y) { if (y) FW.save({ method: 'DELETE', path: '/firewall/nat/' + id, what: 'the rule' }).then(function (res) { FW.saved(res, 'deleted “' + r.name + '”'); return load(); }, function (er) { FW.fail(er, 'Not deleted'); }); });
  });
  P.palette.register([{ group: 'Actions', title: 'Add a port forward', icon: 'globe', words: 'nat open port expose', run: function () { if (location.pathname !== '/firewall/nat') location.href = '/firewall/nat?edit=new'; else editor('fwd'); } }]);
  load().then(function () { if (FW.qs('edit') === 'new') editor('fwd'); });
})();
