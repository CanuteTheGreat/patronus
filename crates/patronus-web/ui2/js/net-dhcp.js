/* DHCP & fixed addresses: the live lease list (Make fixed in one click, the pool is chosen from the address),
 * every fixed address across pools in one flat list, pools, IPv6 and router advertisements, relay, and the daemon. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, N = NET, D = null, DEFS = function (k) { return D && D.defaults ? D.defaults[k] : undefined; }, LEASES = [], IFS = [], tab = 'leases', q = '';
  var ip2n = function (s) { var p = String(s).split('.').map(Number); return ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3]; };
  var inRange = function (ip, a, b) { var n = ip2n(ip); return n >= ip2n(a) && n <= ip2n(b); };
  var fmtT = function (t) { if (!t) return '<span class="muted">—</span>'; var d = new Date(t * 1000); return esc(d.toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })); };
  var pools = function () { return (D && D.pools) || []; };
  var statics = function () { var o = []; pools().forEach(function (p) { (p.static_mappings || []).forEach(function (m) { o.push({ m: m, p: p }); }); }); return o; };
  var ifLabel = function (n) { var d = IFS.filter(function (x) { return x.name === n || (x.config && x.config.role && '@' + String(x.config.role).toLowerCase() === n); })[0]; return d && d.config && d.config.description ? d.config.description : n; };
  /* the pool that serves an address: its range, else the network of its interface */
  function poolFor(ip) {
    var hit = pools().filter(function (p) { return inRange(ip, p.range_start, p.range_end); })[0]; if (hit) return hit;
    return pools().filter(function (p) { var d = IFS.filter(function (x) { return x.name === p.interface || (x.config && x.config.role && '@' + String(x.config.role).toLowerCase() === p.interface); })[0]; return d && (d.addresses || []).some(function (a) { var m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(a.address); if (!m) return false; var mask = (0xffffffff << (32 - +m[2])) >>> 0; return ((ip2n(ip) & mask) >>> 0) === ((ip2n(m[1]) & mask) >>> 0); }); })[0] || null;
  }
  var staticOf = function (mac) { var s = statics().filter(function (x) { return String(x.m.mac).toLowerCase() === String(mac).toLowerCase(); })[0]; return s || null; };

  function head() {
    var svc = D.status && D.status.services || {}, run = Object.keys(svc).filter(function (k) { return svc[k]; });
    var avail = D.status && D.status.available ? Object.keys(D.status.available).filter(function (k) { return D.status.available[k]; }) : [];
    return P.pageHead('DHCP & fixed addresses', 'Make a device keep its address in one click. Rules and port forwards need that.', '<button class="btn pri" data-testid="add-pool" data-addpool>' + ic('plus', 'sm') + 'Add pool</button>') +
      (avail.length ? '' : '<div id="inst"></div>') +
      (avail.length && !run.length && pools().length ? P.banner('warn', '<span><b>The DHCP program is installed but not running.</b> Devices get no addresses until it runs. Use “Re-apply” under Service.</span>') : '') +
      (!pools().length ? P.banner('info', '<span>No network hands out addresses yet. <a href="/interfaces">Add a network</a> (it sets up DHCP for you) or add a pool here.</span>') : '');
  }

  function tabs() {
    var f = (D.dhcp6 || []).length + (D.ra || []).length, rel = (D.relays || []).length;
    return N.tabs([{ key: 'leases', label: 'Leases', n: LEASES.filter(function (l) { return l.family === 'ipv4'; }).length }, { key: 'fixed', label: 'Fixed addresses', n: statics().length }, { key: 'pools', label: 'Pools', n: pools().length }, { key: 'ipv6', label: 'IPv6 & router adverts', n: f }, { key: 'relay', label: 'Relay', n: rel }, { key: 'service', label: 'Service' }], tab);
  }

  function leasesTab() {
    var rows = LEASES.filter(function (l) { return l.family === 'ipv4' && (!q || (l.ip + ' ' + l.mac + ' ' + (l.hostname || '')).toLowerCase().indexOf(q) >= 0); });
    var tb = rows.map(function (l) {
      var st = staticOf(l.mac) || l.is_static;
      return '<tr data-testid="lease-row" data-mac="' + esc(l.mac) + '"><td><b>' + esc(l.hostname || 'unnamed device') + '</b></td><td class="mono">' + esc(l.ip) + '</td><td class="hp mono faint">' + esc(l.mac) + '</td><td class="hp">' + fmtT(l.expires) + '</td><td>' + (st ? P.pill('ok', 'Fixed') : '') + '</td><td><div class="acts">' + (st ? '' : '<button class="btn sm pri" data-fix="' + esc(l.mac) + '" data-ip="' + esc(l.ip) + '" data-host="' + esc(l.hostname || '') + '" data-testid="make-fixed">Make fixed</button>') + '</div></td></tr>';
    }).join('');
    return '<div class="toolbar"><label class="field" style="width:300px">' + ic('search', 'sm') + '<input class="q in" type="search" id="lq" placeholder="Name, address or MAC…" aria-label="Filter leases" value="' + esc(q) + '" style="height:26px;border:0;background:none"></label><span class="muted">A device that is fixed keeps its address when its lease runs out.</span></div>' +
      (rows.length ? '<div class="tw"><table class="stack"><thead><tr><th>Device</th><th>Address</th><th class="hp">MAC</th><th class="hp">Lease ends</th><th>State</th><th></th></tr></thead><tbody>' + tb + '</tbody></table></div>' : P.empty('list', LEASES.length ? 'No lease matches “' + q + '”' : 'No device has a lease yet', LEASES.length ? '' : 'A device appears here as soon as it asks this router for an address. You can also add a fixed address for a device that is not connected now.', '<button class="btn" data-addfixed>Add a fixed address by hand</button>'));
  }

  function fixedTab() {
    var rows = statics().filter(function (x) { return !q || (x.m.ip + x.m.mac + (x.m.hostname || '') + (x.m.description || '')).toLowerCase().indexOf(q) >= 0; });
    var tb = rows.map(function (x) {
      return '<tr data-testid="fixed-row"><td><b>' + esc(x.m.hostname || x.m.description || 'unnamed') + '</b></td><td class="mono">' + esc(x.m.ip) + '</td><td class="hp mono faint">' + esc(x.m.mac) + '</td><td>' + esc(ifLabel(x.p.interface)) + '</td><td class="hp">' + (x.m.dns_record ? 'name in DNS' : '') + '</td><td><div class="acts"><button class="btn sm" data-editfix="' + x.m.id + '">Edit</button><button class="btn sm danger" data-delfix="' + x.m.id + '" data-n="' + esc(x.m.hostname || x.m.ip) + '">Delete</button></div></td></tr>';
    }).join('');
    return '<div class="toolbar"><label class="field" style="width:300px">' + ic('search', 'sm') + '<input class="q in" type="search" id="lq" placeholder="Name, address or MAC…" aria-label="Filter fixed addresses" value="' + esc(q) + '" style="height:26px;border:0;background:none"></label><span class="sp"></span><button class="btn" data-addfixed data-testid="add-fixed">' + ic('plus', 'sm') + 'Add fixed address</button></div>' +
      (rows.length ? '<div class="tw"><table class="stack"><thead><tr><th>Device</th><th>Address</th><th class="hp">MAC</th><th>Network</th><th class="hp">DNS</th><th></th></tr></thead><tbody>' + tb + '</tbody></table></div>' : P.empty('list', 'No fixed addresses', 'Open Leases and press “Make fixed” on a device, or add one by hand.', ''));
  }

  function poolsTab() {
    var tb = pools().map(function (p) {
      return '<tr data-testid="pool-row"><td><b>' + esc(ifLabel(p.interface)) + '</b>' + (p.description ? '<div class="faint" style="font-size:12px">' + esc(p.description) + '</div>' : '') + '</td><td class="mono">' + esc(p.range_start + ' – ' + p.range_end) + '</td><td class="hp">' + Math.round(p.lease_time / 3600 * 10) / 10 + ' h</td><td class="hp mono">' + esc(p.gateway || 'router') + '</td><td class="hp mono">' + esc((p.dns_servers || []).join(', ') || 'router') + '</td><td>' + (p.enabled ? P.pill('ok', 'on') : P.pill('', 'off')) + '</td><td><div class="acts"><button class="btn sm" data-editpool="' + p.id + '">Edit</button><button class="btn sm danger" data-delpool="' + p.id + '" data-n="' + esc(p.interface) + '">Delete</button></div></td></tr>';
    }).join('');
    return pools().length ? '<div class="tw"><table class="stack"><thead><tr><th>Network</th><th>Hands out</th><th class="hp">Lease</th><th class="hp">Gateway</th><th class="hp">DNS</th><th>State</th><th></th></tr></thead><tbody>' + tb + '</tbody></table></div>' : P.empty('list', 'No pools', 'A pool is the range of addresses a network hands out.', '<button class="btn pri" data-addpool>Add pool</button>');
  }

  function v6Tab() {
    var a = (D.dhcp6 || []).map(function (p) { return '<tr><td>' + esc(p.interface) + '</td><td class="mono">' + esc(p.range_start || p.range || '') + (p.range_end ? ' – ' + esc(p.range_end) : '') + '</td><td>/' + esc(p.prefix_len) + '</td><td>' + (p.enabled ? 'on' : 'off') + '</td><td><button class="btn sm danger" data-del6="/api/dhcp/v6/' + p.id + '" data-n="DHCPv6 on ' + esc(p.interface) + '">Delete</button></td></tr>'; }).join('');
    var r = (D.ra || []).map(function (x) { return '<tr><td>' + esc(x.interface) + '</td><td>' + esc(x.mode) + '</td><td class="mono">' + esc(x.prefix || 'all /64s') + '</td><td>' + (x.enabled ? 'on' : 'off') + '</td><td><button class="btn sm danger" data-del6="/api/dhcp/ra/' + x.id + '" data-n="router adverts on ' + esc(x.interface) + '">Delete</button></td></tr>'; }).join('');
    return '<div class="card"><div class="ch">DHCPv6 pools<span class="sp"></span><button class="btn sm" data-addv6>' + ic('plus', 'sm') + 'Add</button></div>' + (a ? '<div class="tw"><table class="stack"><thead><tr><th>Network</th><th>Range</th><th>Prefix</th><th>State</th><th></th></tr></thead><tbody>' + a + '</tbody></table></div>' : '<div class="cb muted">No DHCPv6 pool. IPv6 devices only ask for DHCPv6 addresses when the router advert says so.</div>') + '</div>' +
      '<div class="card" style="margin-top:12px"><div class="ch">Router advertisements (SLAAC)<span class="sp"></span><button class="btn sm" data-addra>' + ic('plus', 'sm') + 'Add</button></div>' + (r ? '<div class="tw"><table class="stack"><thead><tr><th>Network</th><th>Mode</th><th>Prefix</th><th>State</th><th></th></tr></thead><tbody>' + r + '</tbody></table></div>' : '<div class="cb muted">No router adverts: IPv6 devices on a network get no prefix or default route from this router.</div>') + '</div>';
  }

  function relayTab() {
    var r = (D.relays || []).map(function (x) { return '<tr><td>' + esc(x.interface) + '</td><td class="mono">' + esc(Array.isArray(x.servers) ? x.servers.join(', ') : x.servers) + '</td><td>' + (x.enabled ? 'on' : 'off') + '</td><td><button class="btn sm danger" data-del6="/api/dhcp/relays/' + x.id + '" data-n="the relay on ' + esc(x.interface) + '">Delete</button></td></tr>'; }).join('');
    return '<div class="card"><div class="ch">DHCP relay<span class="sub">forward requests to a DHCP server elsewhere</span><span class="sp"></span><button class="btn sm" data-addrelay>' + ic('plus', 'sm') + 'Add</button></div>' + (r ? '<div class="tw"><table class="stack"><thead><tr><th>Network</th><th>Servers</th><th>State</th><th></th></tr></thead><tbody>' + r + '</tbody></table></div>' : '<div class="cb muted">No relay. A network with its own pool cannot also relay. The firewall must let DHCP in on the relay network: <a href="/firewall">add an input rule</a> for UDP 67.</div>') + '</div>';
  }

  function serviceTab() {
    var st = D.status || {}, svc = st.services || {}, av = st.available || {}, s = D.settings || {};
    var rows = Object.keys(svc).map(function (k) { return P.pill(svc[k] ? 'ok' : '', k + ': ' + (svc[k] ? 'running' : 'stopped')); }).join(' ');
    return '<div class="card"><div class="cb"><dl class="kv"><dt>DHCP program in use</dt><dd>' + esc(st.backend_effective || st.backend || s.backend || 'auto') + '</dd><dt>Installed</dt><dd>' + (Object.keys(av).filter(function (k) { return av[k]; }).map(esc).join(', ') || '<span class="muted">none</span>') + '</dd><dt>State</dt><dd>' + (rows || '<span class="muted">not reported</span>') + '</dd></dl>' +
      '<div class="row" style="gap:8px;max-width:640px;margin-top:10px">' + N.fg('DHCP program', N.select('backend', [['auto', 'Automatic (Kea if installed)'], ['kea', 'Kea'], ['dnsmasq', 'dnsmasq']], s.backend || 'auto', 'dhcp-backend'), '', 'grow') + N.fg('Router adverts program', N.select('ra_backend', [['auto', 'Automatic'], ['radvd', 'radvd'], ['dnsmasq', 'dnsmasq']], s.ra_backend || 'auto'), '', 'grow') + '</div><div class="row"><button class="btn pri" data-savesvc>Save</button><button class="btn" data-reapply data-testid="dhcp-reapply">Re-apply</button><span class="hint">Re-apply writes the saved pools to the program and restarts it.</span></div></div></div>';
  }

  function draw() {
    var body = { leases: leasesTab, fixed: fixedTab, pools: poolsTab, ipv6: v6Tab, relay: relayTab, service: serviceTab }[tab]();
    N.mount(head() + tabs() + '<div data-testid="dhcp-' + tab + '">' + body + '</div>');
    var inst = $('#inst'); if (inst) N.installOffer('kea', inst, 'No DHCP program is installed, so nothing here can hand out addresses yet.', load, 'net-misc/kea or net-dns/dnsmasq');
    bind();
  }

  /* ---- forms ---- */
  function fixedForm(o) {
    o = o || {}; var ps = pools();
    if (!ps.length) { P.toast('Add a pool first: a fixed address lives inside the network’s pool.', { kind: 'bad' }); tab = 'pools'; draw(); return; }
    var pool = o.pool || (o.ip && poolFor(o.ip)) || ps[0];
    var html = (o.ip && !poolFor(o.ip) ? P.banner('warn', '<span>No pool covers ' + esc(o.ip) + '. Pick the network this device belongs to.</span>') : '') +
      N.fg('Network', N.select('pool', ps.map(function (p) { return [p.id, ifLabel(p.interface) + ' (' + p.range_start + ' – ' + p.range_end + ')']; }), pool.id, 'fx-pool')) +
      N.fg('Device name', N.input('hostname', o.hostname || '', { ph: 'printer', testid: 'fx-host' })) + N.fg('MAC address', N.input('mac', o.mac || '', { mono: 1, ph: 'aa:bb:cc:dd:ee:ff', testid: 'fx-mac' })) + N.fg('Fixed address', N.input('ip', o.ip || '', { mono: 1, testid: 'fx-ip' }), 'Inside the network’s addresses. Outside the pool’s range is fine and avoids clashes.') +
      N.check('dns_record', o.dns_record !== false, 'Also answer DNS for its name (even while it is off)') + '<details><summary class="muted" style="cursor:pointer">More</summary>' + N.fg('Note', N.input('description', o.description || '')) + N.fg('Lease time in seconds (0 = forever, empty = the pool’s)', N.input('lease_time', o.lease_time == null ? '' : o.lease_time, { mono: 1 })) + '</details>';
    N.drawer(o.id ? 'Edit fixed address' : 'Fixed address', o.mac ? 'This device keeps ' + (o.ip || 'its address') + ' from now on.' : '', html, function (f, close, err) {
      var mac = N.val(f, 'mac').toLowerCase(), ip = N.val(f, 'ip');
      if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) { err('The MAC address looks like aa:bb:cc:dd:ee:ff.'); return; }
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) { err('Give an IPv4 address like 192.168.1.50.'); return; }
      var dup = statics().filter(function (x) { return x.m.ip === ip && x.m.id !== o.id; })[0]; if (dup) { err(ip + ' is already fixed for ' + (dup.m.hostname || dup.m.mac) + '.'); return; }
      var body = { mac: mac, ip: ip, hostname: N.val(f, 'hostname') || null, description: N.val(f, 'description') || null, lease_time: N.int(N.val(f, 'lease_time')), dns_record: N.on(f, 'dns_record') };
      var url = o.id ? '/api/dhcp/static/' + o.id : '/api/dhcp/pools/' + N.val(f, 'pool') + '/static';
      return N.save('Fixed address ' + ip, url, o.id ? 'PUT' : 'POST', body).then(function (r) { if (r.ok) { close(); tab = 'fixed'; load(); } else if (!r.cancelled) err(N.why(r)); });
    }, { testid: 'fx-save', ok: 'Keep this address', after: function (f) { f.elements.ip.addEventListener('change', function () { var p = poolFor(f.elements.ip.value); if (p) f.elements.pool.value = p.id; }); } });
  }

  function poolForm(p) {
    p = p || {}; var ifs = IFS.filter(function (d) { return d.config && d.config.role && String(d.config.role).toLowerCase() !== 'wan'; }).map(function (d) { return [d.name, (d.config.description ? d.config.description + ' · ' : '') + d.name]; });
    var html = N.fg('Network', N.select('interface', ifs.length ? ifs : [[DEFS('interface'), 'LAN']], p.interface, 'pool-if')) + '<div class="grid g2"><div>' + N.fg('First address', N.input('range_start', p.range_start || '', { mono: 1, testid: 'pool-start' })) + '</div><div>' + N.fg('Last address', N.input('range_end', p.range_end || '', { mono: 1, testid: 'pool-end' })) + '</div></div>' +
      N.check('enabled', p.enabled !== false, 'On') + '<details><summary class="muted" style="cursor:pointer">Lease, gateway, DNS and more</summary>' + N.fg('Lease time (hours)', N.input('lease_h', p.lease_time ? p.lease_time / 3600 : DEFS('lease_time') / 3600, { mono: 1 })) + N.fg('Gateway', N.input('gateway', p.gateway || '', { mono: 1, ph: 'this router' })) + N.fg('DNS servers', N.input('dns_servers', (p.dns_servers || []).join(', '), { mono: 1, ph: 'this router' })) + N.fg('Domain', N.input('domain', p.domain || '', { ph: 'lan' })) + N.fg('NTP servers', N.input('ntp_servers', (p.ntp_servers || []).join(', '), { mono: 1, ph: 'this router if the time server is on' })) + N.fg('Note', N.input('description', p.description || '')) + '</details>';
    N.drawer(p.id ? 'Edit pool' : 'Add pool', '', html, function (f, close, err) {
      if (!N.val(f, 'range_start') || !N.val(f, 'range_end')) { err('Give the first and last address to hand out.'); return; }
      var body = { interface: N.val(f, 'interface'), enabled: N.on(f, 'enabled'), range_start: N.val(f, 'range_start'), range_end: N.val(f, 'range_end'), lease_time: Math.round((parseFloat(N.val(f, 'lease_h')) || DEFS('lease_time') / 3600) * 3600), gateway: N.val(f, 'gateway') || null, dns_servers: N.val(f, 'dns_servers') || null, domain: N.val(f, 'domain') || null, ntp_servers: N.val(f, 'ntp_servers') || null, description: N.val(f, 'description') || null };
      return N.save('Pool', p.id ? '/api/dhcp/pools/' + p.id : '/api/dhcp/pools', p.id ? 'PUT' : 'POST', body).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); });
    }, { testid: 'pool-save', ok: p.id ? 'Save' : 'Add pool' });
  }

  function generic(title, fields, url, build, testid) {
    N.drawer(title, '', fields, function (f, close, err) { var b = build(f, err); if (!b) return; return N.save(title, url, 'POST', b).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); }); }, { testid: testid, ok: 'Add' });
  }
  var netSel = function () { var ifs = IFS.filter(function (d) { return d.config && d.config.role; }).map(function (d) { return [d.name, (d.config.description ? d.config.description + ' · ' : '') + d.name]; }); return N.select('interface', ifs.length ? ifs : [['@lan', 'LAN']]); };

  function bind() {
    var r = N.root;
    $$('.tabs a', r).forEach(function (a) { a.addEventListener('click', function (e) { e.preventDefault(); tab = a.getAttribute('href').slice(1); q = ''; history.replaceState(null, '', '#' + tab); draw(); }); });
    var lq = $('#lq', r); if (lq) lq.addEventListener('input', function () { q = lq.value.toLowerCase(); var pos = lq.selectionStart; draw(); var n = $('#lq'); n.focus(); n.setSelectionRange(pos, pos); });
    $$('[data-addpool]', r).forEach(function (b) { b.addEventListener('click', function () { poolForm(); }); });
    $$('[data-addfixed]', r).forEach(function (b) { b.addEventListener('click', function () { fixedForm(); }); });
    $$('[data-fix]', r).forEach(function (b) { b.addEventListener('click', function () { fixedForm({ mac: b.dataset.fix, ip: b.dataset.ip, hostname: b.dataset.host }); }); });
    $$('[data-editfix]', r).forEach(function (b) { b.addEventListener('click', function () { var s = statics().filter(function (x) { return String(x.m.id) === b.dataset.editfix; })[0]; if (s) fixedForm({ id: s.m.id, pool: s.p, mac: s.m.mac, ip: s.m.ip, hostname: s.m.hostname, description: s.m.description, lease_time: s.m.lease_time, dns_record: s.m.dns_record }); }); });
    $$('[data-delfix]', r).forEach(function (b) { b.addEventListener('click', function () { N.confirmDelete('the fixed address of ' + b.dataset.n, 'The device keeps working but may get another address next time.').then(function (y) { if (y) N.save('Deleted', '/api/dhcp/static/' + b.dataset.delfix, 'DELETE').then(load); }); }); });
    $$('[data-editpool]', r).forEach(function (b) { b.addEventListener('click', function () { poolForm(pools().filter(function (p) { return String(p.id) === b.dataset.editpool; })[0]); }); });
    $$('[data-delpool]', r).forEach(function (b) { b.addEventListener('click', function () { N.confirmDelete('the pool of ' + b.dataset.n, 'Devices there get no new addresses, and its fixed addresses are deleted with it.').then(function (y) { if (y) N.save('Deleted pool', '/api/dhcp/pools/' + b.dataset.delpool, 'DELETE').then(load); }); }); });
    $$('[data-del6]', r).forEach(function (b) { b.addEventListener('click', function () { N.confirmDelete(b.dataset.n).then(function (y) { if (y) N.save('Deleted', b.dataset.del6, 'DELETE').then(load); }); }); });
    var a6 = $('[data-addv6]', r); if (a6) a6.addEventListener('click', function () { generic('Add DHCPv6 pool', N.fg('Network', netSel()) + N.fg('First address', N.input('range_start', '', { mono: 1, ph: 'fd00::100, or ::1000 to follow a delegated prefix' })) + N.fg('Last address', N.input('range_end', '', { mono: 1, ph: 'fd00::1ff' })) + N.fg('Prefix length', N.input('prefix_len', DEFS('v6_prefix_len'), { mono: 1 })) + N.fg('DNS servers', N.input('dns_servers', '', { ph: 'this router' })), '/api/dhcp/v6', function (f, err) { if (!N.val(f, 'range_start') || !N.val(f, 'range_end')) { err('Give the first and last address.'); return null; } return { interface: N.val(f, 'interface'), range_start: N.val(f, 'range_start'), range_end: N.val(f, 'range_end'), prefix_len: N.int(N.val(f, 'prefix_len')) || DEFS('v6_prefix_len'), lease_time: DEFS('lease_time'), dns_servers: N.val(f, 'dns_servers') || null }; }, 'v6-save'); });
    var ar = $('[data-addra]', r); if (ar) ar.addEventListener('click', function () { generic('Add router advertisements', N.fg('Network', netSel()) + N.fg('Mode', N.select('mode', [['slaac', 'SLAAC (devices pick their own address)'], ['stateless', 'Stateless DHCPv6 (SLAAC + options)'], ['managed', 'Managed (DHCPv6 addresses only)'], ['assisted', 'Assisted (DHCPv6 + SLAAC)']])) + N.fg('Prefix', N.input('prefix', '', { mono: 1, ph: 'all /64s on the network' })) + N.fg('DNS servers (RDNSS)', N.input('dns_servers', '', { ph: 'this router' })), '/api/dhcp/ra', function (f) { return { interface: N.val(f, 'interface'), mode: N.val(f, 'mode'), prefix: N.val(f, 'prefix') || null, dns_servers: N.val(f, 'dns_servers') || null, min_interval: DEFS('ra_min_interval'), max_interval: DEFS('ra_max_interval') }; }, 'ra-save'); });
    var rl = $('[data-addrelay]', r); if (rl) rl.addEventListener('click', function () { generic('Add DHCP relay', N.fg('Network', netSel()) + N.fg('DHCP servers (comma separated)', N.input('servers', '', { mono: 1, ph: '10.0.0.5' })), '/api/dhcp/relays', function (f, err) { if (!N.val(f, 'servers')) { err('Give the address of the DHCP server.'); return null; } return { interface: N.val(f, 'interface'), servers: N.val(f, 'servers') }; }, 'relay-save'); });
    var sv = $('[data-savesvc]', r); if (sv) sv.addEventListener('click', function () { N.save('DHCP program', '/api/dhcp/settings', 'PUT', { backend: $('[name=backend]', r).value, ra_backend: $('[name=ra_backend]', r).value }).then(load); });
    var ra = $('[data-reapply]', r); if (ra) ra.addEventListener('click', function () { N.save('Re-applied DHCP', '/api/dhcp/apply', 'POST').then(load); });
  }

  function load() {
    return N.many(['/api/dhcp', '/api/dhcp/leases', '/api/interfaces']).then(function (rs) {
      if (!rs[0].ok) { if (rs[0].status === 404 || rs[0].status === 409) { N.unavailable('DHCP', rs[0].status === 409 ? 'This unit is an access point: the main router hands out the addresses.' : ''); return; } N.mount(P.errorState('Could not read DHCP', N.why(rs[0]), '<button class="btn" onclick="location.reload()">Try again</button>')); return; }
      D = rs[0].data; LEASES = rs[1].ok && Array.isArray(rs[1].data) ? rs[1].data : ((D.status && D.status.leases) || []); IFS = rs[2].ok ? (rs[2].data.devices || []) : [];
      if ($('[data-testid=drawer],[data-testid$=-drawer],[data-testid=modal]') || (document.activeElement && document.activeElement.id === 'lq')) return;
      draw();
    });
  }

  var h = N.hash('leases'); if (['leases', 'fixed', 'pools', 'ipv6', 'relay', 'service'].indexOf(h) >= 0) tab = h;
  P.palette.provider(function (qs) { qs = qs.toLowerCase(); return (D ? LEASES.filter(function (l) { return (l.ip + l.mac + (l.hostname || '')).toLowerCase().indexOf(qs) >= 0; }).slice(0, 5).map(function (l) { return { group: 'Leases', title: (l.hostname || l.mac) + ' · ' + l.ip, sub: 'DHCP lease', icon: 'list', href: '/dhcp#leases' }; }) : []); });
  load(); N.live(load, 8000);
})();
