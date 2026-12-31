/* Networks & interfaces: one list of the networks this router serves (with what each may reach), the internet
 * ports, every other interface, and behind "Add" the VLAN / bond / bridge / PPPoE / tunnel / Wi-Fi-uplink forms.
 * Reads /api/interfaces, /api/dhcp, /api/firewall/rules; saves through the same APIs the old page used. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, N = NET, D = null, POOLS = [], RULES = [], MGMT = null, LEASES = [];

  var kindName = { ethernet: 'Port', vlan: 'VLAN', bond: 'Bond', bridge: 'Bridge', ppp: 'PPPoE', gre: 'Tunnel', gretap: 'Tunnel', vxlan: 'Tunnel', wireguard: 'WireGuard', tun: 'Tunnel', veth: 'Virtual', dummy: 'Virtual' };
  function dev(n) { return (D.devices || []).filter(function (d) { return d.name === n; })[0]; }
  function cfgOf(d) { return d.config || null; }
  function role(d) { var c = cfgOf(d); return c && c.role ? String(c.role).toLowerCase() : ''; }
  function isVirtual(d) { return ['vlan', 'bond', 'bridge', 'ppp', 'gre', 'gretap', 'vxlan', 'erspan', 'ip6gre', 'ip6gretap'].indexOf(d.kind) >= 0; }
  function addrs(d) { return (d.addresses || []).filter(function (a) { return a.address.indexOf(':') < 0 || a.scope === 'global'; }); }
  function v4(d) { return (d.addresses || []).filter(function (a) { return a.address.indexOf(':') < 0; }).map(function (a) { return a.address; }); }
  // the allowed values and defaults of the forms come from the API (patronus_network::netconf), the same lists the commands use
  function F() { return D.form || {}; }
  function opts(list, labels, blank) { return (blank ? [['', blank]] : []).concat((list || []).map(function (v) { return [v, (labels || {})[v] || v]; })); }
  function vlanOf(d) { var v = (D.vlans || []).filter(function (x) { return x.name === d.name; })[0]; return v ? v.vlan_id : null; }
  function poolOf(d) { return POOLS.filter(function (p) { return p.interface === d.name || ('@' + role(d)) === p.interface; })[0]; }
  function ip2n(s) { var p = String(s).split('.').map(Number); return ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3]; }
  function n2ip(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }

  /* what this network may reach, said from the real forward rules */
  function reaches(d) {
    var rl = role(d), mine = function (i) { return i === d.name || (rl && i === '@' + rl) || i === 'any'; };
    var out = {}, any = false;
    RULES.forEach(function (r) {
      if (r.enabled === false || (r.chain || 'input') !== 'forward' || String(r.action).toLowerCase() !== 'accept' || !mine(r.interface)) return;
      var o = r.interface_out || 'any';
      if (o === 'any') { any = true; return; }
      if (o === '@wan' || o === 'wan') out['Internet'] = 1; else out[(dev(o.replace(/^@/, '')) ? o : o.replace(/^@/, '').toUpperCase())] = 1;
    });
    var names = Object.keys(out);
    if (any) names.unshift('Anything');
    var input = RULES.some(function (r) { return r.enabled !== false && (r.chain || 'input') === 'input' && String(r.action).toLowerCase() === 'accept' && mine(r.interface) && r.interface !== 'any' && /67|53|^$/.test(String(r.port || '')); });
    return { list: names, input: input };
  }

  function dot(d) { return '<i class="dot ' + (d.up && d.operstate !== 'down' ? 'up' : d.up ? 'warn' : 'down') + '" title="' + esc(d.operstate || (d.up ? 'up' : 'down')) + '"></i>'; }

  /* devices that hold an address of this network's pool right now / how many addresses the pool has */
  function devicesOf(pool) {
    if (!pool || !pool.range_start || !/^\d+\.\d+\.\d+\.\d+$/.test(pool.range_start) || !/^\d+\.\d+\.\d+\.\d+$/.test(pool.range_end)) return '<span class="muted">—</span>';
    var a = ip2n(pool.range_start), b = ip2n(pool.range_end), n = LEASES.filter(function (l) { return l.family === 'ipv4' && /^\d+\.\d+\.\d+\.\d+$/.test(l.ip || '') && ip2n(l.ip) >= a && ip2n(l.ip) <= b; }).length;
    return '<b>' + n + '</b> / ' + (b - a + 1);
  }

  function networkRow(d) {
    var c = cfgOf(d), vid = vlanOf(d), pool = poolOf(d), rc = reaches(d), a = v4(d);
    var name = (c && c.description) ? c.description : d.name;
    var port = d.parent || (d.member_of ? d.member_of : d.name);
    var reach = rc.list.length ? esc(rc.list.join(', ')) : '<span class="muted">Nothing yet</span>';
    var warn = '';
    if (!rc.input && a.length) warn = ' ' + P.pill('warn', 'No DHCP/DNS rule');
    return '<tr data-testid="net-row" data-name="' + esc(d.name) + '"><td>' + dot(d) + ' <a href="#" data-edit="' + esc(d.name) + '"><b>' + esc(name) + '</b></a> ' + P.pill('info', N.roleName(role(d))) + '<div class="faint mono" style="font-size:12px">' + esc(d.name) + '</div></td>' +
      '<td class="mono">' + (vid ? vid : (d.kind === 'vlan' ? '?' : 'untagged')) + '</td><td class="mono">' + (a.length ? esc(a.join(', ')) : '<span class="muted">' + (c && c.ipv4_mode === 'dhcp' ? 'from DHCP, none yet' : 'none') + '</span>') + '</td>' +
      '<td class="hp mono">' + esc(port) + '</td><td class="hp mono muted">' + (pool ? esc(pool.range_start + ' – ' + pool.range_end) + (pool.enabled === false ? ' (off)' : '') : 'DHCP off') + '</td><td class="num hp" data-testid="net-devices">' + devicesOf(pool) + '</td><td>' + reach + warn + '</td>' +
      '<td><div class="acts"><a class="btn sm" href="/firewall" title="Rules of this network">' + ic('shield', 'sm') + 'Rules</a><button class="btn sm" data-edit="' + esc(d.name) + '" data-testid="net-edit">Edit</button></div></td></tr>';
  }

  function table(title, sub, rows, head, empty) {
    return '<div class="card" style="margin-top:14px"><div class="ch">' + esc(title) + (sub ? '<span class="sub">' + esc(sub) + '</span>' : '') + '</div>' + (rows ? '<div class="tw"><table class="stack"><thead><tr>' + head + '</tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="cb muted">' + empty + '</div>') + '</div>';
  }

  function otherRow(d) {
    var c = cfgOf(d), a = v4(d), virt = isVirtual(d);
    return '<tr data-testid="if-row" data-name="' + esc(d.name) + '"><td>' + dot(d) + ' <b>' + esc(d.name) + '</b>' + (c && c.description ? '<div class="faint" style="font-size:12px">' + esc(c.description) + '</div>' : '') + '</td><td>' + esc(kindName[d.kind] || d.kind) + (d.master ? ' <span class="faint">in ' + esc(d.master) + '</span>' : '') + '</td><td class="mono">' + (a.length ? esc(a.join(', ')) : '<span class="muted">none</span>') + '</td><td class="hp mono faint">' + esc(d.mac || '') + ' · MTU ' + esc(d.mtu) + '</td><td class="hp mono">↓ ' + P.bytes(d.rx_bytes) + ' ↑ ' + P.bytes(d.tx_bytes) + '</td>' +
      '<td><div class="acts"><button class="btn sm" data-edit="' + esc(d.name) + '">Edit</button><button class="btn sm" data-toggle="' + esc(d.name) + '" data-up="' + (d.up ? 1 : 0) + '">' + (d.up ? 'Disable' : 'Enable') + '</button>' + (virt && d.patronus_created !== false ? '<button class="btn sm danger" data-del="' + esc(d.name) + '" data-kind="' + esc(d.kind) + '">Delete</button>' : '') + '</div></td></tr>';
  }

  function wanRow(d) {
    var c = cfgOf(d), a = v4(d), mode = c ? c.ipv4_mode : 'unmanaged';
    return '<tr data-testid="wan-row" data-name="' + esc(d.name) + '"><td>' + dot(d) + ' <b>' + esc((c && c.description) || d.name) + '</b> ' + P.pill('info', N.roleName(role(d))) + '<div class="faint mono" style="font-size:12px">' + esc(d.name) + '</div></td><td class="mono">' + (a.length ? esc(a.join(', ')) : '<span class="muted">no address</span>') + '</td><td>' + esc(mode === 'dhcp' ? 'Automatic (DHCP)' : mode === 'static' ? 'Fixed address' : mode === 'unmanaged' ? 'Not managed' : mode) + (c && c.gateway4 ? ' <span class="faint mono">via ' + esc(c.gateway4) + '</span>' : '') + '</td><td class="hp mono">↓ ' + P.bytes(d.rx_bytes) + ' ↑ ' + P.bytes(d.tx_bytes) + '</td><td><div class="acts"><button class="btn sm" data-edit="' + esc(d.name) + '">Edit</button><a class="btn sm" href="/network">Failover</a></div></td></tr>';
  }

  function advanced() {
    var nic = D.nic_identity || {}, pins = nic.pins || [], chk = (nic.check && nic.check.warnings) || [];
    var pinRows = (nic.present || []).map(function (n) {
      var pin = pins.filter(function (p) { return p.name === n.name; })[0];
      return '<tr><td class="mono">' + esc(n.name) + '</td><td class="mono faint">' + esc(n.hw_mac || n.mac || '') + '</td><td>' + (pin ? P.pill('ok', 'pinned') : P.pill('', 'not pinned')) + '</td><td>' + (pin ? '<button class="btn sm" data-unpin="' + esc(n.name) + '">Unpin</button>' : '<button class="btn sm" data-pin="' + esc(n.name) + '">Pin name</button>') + '</td></tr>';
    }).join('');
    var dc = D.dhcp_client_override, sd = D.system_dhcpcd || {};
    return '<details class="card" style="margin-top:14px" data-testid="net-advanced"><summary class="ch" style="cursor:pointer">Advanced: port names, DHCP client, re-apply</summary><div class="cb">' +
      '<h3 style="margin:0 0 6px;font-size:14px">Port names stay put</h3><div class="hint" style="margin-bottom:6px">Pinning ties a name (like eth1) to the physical card, so swapping cables or adding a card does not rename your LAN.</div>' +
      (chk.length ? chk.map(function (w) { return P.banner('warn', '<span>' + esc(w.message) + '</span>'); }).join('') : '') +
      (pinRows ? '<div class="tw"><table class="stack"><thead><tr><th>Port</th><th>Card address</th><th>State</th><th></th></tr></thead><tbody>' + pinRows + '</tbody></table></div>' : '<div class="muted">No physical ports reported.</div>') +
      '<h3 style="margin:16px 0 6px;font-size:14px">DHCP client program</h3><div class="row" style="gap:8px;max-width:520px">' + N.select('dhcpclient', opts(F().dhcp_clients, null, 'Automatic'), (dc && dc.client) || (typeof dc === 'string' ? dc : ''), 'dhcp-client') + '<button class="btn" data-dhcpclient>Save</button></div>' +
      '<h3 style="margin:16px 0 6px;font-size:14px">Installer network (system DHCP client)</h3><div class="hint">The address the installer set up on this router. “Release” hands it back to Patronus.</div><div class="row" style="gap:8px;margin-top:6px;max-width:520px">' + N.select('sdmode', opts(F().system_dhcpcd_modes, { leave: 'Leave as it is', release: 'Release to Patronus' }), sd.mode || 'leave', 'sd-mode') + '<button class="btn" data-sd>Save</button></div>' +
      (MGMT && MGMT.enabled ? '<h3 style="margin:16px 0 6px;font-size:14px">Who can open this web page</h3><div class="hint">Only the management network can open this web page and SSH (Firewall setting “management only”). Devices on a network you add here cannot, which is usually what you want.</div>' : '') +
      '<div style="margin-top:16px" class="row"><button class="btn" data-reapply data-testid="reapply">Re-apply all interfaces</button><span class="hint">Writes the saved settings to the running system again.</span></div></div></details>';
  }

  function draw() {
    var devs = (D.devices || []).slice().sort(N.ifaceSort), nets = [], wans = [], others = [];
    devs.forEach(function (d) { var r = role(d); if (r === 'wan' || /^wan\d*$/.test(r)) wans.push(d); else if (r) nets.push(d); else others.push(d); });
    others = others.filter(function (d) { return !(['veth', 'tun', 'dummy'].indexOf(d.kind) >= 0 && (d.master || !v4(d).length) && !d.patronus_created); });
    var sub = nets.length + (nets.length === 1 ? ' network' : ' networks') + ' on ' + wans.length + (wans.length === 1 ? ' internet link' : ' internet links');
    var add = '<button class="btn pri" data-testid="add-network" data-addnet>' + ic('plus', 'sm') + 'Add network</button><button class="btn" data-testid="add-menu" data-addmenu>' + ic('more', 'sm') + 'More…</button>';
    var probs = (D.problems || []).map(function (p) { return P.banner('warn', '<span>' + (p.interface ? '<b>' + esc(p.interface) + '</b>: ' : '') + esc(p.message) + '</span>'); }).join('');
    var miss = (D.missing || []).length ? P.banner('info', '<span>Set up but not found on this router right now: <b>' + esc(D.missing.join(', ')) + '</b>. A card may be missing or a PPPoE link not up yet.</span>') : '';
    var cl = D.client_interface ? '<div class="hint" style="margin-top:8px">You are connected through <b>' + esc(D.client_interface.interface) + '</b>' + (D.client_interface.address ? ' (' + esc(D.client_interface.address) + ')' : '') + '. Changes to it ask first, so you cannot lock yourself out by accident.</div>' : '';
    N.mount(P.pageHead('Networks & VLANs', sub, add) + probs + miss +
      table('Networks', 'what each one hands out and may reach', nets.map(networkRow).join(''), '<th>Network</th><th>VLAN</th><th>Router address</th><th class="hp">Port</th><th class="hp">Addresses handed out</th><th class="num hp">Devices</th><th>Reaches</th><th></th>', 'No network is set up yet. “Add network” makes the VLAN, its addresses, DHCP and DNS access in one step.') +
      table('Internet links', 'ports that connect to your provider', wans.map(wanRow).join(''), '<th>Link</th><th>Address</th><th>Gets it by</th><th class="hp">Traffic since boot</th><th></th>', 'No port has the internet role. Open a port below and set its role to WAN.') +
      table('All other ports and interfaces', 'physical ports, bonds, bridges, VLANs without a role, tunnels', others.map(otherRow).join(''), '<th>Interface</th><th>Type</th><th>Addresses</th><th class="hp">MAC and MTU</th><th class="hp">Traffic since boot</th><th></th>', 'Nothing else is on this router.') +
      cl + advanced());
    bind();
  }

  /* ---------- editing one interface ---------- */
  function edit(name) {
    var d = dev(name) || { name: name }, c = cfgOf(d) || { enabled: true, ipv4_mode: 'unmanaged', ipv6_mode: 'unmanaged', ipv4: [], ipv6: [] };
    var pn = ((D.nic_identity || {}).pins || []).filter(function (p) { return p.name === name; })[0];
    var roles = [['', 'None (just a port)'], ['wan', 'WAN: internet'], ['lan', 'LAN'], ['opt1', 'Extra network 1 (opt1)'], ['opt2', 'Extra network 2 (opt2)'], ['opt3', 'Extra network 3 (opt3)'], ['opt4', 'Extra network 4 (opt4)'], ['mgmt', 'Management only']];
    var cur = (c.role || '').toLowerCase(); if (cur && !roles.some(function (r) { return r[0] === cur; })) roles.push([cur, cur]);
    var html = N.fg('Name shown', N.input('description', c.description, { ph: name }), 'Only a label for you.') +
      N.fg('Used for', N.select('role', roles, cur, 'if-role')) + N.check('enabled', c.enabled !== false, 'Enabled') +
      N.fg('Gets its IPv4 address', N.select('ipv4_mode', [['unmanaged', 'Not managed by Patronus'], ['static', 'Fixed address'], ['dhcp', 'Automatic (DHCP client)']], c.ipv4_mode, 'if-mode'), '') +
      '<div class="v4s">' + N.fg('Addresses (one per line, like 192.168.1.1/24)', '<textarea class="in full mono" name="ipv4" rows="2" data-testid="if-addr">' + esc((c.ipv4 || []).join('\n')) + '</textarea>') + N.fg('Gateway', N.input('gateway4', c.gateway4, { mono: 1, ph: 'only on an internet link' })) + '</div>' +
      '<details style="margin-top:8px"><summary class="muted" style="cursor:pointer">IPv6, MTU, MAC and other options</summary>' +
      N.fg('IPv6', N.select('ipv6_mode', [['unmanaged', 'Not managed'], ['static', 'Fixed address'], ['dhcp6', 'Automatic (DHCPv6)'], ['slaac', 'SLAAC']], c.ipv6_mode)) + N.fg('IPv6 addresses', '<textarea class="in full mono" name="ipv6" rows="2">' + esc((c.ipv6 || []).join('\n')) + '</textarea>') + N.fg('IPv6 gateway', N.input('gateway6', c.gateway6, { mono: 1 })) +
      N.fg('Hand a /64 of the delegated prefix to (comma separated ports)', N.input('pd_downstream', (c.pd_downstream || []).join(', '), { mono: 1 })) + N.fg('DHCPv6 DUID', N.input('dhcp6_duid', c.dhcp6_duid, { mono: 1 })) + N.fg('DHCPv6 IAID', N.input('dhcp6_iaid', c.dhcp6_iaid == null ? '' : c.dhcp6_iaid, { mono: 1 }), 'Keep your old router’s value to keep its prefix.') +
      N.fg('Route metric', N.input('metric', c.metric || '', { mono: 1 }), 'Lower is preferred when two internet links are up.') + N.fg('MTU', N.input('mtu', c.mtu || '', { mono: 1 })) + N.fg('MAC address', N.input('mac', c.mac, { mono: 1 }), 'Leave empty for the card’s own address.') +
      '<div class="hint">Card: ' + (pn ? esc(pn.hw_mac) + (pn.bus_hint ? ' at ' + esc(pn.bus_hint) : '') : 'not pinned yet (it is pinned when a role is saved)') + '</div>' + N.check('repin', false, 'This is a replacement card: record it for this name') + '</details>';
    N.drawer('Edit ' + (c.description || name), '<span class="mono">' + esc(name) + '</span> · ' + esc(kindName[d.kind] || d.kind || 'interface'), html, function (f, close, err) {
      var sync = function () { $('.v4s', f).style.display = f.elements.ipv4_mode.value === 'static' ? '' : 'none'; }; sync();
      var body = {
        role: N.val(f, 'role') || null, enabled: N.on(f, 'enabled'), ipv4_mode: N.val(f, 'ipv4_mode'), ipv4: N.lines(f.elements.ipv4.value), gateway4: N.val(f, 'gateway4') || null,
        ipv6_mode: N.val(f, 'ipv6_mode'), ipv6: N.lines(f.elements.ipv6.value), gateway6: N.val(f, 'gateway6') || null, pd_downstream: N.lines(N.val(f, 'pd_downstream')),
        dhcp6_duid: N.val(f, 'dhcp6_duid') || null, dhcp6_iaid: N.int(N.val(f, 'dhcp6_iaid')), metric: N.int(N.val(f, 'metric')), mtu: N.int(N.val(f, 'mtu')), mac: N.val(f, 'mac') || null, description: N.val(f, 'description') || null, repin: N.on(f, 'repin')
      };
      if (body.ipv4_mode === 'static' && !body.ipv4.length) { err('Give at least one address like 192.168.1.1/24, or choose another way to get the address.'); return; }
      return N.save('Saved ' + name, '/api/interfaces/' + encodeURIComponent(name), 'PUT', body).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); });
    }, { testid: 'if-save', after: function (f) { var sync = function () { $('.v4s', f).style.display = f.elements.ipv4_mode.value === 'static' ? '' : 'none'; }; f.elements.ipv4_mode.addEventListener('change', sync); sync(); } });
  }

  /* ---------- Add network: VLAN + address + DHCP + DNS access + what it may reach, in one step ---------- */
  function usedNets() { var u = []; (D.devices || []).forEach(function (d) { v4(d).forEach(function (a) { u.push(a); }); }); return u; }
  function overlap(cidr) {
    var m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(cidr); if (!m) return null; var base = ip2n(m[1]), len = +m[2], mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0, hit = null;
    usedNets().forEach(function (a) { var x = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(a); if (!x) return; var l2 = +x[2], m2 = l2 === 0 ? 0 : (0xffffffff << (32 - l2)) >>> 0, mm = Math.min(len, l2) === 0 ? 0 : (0xffffffff << (32 - Math.min(len, l2))) >>> 0; if (((base & mm) >>> 0) === ((ip2n(x[1]) & mm) >>> 0)) hit = a; });
    return hit;
  }
  function nextVlan() { var used = {}; (D.vlans || []).forEach(function (v) { used[v.vlan_id] = 1; }); for (var i = 10; i < 4095; i += 10) if (!used[i]) return i; for (i = 2; i < 4095; i++) if (!used[i]) return i; return 100; }
  function suggestCidr(vid) { for (var x = Math.min(vid, 254); x < 255; x++) { var c = '192.168.' + x + '.1/24'; if (!overlap(c)) return c; } return '10.' + (vid % 250) + '.0.1/24'; }
  function nextOpt() { var used = {}; (D.devices || []).forEach(function (d) { used[role(d)] = 1; }); for (var i = 1; i < 30; i++) if (!used['opt' + i]) return 'opt' + i; return 'opt99'; }

  var KINDS = [['trusted', 'Trusted', 'Internet, and it may reach your other networks. Use it for computers and phones you own.'], ['internet', 'Internet only', 'Internet, but not your other networks. Use it for smart devices, TVs and guests.'], ['isolated', 'Router only', 'No internet and no other network: it only reaches this router (DHCP and DNS).']];

  function addNetwork() {
    var ports = (D.devices || []).filter(function (d) { return ['ethernet', 'bond', 'bridge', 'veth'].indexOf(d.kind) >= 0 && !d.master; }).map(function (d) { return d.name; });
    var vid = nextVlan(), html = N.fg('Name', N.input('name', '', { ph: 'Office', req: 1, testid: 'nn-name' })) +
      '<label class="lb">Use it for</label>' + KINDS.map(function (k, i) { return '<label class="opt ' + (i === 0 ? 'on' : '') + '"><input type="radio" name="kind" value="' + k[0] + '"' + (i === 0 ? ' checked' : '') + ' data-testid="nn-kind-' + k[0] + '"><div><b>' + k[1] + '</b><div class="hint">' + k[2] + '</div></div></label>'; }).join('') +
      '<div class="grid g2"><div>' + N.fg('Carried on port', N.select('parent', ports.length ? ports : ['(no port found)'], ports[0], 'nn-parent'), 'Tagged as a VLAN. Your switch must carry it.') + '</div><div>' + N.fg('VLAN number', N.input('vlan', vid, { mono: 1, testid: 'nn-vlan' }), 'Next free number.') + '</div></div>' +
      N.fg('Router address', N.input('cidr', suggestCidr(vid), { mono: 1, testid: 'nn-cidr' }), '<span data-ovl>Does not overlap another network.</span>') + N.check('dhcp', true, 'Hand out addresses (DHCP) and answer DNS on it', 'nn-dhcp') +
      '<div class="card" style="margin-top:10px"><div class="cb"><b>What will be created</b><div class="hint" data-plan style="margin-top:4px"></div></div></div><div data-prog class="col" style="gap:4px;margin-top:8px"></div>';
    N.drawer('Add network', 'Creates the VLAN, its address, DHCP, DNS access and the rules for what it may reach. It works as soon as it is saved.', html, function (f, close, err) {
      var name = N.val(f, 'name'), parent = N.val(f, 'parent'), vlan = N.int(N.val(f, 'vlan')), cidr = N.val(f, 'cidr'), kind = f.querySelector('input[name=kind]:checked').value, dhcp = N.on(f, 'dhcp');
      if (!name) { err('Give the network a name, like Office.'); return; }
      if (!ports.length) { err('This router has no port to carry a VLAN on.'); return; }
      if (!vlan || vlan < 1 || vlan > 4094) { err('The VLAN number is between 1 and 4094.'); return; }
      if ((D.vlans || []).some(function (v) { return v.vlan_id === vlan && v.parent === parent; })) { err('VLAN ' + vlan + ' already exists on ' + parent + '. Pick another number.'); return; }
      var m = /^(\d+\.\d+\.\d+)\.(\d+)\/(\d+)$/.exec(cidr); if (!m || +m[3] !== 24) { err('Use a /24 address like 192.168.60.1/24 (the DHCP range is worked out from it).'); return; }
      var ov = overlap(cidr); if (ov) { err('That overlaps ' + ov + ', which is already in use. Pick another range.'); return; }
      var ifn = parent + '.' + vlan, router = m[1] + '.' + m[2], prog = $('[data-prog]', f), steps = [];
      var say = function (t, st) { var li = steps.filter(function (s) { return s.t === t; })[0]; if (!li) { li = { t: t }; steps.push(li); } li.st = st; prog.innerHTML = steps.map(function (s) { return '<div class="row" style="gap:6px;font-size:13px">' + (s.st === 'ok' ? ic('check', 'sm') : s.st === 'bad' ? ic('alert', 'sm') : '<i class="dot warn"></i>') + esc(s.t) + '</div>'; }).join(''); };
      var undo = [];
      var step = function (t, url, method, body, un) { say(t, 'run'); return P.api.json(url, { method: method, body: body }).then(function (r) { if (!r.ok) { say(t, 'bad'); var e = new Error(t + ' failed. ' + N.why(r)); e.r = r; throw e; } say(t, 'ok'); if (un) undo.push(un); return r; }); };
      var ch = function (extra) { return Object.assign({ enabled: true, protocol: 'any', source: 'any', destination: 'any', port: 'any', log: false }, extra); };
      return step('Create VLAN ' + vlan + ' on ' + parent, '/api/interfaces/vlans', 'POST', { parent: parent, vlan_id: vlan, protocol: '802.1q', name: ifn, description: name }, ['DELETE', '/api/interfaces/vlans/' + encodeURIComponent(ifn)])
        .then(function () { return step('Give it ' + cidr + ' and the role ' + nextOpt(), '/api/interfaces/' + encodeURIComponent(ifn), 'PUT', { role: nextOpt(), enabled: true, ipv4_mode: 'static', ipv4: [cidr], ipv6_mode: 'unmanaged', ipv6: [], description: name }); })
        .then(function () { return dhcp ? step('Hand out ' + m[1] + '.100 to .200', '/api/dhcp/pools', 'POST', { interface: ifn, enabled: true, range_start: m[1] + '.100', range_end: m[1] + '.200', gateway: router, dns_servers: router, description: name }) : null; })
        .then(function () { return dhcp ? step('Let devices ask for DHCP and DNS', '/api/firewall/rules', 'POST', ch({ name: name + ': DHCP and DNS to this router', description: name + ': DHCP and DNS to this router', chain: 'input', action: 'accept', interface: ifn, protocol: 'udp', port: '53,67' })) : null; })
        .then(function () { return dhcp ? step('Let devices ask DNS over TCP', '/api/firewall/rules', 'POST', ch({ name: name + ': DNS over TCP', description: name + ': DNS over TCP', chain: 'input', action: 'accept', interface: ifn, protocol: 'tcp', port: '53' })) : null; })
        .then(function () { return kind === 'isolated' ? null : step(kind === 'trusted' ? 'Allow it to reach the internet and your other networks' : 'Allow it to reach the internet only', '/api/firewall/rules', 'POST', ch({ name: name + (kind === 'trusted' ? ': anywhere' : ': internet only'), description: name + (kind === 'trusted' ? ': anywhere' : ': internet only'), chain: 'forward', action: 'accept', interface: ifn, interface_out: kind === 'trusted' ? 'any' : '@wan' })); })
        .then(function () { P.toast('Network “' + name + '” is ready'); close(); load(); }, function (e) {
          err(e.message + ' Undoing what was already created…');
          return undo.reverse().reduce(function (p, u) { return p.then(function () { return P.api.json(u[1], { method: u[0] }); }); }, Promise.resolve()).then(function () { err(e.message + ' Nothing was kept.'); load(); });
        });
    }, { testid: 'nn-save', ok: 'Create network', after: function (f) {
      var upd = function () {
        var cidr = N.val(f, 'cidr'), ov = overlap(cidr), kind = f.querySelector('input[name=kind]:checked').value, m = /^(\d+\.\d+\.\d+)\./.exec(cidr);
        $('[data-ovl]', f).innerHTML = ov ? '<b style="color:var(--crit-text)">Overlaps ' + esc(ov) + '</b>' : 'Does not overlap another network ✓';
        $('[data-plan]', f).innerHTML = 'VLAN ' + esc(N.val(f, 'vlan')) + ' on ' + esc(N.val(f, 'parent')) + ' · router address ' + esc(cidr) + (N.on(f, 'dhcp') && m ? ' · DHCP ' + m[1] + '.100 – .200 · DNS from the router' : ' · no DHCP') + '<br>May reach: ' + (kind === 'trusted' ? 'the internet and your other networks' : kind === 'internet' ? 'the internet only' : 'this router only');
        $$('.opt', f).forEach(function (o) { o.classList.toggle('on', o.querySelector('input').checked); });
      };
      f.addEventListener('input', upd); f.addEventListener('change', upd); upd();
      f.elements.vlan.addEventListener('change', function () { var v = N.int(f.elements.vlan.value); if (v) { f.elements.cidr.value = suggestCidr(v); upd(); } });
    } });
  }

  /* ---------- the More menu: bond, bridge, PPPoE, tunnel, VLAN, Wi-Fi uplink ---------- */
  function portChecks(sel) { var ps = (D.devices || []).filter(function (d) { return d.kind === 'ethernet' && !d.master; }); return '<div class="ports col" style="gap:2px">' + (ps.map(function (d) { return N.check('m_' + d.name, false, '<span class="mono">' + esc(d.name) + '</span>'); }).join('') || '<span class="muted">No free port.</span>') + '</div>'; }
  function picked(f) { return $$('input[name^=m_]:checked', f).map(function (i) { return i.name.slice(2); }); }
  function simple(title, sub, html, url, build, testid, after) {
    N.drawer(title, sub, html, function (f, close, err) { var b = build(f, err); if (!b) return; return N.save(title, url, 'POST', b).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); }); }, { testid: testid, ok: 'Add', after: after });
  }
  var parentsAll = function () { return (D.devices || []).filter(function (d) { return ['ethernet', 'bond', 'bridge', 'veth'].indexOf(d.kind) >= 0; }).map(function (d) { return d.name; }); };
  function addVlan() { simple('Add VLAN', 'Only a tagged interface. “Add network” also gives it addresses, DHCP and rules.', N.fg('Parent port', N.select('parent', parentsAll())) + N.fg('VLAN number', N.input('vlan_id', nextVlan(), { mono: 1 })) + N.fg('Type', N.select('protocol', opts(F().vlan_protocols, { '802.1q': '802.1Q (normal)', '802.1ad': '802.1ad (QinQ)' }), F().default_vlan_protocol)) + N.fg('Name (optional)', N.input('name', '')) + N.fg('Description', N.input('description', '')), '/api/interfaces/vlans', function (f, err) { var v = N.int(N.val(f, 'vlan_id')); if (!v) { err('Give the VLAN number.'); return null; } return { parent: N.val(f, 'parent'), vlan_id: v, protocol: N.val(f, 'protocol'), name: N.val(f, 'name') || null, description: N.val(f, 'description') || null }; }, 'vlan-save'); }
  function addBond() { simple('Add bond', 'Several cables as one faster, safer link.', N.fg('Name', N.input('name', 'bond0', { mono: 1 })) + N.fg('Mode', N.select('mode', opts(F().bond_modes, { '802.3ad': '802.3ad (LACP, the switch must support it)', 'active-backup': 'Active-backup (works with any switch)', 'balance-rr': 'Round-robin', 'balance-xor': 'XOR', 'broadcast': 'Broadcast', 'balance-tlb': 'Adaptive transmit', 'balance-alb': 'Adaptive load balancing' }), F().default_bond_mode)) + '<label class="lb">Ports in it</label>' + portChecks() + '<details><summary class="muted" style="cursor:pointer">More options</summary>' + N.fg('Primary port', N.input('primary', '')) + N.fg('Link check (ms)', N.input('miimon', F().default_miimon, { mono: 1 })) + N.fg('LACP rate', N.select('lacp_rate', opts(F().lacp_rates, null, 'Default'))) + N.fg('Hash policy', N.select('xmit_hash_policy', opts(F().xmit_hash_policies, null, 'Default'))) + '</details>', '/api/interfaces/bonds', function (f, err) { if (!N.val(f, 'name')) { err('Name the bond.'); return null; } if (picked(f).length < 1) { err('Pick at least one port.'); return null; } return { name: N.val(f, 'name'), mode: N.val(f, 'mode'), members: picked(f), primary: N.val(f, 'primary') || null, miimon: N.int(N.val(f, 'miimon')) || F().default_miimon, lacp_rate: N.val(f, 'lacp_rate') || null, xmit_hash_policy: N.val(f, 'xmit_hash_policy') || null }; }, 'bond-save'); }
  function addBridge() { simple('Add bridge', 'Ports (and VLANs) joined into one network segment.', N.fg('Name', N.input('name', 'br0', { mono: 1 })) + '<label class="lb">Ports in it</label>' + portChecks() + N.check('stp', false, 'Spanning tree (prevents loops if you plug two cables into the same switch)'), '/api/interfaces/bridges', function (f, err) { if (!N.val(f, 'name')) { err('Name the bridge.'); return null; } return { name: N.val(f, 'name'), members: picked(f), stp: N.on(f, 'stp') }; }, 'bridge-save'); }
  function addPppoe() { simple('Add PPPoE', 'A DSL or fibre line that needs a user name and password from your provider.', N.fg('Name', N.input('name', 'ppp0', { mono: 1 })) + N.fg('On port', N.select('parent', parentsAll())) + N.fg('User name', N.input('username', '', { auto: 'off' })) + N.fg('Password', N.input('password', '', { type: 'password', auto: 'new-password' })) + '<details><summary class="muted" style="cursor:pointer">More options</summary>' + N.fg('Service name', N.input('service_name', '')) + N.fg('MTU', N.input('mtu', F().default_pppoe_mtu, { mono: 1 })) + N.check('default_route', true, 'Use it as the way to the internet') + N.check('use_peer_dns', true, 'Use the provider’s DNS servers') + N.check('ipv6', false, 'Also IPv6') + '</details>', '/api/interfaces/pppoe', function (f, err) { if (!N.val(f, 'username')) { err('Enter the user name your provider gave you.'); return null; } return { name: N.val(f, 'name'), parent: N.val(f, 'parent'), username: N.val(f, 'username'), password: f.elements.password.value, service_name: N.val(f, 'service_name') || null, mtu: N.int(N.val(f, 'mtu')) || F().default_pppoe_mtu, default_route: N.on(f, 'default_route'), use_peer_dns: N.on(f, 'use_peer_dns'), ipv6: N.on(f, 'ipv6') }; }, 'pppoe-save'); }
  function addTunnel() { simple('Add tunnel link', 'GRE, GRE-TAP or VXLAN to another router. For encrypted VPNs use the VPN section.', N.fg('Name', N.input('name', 'gre0', { mono: 1 })) + N.fg('Kind', N.select('kind', F().overlay_kinds)) + N.fg('Local address (optional)', N.input('local', '', { mono: 1 })) + N.fg('Remote address', N.input('remote', '', { mono: 1 })) + N.fg('Key / VNI (optional)', N.input('key', '', { mono: 1 })) + N.fg('Description', N.input('description', '')), '/api/interfaces/overlays', function (f, err) { if (!N.val(f, 'remote')) { err('Give the address of the other end.'); return null; } return { name: N.val(f, 'name'), kind: N.val(f, 'kind'), local: N.val(f, 'local') || null, remote: N.val(f, 'remote'), key: N.int(N.val(f, 'key')), description: N.val(f, 'description') || null }; }, 'tunnel-save'); }
  function addUplink() {
    N.drawer('Wi-Fi as an internet link', 'Join another Wi-Fi network (a hotel, a neighbour, a phone) and use it as an uplink.', N.fg('Radio / device', N.input('device', '', { ph: 'wlan0', mono: 1 })) + N.fg('Network name (SSID)', N.input('ssid', '')) + N.fg('Password', N.input('psk', '', { type: 'password', auto: 'new-password' })) + N.fg('Security', N.select('security', [['wpa2', 'WPA2'], ['wpa3', 'WPA3'], ['open', 'Open']])), function (f, close, err) {
      var dv = N.val(f, 'device'); if (!dv || !N.val(f, 'ssid')) { err('Give the radio name (like wlan0) and the network name.'); return; }
      return N.save('Wi-Fi uplink', '/api/wifi/uplinks/' + encodeURIComponent(dv), 'PUT', { ssid: N.val(f, 'ssid'), psk: f.elements.psk.value || null, security: N.val(f, 'security'), enabled: true }).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); });
    }, { testid: 'uplink-save', ok: 'Add' });
  }

  function more(anchor) {
    var items = [{ title: 'VLAN only', icon: 'net', run: addVlan }, { title: 'Bond (several cables as one)', icon: 'net', run: addBond }, { title: 'Bridge', icon: 'net', run: addBridge }, { title: 'PPPoE internet line', icon: 'net', run: addPppoe }, { title: 'Tunnel link (GRE, VXLAN)', icon: 'net', run: addTunnel }];
    if (N.has('wifi-client')) items.push({ title: 'Wi-Fi as an internet link', icon: 'wifi', run: addUplink });
    P.menu(items, anchor);
  }

  /* ---------- wiring ---------- */
  function bind() {
    var r = N.root;
    $$('[data-edit]', r).forEach(function (b) { b.addEventListener('click', function (e) { e.preventDefault(); edit(b.dataset.edit); }); });
    var an = $('[data-addnet]', r); if (an) an.addEventListener('click', addNetwork);
    var am = $('[data-addmenu]', r); if (am) am.addEventListener('click', function () { more(am); });
    $$('[data-toggle]', r).forEach(function (b) { b.addEventListener('click', function () { var up = b.dataset.up === '1', n = b.dataset.toggle; P.confirm({ title: (up ? 'Disable ' : 'Enable ') + n + '?', body: up ? 'Everything that uses this interface stops until you enable it again.' : 'The interface comes up with its saved settings.', ok: up ? 'Disable' : 'Enable', danger: up }).then(function (y) { if (y) N.save((up ? 'Disabled ' : 'Enabled ') + n, '/api/interfaces/' + encodeURIComponent(n) + (up ? '/down' : '/up'), 'POST', {}).then(load); }); }); });
    $$('[data-del]', r).forEach(function (b) { b.addEventListener('click', function () { var n = b.dataset.del, k = b.dataset.kind, seg = { vlan: 'vlans', bond: 'bonds', bridge: 'bridges', ppp: 'pppoe' }[k] || 'overlays'; N.confirmDelete(n, 'Anything that uses ' + n + ' (addresses, DHCP, rules) stops working.').then(function (y) { if (y) N.save('Deleted ' + n, '/api/interfaces/' + seg + '/' + encodeURIComponent(n), 'DELETE').then(load); }); }); });
    $$('[data-pin]', r).forEach(function (b) { b.addEventListener('click', function () { N.save('Pinned ' + b.dataset.pin, '/api/interfaces/' + encodeURIComponent(b.dataset.pin) + '/pin', 'POST', { replace: false }).then(load); }); });
    $$('[data-unpin]', r).forEach(function (b) { b.addEventListener('click', function () { N.save('Unpinned ' + b.dataset.unpin, '/api/interfaces/' + encodeURIComponent(b.dataset.unpin) + '/pin', 'DELETE').then(load); }); });
    var dc = $('[data-dhcpclient]', r); if (dc) dc.addEventListener('click', function () { N.save('DHCP client', '/api/interfaces/dhcp-client', 'PUT', { client: $('[name=dhcpclient]', r).value }).then(load); });
    var sd = $('[data-sd]', r); if (sd) sd.addEventListener('click', function () { N.save('Installer network', '/api/interfaces/system-dhcpcd', 'PUT', { mode: $('[name=sdmode]', r).value, conf: '', run_dir: '' }).then(load); });
    var ra = $('[data-reapply]', r); if (ra) ra.addEventListener('click', function () { N.save('Re-applied all interfaces', '/api/interfaces/apply', 'POST').then(load); });
  }

  function load() {
    return N.many(['/api/interfaces', '/api/dhcp', '/api/firewall/rules', '/api/firewall/mgmt-only', '/api/dhcp/leases']).then(function (rs) {
      if (!rs[0].ok) { N.mount(P.errorState('Could not read the interfaces', N.why(rs[0]), '<button class="btn" onclick="location.reload()">Try again</button>')); return; }
      D = rs[0].data; POOLS = rs[1].ok && rs[1].data ? (rs[1].data.pools || []) : []; RULES = rs[2].ok ? (Array.isArray(rs[2].data) ? rs[2].data : (rs[2].data && rs[2].data.rules) || []) : []; MGMT = rs[3].ok ? rs[3].data : null; LEASES = rs[4] && rs[4].ok && Array.isArray(rs[4].data) ? rs[4].data : ((rs[1].ok && rs[1].data && rs[1].data.status && rs[1].data.status.leases) || []);
      if ($('[data-testid=drawer],[data-testid$=-drawer],[data-testid=modal]')) return; /* do not redraw under an open form */
      draw();
    });
  }

  load().then(function () { if (location.hash === '#add') addNetwork(); });
  N.live(load, 10000);
})();
