/* Devices: one list of everything the router knows about, by name. Joined server side by MAC (leases, neighbours,
 * Wi-Fi stations, the segmentation model, 24 h of measured bytes). Click a name to rename it; Open shows the device:
 * its group, time limit, DNS policy, fixed address and block, in one drawer. */
(function () {
  'use strict';
  var P = PK, D = window.DEV, esc = P.esc, ic = P.ic, $ = P.$, $$ = P.$$, boot = D.boot('dev'), root = D.root('dev'), can = D.can(boot);
  var st = { data: boot.data || null, q: '', chip: 'all', net: 'all', open: null, live: null };
  function byMac(m) { return (st.data.devices || []).filter(function (d) { return d.mac === m; })[0]; }
  function match(d) {
    if (st.chip === 'online' && !d.online) return false; if (st.chip === 'offline' && d.online) return false; if (st.chip === 'new' && !d['new']) return false;
    if (st.chip === 'fixed' && !d.fixed) return false; if (st.chip === 'blocked' && !(d.seg && d.seg.state === 'revoked')) return false;
    if (st.net !== 'all' && (d.network || '') !== st.net) return false;
    var q = st.q.trim().toLowerCase(); if (!q) return true;
    return (d.name + ' ' + (d.ips || []).join(' ') + ' ' + d.mac + ' ' + (d.network || '') + ' ' + (d.hostname || '') + ' ' + (d.seg ? d.seg.group : '')).toLowerCase().indexOf(q) >= 0;
  }
  function pills(d) {
    var o = ''; if (d['new']) o += ' ' + P.pill('warn', 'new'); if (d.seg && d.seg.state === 'revoked') o += ' ' + P.pill('bad', 'blocked');
    if (d.seg && d.seg.group) o += ' ' + P.pill('info', d.seg.group); return o;
  }
  function usage(d) { if (d.up_24h == null) return '<span class="faint" title="No bytes measured for this address in the last 24 hours">—</span>'; return '<span class="mono" title="up ' + esc(P.bytes(d.up_24h)) + ' / down ' + esc(P.bytes(d.down_24h)) + '">' + esc(P.bytes(d.up_24h + d.down_24h)) + '</span>'; }
  function rows() {
    var list = (st.data.devices || []).filter(match);
    if (!list.length) return '<div class="card">' + P.empty('laptop', (st.data.devices || []).length ? 'No device matches' : 'No devices seen yet', (st.data.devices || []).length ? 'Check the spelling, or look at all networks.' : 'A device appears here when it asks for an address or answers the router. Connect something to a LAN port or Wi-Fi.', (st.data.devices || []).length ? '<button class="btn" data-clear>Clear filters</button>' : '') + '</div>';
    return '<div class="tw"><table class="dense stack" data-testid="dev-table"><thead><tr><th>Name <span class="faint">(click to rename)</span></th><th>Network</th><th>Address</th><th class="hp">MAC</th><th>Status</th><th class="num hp">Now</th><th class="num">Last 24 h</th><th></th></tr></thead><tbody>' + list.map(function (d) {
      var seen = d.online ? '<span class="muted">Online' + (d.wifi ? ' · Wi-Fi' : '') + '</span>' : d.present ? '<span class="muted">Idle</span>' : '<span class="faint">Not seen now' + (d.seg && d.seg.last_seen ? ' · last ' + esc(D.when(d.seg.last_seen)) : '') + '</span>';
      return '<tr data-mac="' + esc(d.mac) + '" data-testid="dev-row"><td><span class="row" style="gap:6px"><i class="dot ' + D.dot(d) + '"></i>' + ic(D.icon(d), 'sm') + '<button class="linkbtn dname" data-rn title="' + (can ? 'Rename ' : 'Name: ') + esc(d.name) + ' (named from: ' + esc(d.name_from) + ')" data-testid="dev-name" style="font-weight:600;background:none;border:0;color:inherit;padding:0;cursor:' + (can ? 'text' : 'default') + '">' + esc(d.name) + '</button>' + pills(d) + '</span></td>'
        + '<td>' + (d.network ? '<span class="net-tag">' + esc(d.network) + '</span>' : '<span class="faint">—</span>') + '</td><td class="mono">' + esc(d.ip || '—') + (d.fixed ? ' <span class="faint" title="Fixed address">' + ic('lock', 'sm') + '</span>' : '') + '</td><td class="hp mono muted">' + esc(d.mac) + '</td><td>' + seen + '</td><td class="num hp">' + now(d) + '</td><td class="num">' + usage(d) + '</td>'
        + '<td><div class="acts"><button class="btn sm" data-open aria-label="Open ' + esc(d.name) + '" data-testid="dev-open">Open</button></div></td></tr>';
    }).join('') + '</tbody></table></div>';
  }
  function now(d) {
    if (!st.live) return '<span class="faint" title="Measured from the connection table; shows after the second look">—</span>';
    var r = (d.ips || []).map(function (ip) { return st.live[ip]; }).filter(Boolean), t = r.reduce(function (a, x) { return a + x.up_bps + x.down_bps; }, 0);
    return t > 0 ? '<span class="mono" title="down ' + esc(D.bps(r.reduce(function (a, x) { return a + x.down_bps; }, 0))) + ' / up ' + esc(D.bps(r.reduce(function (a, x) { return a + x.up_bps; }, 0))) + '">' + esc(D.bps(t)) + '</span>' : '<span class="faint">idle</span>';
  }
  function pollNow() {
    D.get('/api/v1/ui/dev/live').then(function (r) {
      if (r.ok && r.data.ready) { var m = {}; (r.data.devices || []).forEach(function (x) { m[x.ip] = x; }); st.live = m; if (!st.renaming) body(); }
    }).then(function () { setTimeout(pollNow, 5000); }, function () { setTimeout(pollNow, 15000); });
  }
  function csv() {
    var q = function (v) { v = String(v == null ? '' : v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
    var rows = [['Name', 'Address', 'MAC', 'Network', 'Group', 'Status', 'Last 24 h up (bytes)', 'Last 24 h down (bytes)']].concat((st.data.devices || []).filter(match).map(function (d) {
      return [d.name, (d.ips || []).join(' '), d.mac, d.network || '', d.seg ? d.seg.group : '', d.online ? 'online' : d.present ? 'idle' : 'not seen', d.up_24h == null ? '' : d.up_24h, d.down_24h == null ? '' : d.down_24h];
    }));
    var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([rows.map(function (r) { return r.map(q).join(','); }).join('\n') + '\n'], { type: 'text/csv' })); a.download = 'devices.csv'; document.body.appendChild(a); a.click(); a.remove();
  }
  function chips() {
    var ds = st.data.devices || [], n = function (f) { return ds.filter(f).length; };
    var c = [['all', 'All', ds.length], ['online', 'Online', n(function (d) { return d.online; })], ['offline', 'Offline', n(function (d) { return !d.online; })], ['new', 'New', n(function (d) { return d['new']; })], ['fixed', 'Fixed address', n(function (d) { return d.fixed; })]];
    if (boot.segmentation && n(function (d) { return d.seg && d.seg.state === 'revoked'; })) c.push(['blocked', 'Blocked', n(function (d) { return d.seg && d.seg.state === 'revoked'; })]);
    return c.map(function (x) { return '<button class="chip ' + (st.chip === x[0] ? 'on' : '') + '" data-chip="' + x[0] + '" aria-pressed="' + (st.chip === x[0]) + '">' + x[1] + '<span class="n">' + x[2] + '</span></button>'; }).join('');
  }
  function nets() { var s = {}; (st.data.devices || []).forEach(function (d) { if (d.network) s[d.network] = 1; }); return Object.keys(s).sort(); }
  function sub() {
    var d = st.data, miss = [];
    if (d.sources && !d.sources.neighbours) miss.push('the neighbour table'); if (d.sources && !d.sources.leases && boot.dhcp) miss.push('the DHCP lease list');
    return (d.online || 0) + ' online of ' + (d.devices || []).length + ' · every device has a name, not just an address' + (miss.length ? ' · could not read ' + miss.join(' and ') : '');
  }
  function frame() {
    root.innerHTML = D.head('devices', 'Devices', sub(), '<button class="btn" data-export data-testid="dev-export">' + ic('download', 'sm') + 'Export</button>', boot)
      + (st.data.accounting === 'off' ? P.banner('info', ic('alert', 'sm') + '<span>Per-device traffic is not being counted yet. It starts by itself within a minute of connection tracking loading; <a class="tile-link" href="/traffic/settings">details</a>.</span>') : '')
      + '<div class="toolbar"><label class="field" style="width:300px">' + ic('search', 'sm') + '<input class="q in" type="search" id="dvq" style="height:26px;border:0;background:none" placeholder="Name, address, MAC, group…  ( / )" value="' + esc(st.q) + '" aria-label="Filter devices" data-testid="dev-filter"></label><div class="chips" id="dvchips"></div><select class="in" id="dnet" aria-label="Network" style="height:28px"><option value="all">All networks</option>' + nets().map(function (n) { return '<option ' + (st.net === n ? 'selected' : '') + '>' + esc(n) + '</option>'; }).join('') + '</select></div><div id="dvbody"></div>';
    $('#dvchips').innerHTML = chips(); body(); wire();
  }
  function body() { var b = $('#dvbody'); if (!b) return; b.innerHTML = rows(); P.table.label(b); $('#dvchips').innerHTML = chips(); }
  function wire() {
    var q = $('#dvq'); q.addEventListener('input', function () { st.q = q.value; body(); });
    $('#dnet').addEventListener('change', function (e) { st.net = e.target.value; body(); });
    root.addEventListener('click', function (e) {
      var c = e.target.closest('[data-chip]'); if (c) { st.chip = c.dataset.chip; body(); return; }
      if (e.target.closest('[data-export]')) { csv(); return; }
      if (e.target.closest('[data-clear]')) { st.q = ''; st.chip = 'all'; st.net = 'all'; q.value = ''; $('#dnet').value = 'all'; body(); return; }
      var tr = e.target.closest('tr[data-mac]'); if (!tr) return;
      if (e.target.closest('[data-open]')) { openDrawer(tr.dataset.mac); return; }
      var rn = e.target.closest('[data-rn]'); if (rn) { if (!can) { openDrawer(tr.dataset.mac); return; } var d = byMac(tr.dataset.mac); st.renaming = true; D.rename(d.mac, d.name, function () { st.renaming = false; refresh(); }, rn); }
    });
    document.addEventListener('keydown', function (e) { if (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName) && !$('[data-testid=modal]')) { e.preventDefault(); q.focus(); } });
  }
  function refresh() {
    return D.get('/api/v1/ui/dev/devices').then(function (r) { if (r.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname); return; } if (!r.ok) return; st.data = r.data; var s = $('.ph .sub'); if (s) s.textContent = sub(); if (!st.renaming) body(); if (st.open) drawerRefresh(); });
  }

  /* ---- the drawer ---- */
  var ex = null; // extra reads for the open device
  function readExtras() {
    var g = function (u) { return D.get(u).then(function (r) { return r.ok ? r.data : null; }); };
    return Promise.all([boot.segmentation ? g('/api/segmentation') : null, boot.segmentation ? g('/api/segmentation/time/policies') : null, boot.segmentation && boot.dns ? g('/api/segmentation/dns/policies') : null, boot.dhcp ? g('/api/dhcp') : null, boot.segmentation ? g('/api/segmentation/discovered') : null]).then(function (a) { ex = { seg: a[0], time: a[1], dns: a[2], dhcp: a[3], disc: a[4] }; });
  }
  function ip2n(s) { var p = String(s).split('.'); return p.length === 4 ? ((+p[0] * 256 + +p[1]) * 256 + +p[2]) * 256 + +p[3] : NaN; }
  function poolFor(d) { var ps = ex && ex.dhcp && ex.dhcp.pools || [], n = ip2n(d.ip); return ps.filter(function (p) { return p.interface === d.iface || (n >= ip2n(p.range_start) && n <= ip2n(p.range_end)); })[0]; }
  function sel(id, opts, cur, dis) { return '<select class="in" id="' + id + '" ' + (dis ? 'disabled' : '') + ' style="height:28px">' + opts.map(function (o) { return '<option value="' + esc(o[0]) + '" ' + (String(o[0]) === String(cur) ? 'selected' : '') + '>' + esc(o[1]) + '</option>'; }).join('') + '</select>'; }
  function section(title, inner, hint) { return '<div style="padding:10px 0;border-top:1px solid var(--line)"><div class="muted" style="font-size:12px;margin-bottom:6px">' + esc(title) + '</div>' + inner + (hint ? '<div class="hint">' + hint + '</div>' : '') + '</div>'; }
  function drawerBody(d) {
    var s = d.seg, h = '', time = ex && ex.time && s ? (ex.time.usage || []).filter(function (u) { return u.device_id === s.id; })[0] : null;
    h += '<div class="row" style="gap:8px;margin-bottom:8px"><i class="dot ' + D.dot(d) + '"></i><span class="muted">' + (d.online ? 'Online' : d.present ? 'Idle' : 'Not seen now') + '</span>' + pills(d) + '</div>';
    h += P.kv([['Address', (d.ips || []).join(', ') || '—'], ['MAC', d.mac], ['Network', d.network || '—'], ['Connected', d.wifi ? 'Wi-Fi (' + d.wifi + ')' : d.iface ? 'Wired on ' + d.iface : '—'], ['Name from', d.name_from], ['Last 24 h', d.up_24h == null ? 'not measured yet' : 'up ' + P.bytes(d.up_24h) + ' · down ' + P.bytes(d.down_24h)]]);
    h += '<div id="dvchart" style="margin:10px 0 2px"></div>';
    if (d.fixed) h += section('Address', '<span class="st ok">' + ic('lock', 'sm') + 'Fixed: ' + esc(d.ip) + ' is kept for this device</span>');
    else if (d.ip && boot.dhcp) { var pl = poolFor(d); h += section('Address', can && pl ? '<button class="btn" data-keepip data-testid="keep-ip">' + ic('lock', 'sm') + 'Keep this address (' + esc(d.ip) + ')</button>' : '<span class="muted">' + (pl ? 'Your account cannot change addresses.' : 'No DHCP pool covers ' + esc(d.ip) + ', so it cannot be kept from here.') + '</span>', 'The router will always give this device ' + esc(d.ip) + '.'); }
    if (boot.segmentation) {
      if (s && ex && ex.seg) {
        var gs = (ex.seg.groups || []).map(function (g) { return [g.name, g.name]; });
        h += section('Group', sel('dvgroup', gs, s.group, !can) + (s.state === 'revoked' ? ' ' + P.pill('bad', 'blocked') : ''), 'The group decides who this device may talk to. <a class="tile-link" href="/devices/groups">Groups &amp; isolation</a>');
        var tp = ex.time ? [['', 'No time limit']].concat((ex.time.policies || []).map(function (p) { return [p.id, p.name]; })) : null;
        if (tp) {
          var cur = time ? ((ex.time.policies || []).filter(function (p) { return p.name === time.policy; })[0] || {}).id : '';
          h += section('Time limit', sel('dvtime', tp, cur, !can) + (time ? '<div class="row" style="gap:6px;margin-top:8px;flex-wrap:wrap"><span class="st ' + (time.state === 'blocked' || time.paused ? 'flame' : 'ok') + '">' + esc(time.paused ? 'paused' : time.state) + '</span><span class="muted">' + (time.remaining_minutes != null ? time.remaining_minutes + ' min left today' : 'no daily limit') + '</span><span class="sp"></span>' + (can ? '<button class="btn sm" data-bonus>+30 min today</button><button class="btn sm ' + (time.paused ? 'pri' : '') + '" data-pause="' + (time.paused ? 'resume' : 'pause') + '" data-testid="pause">' + ic('pause', 'sm') + (time.paused ? 'Resume internet' : 'Pause internet') + '</button>' : '') + '</div>' : ''), (ex.time.policies || []).length ? '' : 'No time limit exists yet. <a class="tile-link" href="/devices/time">Create one</a>');
        }
        if (ex.dns) {
          var dpol = (ex.dns.policies || []).filter(function (p) { return (p.devices || []).indexOf(s.name) >= 0; })[0];
          h += section('DNS policy', sel('dvdns', [['', 'Same as its group']].concat((ex.dns.policies || []).map(function (p) { return [p.id, p.name]; })), dpol ? dpol.id : '', !can), 'Decides which websites this device can look up. <a class="tile-link" href="/devices/dns">DNS policy</a>');
        }
      } else if (!s && ex && ex.seg) {
        var disc = (ex.disc || []).filter(function (x) { return String(x.mac).toLowerCase() === d.mac; })[0];
        h += section('Group', can && disc ? sel('dvgroup', [['', 'Choose a group…']].concat((ex.seg.groups || []).map(function (g) { return [g.name, g.name]; })), '') + ' <button class="btn" data-adopt data-testid="adopt">Add to group</button>' : '<span class="muted">' + (disc ? 'Your account cannot change groups.' : 'This device is not on a network that can be isolated, so it has no group.') + '</span>', 'Groups let you isolate it, limit its time or filter its DNS.');
      }
    }
    return h;
  }
  function openDrawer(mac) {
    var d = byMac(mac); if (!d) return; st.open = mac; ex = null;
    var h = P.modal('<div class="dh">' + ic(D.icon(d), 'lg') + '<div class="grow"><h2 id="dvtitle">' + esc(d.name) + '</h2></div>' + (can ? '<button class="btn sm" data-rename>' + ic('edit', 'sm') + 'Rename</button>' : '') + '<button class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div><div class="db" id="dvdb"><div class="muted">Loading…</div></div><div class="df" id="dvdf"></div>', { drawer: true, label: 'Device ' + d.name, testid: 'dev-drawer', onclose: function () { st.open = null; } });
    st.drawer = h; readExtras().then(drawerRefresh);
    var rn = $('[data-rename]', h.el); if (rn) rn.onclick = function () { var t = $('#dvtitle', h.el); D.rename(mac, byMac(mac).name, function () { refresh(); }, t); };
  }
  function drawerRefresh() {
    var d = byMac(st.open), h = st.drawer; if (!d || !h || !$('#dvdb', h.el)) return; var db = $('#dvdb', h.el);
    var keep = document.activeElement && document.activeElement.id; db.innerHTML = drawerBody(d); var t = $('#dvtitle', h.el); if (t && t.tagName === 'H2') t.textContent = d.name;
    var df = $('#dvdf', h.el), s = d.seg; df.innerHTML = can && s ? (s.state === 'revoked' ? '<button class="btn" data-unblock>Allow again</button>' : '<button class="btn danger" data-block data-testid="block">' + ic('ban', 'sm') + 'Block this device</button>') : '';
    chart(d); wireDrawer(d); if (keep) { var k = document.getElementById(keep); k && k.focus(); }
  }
  function chart(d) {
    var el = $('#dvchart'); if (!el || !d.ips || !d.ips.length || d.up_24h == null) return;
    D.get('/api/insights/devices/' + encodeURIComponent(d.ips[0]) + '?window=24h').then(function (r) {
      var el2 = $('#dvchart'); if (!el2 || !r.ok || !r.data.timeline) return; var tl = r.data.timeline, M = function (b) { return b * 8 / 3600 / 1e6; };
      el2.innerHTML = '<div class="muted" style="font-size:12px;margin-bottom:4px">Last 24 hours, average Mb/s per hour</div><div id="dvc"></div>';
      P.chart($('#dvc'), { kind: 'area', series: [{ name: 'Down', col: 'var(--s1)', vals: tl.map(function (x) { return M(x.down_bytes); }) }, { name: 'Up', col: 'var(--s3)', vals: tl.map(function (x) { return M(x.up_bytes); }) }], labels: ['−24 h', 'now'], unit: 'Mb/s', h: 120, aria: 'Traffic of ' + d.name + ' over 24 hours', when: function (i, n) { return (n - 1 - i) + ' h ago'; } });
    });
  }
  function save(url, o, what, then) { return P.stage(url, o).then(function (r) { if (!r.ok) { D.fail(r, what); return drawerRefresh(); } return (then ? then() : readExtras()).then(function () { return refresh(); }); }); }
  function wireDrawer(d) {
    var h = st.drawer, s = d.seg, onc = function (sel2, fn) { var e = $(sel2, h.el); if (e) e.addEventListener('click', fn); }, onch = function (sel2, fn) { var e = $(sel2, h.el); if (e) e.addEventListener('change', fn); };
    onc('[data-keepip]', function () { var p = poolFor(d); save('/api/dhcp/pools/' + p.id + '/static', { method: 'POST', body: { mac: d.mac, ip: d.ip, hostname: d.hostname || undefined, description: d.name }, label: d.name + ' keeps ' + d.ip, done: d.name + ' will always get ' + d.ip }, 'keep this address'); });
    onch('#dvgroup', function (e) { if (!s) return; save('/api/segmentation/devices/' + s.id, { method: 'PUT', body: { group: e.target.value }, label: 'Move ' + d.name + ' to ' + e.target.value, done: d.name + ' is now in ' + e.target.value }, 'change the group'); });
    onc('[data-adopt]', function () { var g = $('#dvgroup', h.el).value; if (!g) { PK.toast('Choose a group first.', { kind: 'warn' }); return; } var disc = (ex.disc || []).filter(function (x) { return String(x.mac).toLowerCase() === d.mac; })[0]; save('/api/segmentation/discovered/' + encodeURIComponent(d.mac) + '/adopt', { method: 'POST', body: { name: d.name, group: g, segment: disc && disc.segment }, label: 'Add ' + d.name + ' to ' + g, done: d.name + ' is now in ' + g }, 'add this device to a group'); });
    onch('#dvtime', function (e) { var v = e.target.value; save('/api/segmentation/time/assign', { method: 'POST', body: { kind: 'device', id: s.id, policy_id: v === '' ? null : +v }, label: 'Time limit for ' + d.name, done: v === '' ? 'Time limit removed' : 'Time limit set' }, 'change the time limit'); });
    onch('#dvdns', function (e) { var v = e.target.value; save('/api/segmentation/dns/assign', { method: 'POST', body: { kind: 'device', id: s.id, policy_id: v === '' ? null : +v }, label: 'DNS policy for ' + d.name, done: v === '' ? 'DNS policy removed: it follows its group' : 'DNS policy set' }, 'change the DNS policy'); });
    onc('[data-bonus]', function () { save('/api/segmentation/devices/' + s.id + '/time/bonus', { method: 'POST', body: { minutes: 30 }, label: '+30 min for ' + d.name, done: '30 more minutes today for ' + d.name }, 'add time'); });
    var pz = $('[data-pause]', h.el); if (pz) pz.addEventListener('click', function () { var act = pz.dataset.pause; save('/api/segmentation/devices/' + s.id + '/time/' + act, { method: 'POST', label: (act === 'pause' ? 'Pause ' : 'Resume ') + d.name, done: act === 'pause' ? d.name + ' has no internet until you resume' : d.name + ' is back online' }, act + ' the internet'); });
    onc('[data-block]', function () { PK.confirm({ title: 'Block ' + d.name + '?', body: 'It loses its network access at once, including connections already open. You can allow it again from this panel.', ok: 'Block', danger: true }).then(function (y) { if (y) save('/api/segmentation/devices/' + s.id + '/revoke', { method: 'POST', label: 'Block ' + d.name, done: d.name + ' is blocked' }, 'block this device'); }); });
    onc('[data-unblock]', function () { PK.confirm({ title: 'Allow ' + d.name + ' again?', body: 'Its record is removed; the device is then seen as new and you can put it in a group.', ok: 'Allow again' }).then(function (y) { if (y) save('/api/segmentation/devices/' + s.id, { method: 'DELETE', label: 'Allow ' + d.name + ' again', done: d.name + ' may connect again' }, 'allow this device'); }); });
  }

  if (!st.data) { D.get('/api/v1/ui/dev/devices').then(function (r) { if (r.ok) { st.data = r.data; frame(); } else D.err(root, 'the device list', function () { location.reload(); }); }); } else frame();
  PK.palette.register([{ group: 'Pages', title: 'Devices', icon: 'laptop', href: '/devices', words: 'devices clients names who is on my network' }, { group: 'Actions', title: 'Rename a device', icon: 'edit', run: function () { location.href = '/devices'; }, words: 'rename device name' }]);
  PK.palette.provider(function (q) { q = q.toLowerCase(); return (st.data && st.data.devices || []).filter(function (d) { return (d.name + ' ' + (d.ips || []).join(' ') + ' ' + d.mac).toLowerCase().indexOf(q) >= 0; }).slice(0, 6).map(function (d) { return { group: 'Devices', title: d.name, sub: (d.ip || '') + ' · ' + d.mac, icon: D.icon(d), run: function () { openDrawer(d.mac); } }; }); });
  PK.shortcuts.go('d', 'Devices', '/devices');
  pollNow();
  PK.live.start({ url: '/api/v1/ui/dev/devices', every: 10, onData: function (d) { st.data = d; var s = $('.ph .sub'); if (s) s.textContent = sub(); if (!st.renaming) body(); } });
})();
