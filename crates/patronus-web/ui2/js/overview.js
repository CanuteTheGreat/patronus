/* Overview: what the router can say about itself right now. Every figure is read from the router; what it
 * cannot say (device counts, block counts, per-network history) is not drawn. The traffic chart holds the
 * samples taken while this page has been open, and says so. */
(function () {
  'use strict';
  var P = PK, $ = P.$, esc = P.esc, ic = P.ic, root = $('#ov'), MAXN = 100, hist = { t: [], by: {} }, last = null;
  var COLS = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s5)', 'var(--s7)', 'var(--other)'];
  var Mb = function (bps) { return bps * 8 / 1e6; };
  var ago = function (at) { var d = new Date(at * 1000); return d.toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }); };
  function take(d) {
    hist.t.push(d.now); (d.rates || []).forEach(function (r) { (hist.by[r.name] = hist.by[r.name] || []); });
    Object.keys(hist.by).forEach(function (n) { var r = (d.rates || []).filter(function (x) { return x.name === n; })[0]; hist.by[n].push(r ? Mb(r.rx + r.tx) : 0); });
    if (hist.t.length > MAXN) { hist.t.shift(); Object.keys(hist.by).forEach(function (n) { hist.by[n].shift(); }); }
    Object.keys(hist.by).forEach(function (n) { while (hist.by[n].length < hist.t.length) hist.by[n].unshift(0); });
  }
  function hero(d) {
    var noRoute = !d.route || !d.route.via, bad = d.alerts.length, up = d.interfaces.filter(function (i) { return i.up; }).length;
    var kind = noRoute || bad ? 'warn' : '', title = noRoute ? 'No route to the internet' : bad ? (bad === 1 ? 'One thing needs a look' : bad + ' things need a look') : 'No problems found';
    var sub = noRoute ? 'This router has no default route, so nothing can leave it. Check the Internet port and its cable.' : 'Default route via ' + d.route.via + ' on ' + d.route.dev + ' · ' + (d.checks.total - d.checks.failed) + ' of ' + d.checks.total + ' setup checks pass · up ' + P.ago(d.uptime_secs * 1000);
    var mini = function (href, big, small, sub2) { return '<a class="mini" href="' + href + '"><b>' + big + (small ? '<span class="faint" style="font-size:13px"> / ' + small + '</span>' : '') + '</b><span>' + sub2 + '</span></a>'; };
    var m = mini('/interfaces', up, d.interfaces.length, 'ports up');
    if (d.vpn.built) m += mini('/vpn', d.vpn.errors.length && !d.vpn.connections ? '?' : d.vpn.connections, '', 'VPN connected');
    if (d.dhcp_leases != null) m += mini('/dhcp', d.dhcp_leases, '', 'DHCP leases');
    if (d.rules != null) m += mini('/firewall', d.rules, '', 'active rules');
    m += '<div class="mini" title="Load averages over 1, 5 and 15 minutes"><b>' + P.fmt(d.stats.load[0]) + '</b><span>load · ' + Math.round(d.stats.mem) + '% memory</span></div>';
    return '<div class="hero ' + kind + '" data-testid="hero"><div class="ico">' + ic(kind ? 'alert' : 'check', 'lg') + '</div><div><h2>' + esc(title) + '</h2><div class="muted">' + esc(sub) + '</div></div><span class="sp"></span>' + m + '</div>';
  }
  function traffic(d) {
    var names = Object.keys(hist.by), cur = (d.rates || []).slice().sort(function (a, b) { return (b.rx + b.tx) - (a.rx + a.tx); }), mx = cur.length ? (cur[0].rx + cur[0].tx) || 1 : 1;
    var role = {}; d.interfaces.forEach(function (i) { role[i.name] = i.role; });
    var legend = names.map(function (n, i) { return '<span><i class="sw" style="background:' + COLS[i % COLS.length] + '"></i>' + esc(n) + '</span>'; }).join('');
    var rows = cur.map(function (r, i) { var tot = r.rx + r.tx; return '<a class="top-row" href="/monitoring"><span class="nm trunc">' + esc(r.name) + (role[r.name] ? ' <span class="faint">' + esc(role[r.name]) + '</span>' : '') + '</span><span class="bar"><i style="width:' + Math.max(2, Math.round(tot / mx * 100)) + '%;background:' + COLS[names.indexOf(r.name) % COLS.length] + '"></i></span><b class="num mono" style="width:150px;text-align:right">↓ ' + P.fmt(Mb(r.rx)) + ' ↑ ' + P.fmt(Mb(r.tx)) + ' Mb/s</b></a>'; }).join('');
    return '<div class="card bwcard" style="grid-row:span 2" data-testid="traffic-card"><div class="ch">Traffic by port<span class="sub">since you opened this page</span></div><div class="cb"><div id="bwchart" style="min-height:176px"></div><div class="legend" style="margin:4px 0 10px">' + legend + '</div><div class="muted" style="font-size:11.5px;margin-bottom:4px">Right now</div>' + (rows || '<div class="hint">No interface counters yet.</div>') + '<div class="hint" style="margin-top:8px"><a class="tile-link" href="/monitoring">Live traffic and connections</a></div></div></div>';
  }
  function attn(d) {
    var rows = d.alerts.map(function (a) { return '<div class="attn" data-testid="alert"><i class="dot warn"></i><div class="grow"><b>' + esc(a.title) + '</b> <span class="muted">· ' + esc(a.detail) + '</span>' + (a.fix ? '<div class="hint">Fix: ' + esc(a.fix) + '</div>' : '') + '</div></div>'; }).join('');
    return '<div class="card"><div class="ch">' + ic('alert', 'sm') + 'Needs a look<span class="sub">' + (d.alerts.length ? d.alerts.length + (d.alerts.length === 1 ? ' thing' : ' things') : '') + '</span></div>' + (rows || '<div class="attn"><i class="dot up"></i><div class="grow">Nothing needs a look. ' + (d.checks.total - d.checks.failed) + ' of ' + d.checks.total + ' setup checks pass.</div></div>') + '</div>';
  }
  function changes(d) {
    var rows = d.changes.map(function (c) { return '<div class="chg"><span class="who" title="' + esc(c.user || '') + '">' + esc((c.user || '?')[0].toUpperCase()) + '</span><div class="grow trunc" title="' + esc(c.summary) + '">' + esc(c.summary) + '</div><span class="faint nowrap">' + esc(ago(c.at)) + '</span></div>'; }).join('');
    return '<div class="card"><div class="ch">' + ic('undo', 'sm') + 'What changed lately<span class="sp"></span><a class="tile-link" href="/system">All history</a></div>' + (rows || '<div class="chg"><div class="grow muted">No configuration changes recorded yet.</div></div>') + '</div>';
  }
  function ports(d) {
    var rows = d.interfaces.map(function (i) { return '<a class="row grow" href="/interfaces" style="gap:10px;min-width:220px"><i class="dot ' + (i.up ? 'up' : 'down') + '"></i><div class="grow"><b>' + esc(i.name) + '</b>' + (i.role ? ' ' + P.pill('info', i.role.toUpperCase()) : '') + '<div class="muted mono" style="font-size:12px">' + esc(i.link) + (i.addrs && i.addrs.length ? ' · ' + esc([].concat(i.addrs).join(', ')) : '') + '</div></div></a>'; }).join('');
    var svc = d.services.map(function (s) { return P.pill(s.running ? 'ok' : '', s.name + (s.running ? '' : ': ' + String(s.status).toLowerCase())); }).join(' ');
    return '<div class="grid g2" style="margin-top:12px"><div class="card pad row wrap" style="gap:16px" data-testid="ports-card">' + (rows || '<span class="muted">No network ports reported.</span>') + '</div><div class="card pad" data-testid="services-card"><div class="muted" style="font-size:12px;margin-bottom:6px">Services</div><div class="row wrap" style="gap:6px">' + (svc || '<span class="muted">The service list is not available.</span>') + '</div><div class="hint">CPU ' + Math.round(d.stats.cpu) + '% · memory ' + Math.round(d.stats.mem) + '% · disk ' + Math.round(d.stats.disk) + '%</div></div></div>';
  }
  function draw(d) {
    last = d; take(d);
    root.removeAttribute('aria-busy');
    root.innerHTML = hero(d) + '<div class="ov-grid" style="margin-top:12px">' + traffic(d) + attn(d) + changes(d) + '</div>' + ports(d);
    var names = Object.keys(hist.by);
    var el = $('#bwchart'); if (el) P.chart(el, { kind: 'area', series: names.map(function (n, i) { return { name: n, col: COLS[i % COLS.length], vals: hist.by[n] }; }), labels: ['', 'now'], unit: 'Mb/s', aria: 'Traffic by port since this page was opened', when: function (i, n) { return P.ago((hist.t[n - 1] - hist.t[i])) + ' ago'; } });
  }
  var first = $('#ov-data'); if (first) draw(JSON.parse(first.textContent));
  function poll() { P.api.json('/api/v1/ui/overview').then(function (r) { if (r.status === 401) { location.href = '/login'; return; } if (r.ok && r.data) draw(r.data); }).then(function () { setTimeout(poll, 3000); }); }
  setTimeout(poll, 3000);
})();
