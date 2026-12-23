/* Live traffic: what is moving right now. Rates are the change of the router's own counters between two looks
 * (interfaces: kernel byte counters; devices: per-connection byte counters), so the first look has nothing to
 * compare with. The chart holds samples since this page opened, and says so. The 24 h chart below it is the
 * router's own 5-minute averages. */
(function () {
  'use strict';
  var P = PK, D = window.DEV, esc = P.esc, ic = P.ic, $ = P.$, boot = D.boot('live'), root = D.root('live');
  var COLS = ['var(--s1)', 'var(--s2)', 'var(--s3)', 'var(--s5)', 'var(--s7)', 'var(--other)'], MAXN = 90, hist = { t: [], by: {} }, lastLive = null, lastIns = null;
  function take(rates, now) {
    hist.t.push(now); (rates || []).forEach(function (r) { hist.by[r.name] = hist.by[r.name] || []; });
    Object.keys(hist.by).forEach(function (n) { var r = (rates || []).filter(function (x) { return x.name === n; })[0]; hist.by[n].push(r ? (r.rx + r.tx) * 8 / 1e6 : 0); });
    if (hist.t.length > MAXN) { hist.t.shift(); Object.keys(hist.by).forEach(function (n) { hist.by[n].shift(); }); }
    Object.keys(hist.by).forEach(function (n) { while (hist.by[n].length < hist.t.length) hist.by[n].unshift(0); });
  }
  function frame() {
    root.innerHTML = D.head('traffic', 'Live traffic', 'What is moving right now · refreshes every 3 seconds', '', boot)
      + '<div id="acct"></div><div class="grid g2"><div class="card" data-testid="if-card"><div class="ch">Ports<span class="sub">since you opened this page</span></div><div class="cb"><div id="ifchart"></div><div class="legend" id="iflegend" style="margin:4px 0 8px"></div><div id="ifnow"></div></div></div>'
      + '<div class="card" data-testid="dev-now"><div class="ch">Devices right now</div><div class="cb" id="devnow"><div class="hint">Taking the first reading…</div></div></div></div>'
      + '<div class="grid g2" style="margin-top:12px"><div class="card"><div class="ch">Busiest connections<span class="sub">bytes so far, tracked connections</span></div><div class="cb" id="conn"><div class="hint">Reading the connection table…</div></div></div>'
      + '<div class="card"><div class="ch">Ports over the last 24 hours<span class="sub">router’s 5-minute averages</span></div><div class="cb"><div id="hist24"></div></div></div></div>';
  }
  function acct(l) {
    var a = $('#acct'); if (!a) return; var s = l && l.accounting;
    a.innerHTML = s === 'off' ? P.banner('info', ic('alert', 'sm') + '<span>Per-device byte counting is off at the moment; the router turns it on by itself. Device rates appear once it is on.</span>') : s === 'unavailable' ? P.banner('warn', ic('alert', 'sm') + '<span>Connection tracking is not loaded, so per-device rates cannot be measured on this router yet.</span>') : '';
  }
  function ports(o) {
    var names = Object.keys(hist.by), cur = (o.rates || []).slice().sort(function (a, b) { return (b.rx + b.tx) - (a.rx + a.tx); }), mx = cur.length ? (cur[0].rx + cur[0].tx) || 1 : 1, role = {};
    (o.interfaces || []).forEach(function (i) { role[i.name] = i.role; });
    $('#iflegend').innerHTML = names.map(function (n, i) { return '<span><i class="sw" style="background:' + COLS[i % COLS.length] + '"></i>' + esc(n) + '</span>'; }).join('');
    $('#ifnow').innerHTML = cur.map(function (r) { var t = r.rx + r.tx; return '<div class="top-row"><span class="nm trunc">' + esc(r.name) + (role[r.name] ? ' <span class="faint">' + esc(role[r.name]) + '</span>' : '') + '</span><span class="bar"><i style="width:' + Math.max(2, Math.round(t / mx * 100)) + '%;background:' + COLS[names.indexOf(r.name) % COLS.length] + '"></i></span><b class="num mono" style="width:auto!important;min-width:170px;flex:none;text-align:right">↓ ' + P.fmt(r.rx * 8 / 1e6) + ' ↑ ' + P.fmt(r.tx * 8 / 1e6) + ' Mb/s</b></div>'; }).join('') || '<div class="hint">No interface counters yet.</div>';
    P.chart($('#ifchart'), { kind: 'area', series: names.map(function (n, i) { return { name: n, col: COLS[i % COLS.length], vals: hist.by[n] }; }), labels: ['', 'now'], unit: 'Mb/s', h: 150, aria: 'Traffic by port since this page was opened', when: function (i, n) { return P.ago(hist.t[n - 1] - hist.t[i]) + ' ago'; } });
  }
  function devs(l) {
    var el = $('#devnow'); if (!el) return; acct(l);
    if (!l.conntrack) { el.innerHTML = P.errorState('Cannot read the connection table', 'This router did not let the page read /proc/net/nf_conntrack, so there are no per-device rates. Ports above still work.'); return; }
    if (!l.ready) { el.innerHTML = '<div class="hint">' + (l.accounting === 'on' ? 'Taking the first reading; rates show after the second look, in a few seconds.' : 'Not measured: byte counters are ' + (l.accounting === 'off' ? 'off (the router is switching them on)' : 'unavailable') + '.') + '</div>'; return; }
    var rows = (l.devices || []).filter(function (d) { return d.up_bps + d.down_bps > 0; }).slice(0, 8), mx = rows.length ? rows[0].up_bps + rows[0].down_bps : 1;
    el.innerHTML = rows.length ? rows.map(function (d) { var t = d.up_bps + d.down_bps; return '<a class="top-row" href="/devices"><span class="nm trunc" title="' + esc(d.ip) + '">' + esc(d.name || d.ip) + '</span><span class="bar"><i style="width:' + Math.max(2, Math.round(t / mx * 100)) + '%;background:var(--s1)"></i></span><b class="num mono" style="width:auto!important;min-width:170px;flex:none;text-align:right">↓ ' + esc(D.bps(d.down_bps)) + ' ↑ ' + esc(D.bps(d.up_bps)) + '</b></a>'; }).join('') + '<div class="hint">Averaged over the last ' + Math.round(l.interval_secs) + ' s.</div>' : '<div class="hint">Nothing is moving right now.</div>';
  }
  function conn(i) {
    var el = $('#conn'); if (!el) return; if (i.error) { el.innerHTML = P.errorState('Cannot read the connection table', String(i.error)); return; }
    if (!i.accounting) { el.innerHTML = '<div class="hint">' + (i.flows || 0) + ' connections tracked, but byte counters were off when they started, so their sizes are unknown.</div>'; return; }
    var h = i.top_hosts || [], mx = h.length ? h[0].bytes || 1 : 1;
    el.innerHTML = '<div class="muted" style="font-size:12px;margin-bottom:4px">' + i.flows + ' connections tracked</div>' + (h.map(function (x) { return '<div class="top-row"><span class="nm trunc mono">' + esc(x.host) + '</span><span class="bar"><i style="width:' + Math.max(2, Math.round(x.bytes / mx * 100)) + '%;background:var(--s2)"></i></span><b class="mono" style="width:90px;text-align:right">' + esc(P.bytes(x.bytes)) + '</b></div>'; }).join('') || '<div class="hint">No connections.</div>') + '<div class="muted" style="font-size:12px;margin:10px 0 4px">Services</div>' + ((i.top_services || []).slice(0, 5).map(function (x) { return '<div class="row" style="height:24px;gap:8px"><span class="grow trunc">' + esc((x.name || (x.proto + '/' + x.port))) + ' <span class="faint">' + esc(x.proto) + (x.port ? '/' + x.port : '') + '</span></span><span class="mono muted">' + esc(P.bytes(x.bytes)) + '</span></div>'; }).join('') || '<div class="hint">None.</div>');
  }
  function h24() {
    D.get('/api/stats/history?hours=24').then(function (r) {
      var el = $('#hist24'); if (!el) return; var m = r.ok && r.data && r.data.metrics || {}, names = Object.keys(m).filter(function (k) { return /^(rx|tx):/.test(k); });
      var ifs = {}; names.forEach(function (k) { ifs[k.slice(3)] = 1; }); ifs = Object.keys(ifs).filter(function (n) { return n !== 'lo'; });
      if (!r.ok) { el.innerHTML = P.errorState('Could not load the history', 'The router did not answer. Nothing was changed.'); return; }
      var n0 = ifs.length ? Math.max.apply(0, ifs.map(function (n) { return (m['rx:' + n] || []).length; })) : 0;
      if (n0 < 2) { el.innerHTML = P.empty('chart', 'Not enough history yet', 'The router stores a 5-minute average per port. The chart appears after about ten minutes of running.'); return; }
      var ref = ifs.map(function (n) { return m['rx:' + n] || []; }).sort(function (a, b) { return b.length - a.length; })[0];
      var series = ifs.map(function (n, i) { var rx = m['rx:' + n] || [], tx = m['tx:' + n] || [], by = {}; rx.forEach(function (p) { by[p.ts] = (by[p.ts] || 0) + p.value; }); tx.forEach(function (p) { by[p.ts] = (by[p.ts] || 0) + p.value; }); return { name: n, col: COLS[i % COLS.length], vals: ref.map(function (p) { return (by[p.ts] || 0) / 1e6; }) }; });
      el.innerHTML = '<div id="h24c"></div><div class="legend" style="margin-top:4px">' + series.map(function (s) { return '<span><i class="sw" style="background:' + s.col + '"></i>' + esc(s.name) + '</span>'; }).join('') + '</div>';
      P.chart($('#h24c'), { kind: 'area', series: series, labels: [D.when(ref[0].ts), 'now'], unit: 'Mb/s', h: 150, aria: 'Port throughput over 24 hours', when: function (i) { return D.when(ref[i].ts); } });
    });
  }
  frame(); h24();
  function pollLive() { Promise.all([D.get('/api/v1/ui/overview'), D.get('/api/v1/ui/dev/live')]).then(function (a) { if (a[0].status === 401) { location.href = '/login?next=/traffic/live'; return; } if (a[0].ok) { take(a[0].data.rates, a[0].data.now); ports(a[0].data); } if (a[1].ok) devs(a[1].data); }).then(function () { setTimeout(pollLive, 3000); }); }
  function pollIns() { D.get('/api/insights').then(function (r) { if (r.ok) conn(r.data); }).then(function () { setTimeout(pollIns, 10000); }); }
  pollLive(); pollIns();
  PK.palette.register([{ group: 'Pages', title: 'Live traffic', icon: 'pulse', href: '/traffic/live', words: 'monitoring live rates throughput connections bandwidth now' }]);
})();
