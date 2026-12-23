/* Traffic: who uses the bandwidth. History is what the router measured (per-connection byte counters summed per
 * hour and per address); a device row shows the name the router knows, not just its address. Nothing is drawn
 * for a period the router did not measure. */
(function () {
  'use strict';
  var P = PK, D = window.DEV, esc = P.esc, ic = P.ic, $ = P.$, boot = D.boot('trf'), root = D.root('trf');
  var WIN = [['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days']], st = { w: localStorage.getItem('pk-trf-win') || '24h', names: {} };
  if (!WIN.some(function (x) { return x[0] === st.w; })) st.w = '24h';
  var region = (function () { try { return new Intl.DisplayNames([navigator.language || 'en'], { type: 'region' }); } catch (e) { return null; } })();
  var cc = function (c) { if (!c || c === '--') return 'Other / unknown'; try { return (region && region.of(c)) || c; } catch (e) { return c; } };
  function rowsOf(list, label, val, col, href, max) {
    return (list || []).map(function (r) { var v = val(r); return '<' + (href ? 'a href="' + esc(href(r)) + '"' : 'div') + ' class="top-row"><span class="nm trunc" title="' + esc(label(r)) + '">' + esc(label(r)) + '</span><span class="bar"><i style="width:' + Math.max(2, Math.round(v / (max || 1) * 100)) + '%;background:' + col + '"></i></span><b class="mono" style="width:78px;text-align:right">' + esc(P.bytes(v)) + '</b></' + (href ? 'a' : 'div') + '>'; }).join('');
  }
  function names(devs) { st.names = {}; (devs.devices || []).forEach(function (d) { (d.ips || []).forEach(function (ip) { st.names[ip] = d; }); }); }
  function none(why) {
    var a = boot.accounting;
    return '<div class="card">' + P.empty('chart', 'No traffic recorded for this period yet', why || (a === 'unavailable' ? 'Connection tracking is not loaded on this router, so there is nothing to count. It loads with the first firewall rule that tracks connections.' : a === 'off' ? 'Byte counting was off; the router switches it on by itself within a minute. Counting starts from then; earlier traffic cannot be recovered.' : 'The router records bytes once an hour. Use the network for a while and come back; the first figures appear within about a minute of activity.'), '<a class="btn" href="/traffic/live">Live now</a> <a class="btn" href="/traffic/settings">Settings</a>') + '</div>';
  }
  function draw(tl, devs, cs, as) {
    var rows = (devs.rows || []), tot = tl.reduce(function (a, x) { return a + x.up_bytes + x.down_bytes; }, 0);
    root.innerHTML = D.head('traffic', 'Traffic', tot ? P.bytes(tot) + ' in the last ' + WIN.filter(function (x) { return x[0] === st.w; })[0][1] + ' · measured by this router' : 'Nothing recorded yet', '<div class="seg" role="group" aria-label="Period" data-testid="window">' + WIN.map(function (x) { return '<button data-w="' + x[0] + '" class="' + (st.w === x[0] ? 'on' : '') + '" aria-pressed="' + (st.w === x[0]) + '">' + x[1] + '</button>'; }).join('') + '</div>', boot);
    if (!tot && !rows.length) { root.insertAdjacentHTML('beforeend', none()); wire(); return; }
    var M = function (b) { return b * 8 / 3600 / 1e6; }, n = tl.length, step = 3600;
    root.insertAdjacentHTML('beforeend', '<div class="card" data-testid="bw-card"><div class="ch">Bandwidth<span class="sub">average Mb/s per hour</span><span class="sp"></span><div class="legend"><span><i class="sw" style="background:var(--s1)"></i>Download</span><span><i class="sw" style="background:var(--s3)"></i>Upload</span></div></div><div class="cb"><div id="trchart"></div></div></div>'
      + '<div class="grid g2" style="margin-top:12px"><div class="card" data-testid="top-devices"><div class="ch">Heaviest devices</div><div class="cb" id="topdev"></div></div><div class="card"><div class="ch">Where it goes</div><div class="cb" id="where"></div></div></div>');
    P.chart($('#trchart'), { kind: 'area', series: [{ name: 'Download', col: 'var(--s1)', vals: tl.map(function (x) { return M(x.down_bytes); }) }, { name: 'Upload', col: 'var(--s3)', vals: tl.map(function (x) { return M(x.up_bytes); }) }], labels: [D.when(tl[0] && tl[0].bucket), 'now'], unit: 'Mb/s', h: 190, aria: 'Bandwidth over the last ' + st.w, when: function (i) { return D.when(tl[i].bucket); } });
    var mx = rows.length ? rows[0].bytes : 1;
    $('#topdev').innerHTML = rows.length ? rowsOf(rows.slice(0, 10), function (r) { var d = st.names[r.ip]; return d ? d.name : (r.device || r.ip); }, function (r) { return r.bytes; }, 'var(--s1)', function () { return '/devices'; }, mx) + (function (n) { return n ? '<div class="hint">' + n + (n === 1 ? ' of these addresses has' : ' of these addresses have') + ' no known device (they left, or never asked this router for an address).</div>' : ''; })(rows.filter(function (r) { return !st.names[r.ip] && !r.device; }).length) : '<div class="hint">No per-device figures yet.</div>';
    var cmx = cs.rows && cs.rows.length ? cs.rows[0].bytes : 1, amx = as.rows && as.rows.length ? as.rows[0].bytes : 1;
    $('#where').innerHTML = '<div class="muted" style="font-size:12px;margin-bottom:4px">Companies (by network owner)</div>' + (as.rows && as.rows.length ? rowsOf(as.rows.slice(0, 6), function (r) { return r.org || ('AS' + r.asn); }, function (r) { return r.bytes; }, 'var(--s2)', null, amx) : '<div class="hint">' + (as.databases && as.databases.some(function (d) { return d.name && /asn/i.test(d.name) && !d.present; }) ? 'The company database is not loaded yet.' : 'No data.') + '</div>') + '<div class="muted" style="font-size:12px;margin:10px 0 4px">Countries</div>' + (cs.rows && cs.rows.length ? rowsOf(cs.rows.slice(0, 6), function (r) { return cc(r.country); }, function (r) { return r.bytes; }, 'var(--s5)', null, cmx) : '<div class="hint">No data.</div>') + '<div class="hint">By website name: not available. The router sees addresses and network owners, not the names behind them.</div>';
    wire();
  }
  function wire() { root.querySelectorAll('[data-w]').forEach(function (b) { b.onclick = function () { st.w = b.dataset.w; localStorage.setItem('pk-trf-win', st.w); load(); }; }); }
  function load() {
    var g = function (u) { return D.get(u).then(function (r) { if (r.status === 401) { location.href = '/login?next=/traffic'; } return r.ok ? r.data : null; }); }, w = '?window=' + st.w;
    Promise.all([g('/api/insights/timeline' + w), g('/api/insights/devices' + w + '&limit=50'), g('/api/insights/countries' + w + '&limit=8'), g('/api/insights/asns' + w + '&limit=8'), g('/api/v1/ui/dev/devices')]).then(function (a) {
      if (!a[0] || !a[1]) { D.err(root, 'the traffic history', load); return; }
      names(a[4] || {}); draw(a[0].points || [], a[1], a[2] || {}, a[3] || {});
    });
  }
  load();
  PK.palette.register([{ group: 'Pages', title: 'Traffic: who uses the bandwidth', icon: 'chart', href: '/traffic', words: 'traffic bandwidth history usage top talkers insights' }]);
  PK.shortcuts.go('t', 'Traffic', '/traffic');
})();
