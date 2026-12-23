/* Internet quality: for each uplink (gateway) the state now, delay and loss over time, availability, outages, and the
 * checks the router uses. Everything is the router's own measurement (one probe a minute by default). */
(function () {
  'use strict';
  var P = PK, D = window.DEV, esc = P.esc, ic = P.ic, $ = P.$, boot = D.boot('upl'), root = D.root('upl'), can = D.can(boot);
  var W = [['24h', '24 hours'], ['7d', '7 days']], st = { w: '24h' }, STATE = { online: ['ok', 'Online'], latency: ['warn', 'Slow'], loss: ['warn', 'Losing packets'], down: ['bad', 'Down'] };
  var pct = function (v) { return v == null ? '—' : P.fmt(v) + '%'; }, ms = function (v) { return v == null ? '—' : P.fmt(v) + ' ms'; };
  function load() {
    var g = function (u) { return D.get(u).then(function (r) { if (r.status === 401) location.href = '/login?next=/traffic/internet'; return r.ok ? r.data : null; }); };
    Promise.all([g('/api/uplinks/status'), g('/api/uplinks/sla?window=' + st.w), g('/api/uplinks/outages?window=' + (st.w === '24h' ? '24h' : '7d')), g('/api/uplinks/health?since=' + st.w + '&points=120'), g('/api/uplinks/probes')]).then(function (a) {
      if (!a[0]) { D.err(root, 'the internet quality', load); return; } draw(a[0], a[1] || { sla: [] }, a[2] || { outages: [] }, a[3] || { samples: [] }, a[4] || { rows: [] });
    });
  }
  function gwCard(g, sla, health) {
    var s = STATE[g.state] || ['', g.state || 'unknown'], r = (sla.sla || []).filter(function (x) { return x.gateway === g.name; })[0] || {};
    var pts = (health.samples || []).filter(function (x) { return x.gateway === g.name; });
    return '<div class="card" data-testid="gw-card" style="margin-bottom:12px"><div class="ch"><i class="dot ' + (g.state === 'online' ? 'up' : g.state === 'down' ? 'down' : 'warn') + '"></i> ' + esc(g.name) + ' <span class="faint">' + esc(g.dev || g.interface || '') + '</span>' + P.pill(s[0], s[1]) + (g.active_in_groups && g.active_in_groups.length ? ' ' + P.pill('info', 'carrying traffic') : '') + '<span class="sp"></span><span class="muted">' + (g.since ? 'since ' + esc(D.when(g.since)) : '') + '</span></div><div class="cb">'
      + (g.detail ? '<div class="hint" style="margin:0 0 8px">' + esc(g.detail) + '</div>' : '')
      + '<div class="row wrap" style="gap:24px;margin-bottom:8px"><div><div class="muted" style="font-size:12px">Delay now</div><b class="mono">' + ms(g.rtt_ms) + '</b></div><div><div class="muted" style="font-size:12px">Loss now</div><b class="mono">' + pct(g.loss_pct) + '</b></div><div><div class="muted" style="font-size:12px">Available (' + W.filter(function (x) { return x[0] === st.w; })[0][1] + ')</div><b class="mono">' + pct(r.availability_pct) + '</b></div><div><div class="muted" style="font-size:12px">Good quality</div><b class="mono">' + pct(r.quality_pct) + '</b></div><div><div class="muted" style="font-size:12px">Average delay</div><b class="mono">' + ms(r.rtt_avg_ms) + '</b></div><div><div class="muted" style="font-size:12px">Down for</div><b class="mono">' + (r.down_minutes != null ? r.down_minutes + ' min' : '—') + '</b></div></div>'
      + (pts.length > 1 ? '<div id="gwc-' + esc(g.name) + '"></div>' : '<div class="hint">' + (g.monitor_enabled === false ? 'Monitoring is off for this uplink, so nothing is measured.' : 'No samples yet. The router probes once a minute; a chart appears after a few samples.') + '</div>') + '</div></div>';
  }
  function draw(status, sla, out, health, probes) {
    var gws = status.gateways || [];
    root.innerHTML = D.head('traffic', 'Internet quality', status.monitor_running === false ? 'The uplink monitor is not running' : gws.length + (gws.length === 1 ? ' uplink' : ' uplinks') + ' measured by this router', '<div class="seg" role="group" aria-label="Period">' + W.map(function (x) { return '<button data-w="' + x[0] + '" class="' + (st.w === x[0] ? 'on' : '') + '" aria-pressed="' + (st.w === x[0]) + '">' + x[1] + '</button>'; }).join('') + '</div>', boot)
      + (status.monitor_running === false ? P.banner('warn', ic('alert', 'sm') + '<span>The uplink monitor is not running, so these figures are old. It starts with the router’s routing service.</span>') : '')
      + (gws.length ? gws.map(function (g) { return gwCard(g, sla, health); }).join('') : '<div class="card">' + P.empty('globe', 'No uplinks to measure', 'An uplink is a gateway with a monitor. Add one under Network, then its quality shows here.', '<a class="btn" href="/network">Network</a>') + '</div>')
      + '<div class="grid g2"><div class="card"><div class="ch">Outages<span class="sub">last ' + (st.w === '24h' ? '24 hours' : '7 days') + '</span></div><div class="cb" id="outs">' + ((out.outages || []).length ? (out.outages || []).slice().reverse().slice(0, 20).map(function (o) { return '<div class="row" style="height:28px;gap:8px"><i class="dot ' + (o.ongoing ? 'down' : 'off') + '"></i><b>' + esc(o.gateway) + '</b><span class="muted grow">' + esc(D.when(o.start)) + (o.ongoing ? ' · still down' : '') + '</span><span class="mono">' + o.minutes + ' min</span></div>'; }).join('') : '<div class="hint">No outages recorded in this period.</div>') + '</div></div>'
      + '<div class="card"><div class="ch">How it is checked<span class="sp"></span>' + (can ? '<button class="btn sm" data-addprobe data-testid="add-probe">' + ic('plus', 'sm') + 'Add check</button>' : '') + '</div><div class="cb" id="probes">' + ((probes.rows || []).length ? (probes.rows || []).map(function (p) { return '<div class="row" style="min-height:28px;gap:8px"><b>' + esc(p.name || p.kind) + '</b><span class="muted grow trunc">' + esc(p.kind) + ' · ' + esc(p.target) + (p.port ? ':' + p.port : '') + ' · ' + esc(p.gateway) + (p.critical ? ' · counts as down' : '') + '</span>' + (can ? '<button class="btn sm ghost icon" data-delprobe="' + p.id + '" aria-label="Delete check ' + esc(p.name || p.kind) + '">' + ic('trash', 'sm') + '</button>' : '') + '</div>'; }).join('') : '<div class="hint">Only the router’s built-in ping of each gateway. Add a DNS, TCP or web check to catch a link that answers ping but carries nothing.</div>') + '</div></div></div>';
    gws.forEach(function (g) {
      var el = document.getElementById('gwc-' + g.name); if (!el) return; var pts = (health.samples || []).filter(function (x) { return x.gateway === g.name; });
      el.innerHTML = '<div class="muted" style="font-size:12px">Delay (ms), as measured every minute; gaps are when it did not answer</div><div class="c1"></div><div class="muted" style="font-size:12px;margin-top:6px">Packet loss (%)</div><div class="c2"></div>';
      P.chart($('.c1', el), { kind: 'line', series: [{ name: 'Delay', col: 'var(--s1)', vals: pts.map(function (x) { return x.rtt_ms == null ? 0 : x.rtt_ms; }) }], labels: [D.when(pts[0].ts), 'now'], unit: 'ms', h: 110, aria: 'Delay of ' + g.name, when: function (i) { return D.when(pts[i].ts); } });
      P.chart($('.c2', el), { kind: 'line', series: [{ name: 'Loss', col: 'var(--s3)', vals: pts.map(function (x) { return x.loss_pct == null ? 0 : x.loss_pct; }) }], labels: [D.when(pts[0].ts), 'now'], unit: '%', h: 80, aria: 'Packet loss of ' + g.name, when: function (i) { return D.when(pts[i].ts); } });
    });
    wire(status);
  }
  function wire(status) {
    root.querySelectorAll('[data-w]').forEach(function (b) { b.onclick = function () { st.w = b.dataset.w; load(); }; });
    root.querySelectorAll('[data-delprobe]').forEach(function (b) { b.onclick = function () { PK.confirm({ title: 'Delete this check?', body: 'The router stops using it. Uplink state is judged by the remaining checks.', ok: 'Delete', danger: true }).then(function (y) { if (y) P.stage('/api/uplinks/probes/' + b.dataset.delprobe, { method: 'DELETE', label: 'Delete uplink check', done: 'Check deleted' }).then(function (r) { if (!r.ok) D.fail(r, 'delete the check'); load(); }); }); }; });
    var a = $('[data-addprobe]'); if (a) a.onclick = function () {
      var gws = (status.gateways || []).map(function (g) { return '<option>' + esc(g.name) + '</option>'; }).join('');
      var h = P.modal('<div class="dh"><h2>Add a check</h2></div><div class="db"><div class="fg"><label>Uplink</label><select class="in" id="pg">' + gws + '</select></div><div class="fg"><label>Kind</label><select class="in" id="pk"><option value="dns">DNS lookup</option><option value="tcp">TCP connect</option><option value="http">Web request</option><option value="icmp">Ping</option></select></div><div class="fg"><label>Target</label><input class="in" id="pt" placeholder="example.com or 1.1.1.1" autofocus></div><div class="fg"><label>Port (TCP only)</label><input class="in" id="pp" inputmode="numeric" placeholder="443"></div><div class="fielderr" id="pe" style="display:none"></div></div><div class="df"><button class="btn" data-close>Cancel</button><button class="btn pri" data-save>Add</button></div>', { label: 'Add a check', testid: 'probe-dialog' });
      $('[data-save]', h.el).onclick = function () {
        var t = $('#pt', h.el).value.trim(), kind = $('#pk', h.el).value, port = $('#pp', h.el).value.trim(), pe = $('#pe', h.el);
        if (!t) { pe.style.display = ''; pe.textContent = 'Enter what to check, for example example.com.'; return; }
        if (kind === 'tcp' && !/^\d+$/.test(port)) { pe.style.display = ''; pe.textContent = 'A TCP check needs a port number, for example 443.'; return; }
        P.stage('/api/uplinks/probes', { method: 'POST', body: { gateway: $('#pg', h.el).value, kind: kind, target: t, port: kind === 'tcp' ? +port : null, name: kind + ' ' + t }, label: 'Add uplink check ' + t, done: 'Check added' }).then(function (r) { if (!r.ok) { pe.style.display = ''; pe.textContent = D.say(r, 'add the check'); return; } h.close(); load(); });
      };
    };
  }
  load();
  var t = setInterval(function () { if (!document.hidden && !document.querySelector('[data-testid=modal]')) load(); }, 60000); void t;
  PK.palette.register([{ group: 'Pages', title: 'Internet quality', icon: 'pulse', href: '/traffic/internet', words: 'uplink gateway latency loss outage sla wan health' }]);
})();
