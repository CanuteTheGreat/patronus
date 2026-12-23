/* Routing: static routes (with the interface and link names you already use), the routing table the system really has
 * right now, and the entrances to dynamic routing (BGP/OSPF), virtual routing tables, SD-WAN and IPv6 prefix follow. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, N = NET, R = null, K = [], IFS = [], tab = 'static', q = '';

  function head() {
    return P.pageHead('Routing', 'Send traffic for another network to the router that knows the way.', '<button class="btn pri" data-testid="add-route" data-addroute>' + ic('plus', 'sm') + 'Add route</button><button class="btn" data-reapply>Re-apply</button>') + ((R.warnings || []).map(function (w) { return P.banner('warn', '<span>' + esc(w) + '</span>'); }).join(''));
  }
  function tabs() { return N.tabs([{ key: 'static', label: 'Static routes', n: (R.routes || []).length }, { key: 'table', label: 'Routing table now', n: K.length }, { key: 'dynamic', label: 'Dynamic & virtual' }], tab); }

  function staticTab() {
    var rows = (R.routes || []).map(function (r) { return '<tr data-testid="route-row"><td class="mono"><b>' + esc(r.destination) + '</b></td><td class="mono">' + esc(r.gateway || '—') + '</td><td>' + esc(r.interface || '') + '</td><td class="hp num">' + esc(r.metric == null ? '' : r.metric) + '</td><td>' + (r.enabled ? P.pill('ok', 'on') : P.pill('', 'off')) + '</td><td class="hp muted">' + esc(r.description || '') + '</td><td><div class="acts"><button class="btn sm" data-editroute="' + r.id + '">Edit</button><button class="btn sm danger" data-delroute="' + r.id + '" data-n="' + esc(r.destination) + '">Delete</button></div></td></tr>'; }).join('');
    return rows ? '<div class="tw"><table class="stack"><thead><tr><th>Network</th><th>Via</th><th>Port</th><th class="hp num">Metric</th><th>State</th><th class="hp">Note</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div><div class="hint" style="margin-top:8px">Where all other traffic goes is set under <a href="/network">Internet & failover</a>.</div>' : P.empty('route', 'No static routes', 'You only need one when another router on your network leads to a network the router does not know, for example 10.20.0.0/16 via 192.168.1.2.', '<button class="btn pri" data-addroute>Add route</button>');
  }
  function tableTab() {
    var rows = K.filter(function (r) { return !q || JSON.stringify(r).toLowerCase().indexOf(q) >= 0; }).map(function (r) { return '<tr><td class="mono"><b>' + esc(r.destination) + '</b></td><td class="mono">' + esc(r.gateway) + '</td><td>' + esc(r.interface) + '</td><td class="hp num">' + esc(r.metric) + '</td><td class="hp">' + esc(({ kernel: 'connected network', boot: 'set at boot', '251': 'static route (Patronus)', '252': 'link checker', '253': 'default route (Patronus)' })[r.origin] || r.origin) + '</td></tr>'; }).join('');
    return '<div class="toolbar"><label class="field" style="width:280px">' + ic('search', 'sm') + '<input class="q in" type="search" id="rq" placeholder="Network, gateway or port…" aria-label="Filter the table" value="' + esc(q) + '" style="height:26px;border:0;background:none"></label><span class="muted">What the system routes by right now. Read-only.</span></div>' + (rows ? '<div class="tw"><table class="stack"><thead><tr><th>Network</th><th>Via</th><th>Port</th><th class="hp num">Metric</th><th class="hp">Where it came from</th></tr></thead><tbody>' + rows + '</tbody></table></div>' : P.empty('route', K.length ? 'Nothing matches' : 'The routing table is empty', '', ''));
  }
  function dynTab() {
    var items = [['dynamic-routing', '/svc/frr', 'Dynamic routing (BGP, OSPF)', 'Learn and tell routes from other routers (FRRouting).', 'frr'], ['vrf', '/svc/vrf', 'Virtual routing tables (VRF)', 'Keep networks completely apart, each with its own routing table.', null], ['sdwan-edge', '/svc/edge', 'SD-WAN edge', 'Join this router to an SD-WAN with several links.', null], ['dhcp', '/svc/v6follow', 'IPv6 prefix follow', 'Move IPv6 networks with the prefix your provider hands out.', null]];
    return '<div class="grid g2">' + items.map(function (i) { return '<a class="card pad" href="' + i[1] + '" data-testid="dyn-' + esc(i[0]) + '"><b>' + esc(i[2]) + '</b><div class="muted" style="margin-top:4px">' + esc(i[3]) + '</div>' + (N.has(i[0]) ? '' : '<div class="hint">' + P.pill('', 'not in this build') + '</div>') + '</a>'; }).join('') + '</div>';
  }

  function draw() {
    var body = { static: staticTab, table: tableTab, dynamic: dynTab }[tab]();
    N.mount(head() + tabs() + '<div data-testid="routing-' + tab + '">' + body + '</div>'); bind();
  }

  function routeForm(r) {
    r = r || {}; var ifs = [['', 'Automatic']].concat(IFS.filter(function (d) { return d.config && d.config.role; }).map(function (d) { return [d.name, (d.config.description ? d.config.description + ' · ' : '') + d.name]; }));
    var gw = ((R.gateways || []).map(function (g) { return g.name; }));
    N.drawer(r.id ? 'Edit route' : 'Add route', 'Traffic for the network below goes to the router you name.', N.fg('Network', N.input('destination', r.destination || '', { mono: 1, ph: '10.20.0.0/16', testid: 'rt-dest' })) + N.fg('Via router (address' + (gw.length ? ' or link name' : '') + ')', N.input('gateway', r.gateway || '', { mono: 1, ph: '192.168.1.2', testid: 'rt-gw' })) + N.fg('Out of port', N.select('interface', ifs, r.interface || '', 'rt-if'), 'Leave on Automatic unless the router is reachable through more than one port.') + N.fg('Metric', N.input('metric', r.metric == null ? '' : r.metric, { mono: 1 }), 'Lower wins when two routes match.') + N.check('enabled', r.enabled !== false, 'On') + N.fg('Note', N.input('description', r.description || '')), function (f, close, err) {
      var d = N.val(f, 'destination'); if (!/^[0-9a-fA-F:.]+\/\d{1,3}$/.test(d)) { err('Write the network with its size, like 10.20.0.0/16.'); return; }
      if (!N.val(f, 'gateway') && !N.val(f, 'interface')) { err('Say where the traffic goes: a router address, or a port.'); return; }
      var b = { destination: d, gateway: N.val(f, 'gateway') || null, interface: N.val(f, 'interface') || null, metric: N.int(N.val(f, 'metric')), enabled: N.on(f, 'enabled'), description: N.val(f, 'description') || null };
      return N.save('Route to ' + d, r.id ? '/api/routing/routes/' + r.id : '/api/routing/routes', r.id ? 'PUT' : 'POST', b).then(function (x) { if (x.ok) { close(); load(); } else if (!x.cancelled) err(N.why(x)); });
    }, { testid: 'rt-save', ok: r.id ? 'Save' : 'Add route' });
  }

  function bind() {
    var r = N.root, on = function (sel, fn) { $$(sel, r).forEach(function (b) { b.addEventListener('click', function (e) { fn(b, e); }); }); };
    $$('.tabs a', r).forEach(function (a) { a.addEventListener('click', function (e) { e.preventDefault(); tab = a.getAttribute('href').slice(1); history.replaceState(null, '', '#' + tab); draw(); }); });
    on('[data-addroute]', function () { routeForm(); });
    on('[data-editroute]', function (b) { routeForm((R.routes || []).filter(function (x) { return String(x.id) === b.dataset.editroute; })[0]); });
    on('[data-delroute]', function (b) { N.confirmDelete('the route to ' + b.dataset.n, 'Traffic for that network goes to the default route instead.').then(function (y) { if (y) N.save('Deleted route', '/api/routing/routes/' + b.dataset.delroute, 'DELETE').then(load); }); });
    on('[data-reapply]', function () { N.save('Re-applied routes', '/api/routing/apply', 'POST').then(load); });
    var rq = $('#rq', r); if (rq) rq.addEventListener('input', function () { q = rq.value.toLowerCase(); var p = rq.selectionStart; draw(); var n = $('#rq'); n.focus(); n.setSelectionRange(p, p); });
  }

  function load() {
    return N.many(['/api/routing', '/api/network/routes', '/api/interfaces']).then(function (rs) {
      if (!rs[0].ok) { if (rs[0].status === 404 || rs[0].status === 409) { N.unavailable('Routing', rs[0].status === 409 ? 'This unit is an access point: the main router does the routing.' : ''); return; } N.mount(P.errorState('Could not read the routes', N.why(rs[0]), '<button class="btn" onclick="location.reload()">Try again</button>')); return; }
      R = rs[0].data; K = rs[1].ok && Array.isArray(rs[1].data) ? rs[1].data : []; IFS = rs[2].ok ? (rs[2].data.devices || []) : [];
      if ($('[data-testid=drawer],[data-testid$=-drawer],[data-testid=modal]') || (document.activeElement && document.activeElement.id === 'rq')) return;
      draw();
    });
  }
  var h = N.hash('static'); if (['static', 'table', 'dynamic'].indexOf(h) >= 0) tab = h;
  load(); N.live(load, 10000);
})();
