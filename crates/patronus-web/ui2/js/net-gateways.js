/* Internet & failover: the internet links (gateways) with their live health, "who is in use", failover between
 * links (gateway groups with tiers), and the default route. Reads /api/routing, /api/interfaces; saves through /api/routing/*. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, N = NET, R = null, IFS = [];
  var devName = function (n) { var d = IFS.filter(function (x) { return x.name === n || (x.config && x.config.role && '@' + String(x.config.role).toLowerCase() === n); })[0]; return d && d.config && d.config.description ? d.config.description : null; };
  var gws = function () { return R.gateways || []; };
  var groupOf = function (n) { return (R.groups || []).filter(function (g) { return (g.members || []).some(function (m) { return m.gateway === n; }); })[0]; };
  var inUse = function (g) { var gr = groupOf(g.name); if (gr) return gr.members.some(function (m) { return m.gateway === g.name && m.active; }); var d = R.default_via || {}; return d.ipv4 === g.name || (!R.default4 && g.state === 'up' && gws().filter(function (x) { return x.state === 'up'; })[0] === g); };

  function head() {
    var up = gws().filter(function (g) { return g.state === 'up'; }).length, via = (R.default_via || {}).ipv4;
    var sub = gws().length ? gws().length + (gws().length === 1 ? ' internet link' : ' internet links') + ' · ' + up + ' answering · default route ' + (via ? 'via ' + via : 'automatic') : 'No internet link is set up here';
    var acts = '<button class="btn pri" data-testid="add-link" data-addlink>' + ic('plus', 'sm') + 'Add internet link</button>' + '<button class="btn" data-testid="setup-failover" data-failover>' + ic('route', 'sm') + 'Set up failover</button>' + '<button class="btn" data-reapply>Re-apply</button>';
    var warn = '';
    if (gws().length && !up) warn += P.banner('bad', '<span><b>No internet link answers.</b> Check the cable and your provider. This page updates by itself.</span>');
    if (R.monitor_running === false) warn += P.banner('warn', '<span>The link checker is not running, so link health below may be out of date.</span>');
    (R.warnings || []).forEach(function (w) { warn += P.banner('warn', '<span>' + esc(w) + '</span>'); });
    return P.pageHead('Internet & failover', sub, acts) + warn;
  }

  function linkRows() {
    return gws().map(function (g) {
      var st = g.state || 'unknown', kind = st === 'up' ? 'up' : st === 'down' ? 'down' : 'warn', use = inUse(g);
      var detail = g.problem ? '<div class="hint" style="color:var(--crit-text)">' + esc(g.problem) + '</div>' : '';
      return '<tr data-testid="link-row" data-name="' + esc(g.name) + '"><td><i class="dot ' + kind + '"></i> <b>' + esc(g.description || g.name) + '</b>' + (use ? ' ' + P.pill('ok', 'In use') : st === 'up' ? ' ' + P.pill('info', 'Standby') : '') + '<div class="faint mono" style="font-size:12px">' + esc(g.name) + ' · ' + esc(g.family === 'inet6' ? 'IPv6' : 'IPv4') + '</div>' + detail + '</td><td class="mono">' + esc(devName(g.interface) || g.interface) + '<div class="faint" style="font-size:12px">' + esc(g.dev || '') + (g.link_up === false ? ' · cable unplugged' : '') + '</div></td><td class="mono hp">' + esc(g.resolved_address || g.address || 'automatic') + '</td><td class="hp">' + (g.monitor_enabled ? (g.rtt_ms != null ? '<b>' + P.fmt(g.rtt_ms) + ' ms</b>' : '<span class="muted">—</span>') + ' · ' + (g.loss_pct != null ? P.fmt(g.loss_pct) + '% loss' : '') : '<span class="muted">not watched</span>') + '</td><td>' + P.pill(kind === 'up' ? 'ok' : kind === 'down' ? 'bad' : 'warn', st === 'up' ? 'Online' : st === 'down' ? 'Down' : st) + '</td><td><div class="acts"><button class="btn sm" data-editlink="' + esc(g.name) + '">Edit</button><button class="btn sm danger" data-dellink="' + esc(g.name) + '">Delete</button></div></td></tr>';
    }).join('');
  }

  function failoverCard() {
    var gs = (R.groups || []);
    if (R.multiwan === false) return '<div class="card" style="margin-top:12px"><div class="cb muted">Failover between links is not part of this build.</div></div>';
    var rows = gs.map(function (g) {
      var ms = (g.members || []).slice().sort(function (a, b) { return a.tier - b.tier; }).map(function (m) { return '<div class="row" style="gap:8px;height:28px"><span class="faint mono" style="width:60px">Tier ' + m.tier + '</span><i class="dot ' + (m.state === 'up' ? 'up' : 'down') + '"></i><b>' + esc(m.gateway) + '</b>' + (m.active ? P.pill('ok', 'carrying traffic') : '') + (m.weight > 1 ? '<span class="faint">weight ' + m.weight + '</span>' : '') + '</div>'; }).join('');
      var trig = { down: 'a link goes down', loss: 'a link loses packets', latency: 'a link gets slow', loss_latency: 'a link loses packets or gets slow' }[g.trigger] || g.trigger;
      return '<div class="card pad" data-testid="group-row" data-name="' + esc(g.name) + '" style="margin-top:8px"><div class="row"><b>' + esc(g.name) + '</b><span class="muted">switches when ' + esc(trig) + '</span><span class="sp"></span><button class="btn sm" data-editgroup="' + esc(g.name) + '">Edit</button><button class="btn sm danger" data-delgroup="' + esc(g.name) + '">Delete</button></div>' + ms + '</div>';
    }).join('');
    return '<div class="card" style="margin-top:12px"><div class="ch">Failover<span class="sub">which link carries traffic, and who takes over</span></div><div class="cb">' + (rows || '<div class="muted">No failover is set up. With two or more links, “Set up failover” keeps you online when the main one drops, and goes back when it returns.</div>') + '</div></div>';
  }

  function defaultCard() {
    var ch4 = gws().filter(function (g) { return g.family !== 'inet6'; }).map(function (g) { return g.name; }).concat((R.groups || []).map(function (g) { return g.name; }));
    var ch6 = gws().filter(function (g) { return g.family === 'inet6'; }).map(function (g) { return g.name; });
    var via = R.default_via || {};
    return '<div class="card" style="margin-top:12px"><div class="ch">Default route<span class="sub">where everything not for your own networks goes</span></div><div class="cb"><div class="row wrap" style="gap:10px;align-items:flex-end"><div style="min-width:260px">' + N.fg('IPv4 goes via', N.select('d4', [['', 'Automatic (the ports’ own default routes)']].concat(ch4.map(function (x) { return [x, x]; })), R.default4 || '', 'default4')) + '</div>' + (ch6.length || R.default6 ? '<div style="min-width:260px">' + N.fg('IPv6 goes via', N.select('d6', [['', 'Automatic']].concat(ch6.map(function (x) { return [x, x]; })), R.default6 || '')) + '</div>' : '') + '<div><button class="btn pri" data-savedefault data-testid="save-default">Save</button></div></div><div class="hint">Now routing IPv4 via <b>' + esc(via.ipv4 || 'automatic') + '</b>' + (via.ipv6 ? ' · IPv6 via <b>' + esc(via.ipv6) + '</b>' : '') + '. Rules can send a single network or service through a chosen link (Firewall › rule › gateway). Fixed routes to other networks are under <a href="/routing">Routing</a>.</div></div></div>';
  }

  function draw() {
    var rows = linkRows();
    N.mount(head() + '<div class="card"><div class="ch">Internet links<span class="sub">checked every few seconds</span></div>' + (rows ? '<div class="tw"><table class="stack"><thead><tr><th>Link</th><th>Port</th><th class="hp">Address</th><th class="hp">Health</th><th>State</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="cb muted">No internet link yet. Give a port the internet role under <a href="/interfaces">Networks & VLANs</a>, then add its link here so it is watched and can fail over.</div>') + '</div>' + failoverCard() + defaultCard());
    bind();
  }

  /* ---- forms ---- */
  function wanPorts() { var w = IFS.filter(function (d) { return d.config && /^wan/i.test(d.config.role || ''); }), o = w.length ? w : IFS.filter(function (d) { return ['ethernet', 'ppp', 'vlan', 'bond', 'bridge', 'veth'].indexOf(d.kind) >= 0; }); return o.map(function (d) { return [d.name, (d.config && d.config.description ? d.config.description + ' · ' : '') + d.name + (d.config && d.config.role ? ' (' + String(d.config.role).toUpperCase() + ')' : '')]; }); }
  function linkForm(g) {
    g = g || {}; var ports = wanPorts(); if (!ports.length) ports = [['@wan', 'WAN']];
    var html = N.fg('Name', N.input('name', g.name || '', { ph: 'WAN2_GW', mono: 1, testid: 'lk-name' }), 'Letters, digits and underscore. Used in failover and rules.') + N.fg('Port', N.select('interface', ports, g.interface, 'lk-if')) +
      N.fg('Gateway address', N.input('address', g.address || '', { mono: 1, ph: 'empty = learned automatically (DHCP, PPPoE)', testid: 'lk-addr' }), 'The provider’s router on this port.') +
      N.fg('Check the link by pinging', N.input('monitor_ip', g.monitor_ip || '', { mono: 1, ph: '9.9.9.9' }), 'Empty = the gateway itself. A public address tells you the internet works, not just the first hop.') + N.fg('Name for you', N.input('description', g.description || '', { ph: 'Fibre' })) +
      '<details><summary class="muted" style="cursor:pointer">When is a link bad?</summary>' + N.check('monitor_enabled', g.monitor_enabled !== false, 'Watch this link') + '<div class="grid g2"><div>' + N.fg('Loss over (%)', N.input('loss_threshold', g.loss_threshold == null ? 20 : g.loss_threshold, { mono: 1 })) + N.fg('Failed checks before “down”', N.input('monitor_down', g.monitor_down || 5, { mono: 1 })) + N.fg('Wait before going back (s)', N.input('failback_delay', g.failback_delay || 0, { mono: 1 })) + '</div><div>' + N.fg('Latency over (ms)', N.input('latency_threshold', g.latency_threshold || 500, { mono: 1 })) + N.fg('Good checks before “up”', N.input('monitor_up', g.monitor_up || 1, { mono: 1 })) + N.fg('Ramp traffic back over (s)', N.input('failback_ramp', g.failback_ramp || 0, { mono: 1 })) + '</div></div>' + N.fg('More addresses to ping (comma separated)', N.input('monitor_ips', (g.monitor_ips || []).join(', '), { mono: 1 })) + N.fg('How many must answer', N.input('monitor_reliability', g.monitor_reliability || 1, { mono: 1 })) + N.fg('Check every (s)', N.input('monitor_interval', g.monitor_interval || 1, { mono: 1 })) + N.fg('Address family', N.select('family', [['inet', 'IPv4'], ['inet6', 'IPv6']], g.family || 'inet')) + '</details>';
    N.drawer(g.name ? 'Edit link ' + g.name : 'Add internet link', '', html, function (f, close, err) {
      var nm = N.val(f, 'name'); if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(nm)) { err('Name it with letters, digits and underscores, like WAN2_GW.'); return; }
      var b = { name: nm, interface: N.val(f, 'interface'), family: N.val(f, 'family'), address: N.val(f, 'address'), monitor_ip: N.val(f, 'monitor_ip'), monitor_ips: N.val(f, 'monitor_ips'), monitor_reliability: N.int(N.val(f, 'monitor_reliability')) || 1, monitor_interval: N.int(N.val(f, 'monitor_interval')) || 1, monitor_down: N.int(N.val(f, 'monitor_down')) || 5, monitor_up: N.int(N.val(f, 'monitor_up')) || 1, monitor_enabled: N.on(f, 'monitor_enabled'), loss_threshold: N.int(N.val(f, 'loss_threshold')) || 20, latency_threshold: N.int(N.val(f, 'latency_threshold')) || 500, failback_delay: N.int(N.val(f, 'failback_delay')) || 0, failback_ramp: N.int(N.val(f, 'failback_ramp')) || 0, description: N.val(f, 'description') };
      return N.save('Link ' + nm, g.name ? '/api/routing/gateways/' + encodeURIComponent(g.name) : '/api/routing/gateways', g.name ? 'PUT' : 'POST', b).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); });
    }, { testid: 'lk-save', ok: g.name ? 'Save' : 'Add link' });
  }

  function failoverForm(g) {
    var links = gws().filter(function (x) { return x.family !== 'inet6'; });
    if (links.length < 2 && !g) { P.confirm({ title: 'Failover needs two links', body: 'Add the second internet link first (the backup), then set up failover between them.', ok: 'Add a link', cancel: 'Close' }).then(function (y) { if (y) linkForm(); }); return; }
    var opts = links.map(function (x) { return [x.name, (x.description ? x.description + ' · ' : '') + x.name]; });
    var cur = g ? g.members : [], tier = function (n) { var m = cur.filter(function (x) { return x.gateway === n; })[0]; return m ? m.tier : 0; };
    var html = N.fg('Name', N.input('name', g ? g.name : 'WAN_FAILOVER', { mono: 1, testid: 'fo-name' })) + (g ? '' : N.fg('Main link', N.select('primary', opts, g ? '' : (opts[0] || [])[0], 'fo-primary')) + N.fg('Backup link', N.select('backup', opts, (opts[1] || [])[0], 'fo-backup'))) +
      (g ? N.fg('Members (name:tier, tier 1 is used first; same tier shares traffic)', N.input('members', cur.map(function (m) { return m.gateway + ':' + m.tier + (m.weight > 1 ? ':' + m.weight : ''); }).join(', '), { mono: 1 })) : '') +
      N.fg('Switch to the backup when', N.select('trigger', [['down', 'the main link goes down'], ['loss', 'the main link loses packets'], ['latency', 'the main link gets slow'], ['loss_latency', 'it loses packets or gets slow']], g ? g.trigger : 'down', 'fo-trigger'), 'The router goes back to the main link when it is good again.') + (g ? '' : N.check('usedefault', true, 'Use this for all internet traffic (sets the default route)', 'fo-default'));
    N.drawer(g ? 'Edit failover ' + g.name : 'Set up failover', g ? '' : 'Keeps you online: if the main link fails, traffic moves to the backup by itself and returns when the main link is back.', html, function (f, close, err) {
      var nm = N.val(f, 'name'); if (!nm) { err('Give the failover a name.'); return; }
      var members;
      if (g) members = N.val(f, 'members'); else { var a = N.val(f, 'primary'), b2 = N.val(f, 'backup'); if (a === b2) { err('The main and the backup link must be two different links.'); return; } members = a + ':1, ' + b2 + ':2'; }
      return N.save('Failover ' + nm, g ? '/api/routing/groups/' + encodeURIComponent(g.name) : '/api/routing/groups', g ? 'PUT' : 'POST', { name: nm, members: members, trigger: N.val(f, 'trigger'), description: '' }).then(function (r) {
        if (!r.ok) { if (!r.cancelled) err(N.why(r)); return; }
        if (!g && N.on(f, 'usedefault')) return N.save('Default route via ' + nm, '/api/routing/default', 'PUT', { ipv4: nm, ipv6: R.default6 || '' }).then(function () { close(); load(); });
        close(); load();
      });
    }, { testid: 'fo-save', ok: g ? 'Save' : 'Set up failover' });
  }

  function bind() {
    var r = N.root, on = function (sel, fn) { $$(sel, r).forEach(function (b) { b.addEventListener('click', function (e) { fn(b, e); }); }); };
    on('[data-addlink]', function () { linkForm(); }); on('[data-failover]', function () { failoverForm(); });
    on('[data-editlink]', function (b) { linkForm(gws().filter(function (g) { return g.name === b.dataset.editlink; })[0]); });
    on('[data-editgroup]', function (b) { failoverForm((R.groups || []).filter(function (g) { return g.name === b.dataset.editgroup; })[0]); });
    on('[data-dellink]', function (b) { var n = b.dataset.dellink, gr = groupOf(n); N.confirmDelete('the link ' + n, gr ? n + ' is part of the failover ' + gr.name + '. Remove it from there first.' : 'It is no longer watched or used for failover.').then(function (y) { if (y) N.save('Deleted ' + n, '/api/routing/gateways/' + encodeURIComponent(n), 'DELETE').then(load); }); });
    on('[data-delgroup]', function (b) { N.confirmDelete('the failover ' + b.dataset.delgroup, 'Traffic goes back to the default route. The links stay.').then(function (y) { if (y) N.save('Deleted', '/api/routing/groups/' + encodeURIComponent(b.dataset.delgroup), 'DELETE').then(load); }); });
    on('[data-savedefault]', function () { N.save('Default route', '/api/routing/default', 'PUT', { ipv4: $('[name=d4]', r).value, ipv6: $('[name=d6]', r) ? $('[name=d6]', r).value : (R.default6 || '') }).then(load); });
    on('[data-reapply]', function () { N.save('Re-applied routes', '/api/routing/apply', 'POST').then(load); });
  }

  function load() {
    return N.many(['/api/routing', '/api/interfaces']).then(function (rs) {
      if (!rs[0].ok) { if (rs[0].status === 404 || rs[0].status === 409) { N.unavailable('Internet links', rs[0].status === 409 ? 'This unit is an access point: the main router handles the internet.' : ''); return; } N.mount(P.errorState('Could not read the internet links', N.why(rs[0]), '<button class="btn" onclick="location.reload()">Try again</button>')); return; }
      R = rs[0].data; IFS = rs[1].ok ? (rs[1].data.devices || []) : [];
      if ($('[data-testid=drawer],[data-testid$=-drawer],[data-testid=modal]') || (document.activeElement && /SELECT|INPUT/.test(document.activeElement.tagName) && N.root.contains(document.activeElement))) return;
      draw();
    });
  }

  load(); N.live(load, 4000);
})();
