/* The services grid and every service page of the Network section (guest network, syslog, NetFlow, IGMP, mDNS,
 * UDP relay, DHCP DNS names (Kea DDNS), NAT64, reverse proxy, Wake-on-LAN, UPnP, web proxy ...): one grid of cards on
 * top (state of each), and below it the chosen service drawn from its schema: settings, actions, tables, live status.
 * A service whose program is missing offers the install with the real log, never an error page. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, N = NET;
  var SLUGS = ['guest', 'mdns', 'igmp', 'udp-relay', 'upnp', 'nat64', 'kea-ddns', 'syslog', 'netflow', 'revproxy', 'proxy', 'wol'];
  var COMPONENT = { igmp: 'igmpproxy', mdns: 'avahi', upnp: 'miniupnpd', proxy: 'squid', revproxy: 'haproxy', frr: 'frr', netflow: 'softflowd', nat64: 'tayga', syslog: 'rsyslog' };
  var NICE = { guest: 'Guest network', mdns: 'mDNS repeater', igmp: 'IGMP proxy', 'udp-relay': 'UDP broadcast relay', upnp: 'UPnP & NAT-PMP', nat64: 'NAT64 / DNS64', 'kea-ddns': 'Names for DHCP clients', syslog: 'Syslog', netflow: 'NetFlow export', revproxy: 'Reverse proxy', proxy: 'Web proxy', wol: 'Wake-on-LAN' };
  var slug = (location.pathname.match(/^\/svc\/([^/]+)/) || [])[1] || 'mdns', S = null, CARDS = {}, SC = null;

  function stateOf(d) { var st = d.status || {}; if (st.installed === false) return ['', 'Not installed']; if (st.running === true) return ['ok', 'Running']; if (st.running === false) return ['warn', 'Stopped']; return ['', 'Ready']; }

  function grid() {
    var cards = SLUGS.filter(function (s) { return CARDS[s]; }).map(function (s) {
      var d = CARDS[s], st = stateOf(d), on = s === slug;
      return '<a class="card pad" href="/svc/' + s + '" data-testid="svc-card" data-slug="' + s + '" style="' + (on ? 'outline:2px solid var(--accent)' : '') + '"' + (on ? ' aria-current="page"' : '') + '><div class="row"><b>' + esc((d.schema && d.schema.title) || NICE[s] || s) + '</b><span class="sp"></span>' + P.pill(st[0], st[1]) + '</div><div class="muted trunc" style="font-size:12px;margin-top:4px" title="' + esc((d.schema && d.schema.blurb) || '') + '">' + esc(((d.schema && d.schema.blurb) || '').split('. ')[0]) + '</div></a>';
    }).join('');
    return '<div class="grid g3" style="margin-bottom:16px;grid-template-columns:repeat(auto-fill,minmax(230px,1fr))" data-testid="svc-grid">' + cards + '</div>';
  }

  function valueStr(v) { if (v === true) return 'yes'; if (v === false) return 'no'; if (v === null || v === undefined || v === '') return '—'; if (Array.isArray(v)) return v.length ? v.map(function (x) { return typeof x === 'object' ? JSON.stringify(x) : x; }).join(', ') : '—'; if (typeof v === 'object') return JSON.stringify(v); return String(v); }
  function field(f, v, prefix) {
    var n = (prefix || '') + f.key, cur = v == null ? f.default : v, ex = f.extra;
    if (f.type === 'bool') return N.check(n, cur === true || cur === '1' || cur === 'true' || cur === 1, esc(f.label) + (f.help ? ' <span class="faint">· ' + esc(f.help) + '</span>' : ''));
    var inp;
    if (f.type === 'select') inp = N.select(n, (ex || []).map(function (o) { return [o, o]; }), cur);
    else if (f.type === 'number' || f.type === 'int') inp = '<input class="in full mono" type="number" name="' + esc(n) + '" value="' + esc(cur == null ? '' : cur) + '"' + (ex && ex.min != null ? ' min="' + ex.min + '"' : '') + (ex && ex.max != null ? ' max="' + ex.max + '"' : '') + '>';
    else if (f.type === 'secret') inp = '<input class="in full" type="password" name="' + esc(n) + '" autocomplete="new-password" placeholder="' + (v ? 'unchanged' : '') + '">';
    else inp = N.input(n, cur, { mono: /iface|host|ip|addr|token/.test(f.type) });
    return N.fg(f.label + (f.required ? ' *' : ''), inp, f.help ? esc(f.help) : '');
  }
  function read(f, fields, prefix) {
    var o = {};
    fields.forEach(function (fl) {
      var e = f.elements[(prefix || '') + fl.key]; if (!e) return;
      if (fl.type === 'bool') { o[fl.key] = e.checked; return; }
      if (e.value === '') { if (fl.type === 'secret') return; if (!fl.required) o[fl.key] = ''; return; }
      o[fl.key] = (fl.type === 'number' || fl.type === 'int') ? Number(e.value) : e.value;
    });
    return o;
  }

  function statusCard(st) {
    if (!st || typeof st !== 'object') return '';
    var rows = Object.keys(st).filter(function (k) { return k !== 'recent_log'; }).map(function (k) { return [k.replace(/_/g, ' '), valueStr(st[k])]; });
    var log = Array.isArray(st.recent_log) && st.recent_log.length ? '<div class="hint" style="margin-top:8px">Recent log</div><div class="pre" style="max-height:180px;overflow:auto">' + esc(st.recent_log.join('\n')) + '</div>' : '';
    return '<div class="card" style="margin-top:12px" data-testid="svc-status"><div class="ch">Live state</div><div class="cb">' + P.kv(rows) + log + '</div></div>';
  }

  function collection(c, rows) {
    var cols = c.fields.slice(0, 6);
    var body = rows.map(function (r) { return '<tr data-id="' + esc(r.id) + '">' + cols.map(function (f) { return '<td' + (f.type === 'bool' ? '' : ' class="' + (/iface|host|ip|addr/.test(f.type) ? 'mono' : '') + '"') + '>' + esc(f.type === 'secret' ? (r[f.key] ? 'set' : '—') : valueStr(r[f.key])) + '</td>'; }).join('') + '<td><div class="acts">' + (slug === 'wol' ? '<button class="btn sm pri" data-wake="' + esc(r.id) + '">Wake</button>' : '') + '<button class="btn sm" data-editrow="' + esc(c.key) + '" data-rid="' + esc(r.id) + '">Edit</button><button class="btn sm danger" data-delrow="' + esc(c.key) + '" data-rid="' + esc(r.id) + '">Delete</button></div></td></tr>'; }).join('');
    return '<div class="card" style="margin-top:12px" data-testid="svc-coll-' + esc(c.key) + '"><div class="ch">' + esc(c.title) + '<span class="sp"></span><button class="btn sm pri" data-addrow="' + esc(c.key) + '">' + ic('plus', 'sm') + 'Add</button></div>' + (rows.length ? '<div class="tw"><table class="stack"><thead><tr>' + cols.map(function (f) { return '<th>' + esc(f.label) + '</th>'; }).join('') + '<th></th></tr></thead><tbody>' + body + '</tbody></table></div>' : '<div class="cb muted">Nothing here yet.</div>') + '</div>';
  }

  function draw() {
    var sc = S.schema, st = stateOf(S), act = (sc.actions || []).map(function (a) { return '<button class="btn" data-action="' + esc(a.name) + '" data-testid="svc-act-' + esc(a.name) + '">' + esc(a.label) + '</button>'; }).join('');
    var head = '<div class="ph"><div><h1>' + esc(sc.title) + '</h1><div class="sub">' + esc(sc.blurb) + '</div></div><div class="acts">' + (NET.canModify ? act : '') + '</div></div>';
    var offer = (S.status && S.status.installed === false) ? '<div id="inst" style="margin-bottom:12px"></div>' : '';
    var form = (sc.fields || []).length ? '<form class="card" data-testid="svc-settings"><div class="ch">Settings<span class="sp"></span>' + P.pill(st[0], st[1]) + '</div><div class="cb">' + sc.fields.map(function (f) { return field(f, S.settings[f.key]); }).join('') + (NET.canModify ? '<div class="row"><button class="btn pri" type="submit" data-testid="svc-save">Save and apply</button><span class="hint">The service is restarted with the new settings.</span></div>' : '') + '</div></form>' : '';
    var cols = (sc.collections || []).map(function (c) { return collection(c, (S.collections || {})[c.key] || []); }).join('');
    N.mount(grid() + head + offer + '<div data-testid="svc-' + esc(slug) + '">' + form + cols + statusCard(S.status) + '<div data-result></div></div>');
    var inst = $('#inst'); if (inst) N.installOffer(COMPONENT[slug] || slug, inst, (sc.title || slug) + ' needs a program that is not installed on this router.', load);
    bind();
  }

  function prompts(a) {
    // actions that need an answer first; everything else is pressed as it is
    if (slug === 'wol' && a === 'wake') return { title: 'Wake a device', fields: [{ key: 'mac', label: 'MAC address', type: 'text', required: true, help: 'aa:bb:cc:dd:ee:ff' }], extra: { interface: '@lan' } };
    if (slug === 'revproxy' && a === 'publish') return { title: 'Publish a service', fields: [{ key: 'name', label: 'Name', type: 'text', required: true }, { key: 'address', label: 'Address of the server on your network', type: 'text', required: true, help: 'for example 192.168.50.20' }, { key: 'port', label: 'Its port', type: 'number', default: '80', required: true }, { key: 'host', label: 'Host name clients use (optional)', type: 'text' }, { key: 'public_port', label: 'Public port to listen on', type: 'number', default: '80', required: true }] };
    if (slug === 'guest' && a === 'open') return { title: 'Open the guest network', fields: [{ key: 'minutes', label: 'For how many minutes', type: 'number', default: '240', required: true }] };
    if (slug === 'guest' && a === 'voucher') return { title: 'Make a guest voucher', fields: [{ key: 'name', label: 'Name (optional)', type: 'text' }, { key: 'minutes', label: 'Valid for minutes (0 = never ends)', type: 'number', default: '1440', required: true }] };
    return null;
  }
  function runAction(a, body) {
    return N.save(a, '/api/svc/' + slug + '/action/' + a, 'POST', body || {}, { quiet: true }).then(function (r) {
      if (!r.ok) return; var d = r.data || {}, shown = Object.assign({}, d); delete shown.qr_svg; var box = $('[data-result]', N.root);
      var qr = d.qr_svg ? '<img alt="QR code: join the guest Wi-Fi" width="220" height="220" src="data:image/svg+xml;charset=utf-8,' + encodeURIComponent(d.qr_svg) + '">' : '';
      box.innerHTML = '<div class="card" style="margin-top:12px" data-testid="svc-result"><div class="ch">Result of “' + esc(a) + '”</div><div class="cb">' + qr + '<div class="pre" style="margin-top:8px">' + esc(JSON.stringify(shown, null, 1)) + '</div></div></div>'; load();
    });
  }

  function rowForm(c, row) {
    N.drawer((row ? 'Edit ' : 'Add ') + c.title.toLowerCase().replace(/s$/, ''), '', c.fields.map(function (f) { return field(f, row ? row[f.key] : undefined); }).join(''), function (f, close, err) {
      var b = read(f, c.fields);
      return N.save(c.title, '/api/svc/' + slug + '/' + c.key + (row ? '/' + row.id : ''), row ? 'PUT' : 'POST', b).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); });
    }, { testid: 'row-save', ok: row ? 'Save' : 'Add' });
  }

  function bind() {
    var r = N.root, sc = S.schema, on = function (sel, fn) { $$(sel, r).forEach(function (b) { b.addEventListener('click', function (e) { fn(b, e); }); }); };
    var f = $('[data-testid=svc-settings]', r);
    if (f) f.addEventListener('submit', function (e) { e.preventDefault(); N.save(sc.title, '/api/svc/' + slug, 'PUT', read(f, sc.fields)).then(load); });
    on('[data-action]', function (b) {
      var a = b.dataset.action, pr = prompts(a);
      if (slug === 'guest' && a === 'new_password') { P.confirm({ title: 'Replace the guest Wi-Fi password?', body: 'Guests using the old one are disconnected.', ok: 'Replace', danger: true }).then(function (y) { if (y) runAction(a); }); return; }
      if (!pr) { runAction(a); return; }
      N.drawer(pr.title, '', pr.fields.map(function (x) { return field(x, undefined); }).join(''), function (fm, close, err) { var body = Object.assign({}, pr.extra || {}, read(fm, pr.fields)); for (var i = 0; i < pr.fields.length; i++) { var x = pr.fields[i]; if (x.required && (body[x.key] === '' || body[x.key] == null)) { err('Fill in “' + x.label + '”.'); return; } } close(); return runAction(a, body); }, { testid: 'act-go', ok: 'Go' });
    });
    on('[data-addrow]', function (b) { rowForm(sc.collections.filter(function (c) { return c.key === b.dataset.addrow; })[0]); });
    on('[data-editrow]', function (b) { var c = sc.collections.filter(function (x) { return x.key === b.dataset.editrow; })[0]; rowForm(c, ((S.collections || {})[c.key] || []).filter(function (x) { return String(x.id) === b.dataset.rid; })[0]); });
    on('[data-delrow]', function (b) { N.confirmDelete('this entry').then(function (y) { if (y) N.save('Deleted', '/api/svc/' + slug + '/' + b.dataset.delrow + '/' + b.dataset.rid, 'DELETE').then(load); }); });
    on('[data-wake]', function (b) { runAction('wake', { id: Number(b.dataset.wake) }); });
  }

  function load() {
    var urls = ['/api/svc/' + slug].concat(SLUGS.filter(function (s) { return s !== slug; }).map(function (s) { return '/api/svc/' + s; }));
    return N.many(urls).then(function (rs) {
      CARDS = {}; var i = 1; SLUGS.forEach(function (s) { if (s === slug) return; var x = rs[i++]; if (x.ok && x.data && x.data.schema) CARDS[s] = x.data; });
      if (!rs[0].ok) {
        if (rs[0].status === 404 || rs[0].status === 409) { CARDS[slug] = null; N.mount(grid() + '<div class="card">' + P.empty('alert', (NICE[slug] || slug) + ' is not part of this router', rs[0].status === 409 ? 'This unit is an access point: the main router does this job.' : 'This build of Patronus does not include it. The other services are above.', '<a class="btn" href="/">Back to overview</a>') + '</div>'); return; }
        N.mount(grid() + P.errorState('Could not read ' + (NICE[slug] || slug), N.why(rs[0]), '<button class="btn" onclick="location.reload()">Try again</button>')); return;
      }
      S = rs[0].data; CARDS[slug] = S; if (SLUGS.indexOf(slug) < 0) SLUGS.unshift(slug);
      if ($('[data-testid=drawer],[data-testid$=-drawer],[data-testid=modal]') || (document.activeElement && /INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName) && N.root.contains(document.activeElement))) return;
      draw();
    });
  }
  load(); N.live(load, 10000);
})();
