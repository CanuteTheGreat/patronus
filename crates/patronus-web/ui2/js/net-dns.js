/* DNS & filtering, one page: block lists (catalog and own), allow list, what was blocked lately, local names
 * (host and domain overrides), the upstream servers and resolver options, dynamic DNS.
 * Reads /api/dns, /api/dns-filter, /api/dns-filter/log, /api/ddns. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, N = NET, D = null, F = null, DD = null, LOG = [], tab = 'filter', q = '', logQ = '', logB = '';
  var fmt = function (n) { return Number(n || 0).toLocaleString(); };
  var when = function (t) { return t ? new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : 'never'; };
  var size = function (b) { return b > 1048576 ? (b / 1048576).toFixed(1) + ' MB' : b > 1024 ? Math.round(b / 1024) + ' kB' : b + ' B'; };
  var GROUP = { ads: 'Ads and trackers', malware: 'Malware', phishing: 'Phishing', 'threat-intel': 'Threat intelligence' };

  function listName(l) { var c = F && F.catalog.filter(function (x) { return x.id === l.catalog; })[0]; return c ? c.name : l.name; }

  function head() {
    var st = (D.status || {}), av = st.available || {}, have = Object.keys(av).filter(function (k) { return av[k]; });
    var svc = st.services || {}, running = Object.keys(svc).some(function (k) { return svc[k]; });
    var blocked = F ? (F.manual_blocked_today || 0) : 0, used = F ? F.used : 0;
    var sub = 'Resolver: ' + (st.effective_mode === 'forwarder' ? 'forwarder on the router (dnsmasq)' : st.effective_mode === 'resolver' ? 'Unbound resolver' : 'not running') + (F ? ' · ' + fmt(used) + ' blocked names loaded' : '');
    return P.pageHead('DNS & filtering', sub, '<button class="btn" data-testid="dns-reapply" data-reapply>Re-apply</button>') +
      (have.length ? '' : '<div id="inst"></div>') +
      (have.length && !running ? P.banner('warn', '<span><b>The DNS program is installed but not running.</b> Devices cannot look up names. Press “Re-apply”; if it stays stopped, look at System > Logs.</span>') : '');
  }

  function tabs() {
    return N.tabs([{ key: 'filter', label: 'Block lists', n: F ? F.lists.length : null }, { key: 'blocked', label: 'Blocked lately' }, { key: 'names', label: 'Local names', n: (D.hosts || []).length + (D.domains || []).length }, { key: 'upstream', label: 'Resolver & upstream' }, { key: 'ddns', label: 'Dynamic DNS', n: DD ? DD.length : null }], tab);
  }

  function filterTab() {
    if (!F) return P.empty('shield', 'Filtering is not part of this build', 'This router was built without the DNS filter lists. Block single names under Local names.', '');
    var lists = F.lists.map(function (l) {
      var s = l.status || {}, state = s.last_error ? P.pill('bad', s.last_error) : !l.enabled ? P.pill('', 'off') : s.last_ok ? P.pill('ok', 'working') : P.pill('info', 'waiting for the first download');
      return '<tr data-testid="list-row"><td><b>' + esc(listName(l)) + '</b><div class="faint" style="font-size:12px">' + esc(l.format) + (l.license ? ' · ' + esc(l.license) : '') + '</div></td><td class="num hp">' + (s.entries ? fmt(s.used) + ' of ' + fmt(s.entries) : '—') + '</td><td class="hp">' + esc(when(s.last_ok)) + '</td><td>' + state + '</td><td class="num hp">' + fmt(l.blocked_today) + ' today</td><td><div class="acts">' + P.toggle(l.enabled, 'Use ' + l.name).replace('<button', '<button data-listtoggle="' + l.id + '" data-name="' + esc(listName(l)) + '" data-on="' + (l.enabled ? 1 : 0) + '"') + '<button class="btn sm" data-listrefresh="' + l.id + '">Refresh</button><button class="btn sm danger" data-listdel="' + l.id + '" data-name="' + esc(listName(l)) + '">Remove</button></div></td></tr>';
    }).join('');
    var cat = F.catalog.filter(function (c) { return !c.subscribed; }).map(function (c) {
      return '<tr data-testid="catalog-row"><td><b>' + esc(c.name) + '</b><div class="muted" style="font-size:12px">' + esc(c.description) + '</div></td><td class="hp">' + esc(GROUP[c.group] || c.group) + '</td><td class="num hp">' + fmt(c.approx_entries) + '</td><td>' + (c.fits ? '' : P.pill('warn', 'too big for this router')) + (c.needs_key ? P.pill('info', 'needs a free key') : '') + '</td><td><button class="btn sm pri" data-sub="' + esc(c.id) + '" data-name="' + esc(c.name) + '" data-key="' + (c.needs_key ? 1 : 0) + '" data-testid="subscribe"' + (c.fits ? '' : ' disabled') + '>Use this list</button></td></tr>';
    }).join('');
    var allow = F.allow.map(function (a) { return '<tr><td class="mono">' + esc(a.pattern) + '</td><td class="hp">' + esc(a.kind) + '</td><td class="hp muted">' + esc(a.description || '') + '</td><td><button class="btn sm danger" data-allowdel="' + a.id + '" data-n="' + esc(a.pattern) + '">Remove</button></td></tr>'; }).join('');
    var manual = (D.blocklist || []).map(function (b) { return '<tr><td class="mono">' + esc(b.domain) + '</td><td class="muted hp">' + esc(b.description || '') + '</td><td><button class="btn sm danger" data-bldel="' + b.id + '" data-n="' + esc(b.domain) + '">Unblock</button></td></tr>'; }).join('');
    return '<div class="card"><div class="ch">Lists in use<span class="sub">' + fmt(F.used) + ' names of ' + fmt(F.cap) + ' this router can carry</span><span class="sp"></span><button class="btn sm" data-filtersettings data-testid="filter-settings">Settings</button><button class="btn sm" data-refreshall>Refresh all</button></div>' + (lists ? '<div class="tw"><table class="stack"><thead><tr><th>List</th><th class="hp num">Names</th><th class="hp">Last download</th><th>State</th><th class="hp num">Blocked</th><th></th></tr></thead><tbody>' + lists + '</tbody></table></div>' : '<div class="cb muted">No block list yet, so nothing is blocked. Pick one below: “StevenBlack” or “OISD small” are good first choices.</div>') + '</div>' +
      '<div class="card" style="margin-top:12px"><div class="ch">Lists you can add<span class="sp"></span><button class="btn sm" data-addlist>' + ic('plus', 'sm') + 'Your own list (URL)</button></div>' + (cat ? '<div class="tw"><table class="stack"><thead><tr><th>List</th><th class="hp">Kind</th><th class="hp num">About</th><th></th><th></th></tr></thead><tbody>' + cat + '</tbody></table></div>' : '<div class="cb muted">Every list of the catalog is in use.</div>') + '</div>' +
      '<div class="grid g2" style="margin-top:12px"><div class="card"><div class="ch">Always allow<span class="sub">wins over every list</span><span class="sp"></span><button class="btn sm" data-addallow>' + ic('plus', 'sm') + 'Add</button></div>' + (allow ? '<div class="tw"><table class="stack"><thead><tr><th>Name</th><th class="hp">Kind</th><th class="hp">Note</th><th></th></tr></thead><tbody>' + allow + '</tbody></table></div>' : '<div class="cb muted">Nothing is allow-listed. If a site breaks, allow it from “Blocked lately” in one click.</div>') + '</div>' +
      '<div class="card"><div class="ch">Blocked by hand<span class="sp"></span><button class="btn sm" data-addblock>' + ic('plus', 'sm') + 'Block a name</button></div>' + (manual ? '<div class="tw"><table class="stack"><thead><tr><th>Name</th><th class="hp">Note</th><th></th></tr></thead><tbody>' + manual + '</tbody></table></div>' : '<div class="cb muted">No name is blocked by hand.</div>') + '</div></div>' +
      '<div class="card" style="margin-top:12px"><div class="cb"><div class="hint">Per-device and per-group filtering (kids, guests, time limits) is set under <a href="/segmentation/dns">Devices › DNS policy</a>.</div></div></div>';
  }

  function blockedTab() {
    var logOn = D.settings && D.settings.log_queries;
    var rows = LOG.map(function (r) {
      var bl = !!r.blocked_by;
      return '<tr data-testid="log-row"><td class="hp">' + esc(when(r.ts)) + '</td><td class="mono hp">' + esc(r.client) + '</td><td class="mono"><b>' + esc(r.qname) + '</b></td><td class="hp">' + esc(r.qtype) + '</td><td>' + (bl ? P.pill('bad', 'blocked by ' + r.blocked_by) : P.pill('', esc(r.rcode || 'answered'))) + '</td><td><div class="acts">' + (bl ? '<button class="btn sm" data-allowdom="' + esc(r.qname) + '" data-testid="allow-this">Allow this</button>' : '<button class="btn sm danger" data-blockdom="' + esc(r.qname) + '">Block this</button>') + '</div></td></tr>';
    }).join('');
    return (logOn ? '' : P.banner('info', '<span>The query log is off, so only blocked names are listed. <button class="btn sm" data-logon>Turn on the query log</button></span>')) +
      '<div class="toolbar"><label class="field" style="width:260px">' + ic('search', 'sm') + '<input class="q in" type="search" id="lgq" placeholder="Name contains…" aria-label="Filter the log" value="' + esc(logQ) + '" style="height:26px;border:0;background:none"></label>' + N.select('lgb', [['', 'All queries'], ['true', 'Blocked only'], ['false', 'Answered only']], logB, 'log-filter') + '<span class="sp"></span><button class="btn sm danger" data-logclear>Clear log</button></div>' +
      (rows ? '<div class="tw"><table class="stack"><thead><tr><th class="hp">Time</th><th class="hp">Device</th><th>Name</th><th class="hp">Type</th><th>Result</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : P.empty('shield', 'Nothing logged yet', 'Blocked names appear here as devices ask for them.', ''));
  }

  function namesTab() {
    var hs = (D.hosts || []).map(function (h) { return '<tr data-testid="host-row"><td class="mono"><b>' + esc(h.hostname + (h.domain ? '.' + h.domain : '')) + '</b></td><td class="mono">' + esc(h.address) + '</td><td class="hp muted">' + esc(h.description || '') + '</td><td><div class="acts"><button class="btn sm danger" data-delname="hosts/' + h.id + '" data-n="' + esc(h.hostname + '.' + h.domain) + '">Delete</button></div></td></tr>'; }).join('');
    var ds = (D.domains || []).map(function (d) { return '<tr><td class="mono"><b>' + esc(d.domain) + '</b></td><td class="mono">' + esc(d.server) + '</td><td class="hp muted">' + esc(d.description || '') + '</td><td><button class="btn sm danger" data-delname="domains/' + d.id + '" data-n="' + esc(d.domain) + '">Delete</button></td></tr>'; }).join('');
    return '<div class="card"><div class="ch">Local names<span class="sub">make a name point to a device on your network</span><span class="sp"></span><button class="btn sm pri" data-addhost data-testid="add-host">' + ic('plus', 'sm') + 'Add name</button></div>' + (hs ? '<div class="tw"><table class="stack"><thead><tr><th>Name</th><th>Points to</th><th class="hp">Note</th><th></th></tr></thead><tbody>' + hs + '</tbody></table></div>' : '<div class="cb muted">No local names. Devices with a fixed address and a name get one automatically (DHCP › Fixed addresses).</div>') + '</div>' +
      '<div class="card" style="margin-top:12px"><div class="ch">Ask another server for a domain<span class="sub">for example your office’s own DNS</span><span class="sp"></span><button class="btn sm" data-adddom>' + ic('plus', 'sm') + 'Add</button></div>' + (ds ? '<div class="tw"><table class="stack"><thead><tr><th>Domain</th><th>Server</th><th class="hp">Note</th><th></th></tr></thead><tbody>' + ds + '</tbody></table></div>' : '<div class="cb muted">None. All other names go to the upstream servers.</div>') + '</div>';
  }

  function upstreamTab() {
    var s = D.settings || {};
    return '<form class="card" data-testid="dns-settings"><div class="cb">' +
      N.fg('How this router answers', N.select('mode', [['auto', 'Automatic (a full resolver if Unbound is installed)'], ['resolver', 'Full resolver (Unbound, asks the root servers itself)'], ['forwarder', 'Forwarder (dnsmasq, asks the servers below)']], s.mode, 'dns-mode')) +
      N.fg('Upstream servers (one per line, empty = use the ones from your internet provider)', '<textarea class="in full mono" name="upstreams" rows="3" data-testid="dns-upstreams">' + esc((Array.isArray(s.upstreams) ? s.upstreams : String(s.upstreams || '').split(/[\n,]+/)).filter(Boolean).join('\n')) + '</textarea>', 'Examples: 9.9.9.9, 1.1.1.1. Used by the forwarder, and by the resolver when it forwards.') +
      '<div class="grid g2"><div>' + N.check('upstream_tls', s.upstream_tls, 'Encrypt the questions (DNS over TLS)') + N.fg('Server name for the certificate', N.input('upstream_tls_name', s.upstream_tls_name, { ph: 'dns.quad9.net' })) + '</div><div>' + N.check('dnssec', s.dnssec, 'Check answers are genuine (DNSSEC)') + N.check('rebind_protection', s.rebind_protection, 'Refuse public names that point into your network (rebind protection)') + N.check('log_queries', s.log_queries, 'Keep a query log (used by “Blocked lately”)') + '</div></div>' +
      '<details style="margin-top:8px"><summary class="muted" style="cursor:pointer">More options</summary>' + N.fg('Answer on these networks (@lan, @opt1, or port names, comma separated)', N.input('interfaces', (s.interfaces || []).join(', '), { mono: 1 })) + N.fg('Your own domain', N.input('local_domain', s.local_domain, { ph: 'home.example' })) + N.fg('Cache size (names)', N.input('cache_size', s.cache_size, { mono: 1 })) + N.fg('A blocked name answers with', N.select('block_mode', [['nxdomain', 'No such name (NXDOMAIN)'], ['null', '0.0.0.0']], s.block_mode)) + N.fg('Names allowed to point into your network (rebind exceptions)', N.input('rebind_exceptions', (s.rebind_exceptions || []).join(', '), { mono: 1 })) + N.fg('DNS64 prefix (NAT64)', N.input('dns64_prefix', s.dns64_prefix, { mono: 1, ph: '64:ff9b::/96' })) + '</details>' +
      '<div class="row" style="margin-top:10px"><button class="btn pri" type="submit" data-testid="dns-save">Save and apply</button><span class="hint">Saved settings are written to the DNS program and it is restarted.</span></div></div></form>';
  }

  function ddnsTab() {
    var rows = (DD || []).map(function (c) { return '<tr><td class="mono"><b>' + esc(c.hostname) + '</b></td><td>' + esc(c.provider) + '</td><td class="hp">' + esc(c.interface || 'WAN') + '</td><td>' + (c.last_error ? P.pill('bad', c.last_error) : c.last_ip ? P.pill('ok', c.last_ip) : P.pill('info', 'not updated yet')) + '</td><td><div class="acts"><button class="btn sm" data-ddnsedit="' + c.id + '">Edit</button><button class="btn sm danger" data-ddnsdel="' + c.id + '" data-n="' + esc(c.hostname) + '">Delete</button></div></td></tr>'; }).join('');
    return '<div class="card"><div class="ch">Dynamic DNS<span class="sub">keep a name pointing at your changing internet address</span><span class="sp"></span><button class="btn sm" data-ddnsupdate>Update now</button><button class="btn sm pri" data-addddns data-testid="add-ddns">' + ic('plus', 'sm') + 'Add</button></div>' + (rows ? '<div class="tw"><table class="stack"><thead><tr><th>Name</th><th>Service</th><th class="hp">Link</th><th>State</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="cb muted">No dynamic DNS name. Add one if you reach this network from outside by a name.</div>') + '</div>';
  }

  function draw() {
    var body = { filter: filterTab, blocked: blockedTab, names: namesTab, upstream: upstreamTab, ddns: ddnsTab }[tab]();
    N.mount(head() + tabs() + '<div data-testid="dns-' + tab + '">' + body + '</div>');
    var inst = $('#inst'); if (inst) N.installOffer('unbound', inst, 'No DNS program is installed, so this router cannot answer names yet.', load, 'net-dns/unbound or net-dns/dnsmasq');
    bind();
  }

  /* ---- forms ---- */
  function simple(title, fields, url, build, tid, method) {
    N.drawer(title, '', fields, function (f, close, err) { var b = build(f, err); if (!b) return; return N.save(title, url, method || 'POST', b).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); }); }, { testid: tid, ok: 'Save' });
  }
  function addHost() { simple('Add a local name', N.fg('Name', N.input('hostname', '', { ph: 'nas', testid: 'host-name' })) + N.fg('Domain', N.input('domain', (D.settings && D.settings.local_domain) || '', { ph: 'lab.example', testid: 'host-domain' })) + N.fg('Points to', N.input('address', '', { mono: 1, ph: '192.168.1.20', testid: 'host-addr' })) + N.fg('Note', N.input('description', '')), '/api/dns/hosts', function (f, err) { if (!N.val(f, 'hostname') || !N.val(f, 'address')) { err('Give the name and the address it points to.'); return null; } return { hostname: N.val(f, 'hostname'), domain: N.val(f, 'domain'), address: N.val(f, 'address'), description: N.val(f, 'description') || null }; }, 'host-save'); }
  function addDom() { simple('Ask another server', N.fg('Domain', N.input('domain', '', { ph: 'corp.example' })) + N.fg('Server', N.input('server', '', { mono: 1, ph: '10.0.0.53 or 10.0.0.53@5353' })) + N.fg('Note', N.input('description', '')), '/api/dns/domains', function (f, err) { if (!N.val(f, 'domain') || !N.val(f, 'server')) { err('Give the domain and the server that knows it.'); return null; } return { domain: N.val(f, 'domain'), server: N.val(f, 'server'), description: N.val(f, 'description') || null }; }, 'dom-save'); }
  function addBlock(name) { simple('Block a name', N.fg('Name', N.input('domain', name || '', { mono: 1, ph: 'ads.example.com' }), 'Its subdomains are blocked too.') + N.fg('Note', N.input('description', '')), '/api/dns/blocklist', function (f, err) { if (!N.val(f, 'domain')) { err('Give the name to block.'); return null; } return { domain: N.val(f, 'domain'), description: N.val(f, 'description') || null }; }, 'block-save'); }
  function addAllow() { simple('Always allow a name', N.fg('Kind', N.select('kind', [['domain', 'This name and its subdomains'], ['regex', 'A pattern (regular expression)']])) + N.fg('Name or pattern', N.input('pattern', '', { mono: 1 })) + N.fg('Note', N.input('description', '')), '/api/dns-filter/allow', function (f, err) { if (!N.val(f, 'pattern')) { err('Give the name to allow.'); return null; } return { kind: N.val(f, 'kind'), pattern: N.val(f, 'pattern'), description: N.val(f, 'description') || null }; }, 'allow-save'); }
  function filterSettings() { var st = (F && F.settings) || {}; simple('Block list settings', N.fg('Download every (hours, 1 to 168)', N.input('refresh_hours', String(st.refresh_hours || 24), { testid: 'filter-hours' })) + N.fg('Most names to carry', N.input('max_domains', String(st.max_domains || 0), { testid: 'filter-max' }), '0 = the router works it out from its memory.'), '/api/dns-filter/settings', function (f, err) { var h = Number(N.val(f, 'refresh_hours')), m = Number(N.val(f, 'max_domains')); if (!(h >= 1 && h <= 168)) { err('Download every: a whole number of hours from 1 to 168.'); return null; } if (!(m >= 0 && m <= 50000000)) { err('Most names to carry: a whole number from 0 to 50,000,000.'); return null; } return { refresh_hours: h, max_domains: m }; }, 'filter-settings-save', 'PUT'); }
  function addList() { simple('Your own block list', N.fg('Name', N.input('name', '')) + N.fg('Address (URL)', N.input('url', '', { mono: 1, ph: 'https://…/hosts.txt' })) + N.fg('Format', N.select('format', [['hosts', 'hosts file (0.0.0.0 name)'], ['domains', 'one name per line']])) + N.check('subdomains', true, 'Block subdomains of each name too'), '/api/dns-filter/lists', function (f, err) { if (!N.val(f, 'url') || !N.val(f, 'name')) { err('Give the list a name and its address.'); return null; } return { name: N.val(f, 'name'), url: N.val(f, 'url'), format: N.val(f, 'format'), subdomains: N.on(f, 'subdomains') }; }, 'list-save'); }
  function ddnsForm(c) {
    c = c || {}; N.drawer(c.id ? 'Edit dynamic DNS' : 'Add dynamic DNS', '', N.fg('Service', N.select('provider', ['dyndns2', 'duckdns', 'cloudflare', 'custom'], c.provider)) + N.fg('Name to keep up to date', N.input('hostname', c.hostname || '', { ph: 'fw1.example.com' })) + N.fg('User name or token name', N.input('username', c.username || '', { auto: 'off' })) + N.fg('Password or token', N.input('password', '', { type: 'password', auto: 'new-password', ph: c.id ? 'leave empty to keep the saved one' : '' })) + N.fg('Link whose address to publish', N.input('interface', c.interface || '@wan', { mono: 1 })) + N.fg('Server (only for custom services)', N.input('server', c.server || '', { mono: 1 })) + N.fg('Addresses', N.select('family', [['ipv4', 'IPv4'], ['ipv6', 'IPv6'], ['both', 'Both']], c.family || 'ipv4')), function (f, close, err) {
      if (!N.val(f, 'hostname')) { err('Give the name to keep up to date.'); return; }
      var b = { enabled: true, provider: N.val(f, 'provider'), hostname: N.val(f, 'hostname'), interface: N.val(f, 'interface') || null, username: N.val(f, 'username') || null, password: f.elements.password.value || null, server: N.val(f, 'server') || null, family: N.val(f, 'family') };
      return N.save('Dynamic DNS', c.id ? '/api/ddns/' + c.id : '/api/ddns', c.id ? 'PUT' : 'POST', b).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); });
    }, { testid: 'ddns-save' });
  }

  function bind() {
    var r = N.root, del = function (sel, url, what, extra) { $$(sel, r).forEach(function (b) { b.addEventListener('click', function () { N.confirmDelete(what(b), extra).then(function (y) { if (y) N.save('Deleted', url(b), 'DELETE').then(load); }); }); }); };
    $$('.tabs a', r).forEach(function (a) { a.addEventListener('click', function (e) { e.preventDefault(); tab = a.getAttribute('href').slice(1); history.replaceState(null, '', '#' + tab); load(); }); });
    var on = function (sel, fn) { $$(sel, r).forEach(function (b) { b.addEventListener('click', function (e) { fn(b, e); }); }); };
    on('[data-reapply]', function () { N.save('Re-applied DNS', '/api/dns/apply', 'POST').then(load); });
    on('[data-addhost]', addHost); on('[data-adddom]', addDom); on('[data-addblock]', function () { addBlock(); }); on('[data-addallow]', addAllow); on('[data-addlist]', addList); on('[data-addddns]', function () { ddnsForm(); });
    on('[data-filtersettings]', filterSettings);
    on('[data-refreshall]', function () { N.save('Refreshing every list', '/api/dns-filter/refresh', 'POST', {}).then(load); });
    on('[data-listrefresh]', function (b) { N.save('Refreshing', '/api/dns-filter/refresh', 'POST', { id: +b.dataset.listrefresh }).then(load); });
    on('[data-listtoggle]', function (b) { var on2 = b.dataset.on !== '1'; N.save((on2 ? 'Using ' : 'Not using ') + b.dataset.name, '/api/dns-filter/lists/' + b.dataset.listtoggle, 'PUT', { enabled: on2 }).then(load); });
    on('[data-sub]', function (b) {
      var go = function (key) { return N.save('Using ' + b.dataset.name, '/api/dns-filter/lists', 'POST', { catalog: b.dataset.sub, auth_key: key || undefined }).then(load); };
      if (b.dataset.key === '1') simple('Free key needed', N.fg('Access key', N.input('key', '', { mono: 1 }), 'This list asks for a free key from its website.'), '/api/dns-filter/lists', function (f, err) { if (!N.val(f, 'key')) { err('Paste the key.'); return null; } return { catalog: b.dataset.sub, auth_key: N.val(f, 'key') }; }, 'key-save'); else N.once(b, function () { return go(); });
    });
    del('[data-listdel]', function (b) { return '/api/dns-filter/lists/' + b.dataset.listdel; }, function (b) { return b.dataset.name; }, 'The list is no longer used; names it blocked work again.');
    del('[data-allowdel]', function (b) { return '/api/dns-filter/allow/' + b.dataset.allowdel; }, function (b) { return 'the allow entry ' + b.dataset.n; });
    del('[data-bldel]', function (b) { return '/api/dns/blocklist/' + b.dataset.bldel; }, function (b) { return 'the block of ' + b.dataset.n; });
    del('[data-delname]', function (b) { return '/api/dns/' + b.dataset.delname; }, function (b) { return b.dataset.n; });
    del('[data-ddnsdel]', function (b) { return '/api/ddns/' + b.dataset.ddnsdel; }, function (b) { return b.dataset.n; });
    on('[data-allowdom]', function (b) { N.save('Allowed ' + b.dataset.allowdom, '/api/dns-filter/allow', 'POST', { kind: 'domain', pattern: b.dataset.allowdom, description: 'allowed from the blocked list' }).then(load); });
    on('[data-blockdom]', function (b) { N.save('Blocked ' + b.dataset.blockdom, '/api/dns/blocklist', 'POST', { domain: b.dataset.blockdom, description: 'blocked from the query log' }).then(load); });
    on('[data-logon]', function () { N.save('Query log on', '/api/dns/settings', 'PUT', { log_queries: true }).then(load); });
    on('[data-logclear]', function () { N.confirmDelete('the query log', 'Blocked-name counters are kept.').then(function (y) { if (y) N.save('Cleared', '/api/dns-filter/log', 'DELETE').then(load); }); });
    on('[data-ddnsupdate]', function () { N.save('Updating dynamic DNS', '/api/ddns/update', 'POST', {}).then(load); });
    on('[data-ddnsedit]', function (b) { ddnsForm((DD || []).filter(function (c) { return String(c.id) === b.dataset.ddnsedit; })[0]); });
    var lq = $('#lgq', r); if (lq) lq.addEventListener('change', function () { logQ = lq.value; load(); });
    var lb = $('[name=lgb]', r); if (lb) lb.addEventListener('change', function () { logB = lb.value; load(); });
    var f = $('[data-testid=dns-settings]', r);
    if (f) f.addEventListener('submit', function (e) {
      e.preventDefault(); var b = { mode: N.val(f, 'mode'), upstreams: f.elements.upstreams.value.split(/[\n,]+/).map(function (x) { return x.trim(); }).filter(Boolean).join(','), upstream_tls: N.on(f, 'upstream_tls'), upstream_tls_name: N.val(f, 'upstream_tls_name'), dnssec: N.on(f, 'dnssec'), rebind_protection: N.on(f, 'rebind_protection'), log_queries: N.on(f, 'log_queries'), interfaces: N.val(f, 'interfaces'), local_domain: N.val(f, 'local_domain'), cache_size: N.int(N.val(f, 'cache_size')), block_mode: N.val(f, 'block_mode'), rebind_exceptions: N.val(f, 'rebind_exceptions'), dns64_prefix: N.val(f, 'dns64_prefix') || null };
      N.save('DNS settings', '/api/dns/settings', 'PUT', b).then(load);
    });
  }

  function load() {
    var logUrl = '/api/dns-filter/log?limit=100' + (logQ ? '&q=' + encodeURIComponent(logQ) : '') + (logB ? '&blocked=' + logB : '');
    return N.many(['/api/dns', '/api/dns-filter', '/api/ddns', logUrl]).then(function (rs) {
      if (!rs[0].ok) { if (rs[0].status === 404 || rs[0].status === 409) { N.unavailable('DNS', rs[0].status === 409 ? 'This unit is an access point: the main router answers DNS.' : ''); return; } N.mount(P.errorState('Could not read DNS', N.why(rs[0]), '<button class="btn" onclick="location.reload()">Try again</button>')); return; }
      D = rs[0].data; F = rs[1].ok ? rs[1].data : null; DD = rs[2].ok ? (rs[2].data.clients || []) : null; LOG = rs[3].ok && rs[3].data ? (rs[3].data.rows || []) : [];
      if ($('[data-testid=drawer],[data-testid$=-drawer],[data-testid=modal]') || (document.activeElement && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName) && N.root.contains(document.activeElement))) return;
      draw();
    });
  }

  var h = N.hash('filter'); if (['filter', 'blocked', 'names', 'upstream', 'ddns'].indexOf(h) >= 0) tab = h;
  load(); N.live(load, 15000);
})();
