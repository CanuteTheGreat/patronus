/* Firewall > Live log (lane B): the stream, "Why was this blocked?" and the safe ways to allow it. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, FW = window.FW, root = $('#fw');
  var S = { lines: [], last: 0, f: 'all', q: '', minutes: '', paused: false, rules: {}, info: {}, deny: null, stats: null, dec: null };
  var MAX = 400, canEdit = JSON.parse($('#pk-boot').textContent).canModify;
  var tm = function (ts) { return new Date(ts * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit', second: '2-digit' }); };
  var isBlock = function (l) { return /drop|reject|block|deny/i.test(l.action); };
  var ep = function (a, p) { return a ? esc(a) + (p ? '<span class="faint">:' + p + '</span>' : '') : ''; };
  var decided = function (l) {
    var d = l.decided_by; if (d) return d.default || d.id == null ? { id: null, name: d.name || 'Default policy' } : { id: d.id, name: d.name };
    return l.rule_id != null ? { id: l.rule_id, name: l.rule } : { id: null, name: l.rule || 'Default policy' };
  };

  function head() {
    var c = S.info.collector || {};
    var sub = c.running ? 'Streaming from the router' : 'The log collector is not running' + (c.error ? ': ' + c.error : ' yet. It starts when a rule that logs first matches.');
    return FW.head('Live log', sub, '<button class="btn" data-act="pause" data-testid="log-pause">' + ic(S.paused ? 'play' : 'pause', 'sm') + (S.paused ? 'Resume' : 'Pause') + '</button><button class="btn danger" data-act="clear" data-testid="log-clear"' + (canEdit ? '' : ' disabled') + '>' + ic('trash', 'sm') + 'Clear stored log</button>');
  }
  function frame() {
    root.innerHTML = head() +
      '<div class="toolbar"><div class="seg" role="group" aria-label="Show">' + [['all', 'Everything'], ['block', 'Blocked'], ['allow', 'Allowed']].map(function (x) { return '<button class="' + (S.f === x[0] ? 'on' : '') + '" data-act="f" data-k="' + x[0] + '" data-testid="log-f-' + x[0] + '">' + x[1] + '</button>'; }).join('') + '</div>' +
      '<label class="field" style="width:320px">' + ic('search', 'sm') + '<input class="q in" type="search" id="lq" style="height:26px;border:0;background:none" placeholder="Address, port, rule, interface…  ( / )" value="' + esc(S.q) + '" aria-label="Filter the log" data-testid="log-q"></label>' +
      '<select class="in" id="lmin" aria-label="Time range" style="width:auto">' + FW.opts([['', 'Any time'], ['5', 'Last 5 min'], ['60', 'Last hour'], ['1440', 'Last day']], S.minutes) + '</select><span class="sp"></span><span class="muted hidephone">Click a line to see <b>why</b> and how to allow it</span></div>' +
      '<div class="tw" style="max-height:calc(100vh - 270px)"><table class="dense stack" data-testid="log-table"><thead><tr><th style="width:84px">Time</th><th style="width:92px">Result</th><th>From</th><th>To</th><th class="hp">Service</th><th class="hp">Path</th><th>Decided by</th><th style="width:70px"></th></tr></thead><tbody id="logbody"></tbody></table></div><div id="logfoot"></div>';
    $('#lq').addEventListener('input', function (e) { S.q = e.target.value; reload(); });
    $('#lmin').addEventListener('change', function (e) { S.minutes = e.target.value; reload(); });
    body(); foot();
  }
  var qs = function (extra) { var p = new URLSearchParams(); if (S.q.trim()) p.set('q', S.q.trim()); if (S.minutes) p.set('minutes', S.minutes); Object.keys(extra || {}).forEach(function (k) { p.set(k, extra[k]); }); return p.toString(); };
  function row(l, fresh) {
    var b = isBlock(l), d = decided(l);
    return '<tr class="logrow ' + (b ? 'block' : 'allow') + (fresh ? ' new' : '') + '" data-lid="' + l.id + '" tabindex="0" data-testid="log-row"><td class="mono muted">' + tm(l.ts) + '</td><td><span class="st ' + (b ? 'block' : 'allow') + '">' + ic(b ? 'ban' : 'check', 'sm') + (b ? 'Blocked' : 'Allowed') + '</span></td><td class="mono">' + ep(l.src, l.sport) + '</td><td class="mono">' + ep(l.dst, l.dport) + '</td><td class="hp mono">' + esc(String(l.proto || '').toLowerCase()) + (l.dport ? '/' + l.dport : '') + '</td><td class="hp muted nowrap">' + esc(l.iface_in || '?') + (l.iface_out ? ' → ' + esc(l.iface_out) : '') + '</td>' +
      '<td class="trunc" style="max-width:260px">' + (d.id != null ? '<a href="/firewall?rule=' + d.id + '" class="o">Rule ' + FW.posOf(d.id) + '</a> ' : '') + '<span class="muted">' + esc(d.name || '') + '</span></td><td class="right"><button class="btn sm ' + (b ? '' : 'ghost') + '" data-act="why" data-id="' + l.id + '" data-testid="log-why">' + (b ? 'Why?' : 'Details') + '</button></td></tr>';
  }
  function body() {
    var b = $('#logbody'); if (!b) return; P.table.label(root);
    b.innerHTML = S.lines.length ? S.lines.map(function (l) { return row(l); }).join('') : '<tr><td colspan="8">' + P.empty('log', S.f === 'all' && !S.q ? 'Nothing logged yet' : 'No lines match', S.f === 'all' && !S.q ? (S.deny === false ? 'Blocked packets are not being logged. Turn that on, then try the connection again.' : 'When something is blocked, or a rule that logs matches, it shows up here within a second or two.') : 'Nothing in the stored log matches this filter.', S.f === 'all' && !S.q ? (S.deny === false && canEdit ? '<button class="btn pri" data-act="deny">Log blocked packets</button>' : '') : '<button class="btn" data-act="reset">Show everything</button>') + '</td></tr>';
    P.table.label(root);
  }
  function foot() {
    var st = S.stats, s = '<div class="card pad row wrap" style="margin-top:12px;gap:14px" data-testid="log-settings"><b>Logging</b><label class="row"><button class="toggle ' + (S.deny ? 'on' : '') + '" data-act="deny" role="switch" aria-checked="' + !!S.deny + '" aria-label="Log blocked packets" data-testid="log-deny"' + (canEdit && S.deny != null ? '' : ' disabled') + '></button> Log packets the default policy blocks</label>';
    s += '<span class="muted grow">' + S.lines.length + ' line' + (S.lines.length === 1 ? '' : 's') + ' shown' + (st ? ' · ' + st.stored + ' stored, ' + P.bytes(st.bytes_estimate) + ', keeps the newest ' + st.keep_lines : '') + '. Lines from rules appear only for rules with “write a line to the live log” on. Older lines: System, Logs.</span></div>';
    $('#logfoot').innerHTML = s;
  }

  var keep = function (l) { return S.f === 'all' || (S.f === 'block') === isBlock(l); };
  function fetchLines(extra) { return FW.get('/firewall/logs?' + qs(extra)).then(function (r) { r.entries = r.entries.filter(keep); return r; }); }
  function reload() {
    return fetchLines({ limit: 300 }).then(function (r) { S.lines = r.entries; S.last = Math.max(S.last, r.last_id || 0); S.info = r; S.deny = r.log_default_deny; body(); foot(); }, function (e) { FW.fail(e, 'Could not read the log'); });
  }
  function more(d) {
    S.info.collector = d.collector; if (d.log_default_deny !== S.deny) { S.deny = d.log_default_deny; foot(); }
    if (S.paused || !d.entries.length) { S.last = Math.max(S.last, d.last_id || 0); return; }
    var fresh = d.entries.filter(keep).reverse(), b = $('#logbody'); if (!fresh.length) { S.last = Math.max(S.last, d.last_id || 0); return; }
    if (!S.lines.length) $('#logbody').innerHTML = '';
    fresh.forEach(function (l) { S.lines.unshift(l); b.insertAdjacentHTML('afterbegin', row(l, true)); });
    S.lines = S.lines.slice(0, MAX); while (b.children.length > MAX) b.lastChild.remove();
    S.last = Math.max(S.last, d.last_id || 0); P.table.label(root); foot();
  }
  var feed = { url: '', every: 2, onData: more };
  function start() { feed.url = '/api/firewall/logs?' + qs({ limit: 200, since_id: S.last }); }
  var tickUrl = setInterval(start, 400);

  /* ---------- "Why was this blocked?" ---------- */
  function why(l) {
    var b = isBlock(l), d = decided(l), rule = d.id != null ? S.rules[d.id] : null, dst = l.dst + (l.dport ? ':' + l.dport : '');
    var proto = String(l.proto || '').toLowerCase();
    var tell = '<div class="banner ' + (b ? 'bad' : 'info') + '" style="align-items:flex-start">' + ic(b ? 'ban' : 'check') + '<div><b>' + (b ? 'Blocked' : 'Allowed') + (d.id != null ? ' by rule ' + FW.posOf(d.id) : ' by the default policy') + '</b> — ' + esc(d.name || '') +
      (rule ? '<div style="margin-top:6px">' + FW.sentence(rule) + '</div><div style="margin-top:6px"><a style="color:var(--accent-text)" href="/firewall?rule=' + d.id + '">Open rule ' + FW.posOf(d.id) + ' →</a>' + (rule.hits ? ' <span class="muted">· matched ' + FW.n(rule.hits.packets) + ' times in total</span>' : '') + '</div>'
        : d.id == null ? '<div class="muted" style="margin-top:6px">No rule allows this traffic, so the policy at the end of the list stopped it. That is the normal way a firewall says no.</div>' : '') + '</div></div>';
    var facts = P.kv([['When', new Date(l.ts * 1000).toLocaleString()], ['From', l.src + (l.sport ? ':' + l.sport : '')], ['To', dst], ['Protocol', String(l.proto || '').toUpperCase()], ['Came in on', l.iface_in || 'unknown'], ['Left on', l.iface_out || (l.chain === 'input' ? 'stays on the router' : 'n/a')], ['Direction', FW.chainWord(l.chain)]]);
    var bad = /threat|bogon|blocklist|feed|ti_|spoof/i.test((d.name || '') + (rule ? rule.source + rule.destination : ''));
    var opts = '';
    if (b && canEdit) {
      var o = [['narrow', 'Only ' + l.src + ' → ' + l.dst + (l.dport ? ' on ' + proto.toUpperCase() + ' ' + l.dport : ''), 'Narrowest. Stays until you remove it.', true]];
      if (FW.caps.hits) o.push(['hour', 'Same, but only for 1 hour', 'Removes itself. Good for “let me try something”.']);
      if (l.dport) o.push(['anyport', l.src + ' → ' + l.dst + ' on any port', 'Wider: every service on that address.']);
      opts = (bad ? '<div class="banner warn" style="margin-top:12px">' + ic('alert', 'sm') + '<span>This looks like a block-list or spoof rule. Allowing it is rarely right. If you are sure, the narrow option only affects this one pair.</span></div>' : '') + '<div style="margin:14px 0 6px;font-weight:620">Allow it safely</div>' +
        o.map(function (x) { return '<label class="opt ' + (x[3] ? 'on' : '') + '"><input type="radio" name="why" value="' + x[0] + '"' + (x[3] ? ' checked' : '') + '><div><b>' + esc(x[1]) + '</b>' + (x[3] ? ' <span class="st info">recommended</span>' : '') + '<div class="hint">' + esc(x[2]) + '</div></div></label>'; }).join('') +
        '<div class="hint">' + (d.id != null ? 'The new rule is placed <b>just above rule ' + FW.posOf(d.id) + '</b>, because only there it can win.' : 'The new rule goes at the end of the list, where it beats the default policy.') + ' ' + (FW.caps.staged ? 'Nothing changes until you apply it.' : 'It is live at once.') + '</div>';
    } else if (!b && canEdit) opts = '<div class="muted" style="margin-top:12px">Want to stop this? <button class="btn sm" data-block>Block ' + esc(l.src) + ' → ' + esc(l.dst) + '</button></div>';
    var dlg = FW.drawer(b ? 'Why was this blocked?' : 'Why was this allowed?', tm(l.ts) + ' · ' + l.src + ' → ' + dst + ' ' + proto.toUpperCase(), tell + '<div id="why-now" aria-live="polite"></div><div class="muted" style="font-size:12px;margin:12px 0 4px">What the router saw</div><div class="card pad">' + facts + '</div>' + opts,
      b && canEdit ? '<button class="btn" data-close>Not now</button><button class="btn pri" data-allow data-testid="why-allow">' + (FW.caps.staged ? 'Stage allow rule' : 'Add allow rule') + '</button>' : '<button class="btn" data-close>Close</button>', { testid: 'why-drawer' });
    // the live answer: which rule decides this flow right now (only when the router can trace)
    if (FW.caps.trace && l.src && l.dst) P.api.json('/api/firewall/trace', { method: 'POST', body: { src: l.src, dst: l.dst, proto: proto || 'tcp', dport: l.dport || null, sport: l.sport || null, in: l.iface_in || 'auto' } }).then(function (r) { var el = $('#why-now', dlg.el); if (el && r.ok) el.innerHTML = '<div class="muted" style="font-size:12px;margin:12px 0 4px">What the rule set says about this flow right now</div>' + FW.traceResult(r.data); });
    var al = $('[data-allow]', dlg.el);
    if (al) al.onclick = function (ev) {
      var k = ($('input[name=why]:checked', dlg.el) || {}).value || 'narrow';
      var body = { name: 'Allowed from log: ' + l.src + ' → ' + l.dst + (k !== 'anyport' && l.dport ? ':' + l.dport : ''), action: 'accept', chain: l.chain || 'forward', interface: l.iface_in || 'any', interface_out: l.chain === 'forward' ? (l.iface_out || 'any') : null, ip_version: /:/.test(l.src) ? 'ipv6' : 'ipv4',
        protocol: k === 'anyport' ? 'any' : (proto || 'any'), source: l.src, destination: l.dst, port: k === 'anyport' || !l.dport ? 'any' : String(l.dport), schedule: null, description: 'Created from the live log', gateway: null, log: true, enabled: true };
      if (d.id != null) body.before = d.id; if (k === 'hour') body.expires_in = '1h';
      FW.busy(ev.currentTarget, function () { return FW.save({ method: 'POST', path: '/firewall/rules', body: body, what: 'the allow rule' }); }).then(function (res) { dlg.close(); FW.saved(res, 'added an allow rule for ' + l.src + ' → ' + l.dst); }, function (e) { FW.fail(e, 'Not added'); });
    };
    var bl = $('[data-block]', dlg.el);
    if (bl) bl.onclick = function (ev) {
      var body = { name: 'Blocked from log: ' + l.src + ' → ' + l.dst, action: 'drop', chain: l.chain || 'forward', interface: l.iface_in || 'any', interface_out: l.chain === 'forward' ? (l.iface_out || 'any') : null, ip_version: /:/.test(l.src) ? 'ipv6' : 'ipv4', protocol: proto || 'any', source: l.src, destination: l.dst, port: l.dport ? String(l.dport) : 'any', schedule: null, description: 'Created from the live log', gateway: null, log: true, enabled: true };
      if (d.id != null) body.before = d.id;
      FW.busy(ev.currentTarget, function () { return FW.save({ method: 'POST', path: '/firewall/rules', body: body, what: 'the block rule' }); }).then(function (res) { dlg.close(); FW.saved(res, 'added a block rule for ' + l.src + ' → ' + l.dst); }, function (e) { FW.fail(e, 'Not added'); });
    };
  }

  root.addEventListener('click', function (e) {
    var a = e.target.closest('[data-act]'), tr = e.target.closest('tr[data-lid]');
    if (!a && tr && !e.target.closest('a')) a = { dataset: { act: 'why', id: tr.dataset.lid } };
    if (!a) return; var k = a.dataset.act;
    if (k === 'why') { var l = S.lines.filter(function (x) { return String(x.id) === String(a.dataset.id); })[0]; if (l) why(l); }
    else if (k === 'pause') { S.paused = !S.paused; if (!S.paused) reload(); frame(); }
    else if (k === 'f') { S.f = a.dataset.k; frame(); reload(); }
    else if (k === 'reset') { S.f = 'all'; S.q = ''; S.minutes = ''; frame(); reload(); }
    else if (k === 'clear') P.confirm({ title: 'Delete the stored firewall log?', danger: true, ok: 'Delete log', body: 'Only the log lines are removed. Rules and counters are not touched.' }).then(function (y) { if (y) P.api.json('/api/firewall/logs', { method: 'DELETE' }).then(function (r) { if (r.ok) { P.toast('Firewall log cleared'); S.last = 0; reload(); } else FW.fail(new Error(FW.msg(r)), 'Not cleared'); }); });
    else if (k === 'deny') FW.busy(a, function () { return P.api.json('/api/firewall/logs/default-deny', { method: 'PUT', body: { enabled: !S.deny } }); }).then(function (r) { if (r.ok) { S.deny = !S.deny; foot(); P.toast(S.deny ? 'Blocked packets are now logged.' : 'Blocked packets are no longer logged.'); } else FW.fail(new Error(FW.msg(r)), 'Not changed'); });
  });
  root.addEventListener('keydown', function (e) { if (e.key === 'Enter') { var tr = e.target.closest('tr[data-lid]'); if (tr && e.target === tr) { var l = S.lines.filter(function (x) { return String(x.id) === tr.dataset.lid; })[0]; if (l) why(l); } } });
  document.addEventListener('keydown', function (e) { if (e.key === ' ' && e.target === document.body && !$('[data-testid=modal],[data-testid=why-drawer]')) { /* space does not pause: too easy to hit by accident */ } });

  FW.loading(root, 'Reading the firewall log…');
  FW.boot().then(function () {
    return Promise.all([fetchLines({ limit: 300 }), FW.get('/firewall/rules').catch(function () { return []; }), FW.caps.hits ? FW.get('/firewall/logs/stats').catch(function () { return null; }) : null]);
  }).then(function (a) {
    S.lines = a[0].entries; S.last = a[0].last_id || 0; S.info = a[0]; S.deny = a[0].log_default_deny; S.stats = a[2];
    FW.setPos(a[1]); a[1].forEach(function (r) { S.rules[r.id] = r; }); FW.loaded(root); frame(); FW.pollStaged(); start(); P.live.start(feed);
  }, function (e) { FW.err(root, e, function () { location.reload(); }); });
  P.palette.register({ group: 'Actions', title: 'Open the firewall log', icon: 'log', words: 'blocked why dropped', href: '/firewall/log' });
})();
