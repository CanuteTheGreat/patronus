/* Firewall > Rules (lane B): table and sentences, filter, edit drawer, clone, reorder, bulk, hit counters. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, FW = window.FW, root = $('#fw');
  var S = { rules: [], aliases: [], ifaces: [], scheds: [], q: '', chip: 'all', tab: 'all', view: localStorage.getItem('fw-view') || 'table', sel: {}, last: null, since: null };
  var canEdit = JSON.parse($('#pk-boot').textContent).canModify;

  /* ---------- load ---------- */
  function load() {
    FW.loading(root, 'Reading the firewall rules…');
    return FW.boot().then(function () {
      return Promise.all([FW.get('/firewall/rules'), FW.get('/firewall/aliases').catch(function () { return []; }), FW.get('/firewall/interfaces').catch(function () { return []; }), FW.get('/firewall/schedules').catch(function () { return []; }),
        FW.caps.hits ? FW.get('/firewall/rules/hits').catch(function () { return null; }) : null]);
    }).then(function (a) {
      S.rules = a[0]; FW.setPos(a[0]); S.aliases = a[1]; S.ifaces = a[2]; S.scheds = a[3]; S.since = a[4] && a[4].since || null;
      if (a[4] && a[4].rules) S.rules.forEach(function (r) { if (!r.hits && a[4].rules[r.id]) r.hits = a[4].rules[r.id]; });
      FW.loaded(root); draw(); FW.pollStaged();
      var want = FW.qs('rule'); if (want) { var r = byId(+want); if (r) editor(r); }
    }, function (e) { FW.err(root, e, load); });
  }
  function byId(id) { return S.rules.filter(function (r) { return r.id === id; })[0]; }
  var pos = function (r) { return FW.posOf(r.id); };
  var locked = function (r) { return r.origin === 'system'; };
  var hitsKnown = function () { return FW.caps.hits && S.rules.some(function (r) { return r.hits; }); };
  var packets = function (r) { return r.hits ? +r.hits.packets || 0 : null; };

  /* ---------- filter ---------- */
  function tabs() {
    var seen = {}, out = [];
    S.rules.forEach(function (r) { var k = r.interface || 'any'; if (!seen[k]) { seen[k] = { k: k, l: k === 'any' ? 'Any port' : (r.interface_display || k), n: 0 }; out.push(seen[k]); } seen[k].n++; });
    var rank = function (t) { return t.k === '@wan' ? 0 : t.k === '@lan' ? 1 : t.k === 'any' ? 9 : 5; };
    out.sort(function (a, b) { return rank(a) - rank(b) || a.l.localeCompare(b.l); });
    return out;
  }
  function visible() {
    var q = S.q.trim().toLowerCase(), toks = q.split(/\s+/).filter(Boolean);
    return S.rules.filter(function (r) {
      if (S.tab !== 'all' && (r.interface || 'any') !== S.tab) return false;
      var c = S.chip, v = FW.verb(r.action).c;
      if (c === 'allow' && v !== 'allow') return false;
      if (c === 'block' && v === 'allow') return false;
      if (c === 'off' && r.enabled) return false;
      if (c === 'log' && !r.log) return false;
      if (c === 'unused' && !(r.enabled && packets(r) === 0)) return false;
      if (!toks.length) return true;
      var hay = [r.id, r.name, r.description, r.action, FW.verb(r.action).w, r.source, r.destination, r.port, r.protocol, r.interface_display, r.schedule, r.chain, r.gateway].join(' ').toLowerCase();
      return toks.every(function (t) { return hay.indexOf(t) >= 0; });
    });
  }

  /* ---------- draw ---------- */
  function draw() {
    var act = S.rules.filter(function (r) { return r.enabled; }).length, off = S.rules.length - act;
    var never = hitsKnown() ? S.rules.filter(function (r) { return r.enabled && packets(r) === 0; }).length : null;
    var sub = act + ' active · ' + off + ' disabled' + (never != null ? ' · ' + never + ' never matched' : '');
    var acts = (FW.caps.trace ? '<button class="btn" data-act="reach" data-testid="reach">' + ic('pulse', 'sm') + 'Can X reach Y?</button>' : '') +
      '<div class="seg hidephone" role="group" aria-label="View"><button class="' + (S.view === 'table' ? 'on' : '') + '" data-act="view" data-v="table" data-testid="view-table">' + ic('list', 'sm') + 'Table</button><button class="' + (S.view === 'sent' ? 'on' : '') + '" data-act="view" data-v="sent" data-testid="view-sent">' + ic('log', 'sm') + 'Sentences</button></div>' +
      '<button class="btn pri" data-act="new" data-testid="add-rule"' + (canEdit ? '' : ' disabled title="Your account is read-only"') + '>' + ic('plus', 'sm') + 'Add rule</button>';
    var tb = tabs();
    var chips = [['all', 'All'], ['allow', 'Allow'], ['block', 'Block'], ['off', 'Disabled'], ['log', 'Logged']].concat(hitsKnown() ? [['unused', 'Never hit']] : []);
    root.innerHTML = FW.head('Firewall rules', sub, acts) +
      '<div class="tabs" role="tablist" aria-label="Rules for" style="margin-top:-6px;border-bottom:0">' + [{ k: 'all', l: 'All', n: S.rules.length }].concat(tb).map(function (t) { return '<button class="chip ' + (S.tab === t.k ? 'on' : '') + '" data-act="tab" data-k="' + esc(t.k) + '" style="margin:0 5px 8px 0" data-testid="tab-' + esc(t.k) + '">' + esc(t.l) + '<span class="n">' + t.n + '</span></button>'; }).join('') + '</div>' +
      '<div class="toolbar"><label class="field" style="width:300px">' + ic('search', 'sm') + '<input class="q in" type="search" id="rq" style="height:26px;border:0;background:none" placeholder="Filter: name, alias, port…  ( / )" value="' + esc(S.q) + '" aria-label="Filter rules" data-testid="rule-filter"></label>' +
      '<div class="chips">' + chips.map(function (c) { return '<button class="chip ' + (S.chip === c[0] ? 'on' : '') + '" data-act="chip" data-k="' + c[0] + '">' + c[1] + '</button>'; }).join('') + '</div><span class="sp"></span><span class="muted" id="rcount" data-testid="rule-count"></span></div>' +
      '<div id="rbulk"></div><div id="rbody"></div><div id="rhint"></div>';
    $('#rq').addEventListener('input', function (e) { S.q = e.target.value; rows(); });
    rows();
  }
  var bar = function (r, mx) { var p = packets(r); return '<div class="hits"><span class="mono">' + FW.n(p) + '</span><span class="bar"><i style="width:' + (mx ? Math.round(Math.log10(p + 1) / mx * 100) : 0) + '%"></i></span></div>'; };
  function rows() {
    var rs = visible(), phone = innerWidth <= 900, sent = S.view === 'sent' || phone, k = hitsKnown();
    var pick = rs.filter(function (r) { return !locked(r); }), allSel = pick.length > 0 && pick.every(function (r) { return S.sel[r.id]; });
    var mx = k ? Math.log10(Math.max.apply(0, S.rules.map(function (r) { return packets(r) || 0; })) + 1) : 0;
    $('#rcount').textContent = rs.length + ' of ' + S.rules.length + ' rules';
    var nsel = rs.filter(function (r) { return S.sel[r.id]; }).length;
    $('#rbulk').innerHTML = nsel ? '<div class="bulk" data-testid="bulk"><b>' + nsel + ' selected</b><button class="btn sm" data-act="bulk" data-k="on">Enable</button><button class="btn sm" data-act="bulk" data-k="off">Disable</button><button class="btn sm" data-act="bulk" data-k="clone">' + ic('copy', 'sm') + 'Clone</button><button class="btn sm danger" data-act="bulk" data-k="del">' + ic('trash', 'sm') + 'Delete</button><span class="sp"></span><button class="btn sm ghost" data-act="bulk" data-k="clear">Clear</button></div>' : '';
    $('#rhint').innerHTML = '<div class="hint" style="margin-top:8px">Rules are checked from the top; the first match wins. <b>Drag the handle</b> or use <kbd>Alt</kbd>+<kbd>↑</kbd>/<kbd>↓</kbd> on a focused row to reorder. ' +
      (FW.caps.staged ? 'Changes are collected until you apply them.' : 'This router applies each change at once.') + ' ' +
      (k ? 'Hit counts are totals' + (S.since ? ' since ' + FW.when(S.since) : '') + '.' : 'Hit counts are not available on this build yet, so the column is not shown.') + '</div>';
    if (!rs.length) {
      $('#rbody').innerHTML = '<div class="card">' + (S.rules.length ? P.empty('filter', 'No rules match', 'Nothing matches “' + (S.q || S.chip) + '” in this tab.', '<button class="btn" data-act="clear">Clear filters</button>') : P.empty('shield', 'No firewall rules yet', 'Without a rule, the default policy decides everything. Add the first one.', '<button class="btn pri" data-act="new">Add rule</button>')) + '</div>';
      return;
    }
    if (sent) {
      $('#rbody').innerHTML = '<div class="card" style="overflow:hidden" data-testid="rules-sent">' + rs.map(function (r) {
        var p = packets(r);
        return '<div class="sentcard ' + (r.enabled ? '' : 'off') + '" data-rid="' + r.id + '" ' + (locked(r) ? '' : 'draggable="true" ') + 'tabindex="0" data-testid="rule-row"><span class="no">' + pos(r) + '</span><div class="grow"><div>' + FW.sentence(r) + '</div><div class="muted" style="font-size:12px;margin-top:2px">' + esc(r.name || r.description || '') + ' · ' + esc(r.interface_display || r.interface) + ', ' + FW.chainWord(r.chain) +
          (k ? ' · ' + (p ? 'matched ' + FW.n(p) + ' times' + (r.hits.last_hit ? ', last ' + FW.ago(r.hits.last_hit) : '') : '<span style="color:var(--warn-text)">never matched</span>') : '') + (r.log ? ' · logged' : '') + (r.expires_at ? ' · removes itself ' + FW.when(r.expires_at) : '') + '</div></div>' +
          (locked(r) ? '<span class="st info" title="Keeps you able to reach this router. It cannot be changed here.">' + ic('lock', 'sm') + 'protected</span>' : '<button class="toggle ' + (r.enabled ? 'on' : '') + '" data-act="toggle" data-id="' + r.id + '" role="switch" aria-checked="' + r.enabled + '" aria-label="Rule ' + pos(r) + ' on or off" data-testid="rule-toggle"></button><button class="btn sm icon ghost" data-act="edit" data-id="' + r.id + '" aria-label="Edit rule ' + pos(r) + '" data-testid="rule-edit">' + ic('edit', 'sm') + '</button>') + '</div>';
      }).join('') + '</div>';
    } else {
      $('#rbody').innerHTML = '<div class="tw"><table class="dense stack" id="rtable" data-testid="rules-table"><thead><tr><th style="width:28px"><input type="checkbox" data-act="selall" aria-label="Select all shown"' + (allSel ? ' checked' : '') + '></th><th style="width:22px"></th><th class="num" style="width:38px">#</th><th style="width:46px">On</th><th>Action</th><th>Name</th><th>From</th><th>To</th><th>Service</th><th class="hp">Where</th><th class="hp">When</th>' + (k ? '<th class="num">Hits</th><th class="hp">Last hit</th>' : '') + '<th></th></tr></thead><tbody>' +
        rs.map(function (r) {
          var L = locked(r), v = FW.verb(r.action);
          return '<tr data-rid="' + r.id + '" class="' + (r.enabled ? '' : 'off') + (S.sel[r.id] ? ' sel' : '') + '" ' + (L ? '' : 'draggable="true" ') + 'tabindex="0" data-testid="rule-row">' +
            '<td>' + (L ? '' : '<input type="checkbox" data-act="sel" data-id="' + r.id + '"' + (S.sel[r.id] ? ' checked' : '') + ' aria-label="Select rule ' + pos(r) + '">') + '</td><td class="hp">' + (L ? '<span title="Protected: keeps you able to reach this router">' + ic('lock', 'sm') + '</span>' : '<span class="grip" title="Drag to reorder">' + '⋮⋮' + '</span>') + '</td>' +
            '<td class="num faint" title="Rule id ' + r.id + '">' + pos(r) + '</td><td>' + (L ? '' : '<button class="toggle ' + (r.enabled ? 'on' : '') + '" data-act="toggle" data-id="' + r.id + '" role="switch" aria-checked="' + r.enabled + '" aria-label="Rule ' + pos(r) + ' on or off" data-testid="rule-toggle"></button>') + '</td>' +
            '<td><span class="st ' + v.c + '">' + v.w + '</span></td><td class="trunc" style="max-width:230px" title="' + esc(r.description || r.name) + '"><b>' + esc(r.name || '') + '</b>' + (r.origin === 'default' ? ' <span class="faint">built in</span>' : '') + (r.log ? ' <span class="faint" title="Writes a line to the live log">' + ic('log', 'sm') + '</span>' : '') + '</td>' +
            '<td>' + FW.chip(r.source) + '</td><td>' + FW.chip(r.destination) + '</td><td><span class="o">' + esc(FW.svc(r)) + '</span></td><td class="hp muted nowrap">' + esc(r.interface_display || r.interface) + (r.chain === 'forward' ? ' → ' + esc(r.interface_out && r.interface_out !== 'any' ? r.interface_out : 'any') : r.chain === 'input' ? ' → router' : ' ← router') + '</td>' +
            '<td class="hp muted nowrap">' + (r.schedule ? ic('clock', 'sm') + ' ' + esc(r.schedule) : '') + (r.expires_at ? ' ends ' + esc(FW.when(r.expires_at)) : '') + '</td>' +
            (k ? '<td class="num">' + (r.hits ? bar(r, mx) : '<span class="faint">–</span>') + '</td><td class="hp muted nowrap">' + (r.hits && r.hits.last_hit ? FW.ago(r.hits.last_hit) : (r.hits ? 'never' : '')) + '</td>' : '') +
            '<td>' + (L ? '' : '<div class="acts"><button class="btn sm icon ghost" data-act="up" data-id="' + r.id + '" title="Move up" aria-label="Move rule ' + pos(r) + ' up">' + ic('up', 'sm') + '</button><button class="btn sm icon ghost" data-act="down" data-id="' + r.id + '" title="Move down" aria-label="Move rule ' + pos(r) + ' down">' + ic('down', 'sm') + '</button><button class="btn sm icon ghost" data-act="clone" data-id="' + r.id + '" title="Clone" aria-label="Clone rule ' + pos(r) + '" data-testid="rule-clone">' + ic('copy', 'sm') + '</button><button class="btn sm icon ghost" data-act="edit" data-id="' + r.id + '" title="Edit" aria-label="Edit rule ' + pos(r) + '" data-testid="rule-edit">' + ic('edit', 'sm') + '</button></div>') + '</td></tr>';
        }).join('') + '</tbody></table></div>';
      P.table.label($('#rbody'));
    }
  }

  /* ---------- actions ---------- */
  function run(btn, fn, what) {
    var go = function () { return fn(); };
    return (btn ? FW.busy(btn, go) : go()).then(function (res) { if (res) FW.saved(res, what); return load(); }, function (e) { FW.fail(e, 'Not saved'); });
  }
  function toggle(r, btn) {
    return run(btn, function () { return FW.save({ method: 'PUT', path: '/firewall/rules/' + r.id, body: FW.ruleBody(r, { enabled: !r.enabled }), what: 'the rule' }); }, (r.enabled ? 'disabled' : 'enabled') + ' rule ' + pos(r) + ' “' + r.name + '”');
  }
  function others() { return S.rules.filter(function (r) { return !locked(r); }); }
  function order() { return others().map(function (r) { return r.id; }); }
  function putOrder(ids, what) { return FW.save({ method: 'PUT', path: '/firewall/rules/order', body: { ids: ids }, what: 'the order' }).then(function (res) { FW.saved(res, what); return load(); }, function (e) { FW.fail(e, 'Not moved'); }); }
  function moveRel(id, dir) {
    var vis = visible().filter(function (r) { return !locked(r); }).map(function (r) { return r.id; }), i = vis.indexOf(id), j = i + dir;
    if (i < 0 || j < 0 || j >= vis.length) { P.toast(dir < 0 ? 'Already first in this view.' : 'Already last in this view.'); return; }
    var ids = order().filter(function (x) { return x !== id; }), t = ids.indexOf(vis[j]);
    ids.splice(dir < 0 ? t : t + 1, 0, id); S.last = id;
    putOrder(ids, 'moved rule ' + FW.posOf(id) + (dir < 0 ? ' up' : ' down')).then(function () { var e = $('[data-rid="' + id + '"]'); e && e.focus(); });
  }
  function dropOn(id, target, after) {
    if (id === target) return;
    var ids = order().filter(function (x) { return x !== id; }), t = ids.indexOf(target); if (t < 0) return;
    ids.splice(after ? t + 1 : t, 0, id); putOrder(ids, 'moved rule ' + FW.posOf(id));
  }
  function clone(r) {
    var ids = order(), i = ids.indexOf(r.id), next = i >= 0 ? ids[i + 1] : null, body = FW.ruleBody(r, { name: (r.name || 'Rule') + ' (copy)', enabled: false });
    if (next) body.before = next;
    return FW.save({ method: 'POST', path: '/firewall/rules', body: body, what: 'the copy' });
  }
  function del(r) {
    return P.confirm({ title: 'Delete rule ' + pos(r) + '?', danger: true, ok: 'Delete rule', html: '<p>' + FW.sentence(r) + '</p><p class="hint">' + esc(r.name || '') + '. ' + (FW.caps.staged ? 'It is removed when you apply your staged changes.' : 'It is removed at once; you can bring it back from System, History.') + '</p>' }).then(function (yes) {
      if (!yes) return; return FW.save({ method: 'DELETE', path: '/firewall/rules/' + r.id, what: 'the rule' }).then(function (res) { FW.saved(res, 'deleted rule ' + pos(r)); return load(); }, function (e) { FW.fail(e, 'Not deleted'); });
    });
  }
  function bulk(k) {
    var ids = Object.keys(S.sel).filter(function (i) { return S.sel[i]; }).map(Number), rs = ids.map(byId).filter(Boolean);
    if (k === 'clear') { S.sel = {}; rows(); return; }
    if (!rs.length) return;
    var seq = function (fn) { return rs.reduce(function (p, r) { return p.then(function () { return fn(r); }); }, Promise.resolve()); };
    var done = function (what) { S.sel = {}; return function (res) { P.toast((FW.caps.staged ? 'Collected: ' : 'Done: ') + what + '.' + (FW.caps.staged ? ' Nothing has changed yet.' : '')); P.pending.refresh(); return load(); }; };
    var bad = function (e) { FW.fail(e, 'Stopped'); return load(); };
    if (k === 'on' || k === 'off') return seq(function (r) { return r.enabled === (k === 'on') ? null : FW.save({ method: 'PUT', path: '/firewall/rules/' + r.id, body: FW.ruleBody(r, { enabled: k === 'on' }), what: 'the rules' }); }).then(done((k === 'on' ? 'enabled ' : 'disabled ') + rs.length + ' rules'), bad);
    if (k === 'clone') return seq(clone).then(done('cloned ' + rs.length + ' rules (the copies are switched off)'), bad);
    if (k === 'del') return P.confirm({ title: 'Delete ' + rs.length + ' rules?', danger: true, ok: 'Delete ' + rs.length + ' rules', html: '<ul style="margin-left:18px">' + rs.slice(0, 8).map(function (r) { return '<li>' + esc(pos(r) + ': ' + (r.name || '')) + '</li>'; }).join('') + (rs.length > 8 ? '<li>and ' + (rs.length - 8) + ' more</li>' : '') + '</ul>' }).then(function (y) { if (y) return seq(function (r) { return FW.save({ method: 'DELETE', path: '/firewall/rules/' + r.id, what: 'the rules' }); }).then(done('deleted ' + rs.length + ' rules'), bad); });
  }

  /* ---------- the editor (a drawer) ---------- */
  function ifaceOpts(cur, withAny) {
    var list = S.ifaces.length ? S.ifaces : [{ value: 'any', label: 'Any' }, { value: '@wan', label: 'WAN' }, { value: '@lan', label: 'LAN' }];
    if (cur && !list.some(function (o) { return o.value === cur; })) list = list.concat([{ value: cur, label: cur }]);
    return list.map(function (o) { return [o.value, o.label]; });
  }
  /** the interface picker: a checkbox per role, group and port; none ticked = any */
  function ifaceBoxes(id, cur) {
    var want = String(cur || 'any').split(',').map(function (x) { return x.trim(); }).filter(Boolean), l = ifaceOpts(cur).filter(function (o) { return o[0] !== 'any'; });
    var known = l.map(function (o) { return o[0]; });
    want.forEach(function (w) { if (w !== 'any' && known.indexOf(w) < 0) l.push([w, w]); });
    return '<div class="row wrap" id="' + id + '" role="group" aria-label="Interfaces">' + l.map(function (o) { var on = want.indexOf(o[0]) >= 0; return '<label class="chip ' + (on ? 'on' : '') + '" style="cursor:pointer"><input type="checkbox" value="' + esc(o[0]) + '"' + (on ? ' checked' : '') + ' style="display:none">' + esc(o[1]) + '</label>'; }).join('') + '</div>';
  }
  var readBoxes = function (el, id) { var v = $$('#' + id + ' input:checked', el).map(function (c) { return c.value; }); return v.length ? v.join(',') : 'any'; };
  var EXPIRY_CHOICES = [['', 'Never'], ['1h', 'After 1 hour'], ['1d', 'After 1 day'], ['7d', 'After 7 days']];
  /* "Remove it by itself" on a rule that exists: PUT the timer, or clear it */
  function putExpiry(r, v) { return FW.save({ method: 'PUT', path: '/firewall/rules/' + r.id + '/expiry', body: { expires_in: v || null }, what: 'the timer' }); }
  /* "Allow traffic above this rule": a new Allow rule just above the rule that blocks it */
  function allowAbove(r) {
    var body = FW.field('What is this rule for?', '<input class="in full" id="aa-name" maxlength="80" placeholder="Example: Allow the printer" data-testid="aa-name">') +
      '<div class="grid g2">' + FW.field('From (address, network or alias)', '<input class="in full mono" id="aa-src" placeholder="any" data-testid="aa-src">') + FW.field('To', '<input class="in full mono" id="aa-dst" placeholder="any" data-testid="aa-dst">') +
      FW.field('Protocol', '<select class="in full" id="aa-proto">' + FW.opts([['any', 'Any'], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP (ping)']], 'any') + '</select>') + FW.field('Port', '<input class="in full mono" id="aa-port" placeholder="any">') + '</div>' +
      (FW.caps.hits ? FW.field('Remove it by itself', '<select class="in full" id="aa-exp">' + FW.opts(EXPIRY_CHOICES, '') + '</select>', 'Good for “let me try something”.') : '') +
      '<div class="hint">The new rule goes just above rule ' + pos(r) + ' and uses its ports and kind of traffic, so it wins over rule ' + pos(r) + '.</div>' +
      '<div class="formerr" id="aa-err" role="alert"><span></span><div><b>Could not add</b> <span id="aa-errt"></span></div></div>';
    var d = FW.drawer('Allow traffic above rule ' + pos(r), r.name || '', body, '<span class="sp"></span><button class="btn" data-close>Cancel</button><button class="btn pri" data-go data-testid="aa-go">Add the allow rule</button>', { testid: 'allow-above' });
    var g = function (i) { return $('#' + i, d.el); };
    $('[data-go]', d.el).onclick = function (ev) {
      var b = { above: r.id }, put = function (k, id) { var v = g(id).value.trim(); if (v && v !== 'any') b[k] = v; };
      put('name', 'aa-name'); put('source', 'aa-src'); put('destination', 'aa-dst'); put('protocol', 'aa-proto'); put('port', 'aa-port');
      var ex = g('aa-exp'); if (ex && ex.value) b.expires_in = ex.value;
      FW.busy(ev.currentTarget, function () { return FW.save({ method: 'POST', path: '/firewall/rules/allow-above', body: b, what: 'the allow rule' }); }).then(function (res) {
        d.close(); FW.saved(res, 'allowed, just above rule ' + pos(r)); return load();
      }, function (e) { g('aa-errt').textContent = e.message; g('aa-err').classList.add('show'); });
    };
    return d;
  }
  function editor(r, o) {
    o = o || {}; var isNew = !r; r = r || { name: '', action: 'accept', chain: 'forward', interface: '@lan', interface_out: 'any', ip_version: 'any', protocol: 'any', source: 'any', destination: 'any', port: 'any', schedule: '', description: '', gateway: '', log: false, enabled: true };
    if (o.prefill) Object.keys(o.prefill).forEach(function (k) { r[k] = o.prefill[k]; });
    var act = String(r.action).toLowerCase();
    var aliasNames = S.aliases.map(function (a) { return '<option value="$' + esc(a.name) + '">' + esc(a.kind || '') + '</option>'; }).join('');
    var others2 = others().filter(function (x) { return !r.id || x.id !== r.id; });
    var body = '<div class="card pad" style="background:var(--panel2);font-size:15px;margin-bottom:14px" id="rf-sent" aria-live="polite" data-testid="rule-sentence"></div>' +
      FW.field('What is this rule for?', '<input class="in full" id="rf-name" maxlength="80" value="' + esc(r.name) + '" placeholder="Example: Kids devices can reach the printer" data-testid="rf-name">') +
      FW.field('What should happen', '<div class="seg" role="group" aria-label="Action" id="rf-act"><button type="button" data-v="accept" class="' + (act === 'accept' ? 'on' : '') + '">Allow</button><button type="button" data-v="drop" class="' + (act === 'drop' ? 'on' : '') + '">Block (silently)</button><button type="button" data-v="reject" class="' + (act === 'reject' ? 'on' : '') + '">Reject (tell the sender)</button></div>') +
      '<div class="grid g2">' + FW.field('Traffic that is', '<select class="in full" id="rf-chain" data-testid="rf-chain">' + FW.opts([['forward', 'passing through the router'], ['input', 'going to the router itself'], ['output', 'starting at the router']], r.chain) + '</select>') +
      FW.field('Arriving on', '<div data-testid="rf-if">' + ifaceBoxes('rf-if', r.interface) + '</div>', 'Tick one or more ports, roles or groups. None ticked means any.') +
      FW.field('From (address, network or alias)', '<input class="in full mono" id="rf-src" list="rf-al" value="' + esc(r.source) + '" placeholder="any" data-testid="rf-src">', 'Words like <b>any</b>, an address such as <code>192.168.10.20</code>, a network such as <code>192.168.10.0/24</code>, or an alias name starting with <b>$</b>.') +
      FW.field('To', '<input class="in full mono" id="rf-dst" list="rf-al" value="' + esc(r.destination) + '" placeholder="any" data-testid="rf-dst">') +
      FW.field('Protocol', '<select class="in full" id="rf-proto" data-testid="rf-proto">' + FW.opts([['any', 'Any'], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP (ping)'], ['icmpv6', 'ICMPv6']], String(r.protocol).toLowerCase()) + '</select>') +
      FW.field('Port', '<input class="in full mono" id="rf-port" list="rf-al" value="' + esc(r.port) + '" placeholder="any" data-testid="rf-port">', 'One port, a range <code>8000-8010</code>, a list <code>22,443</code>, or a port alias.') + '</div>' +
      '<datalist id="rf-al">' + aliasNames + '</datalist>' +
      FW.field('When', '<select class="in full" id="rf-sched">' + FW.opts([['', 'Always']].concat(S.scheds.map(function (s) { return [s.name, s.name + ' (' + s.start + '–' + s.end + ')']; })), r.schedule || '') + '</select>', S.scheds.length ? '' : 'Make a time window under <a href="/firewall/schedules" style="color:var(--accent-text)">Schedules</a> to use it here.') +
      '<label class="row" style="margin:6px 0"><input type="checkbox" id="rf-log"' + (r.log ? ' checked' : '') + '> Write a line to the live log when this matches</label>' +
      '<label class="row" style="margin:6px 0"><input type="checkbox" id="rf-on"' + (r.enabled ? ' checked' : '') + '> Rule is on</label>' +
      (isNew ? FW.field('Where in the list', '<select class="in full" id="rf-before"><option value="">At the end</option>' + others2.map(function (x) { return '<option value="' + x.id + '"' + (o.before === x.id ? ' selected' : '') + '>Above rule ' + pos(x) + ': ' + esc((x.name || '').slice(0, 40)) + '</option>'; }).join('') + '</select>', 'The first matching rule wins, so a rule only works if nothing above it already decides.') : '') +
      (isNew && FW.caps.hits ? FW.field('Remove it by itself', '<select class="in full" id="rf-exp">' + FW.opts(EXPIRY_CHOICES, '') + '</select>', 'Good for “let me try something”.') : '') +
      (!isNew && FW.caps.hits ? FW.field('Remove it by itself', '<select class="in full" id="rf-exp" data-testid="rf-exp">' + FW.opts([['keep', r.expires_at ? 'Keep the timer (ends ' + FW.when(r.expires_at) + ')' : 'Never (as now)']].concat(r.expires_at ? [['', 'Never: remove the timer']] : [], EXPIRY_CHOICES.slice(1).map(function (c) { return [c[0], c[1].replace('After', 'Starting now: after')]; })), 'keep') + '</select>', 'Good for “let me try something”. A new time counts from now.') : '') +
      '<details style="margin-top:8px"><summary class="muted" style="cursor:pointer">More options</summary><div class="grid g2" style="margin-top:10px">' +
      FW.field('Leaving on (through the router only)', '<select class="in full" id="rf-out">' + FW.opts(ifaceOpts(r.interface_out), r.interface_out || 'any') + '</select>') +
      FW.field('The ports above are where traffic', '<select class="in full" id="rf-dir" data-testid="rf-dir">' + FW.opts([['in', 'arrives'], ['out', 'leaves'], ['any', 'arrives or leaves']], r.direction || 'in') + '</select>', 'For rules that act on either side (floating rules).') +
      FW.field('IP version', '<select class="in full" id="rf-ipv">' + FW.opts([['any', 'Both'], ['ipv4', 'IPv4 only'], ['ipv6', 'IPv6 only']], r.ip_version || 'any') + '</select>') + '</div>' +
      FW.field('Send matching traffic through this gateway', '<input class="in full" id="rf-gw" value="' + esc(r.gateway || '') + '" placeholder="default route">', 'Policy routing: a gateway or group from Network, Routing. Allow rules only.') +
      FW.field('Notes', '<textarea class="in full" id="rf-desc" rows="2">' + esc(r.description || '') + '</textarea>') + '</details>' +
      '<div class="formerr" id="rf-err" role="alert"><span></span><div><b>Could not save</b> <span id="rf-errt"></span></div></div>';
    var foot = (isNew ? '' : '<button class="btn danger" data-del>' + ic('trash', 'sm') + 'Delete</button>' + (act === 'accept' ? '' : '<button class="btn" data-allow data-testid="rf-allow-above">Allow traffic above this rule</button>')) + '<span class="sp"></span><button class="btn" data-close>Cancel</button><button class="btn pri" data-save data-testid="rf-save">' + (isNew ? 'Add rule' : 'Save') + '</button>';
    var d = FW.drawer(isNew ? 'Add a rule' : 'Rule ' + pos(r), isNew ? 'Say what should happen, in a sentence.' : (r.name || ''), body, foot, { testid: 'rule-editor' }), el = d.el, cur = act;
    var g = function (id) { return $('#' + id, el); };
    var read = function () {
      var ch = g('rf-chain').value;
      var dir = g('rf-dir').value;
      return { name: g('rf-name').value.trim(), action: cur, chain: ch, interface: readBoxes(el, 'rf-if'), direction: dir, interface_out: ch === 'forward' && dir === 'in' ? g('rf-out').value : null, ip_version: g('rf-ipv').value, protocol: g('rf-proto').value,
        source: g('rf-src').value.trim() || 'any', destination: g('rf-dst').value.trim() || 'any', port: g('rf-port').value.trim() || 'any', schedule: g('rf-sched').value || null, description: g('rf-desc').value, gateway: g('rf-gw').value.trim() || null, log: g('rf-log').checked, enabled: g('rf-on').checked };
    };
    var upd = function () { var b = read(); g('rf-sent').innerHTML = FW.sentence(b) + '<div class="muted" style="font-size:12px;margin-top:6px">' + esc($$('#rf-if input:checked', el).map(function (c) { return c.parentNode.textContent.trim(); }).join(', ') || 'Any port') + ', ' + FW.chainWord(b.chain) + '</div>'; };
    $$('#rf-act button', el).forEach(function (b) { b.onclick = function () { cur = b.dataset.v; $$('#rf-act button', el).forEach(function (x) { x.classList.toggle('on', x === b); }); upd(); }; });
    $$('#rf-if input', el).forEach(function (c) { c.addEventListener('change', function () { c.parentNode.classList.toggle('on', c.checked); }); });
    el.addEventListener('input', upd); el.addEventListener('change', upd); upd();
    $('[data-save]', el).onclick = function (ev) {
      var btn = ev.currentTarget, b = read(), er = g('rf-err');
      er.classList.remove('show'); if (!b.name) { b.name = b.description || ''; }
      if (isNew) { var bf = g('rf-before').value; if (bf) b.before = +bf; var ex = g('rf-exp'); if (ex && ex.value) b.expires_in = ex.value; }
      var exp = isNew ? null : g('rf-exp');
      FW.busy(btn, function () { return FW.save({ method: isNew ? 'POST' : 'PUT', path: '/firewall/rules' + (isNew ? '' : '/' + r.id), body: b, what: 'the rule' }).then(function (res) { return exp && exp.value !== 'keep' ? putExpiry(r, exp.value).then(function () { return res; }) : res; }); }).then(function (res) {
        d.close(); FW.saved(res, (isNew ? 'added' : 'saved') + ' rule “' + (b.name || 'unnamed') + '”'); return load();
      }, function (e) { g('rf-errt').textContent = e.message; er.classList.add('show'); });
    };
    var db = $('[data-del]', el); if (db) db.onclick = function () { d.close(); del(r); };
    var ab = $('[data-allow]', el); if (ab) ab.onclick = function () { d.close(); allowAbove(r); };
    return d;
  }

  /* ---------- "Can X reach Y?" ---------- */
  FW.reachDialog = function (pre) {
    pre = pre || {};
    var d = FW.drawer('Can this reach that?', 'Asks the live rule set which rule decides. Nothing is sent.', FW.field('From (address or device name)', '<input class="in full mono" id="tr-src" value="' + esc(pre.src || '') + '" data-testid="tr-src">') + FW.field('To (address or device name)', '<input class="in full mono" id="tr-dst" value="' + esc(pre.dst || '') + '" data-testid="tr-dst">') +
      '<div class="grid g2">' + FW.field('Protocol', '<select class="in full" id="tr-proto">' + FW.opts([['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP (ping)']], pre.proto || 'tcp') + '</select>') + FW.field('Port', '<input class="in full mono" id="tr-port" inputmode="numeric" value="' + esc(pre.dport || '') + '" data-testid="tr-port">') + '</div><div id="tr-out" aria-live="polite" data-testid="tr-out"></div>',
      '<span class="sp"></span><button class="btn" data-close>Close</button><button class="btn pri" data-run data-testid="tr-run">Check</button>', { testid: 'reach-dialog' });
    $('[data-run]', d.el).onclick = function (ev) {
      var g = function (i) { return $('#' + i, d.el).value.trim(); }, out = $('#tr-out', d.el);
      if (!g('tr-src') || !g('tr-dst')) { out.innerHTML = P.errorState('Fill in both ends', 'Give a source and a destination: an address, or the name of a device the router has seen.'); return; }
      var body = { src: g('tr-src'), dst: g('tr-dst'), proto: g('tr-proto'), dport: g('tr-port') ? +g('tr-port') : null, sport: null, in: 'auto' };
      FW.busy(ev.currentTarget, function () { return P.api.json('/api/firewall/trace', { method: 'POST', body: body }); }).then(function (r) { out.innerHTML = r.ok ? FW.traceResult(r.data) : P.errorState('The router could not work that out', FW.msg(r)); });
    };
    return d;
  };
  /* ---------- events ---------- */
  root.addEventListener('click', function (e) {
    var a = e.target.closest('[data-act]'); if (!a) { var row = e.target.closest('tr[data-rid],.sentcard[data-rid]'); return; }
    var id = +a.dataset.id, r = byId(id), k = a.dataset.act;
    if (k === 'new') return editor(null);
    if (k === 'edit' && r) return editor(r);
    if (k === 'toggle' && r) return toggle(r, a);
    if (k === 'up') return moveRel(id, -1);
    if (k === 'down') return moveRel(id, 1);
    if (k === 'clone' && r) return run(a, function () { return clone(r); }, 'cloned rule ' + FW.posOf(id) + ' (the copy is switched off until you turn it on)');
    if (k === 'tab') { S.tab = a.dataset.k; return draw(); }
    if (k === 'chip') { S.chip = a.dataset.k; return draw(); }
    if (k === 'clear') { S.q = ''; S.chip = 'all'; S.tab = 'all'; return draw(); }
    if (k === 'view') { S.view = a.dataset.v; localStorage.setItem('fw-view', S.view); return draw(); }
    if (k === 'bulk') return bulk(a.dataset.k);
    if (k === 'reach') return FW.reachDialog();
  });
  root.addEventListener('change', function (e) {
    var t = e.target; if (t.dataset.act === 'sel') { S.sel[t.dataset.id] = t.checked; rows(); }
    if (t.dataset.act === 'selall') { visible().forEach(function (r) { if (!locked(r)) S.sel[r.id] = t.checked; }); rows(); }
  });
  root.addEventListener('keydown', function (e) {
    var row = e.target.closest('[data-rid]'); if (!row || e.target.matches('input,select,textarea')) return;
    var id = +row.dataset.rid;
    if (e.altKey && (e.key === 'ArrowUp' || e.key === 'ArrowDown') && !locked(byId(id) || {})) { e.preventDefault(); moveRel(id, e.key === 'ArrowUp' ? -1 : 1); }
    else if (e.key === 'Enter' && e.target === row) { var r = byId(id); if (r && !locked(r)) editor(r); }
  });
  var drag = null;
  root.addEventListener('dragstart', function (e) { var r = e.target.closest('[data-rid]'); if (!r) return; drag = +r.dataset.rid; e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', String(drag)); r.classList.add('drag'); });
  root.addEventListener('dragend', function (e) { drag = null; $$('.drag,.hit', root).forEach(function (x) { x.classList.remove('drag', 'hit'); }); });
  root.addEventListener('dragover', function (e) { var r = e.target.closest('[data-rid]'); if (r && drag != null && !locked(byId(+r.dataset.rid) || {})) { e.preventDefault(); $$('.hit', root).forEach(function (x) { x.classList.remove('hit'); }); r.classList.add('hit'); } });
  root.addEventListener('drop', function (e) {
    var r = e.target.closest('[data-rid]'); if (!r || drag == null) return; e.preventDefault();
    var t = +r.dataset.rid, box = r.getBoundingClientRect(), after = e.clientY > box.top + box.height / 2, vis = visible().map(function (x) { return x.id; });
    dropOn(drag, t, after && vis.indexOf(drag) < vis.indexOf(t) ? true : after); drag = null;
  });
  addEventListener('resize', function () { if (S.rules.length) rows(); });

  /* ---------- palette ---------- */
  P.palette.register([
    { group: 'Actions', title: 'Add a firewall rule', icon: 'shield', words: 'new rule allow block', run: function () { if (S.rules.length || !root.getAttribute('aria-busy')) editor(null); } },
    { group: 'Actions', title: 'Can one device reach another?', icon: 'pulse', words: 'trace why blocked reach', run: function () { FW.boot().then(function (c) { if (c.trace) FW.reachDialog(); else P.toast('This build cannot answer that yet: it needs the firewall-truth update.'); }); } }
  ]);
  P.palette.provider(function (q) {
    return S.rules.filter(function (r) { return (r.id + ' ' + r.name + ' ' + r.description + ' ' + r.source + ' ' + r.destination + ' ' + r.port).toLowerCase().indexOf(q.toLowerCase()) >= 0; }).slice(0, 8).map(function (r) { return { group: 'Rules', title: 'Rule ' + pos(r) + ': ' + FW.verb(r.action).w + ' ' + r.source + ' → ' + r.destination + ' ' + FW.svc(r), sub: r.name, icon: 'shield', run: function () { editor(r); } }; });
  });
  var qq = FW.qs('q'); if (qq) S.q = qq;
  load();
})();
