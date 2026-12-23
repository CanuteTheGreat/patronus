/* System > Intrusion detection (lane F): is the engine on and working, what it found (alerts with the top rules,
 * sources and destinations, and one-click silencing), the rule sets it downloads, and the settings and exceptions.
 * The engine's own state comes from the router; nothing here is a sample. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  var S = { d: null, tab: (location.hash || '#alerts').slice(1), q: { window: '24h' }, offset: 0 }, PAGE = 50;
  var TABS = [['alerts', 'Alerts'], ['sets', 'Rule sets'], ['rules', 'Rules and exceptions'], ['settings', 'Settings']];
  if (!TABS.some(function (t) { return t[0] === S.tab; })) S.tab = 'alerts';

  function load() {
    SYS.loading(root);
    return SYS.get('/api/svc/ids').then(function (d) { S.d = d; SYS.loaded(root); draw(); }, function (e) { SYS.err(root, e, load); });
  }
  function hero() {
    var st = S.d.status, set = S.d.settings, kind = '', title, sub;
    if (!st.installed) { title = 'The detection engine (Suricata) is not installed'; sub = 'Turning it on does nothing until it is installed. Add it from Packages, or install suricata with the package manager.'; kind = 'warn'; }
    else if (!st.enabled) { title = 'Intrusion detection is off'; sub = 'Nothing is being watched. Turn it on below; it starts as "alert only", which never blocks traffic.'; kind = 'warn'; }
    else { title = (set.mode === 'ips' ? 'Blocking mode: matching traffic is dropped' : 'Watching: alert only, nothing is blocked'); sub = st.alerts_24h + ' alert' + (st.alerts_24h === 1 ? '' : 's') + ' in the last 24 hours' + (set.mode === 'ips' ? ', ' + st.blocked_24h + ' blocked' : '') + '. Rules updated ' + (st.last_rule_update ? SYS.when(st.last_rule_update) : 'never') + '.'; }
    var tg = '<button class="btn ' + (st.enabled ? '' : 'pri') + '" data-act="toggle"' + SYS.dis + ' data-testid="ids-toggle">' + (st.enabled ? 'Turn off' : 'Turn on') + '</button>';
    return '<div class="hero ' + kind + '" data-testid="ids-hero"><div class="ico">' + ic(kind ? 'alert' : 'shield', 'lg') + '</div><div><h2>' + esc(title) + '</h2><div class="muted">' + esc(sub) + '</div></div><span class="sp"></span>' + tg + '</div>';
  }
  function draw() {
    root.innerHTML = SYS.head('Intrusion detection', 'Suricata watches traffic and tells you when it matches a known attack.', '') + SYS.denyNote() + hero() + '<div id="need"></div><div style="height:14px"></div><div class="toolbar"><div class="seg" role="tablist">' + TABS.map(function (t) { return '<button role="tab" data-tab="' + t[0] + '" class="' + (S.tab === t[0] ? 'on' : '') + '" aria-selected="' + (S.tab === t[0]) + '" data-testid="tab-' + t[0] + '">' + t[1] + '</button>'; }).join('') + '</div></div><div id="pane"></div>';
    SYS.need($('#need'), 'suricata');
    $$('[data-tab]', root).forEach(function (b) { b.onclick = function () { S.tab = b.dataset.tab; history.replaceState(null, '', '#' + S.tab); draw(); }; });
    var pane = $('#pane', root); ({ alerts: alerts, sets: sets, rules: rules, settings: settings })[S.tab](pane);
  }
  $('#sys').addEventListener('click', function (e) {
    var b = e.target.closest('[data-act="toggle"]'); if (!b) return; var on = !S.d.status.enabled;
    var go = function () { b.classList.add('busy'); SYS.stage('/api/svc/ids', { method: 'PUT', body: { enabled: on ? 1 : 0 }, label: 'Intrusion detection ' + (on ? 'on' : 'off'), what: 'the setting', done: 'Intrusion detection ' + (on ? 'on' : 'off') }).then(load, function (er) { b.classList.remove('busy'); SYS.fail(er, 'Not changed'); }); };
    if (on && !S.d.status.installed) P.confirm({ title: 'Turn it on anyway?', body: 'Suricata is not installed, so nothing will be watched until it is.', ok: 'Turn on' }).then(function (y) { if (y) go(); }); else go();
  });

  /* ---------- alerts ---------- */
  function qs(extra) { var p = new URLSearchParams(); Object.keys(S.q).forEach(function (k) { if (S.q[k]) p.set(k, S.q[k]); }); Object.keys(extra || {}).forEach(function (k) { p.set(k, extra[k]); }); return p.toString(); }
  function alerts(pane) {
    pane.innerHTML = '<form class="toolbar" id="af" style="align-items:flex-end"><label class="muted">Period <select class="in" name="window" data-testid="a-window">' + SYS.opts([['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['', 'Any time']], S.q.window) + '</select></label><label class="muted">Source <input class="in" name="src" placeholder="address or 10.0.0.0/24" size="16" value="' + esc(S.q.src || '') + '"></label><label class="muted">Destination <input class="in" name="dst" size="14" value="' + esc(S.q.dst || '') + '"></label><label class="muted">Rule number <input class="in" name="sid" inputmode="numeric" size="8" value="' + esc(S.q.sid || '') + '"></label><label class="muted">Message contains <input class="in" name="q" size="14" value="' + esc(S.q.q || '') + '"></label><label class="muted">Result <select class="in" name="action">' + SYS.opts([['', 'All'], ['allowed', 'Alert only'], ['blocked', 'Blocked']], S.q.action || '') + '</select></label><button class="btn pri" type="submit">Search</button></form><div class="grid g3" id="tops" style="margin-bottom:14px"></div><div id="atable"><div class="muted">Reading…</div></div>';
    $('#af').onsubmit = function (e) { e.preventDefault(); var f = e.target.elements; S.q = { window: f.window.value, src: f.src.value.trim(), dst: f.dst.value.trim(), sid: f.sid.value.trim(), q: f.q.value.trim(), action: f.action.value }; S.offset = 0; alerts(pane); };
    SYS.get('/api/svc/ids/alerts?' + qs({ limit: PAGE, offset: S.offset })).then(function (d) {
      $('#atable').innerHTML = d.alerts.length ? '<div class="tw"><table class="stack" data-testid="alert-table"><thead><tr><th>When</th><th>Rule</th><th>From</th><th>To</th><th>Result</th><th></th></tr></thead><tbody>' + d.alerts.map(function (a) {
        return '<tr data-alert="' + a.id + '" data-testid="alert-row"><td class="nowrap">' + esc(SYS.when(a.time)) + '</td><td style="max-width:320px"><b class="mono">' + esc(a.sid) + '</b> ' + esc(a.signature) + '</td><td class="mono">' + esc(a.src_ip + (a.src_port ? ':' + a.src_port : '')) + '</td><td class="mono">' + esc(a.dst_ip + (a.dst_port ? ':' + a.dst_port : '')) + ' <span class="faint">' + esc(a.proto) + '</span></td><td>' + (a.action === 'blocked' ? P.pill('bad', 'Blocked') : P.pill('info', 'Alert only')) + '</td><td class="acts">' + (SYS.canEdit && a.sid ? '<button class="btn sm" data-sup="' + a.id + '" data-scope="rule" data-kind="suppress">Silence this rule</button><button class="btn sm" data-sup="' + a.id + '" data-scope="source" data-kind="suppress">Silence for this source</button><button class="btn sm ghost" data-sup="' + a.id + '" data-scope="source" data-kind="limit">At most 1 an hour</button>' : '') + '</td></tr>';
      }).join('') + '</tbody></table></div><div class="row" style="margin-top:8px;gap:8px"><button class="btn sm" id="pn"' + (S.offset ? '' : ' disabled') + '>Newer</button><button class="btn sm" id="po"' + (S.offset + PAGE >= d.total ? ' disabled' : '') + '>Older</button><span class="muted">' + (S.offset + 1) + '–' + Math.min(S.offset + PAGE, d.total) + ' of ' + d.total + '</span></div>' : '<div class="card">' + P.empty('shield', S.d.status.enabled ? 'No alerts match' : 'No alerts', S.d.status.enabled ? 'Nothing in this period matches the filter. That is good news.' : 'The engine is off, so nothing is being watched.') + '</div>';
      P.table.label($('#atable'));
      if ($('#pn')) { $('#pn').onclick = function () { S.offset = Math.max(0, S.offset - PAGE); alerts(pane); }; $('#po').onclick = function () { S.offset += PAGE; alerts(pane); }; }
      $$('[data-sup]', pane).forEach(function (b) { b.onclick = function () {
        var rule = b.dataset.scope === 'rule', lim = b.dataset.kind === 'limit';
        P.confirm({ title: lim ? 'Limit this rule?' : 'Silence this rule?', body: lim ? 'Alert at most once an hour for this rule and this source.' : (rule ? 'Stop alerting on this rule for everyone.' : 'Stop alerting on this rule for this source only.') + ' The change is checked by Suricata before it is used, and is listed under Rules and exceptions, where you can remove it.', ok: lim ? 'Limit' : 'Silence' }).then(function (y) { if (y) SYS.send('POST', '/api/svc/ids/alerts/' + b.dataset.sup + '/suppress', { scope: b.dataset.scope, kind: b.dataset.kind, seconds: 3600, count: 1 }, 'the exception').then(function () { P.toast('Done. It is listed under Rules and exceptions.'); }, function (er) { SYS.fail(er, 'Not applied'); }); });
      }; });
    }, function (e) { SYS.err($('#atable'), e, function () { alerts(pane); }); });
    [['sid', 'Top rules'], ['src', 'Top sources'], ['dst', 'Top destinations']].forEach(function (t) {
      SYS.get('/api/svc/ids/alerts/top?by=' + t[0] + '&limit=6&' + qs()).then(function (d) {
        $('#tops').insertAdjacentHTML('beforeend', '<div class="card" data-testid="top-' + t[0] + '"><div class="ch">' + t[1] + '</div><div class="cb">' + (d.top.length ? d.top.map(function (r) { return '<div class="rowline"><span class="trunc mono">' + esc(r.key) + (r.label ? ' <span class="muted">' + esc(r.label) + '</span>' : '') + '</span><b class="num">' + r.count + '</b></div>'; }).join('') : '<div class="muted">Nothing in this period.</div>') + '</div></div>');
      }, function () {});
    });
  }

  /* ---------- rule sets ---------- */
  function sets(pane) {
    var st = S.d.status, src = S.d.collections.sources || [], by = {}; (st.rule_sets || []).forEach(function (r) { by[r.key] = r; });
    pane.innerHTML = '<div class="toolbar"><span class="muted">Rule sets are lists of known attack patterns. They are downloaded in the update window (' + esc(S.d.settings.update_hour) + ':00 router time, ' + esc(S.d.settings.update_window_hours) + ' h) and checked by Suricata before they replace the running ones.</span><span class="sp"></span><button class="btn pri" data-a="update"' + SYS.dis + ' data-testid="ids-update">' + ic('refresh', 'sm') + 'Update now</button></div>' +
      '<div class="tw"><table class="stack" data-testid="set-table"><thead><tr><th>On</th><th>Rule set</th><th>Licence</th><th>State</th><th></th></tr></thead><tbody>' + src.map(function (s) {
        var r = by[s.key] || {};
        return '<tr data-set="' + s.id + '"><td><button type="button" class="toggle ' + (s.enabled ? 'on' : '') + '" role="switch" aria-checked="' + !!s.enabled + '" data-a="set-on" data-id="' + s.id + '" aria-label="' + esc(s.name) + '"' + SYS.dis + '></button></td><td><b>' + esc(s.name) + '</b><div class="faint mono trunc" style="font-size:12px;max-width:360px" title="' + esc(s.url) + '">' + esc(s.url) + '</div></td><td>' + esc(s.licence) + '</td><td>' + (r.downloaded ? P.pill('ok', 'Downloaded') + ' <span class="faint">' + P.bytes(r.bytes) + ' · ' + esc(r.checked_at ? SYS.when(r.checked_at) : '') + '</span>' : s.enabled ? P.pill('warn', 'Waiting for the next update') : '<span class="faint">off</span>') + (r.error ? '<div class="faint" style="color:var(--crit-text)">' + esc(r.error) + '</div>' : '') + '</td><td class="acts"><button class="btn sm ghost" data-a="set-edit" data-id="' + s.id + '">Edit</button></td></tr>';
      }).join('') + '</tbody></table></div><div class="hint" style="margin-top:8px">Turning a set on downloads it at once. Respect each licence; the column names it.</div>';
    P.table.label(pane);
  }

  /* ---------- schema-driven forms (settings and collections) ---------- */
  function control(f, val, id) {
    var t = f.type, d = SYS.dis;
    if (t === 'bool') return '<label class="row" style="gap:8px"><input type="checkbox" id="' + id + '"' + (val === true || val === 1 || val === '1' ? ' checked' : '') + d + '> ' + esc(f.help || 'On') + '</label>';
    if (t === 'select') return '<select class="in" id="' + id + '"' + d + '>' + SYS.opts((f.extra || []).map(function (x) { return [x, x]; }), val) + '</select>';
    var ex = f.extra && typeof f.extra === 'object' && !Array.isArray(f.extra) ? ' min="' + f.extra.min + '" max="' + f.extra.max + '"' : '';
    return '<input class="in ' + (t === 'number' ? '' : 'full') + '" id="' + id + '" type="' + (t === 'number' ? 'number' : t === 'password' ? 'password' : 'text') + '"' + ex + ' value="' + esc(val == null ? '' : val) + '"' + d + ' style="' + (t === 'number' ? 'width:130px' : '') + '">';
  }
  function collect(fields, el, pre) {
    var o = {}; fields.forEach(function (f) { var x = $('#' + pre + f.key, el); if (!x) return; o[f.key] = f.type === 'bool' ? (x.checked ? 1 : 0) : f.type === 'number' ? (x.value === '' ? null : +x.value) : x.value; }); return o;
  }
  function settings(pane) {
    var sc = S.d.schema, vals = S.d.settings;
    pane.innerHTML = SYS.card('gear', 'Settings', '', sc.fields.map(function (f) { return SYS.field(f.label, control(f, vals[f.key], 'st-' + f.key), f.type === 'bool' ? '' : esc(f.help || ''), 'st-' + f.key); }).join('') + '<div class="row"><button class="btn pri" data-a="save-settings"' + SYS.dis + ' data-testid="ids-save">Save</button></div><div class="hint" style="margin-top:8px">Your settings are checked by Suricata before they are used; if it refuses them they are put back.</div>', '', 'ids-settings');
  }
  function rules(pane) {
    var cs = S.d.schema.collections.filter(function (c) { return c.key !== 'sources'; });
    pane.innerHTML = cs.map(function (c) {
      var rows = S.d.collections[c.key] || [], cols = c.fields.filter(function (f) { return f.type !== 'password'; }).slice(0, 6);
      return SYS.card('list', c.title, rows.length + '', (rows.length ? '<div class="tw"><table class="stack"><thead><tr><th>On</th>' + cols.filter(function (f) { return f.key !== 'enabled'; }).map(function (f) { return '<th>' + esc(f.label) + '</th>'; }).join('') + '<th></th></tr></thead><tbody>' + rows.map(function (r) { return '<tr><td>' + (r.enabled ? P.pill('ok', 'on') : P.pill('warn', 'off')) + '</td>' + cols.filter(function (f) { return f.key !== 'enabled'; }).map(function (f) { return '<td class="mono">' + esc(r[f.key] == null ? '' : r[f.key]) + '</td>'; }).join('') + '<td class="acts"><button class="btn sm" data-a="row-edit" data-c="' + c.key + '" data-id="' + r.id + '"' + SYS.dis + '>Edit</button><button class="btn sm ghost" data-a="row-del" data-c="' + c.key + '" data-id="' + r.id + '"' + SYS.dis + ' aria-label="Delete">' + ic('trash', 'sm') + '</button></td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="muted">None yet.</div>'), '<button class="btn sm" data-a="row-add" data-c="' + c.key + '"' + SYS.dis + '>' + ic('plus', 'sm') + 'Add</button>', 'coll-' + c.key);
    }).join('');
    P.table.label(pane);
  }
  function rowForm(ckey, row) {
    var c = S.d.schema.collections.filter(function (x) { return x.key === ckey; })[0];
    var h = SYS.drawer((row ? 'Edit' : 'Add') + ': ' + c.title, c.fields.map(function (f) { return SYS.field(f.label, control(f, row ? row[f.key] : f.default, 'rf-' + f.key), f.type === 'bool' ? '' : esc(f.help || ''), 'rf-' + f.key); }).join(''), row ? 'Save' : 'Add', function () {
      return SYS.send(row ? 'PUT' : 'POST', '/api/svc/ids/' + ckey + (row ? '/' + row.id : ''), collect(c.fields, h.el, 'rf-'), 'the entry').then(function () { P.toast('Saved. Suricata accepted it.'); load(); });
    }, { testid: 'row-drawer' });
  }

  root.addEventListener('click', function (e) {
    var b = e.target.closest('[data-a]'); if (!b) return; var a = b.dataset.a, id = b.dataset.id, c = b.dataset.c;
    var row = function () { return (S.d.collections[c] || []).filter(function (r) { return String(r.id) === id; })[0]; };
    if (a === 'update') { b.classList.add('busy'); SYS.send('POST', '/api/svc/ids/action/update', {}, 'the update').then(function () { b.classList.remove('busy'); P.toast('Update asked for. The rule sets download in the background.'); setTimeout(load, 2500); }, function (er) { b.classList.remove('busy'); SYS.fail(er, 'Update'); }); }
    else if (a === 'set-on') { var s = (S.d.collections.sources || []).filter(function (r) { return String(r.id) === id; })[0]; SYS.send('PUT', '/api/svc/ids/sources/' + id, Object.assign({}, s, { enabled: s.enabled ? 0 : 1 }), 'the rule set').then(load, SYS.fail); }
    else if (a === 'set-edit') { var s2 = (S.d.collections.sources || []).filter(function (r) { return String(r.id) === id; })[0]; c = 'sources'; rowForm('sources', s2); }
    else if (a === 'save-settings') { b.classList.add('busy'); SYS.stage('/api/svc/ids', { method: 'PUT', body: collect(S.d.schema.fields, root, 'st-'), label: 'Intrusion detection settings', what: 'the settings', done: 'Settings saved. Suricata accepted them.' }).then(load, function (er) { b.classList.remove('busy'); SYS.fail(er, 'Not saved'); }); }
    else if (a === 'row-add') rowForm(c, null); else if (a === 'row-edit') rowForm(c, row());
    else if (a === 'row-del') P.confirm({ title: 'Delete this entry?', body: 'Suricata is set up again without it.', danger: true, ok: 'Delete' }).then(function (y) { if (y) SYS.send('DELETE', '/api/svc/ids/' + c + '/' + id, null, 'the delete').then(function () { P.toast('Deleted'); load(); }, SYS.fail); });
  });

  SYS.actions([
    { title: 'See intrusion alerts', icon: 'shield', words: 'ids ips suricata alerts attacks', href: '/system/ids' },
    { title: 'Turn intrusion detection on or off', icon: 'shield', words: 'ids suricata enable disable', href: '/system/ids' },
    { title: 'Update intrusion rule sets', icon: 'refresh', words: 'suricata rules update emerging threats', href: '/system/ids#sets' }
  ]);
  load();
})();
