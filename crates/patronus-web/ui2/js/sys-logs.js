/* System > Logs (lane F): the system log (live or for a time span, with filters kept in the address, download,
 * previous boot and the reader's settings), and the router's events. The firewall log, intrusion alerts and DNS
 * blocks have their own pages; the chips take you there. Priorities are the ones the logger recorded. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  var q0 = new URLSearchParams(location.search);
  var S = { chip: q0.get('log') === 'events' ? 'events' : 'system', mode: (q0.get('mode') === 'span' || q0.get('since')) ? 'span' : 'live', paused: false, buf: [], es: null, older: null, newest: '', seq: 0, admin: false, bootArchive: false, MAX_DOM: 3000 };
  var F = ['min_priority', 'unit', 'identifier', 'q'];
  var pad = function (n) { return (n < 10 ? '0' : '') + n; };
  var local = function (d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); };
  var fromIso = function (s) { var d = new Date(s); return isNaN(d) ? '' : local(d); };
  var iso = function (v) { if (!v) return ''; var d = new Date(v); return isNaN(d) ? '' : d.toISOString(); };
  var tfmt = function (ms) { return new Date(ms).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' }); };
  var LV = { emerg: 'bad', alert: 'bad', crit: 'bad', err: 'bad', warning: 'warn', notice: 'info', info: '', debug: '' };

  function chips() {
    return '<div class="chips" style="margin-bottom:12px"><button class="chip ' + (S.chip === 'system' ? 'on' : '') + '" data-chip="system" aria-pressed="' + (S.chip === 'system') + '" data-testid="chip-system">System</button><button class="chip ' + (S.chip === 'events' ? 'on' : '') + '" data-chip="events" aria-pressed="' + (S.chip === 'events') + '" data-testid="chip-events">Events</button>' +
      '<a class="chip" href="/firewall/log" data-testid="chip-firewall">Firewall ' + ic('ext', 'sm') + '</a><a class="chip" href="/system/ids" data-testid="chip-ids">Intrusion alerts ' + ic('ext', 'sm') + '</a></div>';
  }
  function boot() {
    SYS.loading(root);
    P.api.json('/api/auth/me').then(function (r) { S.admin = r.ok && String(r.data.role).toLowerCase() === 'admin'; return Promise.all([P.api.json('/api/logs/system/settings'), P.api.json('/api/v1/ui/system/facts')]); }).then(function (a) {
      S.set = a[0].ok ? a[0].data : null; S.bootArchive = !!(a[1].ok && a[1].data.boot_archive); draw();
    });
  }
  function draw() {
    stop(); SYS.loaded(root);
    root.innerHTML = SYS.head('Logs', 'What this router and its services wrote, newest at the bottom.', S.chip === 'system' ? '<a class="btn" id="dl" href="#" download data-testid="dl">' + ic('download', 'sm') + 'Download</a><a class="btn" id="dlj" href="#" download>JSON</a>' + (S.admin ? '<button class="btn ghost" id="setb">' + ic('gear', 'sm') + 'Settings</button>' : '') : '') + chips() + '<div id="lbody"></div>';
    $$('[data-chip]', root).forEach(function (b) { b.onclick = function () { S.chip = b.dataset.chip; history.replaceState(null, '', S.chip === 'events' ? '/system/logs?log=events' : '/system/logs'); draw(); }; });
    if (S.chip === 'events') events(); else system();
  }

  /* ---------- events ---------- */
  function events() {
    var box = $('#lbody'); box.innerHTML = '<div class="muted">Reading…</div>';
    SYS.get('/api/events?limit=200').then(function (ev) {
      box.innerHTML = ev.length ? '<div class="tw"><table class="stack" data-testid="event-table"><thead><tr><th>When</th><th>What</th><th>About</th><th>Detail</th></tr></thead><tbody>' + ev.slice().reverse().map(function (e) { return '<tr><td class="nowrap">' + esc(SYS.when(e.ts)) + '</td><td>' + P.pill(e.severity === 'critical' ? 'bad' : e.severity === 'warning' ? 'warn' : 'info', e.kind) + '</td><td>' + esc(e.subject) + '</td><td>' + esc(e.detail) + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="card">' + P.empty('bell', 'No events yet', 'Gateway up or down, tunnel changes, failovers and configuration changes are written here as they happen. Where they are sent is set under System, General.') + '</div>';
      P.table.label(box);
    }, function (e) { SYS.err(box, e, events); });
  }

  /* ---------- system log ---------- */
  function filtersHtml() {
    return '<form id="lf" class="toolbar" style="align-items:flex-end" aria-label="Log filters"><div class="seg" role="group" aria-label="Mode"><button type="button" data-mode="live" class="' + (S.mode === 'live' ? 'on' : '') + '" aria-pressed="' + (S.mode === 'live') + '" data-testid="mode-live">Live</button><button type="button" data-mode="span" class="' + (S.mode === 'span' ? 'on' : '') + '" aria-pressed="' + (S.mode === 'span') + '" data-testid="mode-span">Time span</button></div>' +
      '<label class="muted sp-t" ' + (S.mode === 'live' ? 'hidden' : '') + '>From <input class="in" type="datetime-local" step="1" id="f-since"></label><label class="muted sp-t" ' + (S.mode === 'live' ? 'hidden' : '') + '>To <input class="in" type="datetime-local" step="1" id="f-until"></label>' +
      '<label class="muted">At least <select class="in" id="f-prio" name="min_priority" data-testid="f-prio"><option value="">Everything</option>' + ['alert', 'crit', 'err', 'warning', 'notice', 'info'].map(function (l) { return '<option value="' + l + '">' + l + (l === 'alert' ? '' : ' and worse') + '</option>'; }).join('') + '</select></label>' +
      '<label class="muted">Service <input class="in" name="unit" placeholder="any" size="12" data-testid="f-unit"></label><label class="muted">Program <input class="in" name="identifier" placeholder="any, e.g. patronus-*" list="f-ids" size="16"></label><datalist id="f-ids"></datalist><label class="row muted" style="gap:4px"><input type="checkbox" id="f-kernel"> Kernel only</label>' +
      '<label class="field" style="width:200px">' + ic('search', 'sm') + '<input class="q in" type="search" name="q" style="height:26px;border:0;background:none" placeholder="Contains…  ( / )" aria-label="Log text contains" data-testid="f-q"></label>' +
      '<button class="btn pri" type="submit">Apply</button><button class="btn" type="button" id="f-reset">Reset</button><button class="btn" type="button" id="f-pause" ' + (S.mode === 'live' ? '' : 'hidden') + ' aria-pressed="false">Pause</button>' + (S.admin && S.bootArchive ? '<a class="btn" href="/api/logs/system/previous-boot">Previous boot</a>' : '') + '</form>';
  }
  function params(forUrl) {
    var p = new URLSearchParams();
    F.forEach(function (k) { var el = $('[name=' + k + ']', root); if (el && el.value.trim()) p.set(k, el.value.trim()); });
    if ($('#f-kernel') && $('#f-kernel').checked) p.set('kernel', '1');
    if (S.mode === 'span') { var s = iso($('#f-since').value), u = iso($('#f-until').value); if (s) p.set('since', s); if (u) p.set('until', u); }
    if (forUrl) p.set('mode', S.mode);
    return p;
  }
  function links() { var q = params(false).toString(); $('#dl').href = '/api/logs/system/download' + (q ? '?' + q : ''); $('#dlj').href = '/api/logs/system/download?format=json' + (q ? '&' + q : ''); history.replaceState(null, '', '/system/logs?' + params(true).toString()); }
  function system() {
    var box = $('#lbody');
    box.innerHTML = filtersHtml() + '<div class="card" style="padding:0"><div id="lstat" class="muted" style="padding:8px 12px;border-bottom:1px solid var(--line)" role="status" aria-live="polite" data-testid="log-status">Reading…</div><div id="lhint" class="banner info" hidden style="margin:8px"></div><div id="lpane" class="pre" tabindex="0" role="log" aria-label="System log" style="height:min(60vh,640px);border-radius:0 0 8px 8px;white-space:pre-wrap;word-break:break-word;font-size:12px" data-testid="log-pane"></div><div style="padding:8px 12px"><button class="btn sm" id="older" hidden>Show older entries</button></div></div><div id="lset"></div>';
    F.forEach(function (k) { var el = $('[name=' + k + ']', root); if (el && q0.get(k)) el.value = q0.get(k); }); if (q0.get('kernel')) $('#f-kernel').checked = true;
    if (S.mode === 'span') { $('#f-since').value = q0.get('since') ? fromIso(q0.get('since')) : local(new Date(Date.now() - 3600e3)); if (q0.get('until')) $('#f-until').value = fromIso(q0.get('until')); }
    $('#lf').onsubmit = function (e) { e.preventDefault(); load(); };
    $('#f-reset').onclick = function () { $('#lf').reset(); $('#f-kernel').checked = false; if (S.mode === 'span') $('#f-since').value = local(new Date(Date.now() - 3600e3)); load(); };
    $$('[data-mode]', root).forEach(function (b) { b.onclick = function () { S.mode = b.dataset.mode; q0 = new URLSearchParams(); var keep = params(false); draw(); F.forEach(function (k) { var el = $('[name=' + k + ']', root); if (el && keep.get(k)) el.value = keep.get(k); }); if (S.mode === 'span') $('#f-since').value = local(new Date(Date.now() - 3600e3)); load(); }; });
    $('#f-pause').onclick = function () { S.paused = !S.paused; if (!S.paused) { var b = S.buf; S.buf = []; b.forEach(push); } pauseLabel(); };
    $('#older').onclick = older;
    if ($('#setb')) $('#setb').onclick = settings;
    load();
  }
  function pauseLabel() { var b = $('#f-pause'); if (!b) return; b.setAttribute('aria-pressed', S.paused); b.textContent = S.paused ? 'Resume' + (S.buf.length ? ' (' + S.buf.length + ' new)' : '') : 'Pause'; }
  function row(e) {
    if (e.type === 'boot') return '<div class="faint" style="padding:3px 0;border-top:1px dashed var(--line);margin-top:3px">— start-up ' + (e.boot_id ? esc(e.boot_id.slice(0, 8)) + ' ' : '') + 'at ' + esc(tfmt(e.ts)) + ' —</div>';
    var c = LV[e.level] === 'bad' ? 'var(--crit-text)' : LV[e.level] === 'warn' ? 'var(--warn-text, var(--accent-text))' : 'inherit';
    return '<div class="ll" data-testid="log-line"><span class="faint">' + esc(tfmt(e.ts)) + '</span> <b style="color:' + c + '">' + esc(e.level || '') + '</b> <span class="muted">' + esc((e.ident || (e.kernel ? 'kernel' : '')) + (e.pid ? '[' + e.pid + ']' : '')) + '</span> ' + esc(e.message) + '</div>';
  }
  function show(d, prepend) {
    var pane = $('#lpane'), html = d.entries.map(row).join('');
    if (prepend) { var h = pane.scrollHeight; pane.insertAdjacentHTML('afterbegin', html); pane.scrollTop += pane.scrollHeight - h; }
    else { pane.innerHTML = html || '<div class="muted">No entries match these filters.</div>'; pane.scrollTop = S.mode === 'live' ? pane.scrollHeight : 0; }
    S.older = d.older_cursor; $('#older').hidden = !S.older;
    var dl = $('#f-ids'); if (dl && d.identifiers) dl.innerHTML = d.identifiers.map(function (x) { return '<option value="' + esc(x) + '">'; }).join('');
    var msgs = []; if (d.note) msgs.push(d.note);
    if (d.backend === 'files' && !d.priority_known && d.entries.length) msgs.push('This log file has no priority in its lines, so a minimum priority hides every line.');
    if (d.scan_limited) msgs.push('The search limit was reached before the page was full: narrow the time span or the filters, or show older entries.');
    var h = $('#lhint'); h.hidden = !msgs.length; h.textContent = msgs.join(' ');
    $('#lstat').textContent = d.count + ' entr' + (d.count === 1 ? 'y' : 'ies') + (S.older ? ' (the newest shown)' : '') + ' · source: ' + d.backend + (d.source && d.source !== d.backend ? ' (' + d.source + ')' : '');
  }
  function load() {
    var seq = ++S.seq; stop(); S.buf = []; pauseLabel(); $('#lstat').textContent = 'Reading…'; links();
    fetch('/api/logs/system?' + params(false).toString(), { credentials: 'same-origin' }).then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || r.status); return j; }); }).then(function (d) {
      if (seq !== S.seq) return; show(d, false); S.newest = d.newest_cursor; if (S.mode === 'live') open();
    }, function (e) { $('#lstat').textContent = 'Could not read the log: ' + e.message; });
  }
  function older() {
    if (!S.older) return; var p = params(false); p.set('cursor', S.older);
    fetch('/api/logs/system?' + p.toString(), { credentials: 'same-origin' }).then(function (r) { return r.json(); }).then(function (d) { if (d.error) throw new Error(d.error); show(d, true); }, function (e) { SYS.fail(e, 'Older entries'); });
  }
  function open() {
    stop(); var p = params(false); if (S.newest) p.set('cursor', S.newest);
    S.es = new EventSource('/api/logs/system/stream?' + p.toString());
    var live = function (t) { var s = $('#lstat'); if (s) s.dataset.live = t; };
    S.es.addEventListener('line', function (ev) { push(JSON.parse(ev.data)); }); S.es.addEventListener('boot', function (ev) { push(JSON.parse(ev.data)); });
    S.es.onerror = function () { live('reconnecting'); }; S.es.onopen = function () { live('live'); };
  }
  function stop() { if (S.es) { S.es.close(); S.es = null; } }
  function push(e) {
    if (e.cursor) S.newest = e.cursor; if (S.paused) { if (S.buf.length < 2000) S.buf.push(e); pauseLabel(); return; }
    var pane = $('#lpane'); if (!pane) return; var stick = pane.scrollHeight - pane.scrollTop - pane.clientHeight < 40;
    pane.insertAdjacentHTML('beforeend', row(e)); while (pane.children.length > S.MAX_DOM) pane.removeChild(pane.firstChild); if (stick) pane.scrollTop = pane.scrollHeight;
  }
  function settings() {
    var d = S.set; if (!d) return SYS.fail(new Error('The reader settings are not available.'));
    var keys = Object.keys(d.effective);
    var h = SYS.drawer('How the log is read', '<p class="muted">Empty = the built-in value shown in grey.</p>' + keys.map(function (k) { return SYS.field(k.replace(/_/g, ' '), '<input class="in full mono" id="ls-' + k + '" value="' + esc(d.stored['logview.' + k] || '') + '" placeholder="' + esc(String(d.effective[k])) + '">', '', 'ls-' + k); }).join(''), 'Save', function () {
      var s = {}; keys.forEach(function (k) { s['logview.' + k] = SYS.val(h.el, 'ls-' + k).trim(); });
      return SYS.send('PUT', '/api/logs/system/settings', { settings: s }, 'the settings').then(function (r) { S.set = r; P.toast('Saved'); load(); });
    }, { testid: 'logset-drawer' });
    $('.db', h.el).insertAdjacentHTML('beforeend', '<div style="margin-top:12px"><button class="btn ghost" id="ls-reset">Back to the built-in values</button></div>');
    $('#ls-reset', h.el).onclick = function () { SYS.send('PUT', '/api/logs/system/settings', { reset: true }, 'the reset').then(function (r) { S.set = r; h.close(); P.toast('Reset'); load(); }, SYS.fail); };
  }

  SYS.actions([
    { title: 'Read the system log', icon: 'log', words: 'log messages syslog errors', href: '/system/logs' },
    { title: 'Download the system log', icon: 'download', words: 'log export', href: '/system/logs' },
    { title: 'Router events (gateway, tunnel, failover)', icon: 'bell', words: 'events', href: '/system/logs?log=events' }
  ]);
  window.addEventListener('pagehide', stop);
  boot();
})();
