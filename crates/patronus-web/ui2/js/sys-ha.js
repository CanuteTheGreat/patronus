/* System > High availability (lane F): two routers sharing addresses; maintenance hand-over; configuration sync. */
(function () {
  'use strict';
  var P = PK, $ = P.$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS, H = null, S = null, M = null, timer = null;

  function load() {
    clearTimeout(timer);
    return Promise.all([SYS.get('/api/ha'), SYS.get('/api/ha/sync'), SYS.get('/api/ha/maintenance').catch(function () { return null; })]).then(function (a) {
      H = a[0]; S = a[1]; M = a[2]; SYS.loaded(root); draw();
      var live = M && ['checking', 'handoff', 'leaving'].indexOf(M.phase) >= 0;
      timer = setTimeout(load, live ? 1500 : 6000);
    }, function (e) { SYS.err(root, e, load); });
  }
  var ago = function (t) { return t ? SYS.when(t) : 'never'; };
  function state() {
    var s = H.settings, st = H.status || {};
    if (st.installed === false) return ['warn', 'Not installed'];
    if (!s.enabled) return ['info', 'Off on this router'];
    if (s.standby === 'passive') return ['info', 'Passive standby'];
    var x = String(st.state || '').toLowerCase();
    return [x === 'master' ? 'ok' : x === 'backup' ? 'info' : x === 'fault' ? 'bad' : 'warn', x ? (x === 'master' ? 'Active (master)' : x === 'backup' ? 'Waiting (backup)' : x) : 'No state yet'];
  }
  function hero() {
    var s = H.settings, st = H.status || {}, p = state(), bits = [];
    bits.push('keepalived ' + (st.keepalived ? 'running' : 'stopped'));
    bits.push('connection-state sync ' + (s.sync ? (st.conntrackd ? 'running' : 'stopped') : 'off'));
    var maint = s.maintenance ? '<div class="banner warn" data-testid="ha-maint-on">' + ic('alert', 'sm') + '<span><b>Maintenance mode.</b> This router has the lowest priority so the other one serves' + (s.maintenance_auto ? '. It was entered for an upgrade or restart and ends by itself.' : '.') + '</span></div>' : '';
    var prog = '';
    if (M && (['checking', 'handoff', 'leaving'].indexOf(M.phase) >= 0 || (M.updated && Date.now() / 1000 - M.updated < 120 && M.phase !== 'idle'))) prog = '<div class="banner info" role="status" data-testid="ha-progress">' + ic('refresh', 'sm') + '<span>' + esc((M.reason && M.reason !== 'manual' ? 'Maintenance for ' + M.reason + ': ' : 'Maintenance: ') + (M.message || '') + (M.phase === 'handoff' && M.vips_total ? ' (' + (M.vips_total - M.vips_left) + ' of ' + M.vips_total + ' addresses moved)' : '')) + '</span></div>';
    return '<div class="card" data-testid="ha-hero" style="margin-bottom:16px"><div class="cb"><div class="row" style="gap:12px;align-items:center;flex-wrap:wrap"><div><div class="faint">This router is</div><div style="font-size:22px;font-weight:600" data-testid="ha-state">' + P.pill(p[0], p[1]) + '</div><div class="muted" style="margin-top:4px">' + esc(bits.join(' · ')) + '</div></div><span class="sp"></span>' +
      (SYS.canEdit ? '<button class="btn" id="ha-maint" data-testid="ha-maint">' + (s.maintenance ? 'Leave maintenance mode' : 'Enter maintenance mode') + '</button><button class="btn pri" id="ha-set" data-testid="ha-settings">' + ic('gear', 'sm') + 'Settings…</button>' : '') + '</div></div></div>' +
      '<div id="ha-need"></div>' + (s.standby === 'passive' ? '<div class="banner info">' + ic('alert', 'sm') + '<span>Passive standby: this router stores the configuration it receives and serves nothing, so it never takes over. Held: ' + esc(((H.standby && H.standby.held) || []).join(', ') || 'nothing') + '.</span></div>' : '') + maint + prog;
  }
  function vips() {
    var by = {}; ((H.status && H.status.vips) || []).forEach(function (v) { by[v.name] = v; });
    var l = H.vips || [];
    return SYS.card('globe', 'Shared addresses', l.length + '', l.length ? '<div class="tw"><table class="stack" data-testid="ha-vips"><thead><tr><th>Name</th><th>Interface</th><th>Address</th><th>Mode</th><th>On this router</th><th></th></tr></thead><tbody>' + l.map(function (v) {
      var present = by[v.name] ? (by[v.name].present ? P.pill('ok', 'Yes') : P.pill('info', 'No')) : (v.enabled ? '<span class="faint">unknown</span>' : P.pill('info', 'Disabled'));
      return '<tr data-vip="' + esc(v.name) + '"><td><b>' + esc(v.name) + '</b></td><td>' + esc(v.interface) + '</td><td class="mono">' + esc(v.address) + '</td><td>' + esc(v.mode === 'carp' ? 'VRRP id ' + v.vrid : v.mode) + '</td><td>' + present + '</td><td class="acts">' + (SYS.canEdit ? '<button class="btn sm ghost" data-a="vdel" data-id="' + esc(v.id) + '" data-n="' + esc(v.name) + '" aria-label="Delete ' + esc(v.name) + '">' + ic('trash', 'sm') + '</button>' : '') + '</td></tr>';
    }).join('') + '</tbody></table></div>' : '<div class="muted">No shared address yet. Add the address your devices use as their gateway; whichever router is active holds it.</div>',
      SYS.canEdit ? '<button class="btn sm" data-a="vadd" data-testid="vip-add">' + ic('plus', 'sm') + 'Add</button>' : '', 'vip-card');
  }
  function standbyReport(role) {
    if (!S.settings.v2 || role === 'off') return '';
    var v = S.v2 || {}, local = role === 'accept';
    var report = local ? v.selftest : v.peer_selftest;
    var status = local ? v.selftest_state : v.peer_selftest_state;
    var message = 'Waiting for the standby self-test.', tone = 'info';
    if (v.paused) {
      message = 'Sync paused ' + ago(v.paused.since) + '. ' + v.paused.reason;
      tone = 'warn';
    } else if (report && status === 'behind') {
      message = 'Waiting for a matching standby report. Last reported generation ' + report.generation +
        ', owner generation ' + v.source_generation + '. Last checked ' + ago(report.ts) + '.';
      tone = 'warn';
    } else if (report && (status === 'ok' || status === 'red')) {
      var passed = status === 'ok' && report.ok && report.hash_match;
      var age = Math.floor(Date.now() / 1000) - report.ts;
      var recent = age >= 0 && age < 120;
      tone = !passed ? 'bad' : recent ? 'ok' : 'warn';
      message = (local ? 'This router' : 'Standby') + ' at generation ' + report.generation +
        ' (version ' + report.version + '). Self-test ' + (passed ? 'passed' : 'failed') +
        ' when checked ' + (recent ? age + ' s ago' : ago(report.ts)) + '.';
      (report.checks || []).forEach(function (check) {
        if (!check.ok) message += ' ' + check.name + (check.required ? '' : ' (advisory)') + ': ' + check.detail;
      });
    }
    return '<div role="status" class="banner ' + tone + '" data-testid="ha-standby-report"><span>' + esc(message) + '</span></div>';
  }
  function sync() {
    var s = S.settings, st = S.status || {}, role = s.push ? 'push' : s.accept ? 'accept' : 'off';
    var line = role === 'push' ? 'This router is the source. ' + (st.last_push_ok ? 'Last good push ' + ago(st.last_push_ok.ts) + '.' : 'Nothing pushed yet.') : role === 'accept' ? 'This router takes the other one’s configuration. ' + (st.last_receive ? 'Last received ' + ago(st.last_receive.ts) + (st.last_receive.ok ? ' and applied.' : ' but NOT applied.') : 'Nothing received yet.') : 'Configuration sync is off.';
    var bad = role === 'push' && st.last_push && !st.last_push.ok ? st.last_push : role === 'accept' && st.last_receive && !st.last_receive.ok ? st.last_receive : null;
    return SYS.card('refresh', 'Keep the two routers the same', role === 'off' ? 'off' : role === 'push' ? 'source' : 'target',
      '<p data-testid="sync-line">' + esc(line) + '</p>' + (bad ? '<div class="banner bad" role="alert">' + ic('alert', 'sm') + '<span>Last sync failed (' + esc(ago(bad.ts)) + '): ' + esc(bad.message || '') + '</span></div>' : '') +
      standbyReport(role) + SYS.kvs([['This router’s certificate pin', S.own_pin || 'not available (no certificate file)'], ['Sections shared', (S.sections || []).filter(function (x) { return x.enabled; }).map(function (x) { return x.label; }).join(', ') || 'none']]),
      SYS.canEdit ? '<button class="btn sm" data-a="sset" data-testid="sync-settings">Sync settings…</button>' + (role === 'push' ? '<button class="btn sm pri" data-a="spush" data-testid="sync-push">Push now</button>' : '') : '', 'sync-card');
  }
  function pairing() {
    if (!SYS.canEdit) return '';
    var status = '<p role="status">' + esc(S.pair_status || '') + '</p>';
    if (S.paired && S.settings.push) {
      return SYS.card('refresh', 'Failover', '', status, '<button class="btn pri" data-a="update">Update both</button> <button class="btn" data-a="disable">Switch off failover</button>', 'ha-pair');
    }
    if (S.settings.push || S.settings.accept) return status;
    return SYS.card('refresh', 'Pair routers', '', status +
      '<p>Connect the dedicated sync ports using private /30 or /31 addresses. Set the shared gateway on the owner first.</p>',
      '<button class="btn" data-a="offer">Show pairing code on this standby</button> <button class="btn pri" data-a="join">Pair and enable failover</button>', 'ha-pair');
  }
  function offer() {
    P.confirm({ title: 'Use this router as the standby?', body: 'The owner will replace the shared configuration on this router.', ok: 'Show code' }).then(function (ok) {
      if (!ok) return;
      SYS.send('POST', '/api/ha/pair', { action: 'offer' }, 'pairing').then(function (j) {
        var dialog = SYS.drawer('Code for the owner', '<p>Enter this code on the other router. It expires in two minutes or after one attempt.</p><output class="mono" data-testid="ha-code">' + esc(j.code) + '</output>', null, null);
        setTimeout(function () { dialog.el.querySelector('output').textContent = 'Expired'; }, j.expires_in * 1000);
      }, SYS.fail);
    });
  }
  function join() {
    var dialog = SYS.drawer('Pair and enable failover', SYS.field('Code from the standby', '<input class="in" id="ha-code-input" inputmode="numeric" maxlength="8" autocomplete="off">', 'The standby will receive this router’s configuration.', 'ha-code-input'), 'Pair', function () {
      var code = SYS.val(dialog.el, 'ha-code-input');
      if (!/^[0-9]{8}$/.test(code)) return Promise.reject(new Error('Enter all eight digits.'));
      return SYS.send('POST', '/api/ha/pair', { action: 'join', code: code }, 'pairing').then(load);
    });
  }
  function draw() {
    root.innerHTML = SYS.head('High availability', 'Two routers that share addresses, so one can take over when the other stops.') + SYS.denyNote() + hero() + pairing() + vips() + sync();
    SYS.need($('#ha-need'), 'keepalived');
    var m = $('#ha-maint'); if (m) m.onclick = maint; var st = $('#ha-set'); if (st) st.onclick = settings;
  }
  function maint() {
    var on = !H.settings.maintenance, body = { enabled: on };
    var go = function () { return SYS.send('POST', '/api/ha/maintenance', body, 'maintenance mode').then(function () { P.toast(on ? 'Maintenance started. The other router takes over first.' : 'Leaving maintenance mode.'); load(); }); };
    var run = function () { go().catch(function (e) {
      if (on && !body.force && /not healthy|cannot tell|nothing to hand over/.test(e.message)) P.confirm({ title: 'The other router is not ready', body: e.message + ' Going into maintenance anyway may cut traffic.', danger: true, ok: 'Go anyway' }).then(function (y) { if (y) { body.force = true; run(); } });
      else SYS.fail(e, 'Not done');
    }); };
    if (on) P.confirm({ title: 'Enter maintenance mode?', body: 'This router gives up its shared addresses to the other one first, so traffic keeps flowing.', ok: 'Enter' }).then(function (y) { if (y) run(); }); else run();
  }
  function settings() {
    var s = H.settings, ck = function (id, v, t) { return '<label class="row" style="gap:8px;margin:6px 0"><input type="checkbox" id="' + id + '"' + (v ? ' checked' : '') + '> ' + t + '</label>'; }, num = function (id, v, w) { return '<input class="in" type="number" id="' + id + '" value="' + esc(v) + '" style="width:' + (w || 120) + 'px">'; };
    var h = SYS.drawer('High availability settings',
      ck('s-en', s.enabled, 'Turn on high availability') +
      SYS.field('Priority (1–254, higher is the preferred master)', num('s-pr', s.priority), '', 's-pr') + ck('s-pre', s.preempt, 'Take the addresses back when this router returns') +
      SYS.field('Other router’s address (empty = multicast)', '<input class="in" id="s-peer" value="' + esc(s.peer || '') + '">', 'Unicast is needed when multicast is blocked.', 's-peer') +
      SYS.field('Shared password (max 8 characters)', '<input class="in" type="password" id="s-pw" autocomplete="off" placeholder="' + (s.password ? 'set; leave empty to keep it' : 'not set') + '">', 'Must match on both routers.', 's-pw') +
      ck('s-sync', s.sync, 'Copy connection states to the other router') +
      SYS.field('State-sync interface', '<input class="in" id="s-si" value="' + esc(s.sync_interface || '') + '">', 'A device name or @opt1.', 's-si') + SYS.field('Other router’s address on it', '<input class="in" id="s-sp" value="' + esc(s.sync_peer || '') + '">', '', 's-sp') +
      SYS.field('Standby mode', '<select class="in" id="s-sb">' + SYS.opts([['off', 'Off: serve normally'], ['vrrp', 'Serve only while master holds all addresses'], ['passive', 'Passive: store configuration, serve nothing']], ['passive', 'vrrp'].indexOf(s.standby) >= 0 ? s.standby : 'off') + '</select>', '', 's-sb') +
      '<h4 style="margin:14px 0 4px">Maintenance</h4>' + ck('s-am', s.auto_maintenance, 'Enter maintenance by itself before an upgrade, update or restart') +
      SYS.field('Wait for the other router to take over (seconds, 5–3600)', num('s-ht', s.handoff_timeout), '', 's-ht') + SYS.field('Watch the other router first (seconds, 2–60)', num('s-pc', s.peer_check_secs), '', 's-pc') + SYS.field('Wait for this router to rejoin (seconds, 10–3600)', num('s-rj', s.rejoin_timeout), '', 's-rj'),
      'Save', function () {
        var v = function (i) { return SYS.val(h.el, i); }, c = function (i) { return $('#' + i, h.el).checked; };
        var body = { enabled: c('s-en'), priority: Number(v('s-pr')), preempt: c('s-pre'), peer: v('s-peer'), sync: c('s-sync'), sync_interface: v('s-si'), sync_peer: v('s-sp'), standby: v('s-sb'), auto_maintenance: c('s-am'), handoff_timeout: Number(v('s-ht')), peer_check_secs: Number(v('s-pc')), rejoin_timeout: Number(v('s-rj')) };
        if (v('s-pw')) body.password = v('s-pw');
        return SYS.stage('/api/ha/settings', { method: 'PUT', body: body, label: 'High availability settings' }).then(function () { load(); });
      }, { testid: 'ha-drawer', wide: true });
  }
  function syncSettings() {
    var s = S.settings, role = s.push ? 'push' : s.accept ? 'accept' : 'off';
    var h = SYS.drawer('Configuration sync',
      SYS.field('This router is', '<select class="in" id="y-role">' + SYS.opts([['off', 'Not synced'], ['push', 'The source: push my configuration to the other router'], ['accept', 'The target: accept the other router’s configuration']], role) + '</select>', '', 'y-role') +
      SYS.field('Other router’s web address', '<input class="in full" id="y-url" value="' + esc(s.peer_url || '') + '" placeholder="https://192.0.2.2">', 'Empty uses https://&lt;peer address&gt;.', 'y-url') +
      SYS.field('Other router’s certificate pin', '<input class="in full mono" id="y-pin" value="' + esc(s.peer_pin || '') + '" placeholder="sha256//…">', 'Copy it from the other router’s page, under “This router’s certificate pin”.', 'y-pin') +
      SYS.field('Key made on the other router', '<input class="in full" type="password" id="y-key" autocomplete="off" placeholder="' + (S.api_key_set ? 'set; leave empty to keep it' : 'not set') + '">', 'An operator key. It is stored and never shown again.', 'y-key') +
      SYS.field('Look for changes every (seconds)', '<input class="in" type="number" id="y-ck" value="' + esc(s.check_secs) + '" style="width:120px">', '', 'y-ck') + SYS.field('Retry a failed push after (seconds)', '<input class="in" type="number" id="y-rt" value="' + esc(s.retry_secs) + '" style="width:120px">', '', 'y-rt') +
      '<label class="row"><input type="checkbox" id="y-v2"' + (s.v2 ? ' checked' : '') + '>Use generation checks and standby self-tests (sync v2)</label>' +
      '<h4 style="margin:14px 0 4px">What is shared</h4>' + (S.sections || []).map(function (x, i) { return '<label class="row" style="gap:8px;margin:4px 0"><input type="checkbox" data-sec="' + esc(x.name) + '"' + (x.enabled ? ' checked' : '') + '> ' + esc(x.label) + '</label>'; }).join(''),
      'Save', function () {
        var secs = {}; h.el.querySelectorAll('[data-sec]').forEach(function (c) { secs[c.dataset.sec] = c.checked; });
        var r = SYS.val(h.el, 'y-role'), body = { v2: h.el.querySelector('#y-v2').checked, push: r === 'push', accept: r === 'accept', peer_url: SYS.val(h.el, 'y-url'), peer_pin: SYS.val(h.el, 'y-pin'), check_secs: Number(SYS.val(h.el, 'y-ck')), retry_secs: Number(SYS.val(h.el, 'y-rt')), sections: secs };
        if (SYS.val(h.el, 'y-key')) body.api_key = SYS.val(h.el, 'y-key');
        return SYS.stage('/api/ha/sync/settings', { method: 'PUT', body: body, label: 'Configuration sync' }).then(function () { load(); });
      }, { testid: 'sync-drawer', wide: true });
  }
  root.addEventListener('click', function (e) {
    var b = e.target.closest('[data-a]'); if (!b) return; var a = b.dataset.a;
    if (a === 'update' || a === 'disable') {
      var perform = function () {
        b.disabled = true;
        SYS.send('POST', '/api/ha/pair', { action: a }, 'failover').then(load, function (error) { b.disabled = false; SYS.fail(error); });
      };
      if (a === 'disable') P.confirm({ title: 'Switch off failover?', body: 'The active router will keep serving clients. The standby will disconnect.', ok: 'Switch off failover', danger: true }).then(function (ok) { if (ok) perform(); });
      else perform();
    }
    else if (a === 'offer') offer();
    else if (a === 'join') join();
    else if (a === 'sset') syncSettings();
    else if (a === 'spush') SYS.send('POST', '/api/ha/sync/push', null, 'the push').then(function (j) { P.toast('Pushed. ' + ((j && j.message) || '')); load(); }, function (er) { SYS.fail(er, 'Push failed'); load(); });
    else if (a === 'vdel') P.confirm({ title: 'Delete shared address ' + b.dataset.n + '?', body: 'Devices using it as their gateway lose it.', danger: true, ok: 'Delete' }).then(function (y) { if (y) SYS.send('DELETE', '/api/ha/vips/' + encodeURIComponent(b.dataset.id), null, 'the delete').then(function () { P.toast('Deleted'); load(); }, SYS.fail); });
    else if (a === 'vadd') {
      var h = SYS.drawer('Add a shared address',
        SYS.field('Name', '<input class="in" id="v-n">', '', 'v-n') + SYS.field('Interface', '<input class="in" id="v-i" placeholder="@lan">', 'A device name or @lan, @wan.', 'v-i') + SYS.field('Address / prefix', '<input class="in" id="v-a" placeholder="192.0.2.1/24">', '', 'v-a') +
        SYS.field('Mode', '<select class="in" id="v-m">' + SYS.opts([['carp', 'VRRP (keepalived)'], ['alias', 'Alias']], 'carp') + '</select>', '', 'v-m') + SYS.field('VRRP id (1–255)', '<input class="in" type="number" id="v-r" value="1" style="width:100px">', 'Must match on both routers.', 'v-r'),
        'Add', function () { return SYS.send('POST', '/api/ha/vips', { name: SYS.val(h.el, 'v-n'), interface: SYS.val(h.el, 'v-i'), address: SYS.val(h.el, 'v-a'), vrid: Number(SYS.val(h.el, 'v-r')), mode: SYS.val(h.el, 'v-m') }, 'the address').then(function () { P.toast('Added'); load(); }); }, { testid: 'vip-drawer' });
    }
  });
  SYS.actions([{ title: 'Enter or leave HA maintenance mode', icon: 'refresh', words: 'high availability maintenance failover handoff', href: '/system/ha' }]);
  SYS.loading(root); load();
})();
