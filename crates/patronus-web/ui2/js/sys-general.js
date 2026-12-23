/* System > General (lane F): name, domain and time zone of the router, what it runs on, its services, notifications,
 * kernel tuning and the About text. Time shown follows the browser; the router's own time zone is the setting. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  var S = { f: null, gen: null, svc: null, ev: null, hooks: null, steer: null, feat: null, admin: false };
  var TZ = ['UTC', 'America/Los_Angeles', 'America/Denver', 'America/Chicago', 'America/New_York', 'America/Phoenix', 'America/Anchorage', 'Pacific/Honolulu', 'America/Toronto', 'America/Mexico_City', 'America/Sao_Paulo', 'Europe/London', 'Europe/Dublin', 'Europe/Paris', 'Europe/Berlin', 'Europe/Madrid', 'Europe/Rome', 'Europe/Amsterdam', 'Europe/Stockholm', 'Europe/Helsinki', 'Europe/Athens', 'Europe/Moscow', 'Africa/Cairo', 'Africa/Johannesburg', 'Asia/Dubai', 'Asia/Kolkata', 'Asia/Bangkok', 'Asia/Singapore', 'Asia/Hong_Kong', 'Asia/Shanghai', 'Asia/Tokyo', 'Asia/Seoul', 'Australia/Perth', 'Australia/Sydney', 'Pacific/Auckland'];

  function soft(u) { return P.api.json(u).then(function (r) { return r.ok ? r.data : null; }); }
  function load() {
    SYS.loading(root);
    return SYS.get('/api/v1/ui/system/facts').then(function (f) {
      S.f = f;
      return Promise.all([soft('/api/system/general'), soft('/api/system/services'), soft('/api/events?limit=30'), soft('/api/system/hooks'), soft('/api/system/packet-steering'), soft('/api/features'), soft('/api/auth/me')]);
    }).then(function (a) {
      S.gen = a[0]; S.svc = a[1]; S.ev = a[2]; S.hooks = a[3]; S.steer = a[4]; S.feat = a[5]; S.admin = !!(a[6] && String(a[6].role).toLowerCase() === 'admin');
      SYS.loaded(root); draw();
    }, function (e) { SYS.err(root, e, load); });
  }
  function managed(k) { var s = S.gen && S.gen.settings || {}; return s[k] != null && s[k] !== ''; }

  function router_() {
    var f = S.f, tzs = TZ.indexOf(f.timezone) >= 0 ? TZ : [f.timezone].concat(TZ);
    var form = '<div class="grid g2"><div>' + SYS.field('Name of this router', '<input class="in full" id="g-host" maxlength="63" value="' + esc(f.hostname) + '"' + SYS.dis + ' data-testid="g-host">', 'Letters, digits and dashes. Shown in the top bar and used on the network.', 'g-host') + '</div><div>' + SYS.field('Domain', '<input class="in full" id="g-dom" value="' + esc(f.domain) + '"' + SYS.dis + ' data-testid="g-dom">', 'Added to names of devices on the LAN.', 'g-dom') + '</div></div>' +
      SYS.field('Time zone', '<select class="in" id="g-tz"' + SYS.dis + ' data-testid="g-tz">' + SYS.opts(tzs.map(function (z) { return [z, z]; }), f.timezone) + '</select>', 'Schedules, logs and the clock on the router use this. This page shows times in your browser\'s zone (' + esc(Intl.DateTimeFormat().resolvedOptions().timeZone) + ').', 'g-tz') +
      '<div class="row"><button class="btn pri" data-act="save-general"' + SYS.dis + ' data-testid="save-general">Save</button></div>';
    var d = f.disk, mem = f.memory_total;
    var facts = SYS.kvs([['Version', 'Patronus ' + f.version + ' (' + f.tier + ')'], ['Running for', f.uptime_secs != null ? SYS.dur(f.uptime_secs) : '—'], ['Processor', f.cpu || f.arch], ['Memory', mem ? P.bytes(mem) + (f.memory_used_percent != null ? ', ' + Math.round(f.memory_used_percent) + '% used' : '') : '—'], ['Disk', d ? P.bytes(d.used) + ' of ' + P.bytes(d.total) + ' used' : '—'], ['Kernel', f.kernel], ['Architecture', f.arch], ['Init system', f.init], ['Resolvers', (f.dns_servers || []).join(', ') || 'none']]);
    return '<div class="grid g2" style="align-items:start">' + SYS.card('gear', 'This router', '', form, '', 'router-card') + SYS.card('server', 'What it runs on', '', facts, '', 'facts-card') + '</div>';
  }
  function services_() {
    var l = S.svc; if (!l) return '';
    if (!l.length) return SYS.card('server', 'Services', '', '<div class="muted">The init system lists no managed services here.</div>', '', 'svc-card');
    return SYS.card('server', 'Services', l.filter(function (x) { return x.is_running; }).length + ' of ' + l.length + ' running', '<div class="tw"><table class="stack" data-testid="svc-table"><thead><tr><th>Service</th><th>State</th><th>Up</th><th class="num">Memory</th><th></th></tr></thead><tbody>' + l.map(function (s) {
      var own = /^patronus-/.test(s.name);
      return '<tr data-svc="' + esc(s.name) + '"><td><b>' + esc(s.name) + '</b><div class="faint" style="font-size:12px">' + esc(s.description || '') + '</div></td><td>' + (s.is_running ? P.pill('ok', 'Running') : P.pill('warn', esc(s.status || 'Stopped'))) + '</td><td>' + esc(s.uptime_display || '') + '</td><td class="num">' + esc(s.memory_display || '') + '</td><td class="acts"><a class="btn sm ghost" href="/system/logs?q=' + encodeURIComponent(s.name) + '" data-testid="svc-log" aria-label="Log of ' + esc(s.name) + '">Log</a>' + (s.is_running ? '<button class="btn sm" data-act="svc-restart" data-n="' + esc(s.name) + '"' + SYS.dis + '>Restart</button>' + (own ? '' : '<button class="btn sm danger" data-act="svc-stop" data-n="' + esc(s.name) + '"' + SYS.dis + '>Stop</button>') : '<button class="btn sm pri" data-act="svc-start" data-n="' + esc(s.name) + '"' + SYS.dis + '>Start</button>') + '</td></tr>';
    }).join('') + '</tbody></table></div>', '', 'svc-card');
  }
  function notes_() {
    var ev = S.ev || [], hk = S.hooks;
    var evs = ev.length ? '<div class="tw" style="max-height:320px;overflow:auto"><table class="stack" data-testid="event-table"><thead><tr><th>When</th><th>What</th><th>About</th><th>Detail</th></tr></thead><tbody>' + ev.slice().reverse().map(function (e) { return '<tr><td class="nowrap">' + esc(SYS.when(e.ts)) + '</td><td>' + P.pill(e.severity === 'critical' ? 'bad' : e.severity === 'warning' ? 'warn' : 'info', e.kind) + '</td><td>' + esc(e.subject) + '</td><td>' + esc(e.detail) + '</td></tr>'; }).join('') + '</tbody></table></div>' : P.empty('bell', 'No events yet', 'Gateway up or down, tunnel changes, failovers and configuration changes are written here as they happen.');
    var ch = '';
    if (S.admin && hk) {
      ch = '<h3 style="margin:16px 0 6px;font-size:13px">Where events are sent</h3>' + (hk.length ? '<div class="tw"><table class="stack" data-testid="hook-table"><thead><tr><th>Name</th><th>Kind</th><th>Sends to</th><th>Which events</th><th>Last</th><th></th></tr></thead><tbody>' + hk.map(function (h) {
        var dest = h.channel === 'email' ? h.target + ' via ' + h.url : h.channel === 'telegram' ? 'chat ' + h.target : h.url;
        return '<tr data-hook="' + esc(h.name) + '"><td><b>' + esc(h.name) + '</b></td><td>' + esc(h.channel) + '</td><td class="mono trunc" style="max-width:260px" title="' + esc(dest) + '">' + esc(dest) + '</td><td>' + esc(h.kinds || 'all') + (h.min_severity !== 'info' ? ' (' + esc(h.min_severity) + ' and worse)' : '') + '</td><td>' + (h.last_attempt_at ? esc(SYS.when(h.last_attempt_at)) + '<div class="faint" style="font-size:12px">' + esc(h.last_result || '') + '</div>' : '<span class="faint">never</span>') + '</td><td class="acts"><button class="btn sm" data-act="hook-test" data-id="' + h.id + '" title="Sends a real message to ' + esc(h.channel) + '">Send a test</button><button class="btn sm ghost" data-act="hook-del" data-id="' + h.id + '" data-n="' + esc(h.name) + '" aria-label="Delete ' + esc(h.name) + '">' + ic('trash', 'sm') + '</button></td></tr>';
      }).join('') + '</tbody></table></div>' : '<div class="muted">Nothing is sent anywhere. Events are only listed above.</div>') + '<div style="margin-top:10px"><button class="btn" data-act="hook-add" data-testid="hook-add">' + ic('plus', 'sm') + 'Add</button></div>';
    }
    return SYS.card('bell', 'Events and notifications', ev.length + ' recent', evs + ch, '', 'notify-card');
  }
  function tuning_() {
    if (!S.admin || !S.steer) return '';
    return SYS.card('bolt', 'Tuning', '', '<label class="row" style="gap:10px"><button type="button" class="toggle ' + (S.steer.enabled ? 'on' : '') + '" role="switch" aria-checked="' + !!S.steer.enabled + '" data-act="steer" aria-label="Packet steering" data-testid="steer"></button><span><b>Spread network work over all processors</b> (packet steering)<div class="hint">Helps on routers with several cores and a fast link. Leave it off if you do not know you need it.</div></span></label>', '', 'tuning-card');
  }
  function about_() {
    var f = S.f, absent = (S.feat && S.feat.absent) || [];
    return SYS.card('help', 'About', '', SYS.kvs([['Patronus', f.version], ['Licences', '<a href="/licenses" target="_blank" rel="noopener">Patronus licence and credits</a> · <a href="/licenses/third-party.txt" target="_blank" rel="noopener">third-party licences</a>', 'html'], ['Website', '<a href="' + esc(f.site_url) + '" target="_blank" rel="noopener">' + esc(f.site_url) + '</a>', 'html'], ['Source code', '<a href="' + esc(f.source_url) + '" target="_blank" rel="noopener">' + esc(f.source_url) + '</a>', 'html'], ['Support', '<a href="' + esc(f.support_url) + '" target="_blank" rel="noopener">' + esc(f.support_url) + '</a>', 'html']]) +
      (absent.length ? '<h3 style="margin:14px 0 4px;font-size:13px">Not on this unit</h3><div class="muted">' + absent.map(function (a) { return esc(typeof a === 'string' ? a : (a.feature || a.name || JSON.stringify(a))); }).join(', ') + '</div>' : ''), '', 'about-card');
  }
  function draw() {
    root.innerHTML = SYS.head('General', 'The name and clock of this router, what it runs, and who hears about problems.') + SYS.denyNote() + router_() + services_() + notes_() + tuning_() + about_();
    P.table.label(root);
  }

  function hookForm() {
    var h = SYS.drawer('Add a notification channel', SYS.field('Name', '<input class="in full" id="h-name" data-testid="h-name">', '', 'h-name') +
      SYS.field('Kind', '<select class="in" id="h-ch" data-testid="h-ch">' + SYS.opts([['webhook', 'Web hook (JSON)'], ['ntfy', 'ntfy push'], ['email', 'Email (SMTP)'], ['telegram', 'Telegram'], ['discord', 'Discord'], ['slack', 'Slack']], 'webhook') + '</select>', '', 'h-ch') +
      SYS.field('<span id="h-url-l">Address (URL)</span>'.replace(/<[^>]+>/g, ''), '<input class="in full mono" id="h-url" placeholder="https://…" data-testid="h-url">', 'Email: the SMTP server (host:port). Telegram: the Bot API URL, or empty for the default.', 'h-url') +
      '<div id="h-mail">' + SYS.field('Send to (comma separated, or the Telegram chat id)', '<input class="in full" id="h-target">', '', 'h-target') + SYS.field('From address (email)', '<input class="in full" id="h-sender">', '', 'h-sender') + SYS.field('SMTP user (optional)', '<input class="in full" id="h-user" autocomplete="off">', '', 'h-user') + '</div>' +
      SYS.field('Secret (optional)', '<input class="in full" type="password" id="h-secret" autocomplete="new-password">', 'SMTP password, bot token or the signing secret. Kept on the router; never shown again.', 'h-secret') +
      SYS.field('Which events (comma separated, empty = all)', '<input class="in full mono" id="h-kinds" placeholder="gateway_down, tunnel_down">', '', 'h-kinds') +
      SYS.field('Only this serious or worse', '<select class="in" id="h-sev">' + SYS.opts([['info', 'Everything'], ['warning', 'Warnings and worse'], ['critical', 'Critical only']], 'info') + '</select>', '', 'h-sev'), 'Add', function () {
      var v = function (i) { return SYS.val(h.el, i); };
      return SYS.send('POST', '/api/system/hooks', { name: v('h-name'), channel: v('h-ch'), url: v('h-url'), target: v('h-target'), sender: v('h-sender'), username: v('h-user'), secret: v('h-secret'), kinds: v('h-kinds'), min_severity: v('h-sev') }, 'the channel').then(function () { P.toast('Channel added. Nothing was sent; use Send a test when you want to check it.'); load(); });
    }, { testid: 'hook-drawer' });
  }

  root.addEventListener('click', function (e) {
    var b = e.target.closest('[data-act]'); if (!b) return; var a = b.dataset.act, id = b.dataset.id, n = b.dataset.n;
    if (a === 'save-general') {
      var body = { hostname: SYS.val(root, 'g-host').trim(), domain: SYS.val(root, 'g-dom').trim(), timezone: SYS.val(root, 'g-tz') };
      b.classList.add('busy');
      SYS.stage('/api/system/general', { method: 'PUT', body: body, label: 'Name, domain and time zone', what: 'the name and time zone', done: 'Saved. The router uses these now.' }).then(function () { b.classList.remove('busy'); load(); }, function (er) { b.classList.remove('busy'); SYS.fail(er, 'Not saved'); });
    }
    else if (a.indexOf('svc-') === 0) {
      var act = a.slice(4), run = function () { SYS.send('POST', '/api/system/services/' + encodeURIComponent(n) + '/' + act, null, 'the ' + act).then(function () { P.toast(n + ': ' + act + ' done'); load(); }, function (er) { SYS.fail(er, n); load(); }); };
      if (act === 'start') run(); else P.confirm({ title: (act === 'stop' ? 'Stop ' : 'Restart ') + n + '?', body: act === 'stop' ? 'Whatever depends on it stops working until you start it again.' : 'It is unavailable for a few seconds.', danger: act === 'stop', ok: act === 'stop' ? 'Stop' : 'Restart' }).then(function (y) { if (y) run(); });
    }
    else if (a === 'hook-add') hookForm();
    else if (a === 'hook-test') P.confirm({ title: 'Send a real test message?', body: 'This delivers one test message to that channel now, so whoever reads it will see it.', ok: 'Send' }).then(function (y) { if (y) { b.classList.add('busy'); SYS.send('POST', '/api/system/hooks/' + id + '/test', {}, 'the test').then(function (r) { b.classList.remove('busy'); P.toast('Test sent: ' + (r && r.result || 'delivered')); load(); }, function (er) { b.classList.remove('busy'); SYS.fail(er, 'Test not delivered'); load(); }); } });
    else if (a === 'hook-del') P.confirm({ title: 'Delete ' + n + '?', body: 'Events stop going there.', danger: true, ok: 'Delete' }).then(function (y) { if (y) SYS.send('DELETE', '/api/system/hooks/' + id, null, 'the delete').then(function () { P.toast('Deleted'); load(); }, SYS.fail); });
    else if (a === 'steer') SYS.stage('/api/system/packet-steering', { method: 'PUT', body: { enabled: !S.steer.enabled }, label: 'Packet steering', what: 'the setting', done: 'Packet steering ' + (S.steer.enabled ? 'off' : 'on') }).then(load, SYS.fail);
  });

  SYS.actions([
    { title: 'Change the name or time zone of this router', icon: 'gear', words: 'hostname domain timezone clock', href: '/system/general' },
    { title: 'Restart a service', icon: 'refresh', words: 'service start stop restart daemon', href: '/system/general' },
    { title: 'Add a notification channel', icon: 'bell', words: 'email ntfy telegram slack discord webhook alert', href: '/system/general' },
    { title: 'Licences and about', icon: 'help', words: 'license licence credits version', href: '/system/general' }
  ]);
  load();
})();
