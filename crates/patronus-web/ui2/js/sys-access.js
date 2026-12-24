/* System > Users & access (lane F). Everyone, whatever their role, can see and change their own password and turn
 * their own two-factor sign-in on or off (Your account). Administrators also get accounts, groups, external login,
 * API keys, SSH and the web interface's addresses and ports. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  var S = { me: null, users: null, groups: null, servers: null, keys: null, ssh: null, web: null, settings: null, tab: (location.hash || '#me').slice(1) };
  var ROLE = { admin: 'Administrator', operator: 'Operator', readonly: 'Read-only', 'read-only': 'Read-only' };
  var rk = function (r) { return String(r || '').toLowerCase().replace('-', ''); };
  var admin = false;

  function soft(u) { return P.api.json(u).then(function (r) { return r.ok ? r.data : null; }); }
  function load() {
    SYS.loading(root);
    return SYS.get('/api/auth/me').then(function (me) {
      S.me = me; admin = rk(me.role) === 'admin';
      var jobs = [soft('/api/system/users')];
      if (admin) jobs.push(soft('/api/system/groups'), soft('/api/system/auth-servers'), soft('/api/system/api-keys'), soft('/api/system/ssh'), soft('/api/system/web'), soft('/api/system/settings'));
      return Promise.all(jobs);
    }).then(function (a) {
      S.users = a[0]; if (admin) { S.groups = a[1]; S.servers = a[2]; S.keys = a[3]; S.ssh = a[4]; S.web = a[5]; S.settings = a[6]; }
      if (!admin) S.tab = 'me';
      SYS.loaded(root); draw();
    }, function (e) { SYS.err(root, e, load); });
  }
  var TABS = [['me', 'Your account'], ['users', 'Accounts'], ['groups', 'Groups'], ['servers', 'External login'], ['keys', 'API keys'], ['ssh', 'SSH'], ['web', 'Web interface'], ['signin', 'Sign-in rules']];
  function draw() {
    var tabs = admin ? '<div class="toolbar"><div class="seg" role="tablist">' + TABS.map(function (t) { return '<button role="tab" data-tab="' + t[0] + '" class="' + (S.tab === t[0] ? 'on' : '') + '" aria-selected="' + (S.tab === t[0]) + '" data-testid="tab-' + t[0] + '">' + t[1] + '</button>'; }).join('') + '</div></div>' : '';
    root.innerHTML = SYS.head('Users & access', admin ? 'Who can sign in, what they may do, and how this router can be reached.' : 'Your own sign-in: password and two-factor code.') + (admin ? '' : SYS.denyNote().replace('read-only: you can look at everything here but not change it.', 'limited to your own account: here you can change your password and your two-factor sign-in.')) + tabs + '<div id="pane"></div>';
    $$('[data-tab]', root).forEach(function (b) { b.onclick = function () { S.tab = b.dataset.tab; history.replaceState(null, '', '#' + S.tab); draw(); }; });
    var pane = $('#pane', root), f = { me: me_, users: users_, groups: groups_, servers: servers_, keys: keys_, ssh: ssh_, web: web_, signin: signin_ }[S.tab] || me_;
    pane.innerHTML = f(); P.table.label(pane); wire(pane);
  }

  /* ------------ your account ------------ */
  function me_() {
    var m = S.me, mine = (S.users || []).filter(function (u) { return u.id === m.user_id; })[0] || {};
    m.role = rk(m.role); var tf = m.two_factor, avail = m.totp_available;
    var tfCard = SYS.card('lock', 'Two-factor sign-in', tf ? P.pill('ok', 'On') : P.pill('warn', 'Off'),
      !avail ? '<div class="banner info">' + ic('alert', 'sm') + '<span>This build of Patronus does not include two-factor sign-in.</span></div>' :
      tf ? '<p>When you sign in you type a 6-digit code from your authenticator app after your password.' + (mine.recovery_codes_left != null ? ' You have <b>' + mine.recovery_codes_left + '</b> recovery codes left.' : '') + '</p><button class="btn danger" data-act="tf-off" data-testid="tf-off">Turn off two-factor…</button>' :
      '<p>Add a second step to your own sign-in: a 6-digit code from an app on your phone (Google Authenticator, Aegis, 1Password, Authy). It takes about a minute and only changes <b>your</b> account.</p><button class="btn pri" data-act="tf-on" data-testid="tf-on">Turn on two-factor…</button>', '', 'tf-card');
    var pwCard = SYS.card('key', 'Password', '', '<p class="muted">Changing it signs you out everywhere else.</p><button class="btn" data-act="pw" data-testid="change-password">Change password…</button>', '', 'pw-card');
    return SYS.card('user', 'You are signed in as ' + m.username, P.pill('info', ROLE[m.role] || m.role), SYS.kvs([['Account', m.username], ['Role', ROLE[m.role] || m.role], ['Last sign-in', (mine.last_login ? SYS.when(mine.last_login) : '—')]]), '', 'me-card') + tfCard + pwCard;
  }
  function pwDialog() {
    var h = SYS.drawer('Change your password', SYS.field('Current password', '<input class="in full" type="password" id="pw0" autocomplete="current-password" data-testid="pw-cur">', '', 'pw0') + SYS.field('New password', '<input class="in full" type="password" id="pw1" autocomplete="new-password" minlength="12" data-testid="pw-new">', '12 or more characters.', 'pw1') + SYS.field('Repeat the new password', '<input class="in full" type="password" id="pw2" autocomplete="new-password" data-testid="pw-new2">', '', 'pw2'), 'Change password', function () {
      var a = SYS.val(h.el, 'pw0'), b = SYS.val(h.el, 'pw1'), c = SYS.val(h.el, 'pw2');
      if (b !== c) throw new Error('The two new passwords are not the same.');
      return SYS.send('POST', '/api/auth/password', { current_password: a, new_password: b }, 'the password').then(function () { P.toast('Password changed. Other sessions of yours were signed out.'); });
    }, { testid: 'pw-drawer' });
  }
  function tfOn() {
    var h = SYS.drawer('Turn on two-factor sign-in', '<div id="tf-step1">' + SYS.field('Your password', '<input class="in full" type="password" id="tf-pw" autocomplete="current-password" data-testid="tf-pw">', 'We ask again because this changes how you sign in.', 'tf-pw') + '</div><div id="tf-step2" hidden></div>', 'Show the code to scan', function () {
      var ok = $('[data-ok]', h.el);
      if (h.step === 2) {
        return SYS.send('POST', '/api/auth/2fa/enable', { code: SYS.val(h.el, 'tf-code').replace(/\s/g, '') }, 'two-factor sign-in').then(function (d) {
          $('#tf-step2', h.el).innerHTML = '<div class="banner info">' + ic('check', 'sm') + '<span><b>Two-factor sign-in is on.</b> Save these recovery codes now. Each works once if you lose your phone. They are not shown again.</span></div><div class="pre" data-testid="recovery-codes" style="margin-top:10px">' + esc((d.recovery_codes || []).join('\n')) + '</div><div class="row" style="margin-top:8px"><button class="btn sm" id="tf-copy">' + ic('copy', 'sm') + 'Copy</button></div>';
          $('#tf-copy', h.el).onclick = function () { navigator.clipboard && navigator.clipboard.writeText((d.recovery_codes || []).join('\n')).then(function () { P.toast('Copied'); }); };
          ok.hidden = true; $$('[data-close]', h.el).forEach(function (b) { if (b.textContent === 'Cancel') b.textContent = 'I saved them'; });
          h.onDone = true; return false;
        });
      }
      return SYS.send('POST', '/api/auth/2fa/setup', { password: SYS.val(h.el, 'tf-pw') }, 'two-factor sign-in').then(function (d) {
        h.step = 2; $('#tf-step1', h.el).hidden = true; var s2 = $('#tf-step2', h.el); s2.hidden = false;
        s2.innerHTML = '<ol style="margin:0 0 10px 18px;padding:0"><li>Open your authenticator app and add an account by scanning this picture.</li><li>Type the 6-digit code it shows.</li></ol><div class="qr" data-testid="tf-qr" style="background:#fff;padding:8px;border-radius:8px;width:max-content;max-width:100%">' + (d.qr_svg || '') + '</div><div class="hint">Cannot scan? Type this key into the app: <code class="mono" data-testid="tf-secret">' + esc(d.secret) + '</code></div>' + SYS.field('Code from the app', '<input class="in mono" id="tf-code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" style="width:140px" data-testid="tf-code">', '', 'tf-code');
        ok.textContent = 'Turn on'; var i = $('#tf-code', h.el); i && i.focus(); return false;
      });
    }, { testid: 'tf-drawer' });
    h.el.addEventListener('mousedown', function () {});
  }
  function tfOff() {
    var h = SYS.drawer('Turn off two-factor sign-in', '<p class="muted">Your account goes back to a password alone, which is easier to break into. Other sessions of yours are signed out.</p>' + SYS.field('Your password', '<input class="in full" type="password" id="to-pw" autocomplete="current-password">', '', 'to-pw') + SYS.field('A code from your app (or a recovery code)', '<input class="in mono" id="to-code" autocomplete="one-time-code" style="width:180px">', '', 'to-code'), 'Turn off', function () {
      return SYS.send('POST', '/api/auth/2fa/disable', { password: SYS.val(h.el, 'to-pw'), code: SYS.val(h.el, 'to-code').replace(/\s/g, '') }, 'two-factor sign-in').then(function () { P.toast('Two-factor sign-in is off'); load(); });
    }, { testid: 'tfoff-drawer' });
  }

  /* ------------ accounts ------------ */
  function users_() {
    var u = S.users; if (!u) return '<div class="card">' + P.empty('alert', 'Accounts are not available', 'The router did not list them.') + '</div>';
    var g = {}; (S.groups && S.groups.groups || []).forEach(function (x) { x.members.forEach(function (n) { g[n] = x.name; }); });
    return '<div class="toolbar"><span class="muted">' + u.length + ' account' + (u.length === 1 ? '' : 's') + '</span><span class="sp"></span><button class="btn pri" data-act="user-add" data-testid="user-add">' + ic('plus', 'sm') + 'Add</button></div><div class="tw"><table class="stack" data-testid="user-table"><thead><tr><th>Name</th><th>Role</th><th>Two-factor</th><th>Last sign-in</th><th></th></tr></thead><tbody>' + u.map(function (x) {
      return '<tr data-user="' + x.id + '" data-testid="user-row"><td><b>' + esc(x.username) + '</b>' + (x.id === S.me.user_id ? ' ' + P.pill('info', 'you') : '') + (x.enabled ? '' : ' ' + P.pill('warn', 'Disabled')) + (g[x.username] ? '<div class="faint" style="font-size:12px">group ' + esc(g[x.username]) + '</div>' : '') + '</td><td>' + esc(ROLE[rk(x.role)] || x.role) + '</td><td>' + (x.two_factor ? P.pill('ok', 'On') + ' <span class="faint">' + x.recovery_codes_left + ' recovery codes</span>' : '<span class="faint">off</span>') + '</td><td>' + esc(x.last_login ? SYS.when(x.last_login) : 'never') + '</td><td class="acts"><button class="btn sm" data-act="user-edit" data-id="' + x.id + '">Edit</button>' + (x.two_factor && x.id !== S.me.user_id ? '<button class="btn sm" data-act="user-2fa" data-id="' + x.id + '">Reset 2FA</button>' : '') + (x.id !== S.me.user_id ? '<button class="btn sm ghost" data-act="user-del" data-id="' + x.id + '" aria-label="Delete ' + esc(x.username) + '">' + ic('trash', 'sm') + '</button>' : '') + '</td></tr>';
    }).join('') + '</tbody></table></div><div class="hint" style="margin-top:8px">Administrators change everything. Operators change settings but not accounts. Read-only accounts only look. A group (next tab) can give exact rights instead of a role. People change their own password and two-factor under <b>Your account</b>.</div>';
  }
  function userForm(u) {
    var isNew = !u, grp = (S.groups && S.groups.groups) || [], cur = '';
    grp.forEach(function (x) { if (u && x.members.indexOf(u.username) >= 0) cur = x.id; });
    var h = SYS.drawer(isNew ? 'Add an account' : 'Edit ' + u.username, SYS.field('Name', '<input class="in full" id="u-name" maxlength="32" value="' + esc(u ? u.username : '') + '"' + (isNew ? '' : ' readonly') + ' data-testid="u-name">', '1 to 32 letters, digits, dot, dash, underscore.', 'u-name') +
      SYS.field('Role', '<select class="in" id="u-role" data-testid="u-role">' + SYS.opts([['admin', 'Administrator'], ['operator', 'Operator'], ['readonly', 'Read-only']], u ? rk(u.role) : 'operator') + '</select>', '', 'u-role') +
      SYS.field(isNew ? 'Password' : 'New password (leave empty to keep it)', '<input class="in full" type="password" id="u-pw" autocomplete="new-password" data-testid="u-pw">', '12 or more characters.', 'u-pw') +
      (isNew ? '' : '<label class="row" style="gap:8px;margin:6px 0"><input type="checkbox" id="u-on"' + (u.enabled ? ' checked' : '') + '> Can sign in</label>') +
      (grp.length ? SYS.field('Group', '<select class="in" id="u-grp"><option value="">(none: use the role)</option>' + grp.map(function (x) { return '<option value="' + x.id + '"' + (x.id === cur ? ' selected' : '') + '>' + esc(x.name) + '</option>'; }).join('') + '</select>', 'A group replaces the role with exact rights per area.', 'u-grp') : ''), isNew ? 'Add' : 'Save', function () {
      var gv = $('#u-grp', h.el), gsel = gv ? gv.value : null;
      var after = function (id) { if (gv && String(gsel || '') !== String(cur || '')) return SYS.send('PUT', '/api/system/users/' + id + '/group', { group_id: gsel ? +gsel : null }, 'the group'); };
      if (isNew) return SYS.send('POST', '/api/system/users', { username: SYS.val(h.el, 'u-name'), password: SYS.val(h.el, 'u-pw'), role: SYS.val(h.el, 'u-role') }, 'the account').then(function (d) { return after(d && (d.id || (d.user && d.user.id))); }).then(function () { P.toast('Account added'); load(); });
      var body = { role: SYS.val(h.el, 'u-role'), enabled: SYS.val(h.el, 'u-on') }; var pw = SYS.val(h.el, 'u-pw'); if (pw) body.password = pw;
      return SYS.send('PUT', '/api/system/users/' + u.id, body, 'the account').then(function () { return after(u.id); }).then(function () { P.toast('Saved'); load(); });
    }, { testid: 'user-drawer' });
  }

  /* ------------ groups ------------ */
  function groups_() {
    var d = S.groups; if (!d) return '<div class="card">' + P.empty('alert', 'Groups are not available', '') + '</div>';
    return '<div class="toolbar"><span class="muted">A group gives its members exact rights per area, instead of the broad role.</span><span class="sp"></span><button class="btn pri" data-act="group-add" data-testid="group-add">' + ic('plus', 'sm') + 'Add</button></div>' +
      (d.groups.length ? '<div class="tw"><table class="stack"><thead><tr><th>Group</th><th>Rights</th><th>Members</th><th></th></tr></thead><tbody>' + d.groups.map(function (g) { return '<tr><td><b>' + esc(g.name) + '</b><div class="faint" style="font-size:12px">' + esc(g.description || '') + '</div></td><td>' + (Object.keys(g.privileges).map(function (a) { return esc(a) + ': ' + esc(g.privileges[a]); }).join(', ') || '<span class="faint">none</span>') + '</td><td>' + (esc(g.members.join(', ')) || '<span class="faint">nobody</span>') + '</td><td class="acts"><button class="btn sm ghost" data-act="group-del" data-id="' + g.id + '" aria-label="Delete ' + esc(g.name) + '">' + ic('trash', 'sm') + '</button></td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="card">' + P.empty('people', 'No groups', 'Without groups, every account uses its role. Add a group to give someone, say, read access to the firewall and write access to DHCP only.') + '</div>');
  }
  function groupForm() {
    var areas = S.groups.areas || [];
    var h = SYS.drawer('Add a group', SYS.field('Name', '<input class="in full" id="g-name" data-testid="g-name">', '', 'g-name') + SYS.field('Description', '<input class="in full" id="g-desc">', '', 'g-desc') + '<h3 style="font-size:13px;margin:10px 0 6px">Rights per area</h3>' + areas.map(function (a) { return '<div class="row" style="gap:10px;margin-bottom:6px"><label class="grow" for="ga-' + esc(a.key) + '" title="' + esc(a.description) + '">' + esc(a.key) + '<div class="faint" style="font-size:12px">' + esc(a.description) + '</div></label><select class="in" data-area="' + esc(a.key) + '" id="ga-' + esc(a.key) + '"><option value="">none</option><option value="read">read</option><option value="write">read and change</option></select></div>'; }).join(''), 'Add', function () {
      var priv = {}; $$('[data-area]', h.el).forEach(function (s) { if (s.value) priv[s.dataset.area] = s.value; });
      return SYS.send('POST', '/api/system/groups', { name: SYS.val(h.el, 'g-name'), description: SYS.val(h.el, 'g-desc'), privileges: priv }, 'the group').then(function () { P.toast('Group added'); load(); });
    }, { testid: 'group-drawer' });
  }

  /* ------------ external login ------------ */
  function servers_() {
    var l = S.servers; if (!l) return '<div class="card">' + P.empty('alert', 'External login is not available', '') + '</div>';
    return '<div class="toolbar"><span class="muted">People whose account is on a RADIUS server can sign in with it. Their first sign-in creates an account with the server\'s default role (never administrator). Local accounts never fall back to RADIUS, and there is no two-factor step for RADIUS sign-ins: use the server\'s own.</span><span class="sp"></span><button class="btn pri" data-act="srv-add" data-testid="srv-add">' + ic('plus', 'sm') + 'Add</button></div>' +
      (l.length ? '<div class="tw"><table class="stack"><thead><tr><th>Name</th><th>Server</th><th>New accounts get</th><th>Waits</th><th></th></tr></thead><tbody>' + l.map(function (s) { return '<tr data-server="' + esc(s.name) + '"><td><b>' + esc(s.name) + '</b></td><td class="mono">' + esc(s.host) + ':' + s.port + '</td><td>' + esc(ROLE[s.default_role] || s.default_role) + '</td><td>' + s.timeout_secs + ' s</td><td class="acts"><button class="btn sm ghost" data-act="srv-del" data-id="' + s.id + '" aria-label="Delete ' + esc(s.name) + '">' + ic('trash', 'sm') + '</button></td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="card">' + P.empty('globe', 'Only local accounts can sign in', 'Add a RADIUS server to let people use their directory account.') + '</div>');
  }
  function srvForm() {
    var h = SYS.drawer('Add a RADIUS server', SYS.field('Name', '<input class="in full" id="s-name">', '', 's-name') + '<div class="grid g2"><div>' + SYS.field('Host', '<input class="in full mono" id="s-host" placeholder="radius.example.net">', '', 's-host') + '</div><div>' + SYS.field('Port', '<input class="in" id="s-port" type="number" value="1812" style="width:100px">', '', 's-port') + '</div></div>' + SYS.field('Shared secret', '<input class="in full" type="password" id="s-sec" autocomplete="new-password">', 'Kept on the router; never shown again.', 's-sec') + SYS.field('New accounts get the role', '<select class="in" id="s-role">' + SYS.opts([['readonly', 'Read-only'], ['operator', 'Operator']], 'readonly') + '</select>', '', 's-role'), 'Add', function () {
      var b = { name: SYS.val(h.el, 's-name'), host: SYS.val(h.el, 's-host'), secret: SYS.val(h.el, 's-sec'), default_role: SYS.val(h.el, 's-role') }, p = SYS.val(h.el, 's-port'); if (p) b.port = +p;
      return SYS.send('POST', '/api/system/auth-servers', b, 'the server').then(function () { P.toast('RADIUS server added'); load(); });
    }, { testid: 'srv-drawer' });
  }

  /* ------------ API keys ------------ */
  function keys_() {
    var l = S.keys; if (!l) return '<div class="card">' + P.empty('alert', 'API keys are not available', '') + '</div>';
    var d = function (t) { return t ? SYS.when(t) : 'never'; };
    return '<div class="toolbar"><span class="muted">A key lets a script use the router\'s API without a password. Keys cannot manage accounts or other keys.</span><span class="sp"></span><button class="btn pri" data-act="key-add" data-testid="key-add">' + ic('plus', 'sm') + 'Add</button></div>' +
      (l.length ? '<div class="tw"><table class="stack"><thead><tr><th>Name</th><th>Starts with</th><th>Can</th><th>Made</th><th>Expires</th><th>Last used</th><th></th></tr></thead><tbody>' + l.map(function (k) { return '<tr data-key="' + esc(k.name) + '"><td><b>' + esc(k.name) + '</b></td><td class="mono">' + esc(k.prefix) + '…</td><td>' + (k.scope === 'readonly' ? 'Read only' : esc(k.scope)) + '</td><td>' + esc(d(k.created_at)) + '<div class="faint" style="font-size:12px">by ' + esc(k.created_by) + '</div></td><td>' + esc(k.expires_at ? d(k.expires_at) : 'never') + '</td><td>' + esc(k.last_used_at ? d(k.last_used_at) : 'never') + '</td><td class="acts"><button class="btn sm danger" data-act="key-del" data-id="' + k.id + '" data-name="' + esc(k.name) + '">Revoke</button></td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="card">' + P.empty('key', 'No API keys', 'Scripts and monitoring use the API with a key. Add one when you need it.') + '</div>');
  }
  function keyForm() {
    var h = SYS.drawer('Add an API key', SYS.field('Name', '<input class="in full" id="k-name" placeholder="monitoring" data-testid="k-name">', 'What it is for.', 'k-name') + SYS.field('It may', '<select class="in" id="k-scope">' + SYS.opts([['readonly', 'Only read'], ['operator', 'Read and change settings'], ['admin', 'Everything an administrator can (except accounts)']], 'readonly') + '</select>', '', 'k-scope') + SYS.field('Expires after (days, optional)', '<input class="in" id="k-days" type="number" min="1" style="width:120px">', 'Empty = never.', 'k-days'), 'Make the key', function () {
      var b = { name: SYS.val(h.el, 'k-name'), scope: SYS.val(h.el, 'k-scope') }, dd = SYS.val(h.el, 'k-days'); if (dd) b.expires_in_days = +dd;
      return SYS.send('POST', '/api/system/api-keys', b, 'the key').then(function (j) {
        setTimeout(function () { var g = SYS.drawer('Your new API key', '<div class="banner warn">' + ic('alert', 'sm') + '<span><b>Copy it now.</b> It is shown only once; the router keeps only a fingerprint.</span></div><div class="pre" data-testid="api-key-token" style="margin-top:10px;white-space:pre-wrap;word-break:break-all">' + esc(j.token) + '</div><div style="margin-top:8px"><button class="btn sm" id="k-copy">' + ic('copy', 'sm') + 'Copy</button></div>', null, null, { testid: 'key-shown' }); $('#k-copy', g.el).onclick = function () { navigator.clipboard && navigator.clipboard.writeText(j.token).then(function () { P.toast('Copied'); }); }; }, 0);
        load();
      });
    }, { testid: 'key-drawer' });
  }

  /* ------------ SSH ------------ */
  function ssh_() {
    var s = S.ssh; if (!s) return '<div class="card">' + P.empty('alert', 'SSH settings are not available', '') + '</div>';
    var e = s.settings || {}, st = s.status || {};
    return SYS.card('server', 'SSH server', e.port ? 'port ' + esc(e.port) : '', SYS.kvs([['Port', String(e.port || 22)], ['Listens on', (e.listen && e.listen.length ? e.listen.join(', ') : '') || 'all addresses'], ['Password sign-in', e.password_auth === false ? 'off (keys only)' : 'on'], ['Root sign-in', e.permit_root === 'no' || e.permit_root === false ? 'off' : esc(String(e.permit_root_login || e.permit_root || 'default'))]]) + '<div class="row" style="margin-top:12px"><button class="btn pri" data-act="ssh-edit"' + SYS.dis + ' data-testid="ssh-edit">Change…</button></div><div class="hint" style="margin-top:8px">The firewall\'s anti-lockout rule follows the SSH port, so changing it cannot lock you out of the router from the LAN.</div>', '', 'ssh-card');
  }
  function sshForm() {
    var s = S.ssh, e = s.settings || {};
    var h = SYS.drawer('SSH server', SYS.field('Port', '<input class="in" id="ss-port" type="number" min="1" max="65535" value="' + esc(e.port || 22) + '" style="width:120px" data-testid="ss-port">', 'Standard is 22. A different port is a choice, not a default.', 'ss-port') +
      SYS.field('Listen on', '<input class="in full mono" id="ss-listen" value="' + esc((e.listen || []).join(', ')) + '" placeholder="empty = all addresses">', 'Addresses, separated by commas.', 'ss-listen') +
      '<label class="row" style="gap:8px;margin:6px 0"><input type="checkbox" id="ss-pw"' + (e.password_auth === false ? '' : ' checked') + '> Allow password sign-in</label><div class="hint">Turn off once your key works: only keys can then sign in.</div>', 'Save', function () {
      var b = { port: +SYS.val(h.el, 'ss-port'), password_auth: SYS.val(h.el, 'ss-pw') }, l = SYS.val(h.el, 'ss-listen').trim(); b.listen = l ? l.split(/[ ,]+/).filter(Boolean) : [];
      return SYS.stage('/api/system/ssh', { method: 'PUT', body: b, label: 'SSH server settings', what: 'the SSH settings', done: 'SSH settings saved' }).then(function () { load(); });
    }, { testid: 'ssh-drawer' });
  }

  /* ------------ web interface ------------ */
  function web_() {
    var w = S.web; if (!w) return '<div class="card">' + P.empty('alert', 'Web interface settings are not available', '') + '</div>';
    var e = w.effective || w;
    return SYS.card('globe', 'Where this web page listens', '', SYS.kvs([['Secure address (HTTPS)', 'port ' + esc(e.https_port)], ['Plain HTTP', e.http_redirect_port ? 'port ' + esc(e.http_redirect_port) + ' (only sends people to HTTPS)' : 'off'], ['Extra secure ports', (e.extra_https_ports && e.extra_https_ports.length ? e.extra_https_ports.join(', ') : 'none')], ['Listens on', (e.listen && e.listen.length ? e.listen.join(', ') : 'all addresses')]]) + '<div class="row" style="margin-top:12px;gap:8px"><button class="btn pri" data-act="web-edit"' + SYS.dis + ' data-testid="web-edit">Change…</button></div><div class="hint" style="margin-top:8px">New ports take effect when the web interface restarts. The firewall\'s anti-lockout rule already follows them. The certificate is on the <a href="/system/certs">Certificates</a> page.</div>', '', 'web-card');
  }
  function webForm() {
    var w = S.web, e = w.effective || w;
    var h = SYS.drawer('Web interface addresses and ports', SYS.field('Secure port (HTTPS)', '<input class="in" id="w-https" type="number" value="' + esc(e.https_port) + '" style="width:120px" data-testid="w-https">', 'Standard is 443.', 'w-https') + SYS.field('Plain HTTP port that only redirects', '<input class="in" id="w-http" type="number" value="' + esc(e.http_redirect_port) + '" style="width:120px">', '80 is standard; 0 turns it off.', 'w-http') + SYS.field('Listen on', '<input class="in full mono" id="w-listen" value="' + esc((e.listen || []).join(', ')) + '" placeholder="empty = all addresses">', 'Addresses, separated by commas. Narrow this to hide the page from untrusted networks.', 'w-listen'), 'Save', function () {
      var l = SYS.val(h.el, 'w-listen').trim();
      return SYS.stage('/api/system/web', { method: 'PUT', body: { https_port: +SYS.val(h.el, 'w-https'), http_redirect_port: +SYS.val(h.el, 'w-http'), listen: l ? l.split(/[ ,]+/).filter(Boolean) : [] }, label: 'Web interface ports', what: 'the web settings', quiet: true }).then(function (r) {
        P.confirm({ title: 'Saved. Restart the web interface now?', body: 'The new ports are used after a restart. This page will not answer for a few seconds; open the new address if you changed the port.', ok: 'Restart now', cancel: 'Later' }).then(function (y) { if (y) SYS.send('POST', '/api/system/services/patronus-web/restart', null, 'the restart').then(function () { P.toast('Restarting…'); }, function () { P.toast('Restarting…'); }); });
        load();
      });
    }, { testid: 'web-drawer' });
  }

  /* ------------ sign-in rules (the settings database: auth.* and the default look) ------------ */
  var SIGNIN = {
    'auth.admin_groups': ['Administrator groups', 'System groups whose members are administrators. Never left empty: an empty list falls back to the default.'],
    'auth.operator_groups': ['Operator groups', 'System groups whose members may change settings but not accounts.'],
    'auth.readonly_groups': ['Read-only groups', 'System groups whose members may look but not change.'],
    'auth.allow_root': ['Root may sign in', 'Let the root account sign in to this web page with its system password.'],
    'auth.legacy_local_login': ['Local-account sign-in', 'Let accounts from before this release sign in (read-only).'],
    'ui.default': ['Default look', 'Which interface people get on first sign-in: the new one or the classic one.']
  };
  var isBool = function (k) { return k === 'auth.allow_root' || k === 'auth.legacy_local_login'; };
  var yes = function (v) { return /^(true|1|yes|on)$/i.test(String(v)); };
  function sRows() { return ((S.settings && S.settings.settings) || []).filter(function (r) { return SIGNIN[r.key]; }); }
  function signin_() {
    var rows = sRows(); if (!rows.length) return '<div class="card">' + P.empty('alert', 'Sign-in settings are not available', '') + '</div>';
    return SYS.card('lock', 'Who may sign in, and as what', '', '<div class="tw"><table class="stack" data-testid="signin-table"><thead><tr><th>Setting</th><th>Value</th><th>Last changed</th><th></th></tr></thead><tbody>' + rows.map(function (r) {
      var v = isBool(r.key) ? (yes(r.value) ? 'yes' : 'no') : (r.value ? esc(r.value) : '<span class="faint">(default: ' + esc(r.default) + ')</span>');
      return '<tr data-key="' + esc(r.key) + '"><td><b>' + esc(SIGNIN[r.key][0]) + '</b><div class="faint" style="font-size:12px">' + esc(SIGNIN[r.key][1]) + '</div></td><td class="mono">' + v + '</td><td>' + (r.changed_by ? esc(r.changed_by) + '<div class="faint" style="font-size:12px">' + esc(SYS.when(r.changed_at)) + '</div>' : '<span class="faint">never (' + esc(r.source) + ')</span>') + '</td><td class="acts"><button class="btn sm" data-act="set-edit" data-id="' + esc(r.key) + '" data-testid="set-edit-' + esc(r.key) + '">Change</button> <button class="btn sm ghost" data-act="set-hist" data-id="' + esc(r.key) + '">History</button></td></tr>';
    }).join('') + '</tbody></table></div><div class="hint" style="margin-top:8px">Every change is recorded with who made it and the old value, and can be put back from History. Changes apply at once.</div>');
  }
  function setEdit(key) {
    var r = sRows().filter(function (x) { return x.key === key; })[0]; if (!r) return;
    var ctl = isBool(key)
      ? '<label class="row" style="gap:8px"><input type="checkbox" id="st-v"' + (yes(r.value) ? ' checked' : '') + '> ' + esc(SIGNIN[key][0]) + '</label>'
      : (key === 'ui.default' ? '<select class="in" id="st-v">' + SYS.opts([['', 'Built-in default'], ['v2', 'New interface'], ['v1', 'Classic interface']], r.value) + '</select>' : '<input class="in full mono" id="st-v" value="' + esc(r.value) + '" placeholder="' + esc(r.default) + '">');
    var h = SYS.drawer(SIGNIN[key][0], SYS.field(SIGNIN[key][0], ctl, esc(SIGNIN[key][1]) + (isBool(key) ? '' : ' Default: ' + esc(r.default) + '.'), 'st-v'), 'Save', function () {
      var el = $('#st-v', h.el), v = el.type === 'checkbox' ? (el.checked ? 'true' : 'false') : el.value.trim();
      return SYS.send('PUT', '/api/system/settings/' + encodeURIComponent(key), { value: v }, 'the setting').then(function () { P.toast('Saved'); load(); });
    }, { testid: 'set-drawer' });
  }
  function setHist(key) {
    SYS.get('/api/system/settings/' + encodeURIComponent(key) + '/history', 'the history').then(function (d) {
      var l = d.history || [];
      var h = SYS.drawer('History: ' + SIGNIN[key][0], l.length ? '<div class="tw"><table class="stack"><thead><tr><th>When</th><th>Who</th><th>From</th><th>To</th><th></th></tr></thead><tbody>' + l.map(function (x) { return '<tr><td>' + esc(SYS.when(x.changed_at)) + '</td><td>' + esc(x.changed_by) + '<div class="faint" style="font-size:12px">' + esc(x.source) + '</div></td><td class="mono">' + esc(x.old_value == null ? '(default)' : x.old_value) + '</td><td class="mono">' + esc(x.new_value == null ? '(default)' : x.new_value) + '</td><td class="acts"><button class="btn sm" data-rev="' + x.id + '">Put back &quot;from&quot;</button></td></tr>'; }).join('') + '</tbody></table></div>' : '<p class="muted">Never changed: the built-in default applies.</p>', 'Close', function () {}, { testid: 'set-hist' });
      $$('[data-rev]', h.el).forEach(function (b) { b.onclick = function () { SYS.send('POST', '/api/system/settings/' + encodeURIComponent(key) + '/revert', { id: +b.dataset.rev }, 'the revert').then(function () { P.toast('Put back'); load(); }, SYS.fail); }; });
    }, SYS.fail);
  }

  function wire(el) {
    el.onclick = function (e) {
      var b = e.target.closest('[data-act]'); if (!b) return; var a = b.dataset.act, id = b.dataset.id;
      var user = function () { return (S.users || []).filter(function (x) { return String(x.id) === id; })[0]; };
      if (a === 'pw') pwDialog(); else if (a === 'tf-on') tfOn(); else if (a === 'tf-off') tfOff();
      else if (a === 'user-add') userForm(); else if (a === 'user-edit') userForm(user());
      else if (a === 'user-del') P.confirm({ title: 'Delete ' + user().username + '?', body: 'The account is removed and signed out. This cannot be undone.', danger: true, ok: 'Delete' }).then(function (y) { if (y) SYS.send('DELETE', '/api/system/users/' + id, null, 'the delete').then(function () { P.toast('Deleted'); load(); }, SYS.fail); });
      else if (a === 'user-2fa') P.confirm({ title: 'Turn off two-factor for ' + user().username + '?', body: 'They sign in with the password alone until they turn it on again. Do this when they lost their phone and recovery codes.', danger: true, ok: 'Reset' }).then(function (y) { if (y) SYS.send('POST', '/api/system/users/' + id + '/2fa/reset', null, 'the reset').then(function () { P.toast('Two-factor reset'); load(); }, SYS.fail); });
      else if (a === 'group-add') groupForm();
      else if (a === 'group-del') P.confirm({ title: 'Delete this group?', body: 'Its members go back to the rights of their role.', danger: true, ok: 'Delete' }).then(function (y) { if (y) SYS.send('DELETE', '/api/system/groups/' + id, null, 'the delete').then(function () { P.toast('Deleted'); load(); }, SYS.fail); });
      else if (a === 'srv-add') srvForm();
      else if (a === 'srv-del') P.confirm({ title: 'Delete this server?', body: 'People who sign in through it can no longer do so. Their accounts stay (disable or delete them under Accounts).', danger: true, ok: 'Delete' }).then(function (y) { if (y) SYS.send('DELETE', '/api/system/auth-servers/' + id, null, 'the delete').then(function () { load(); }, SYS.fail); });
      else if (a === 'key-add') keyForm();
      else if (a === 'key-del') P.confirm({ title: 'Revoke ' + b.dataset.name + '?', body: 'Anything that uses this key stops working at once.', danger: true, ok: 'Revoke' }).then(function (y) { if (y) SYS.send('DELETE', '/api/system/api-keys/' + id, null, 'the revoke').then(function () { P.toast('Revoked'); load(); }, SYS.fail); });
      else if (a === 'set-edit') setEdit(id); else if (a === 'set-hist') setHist(id);
      else if (a === 'ssh-edit') sshForm(); else if (a === 'web-edit') webForm();
    };
  }

  SYS.actions([
    { title: 'Turn on two-factor sign-in for my account', icon: 'lock', words: '2fa totp authenticator second factor mfa', href: '/system/access#me' },
    { title: 'Change my password', icon: 'key', words: 'password', href: '/system/access#me' },
    { title: 'Add an account', icon: 'user', words: 'user new', href: '/system/access#users' },
    { title: 'Add an API key', icon: 'key', words: 'token script', href: '/system/access#keys' }
  ]);
  load();
})();
