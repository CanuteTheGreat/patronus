/* Other clients: IPsec road warrior (IKEv2: iPhone, Mac, Windows, Android strongSwan), OpenVPN and L2TP. Phones and laptops
 * with the WireGuard app are on the first page; these are for clients that cannot run it. Every card shows the real state of
 * its service and has the whole job in it: turn on, add a user, hand over the profile. */
(function () {
  'use strict';
  var P = PK, V = VPN, esc = P.esc, ic = P.ic, root = V.root(), state = { rw: null, ovpn: null, l2tp: null, err: {} };
  var can = V.canModify;
  function fieldInput(f, val, id) {
    var v = val == null || val === '' ? f.default : val;
    if (f.type === 'bool') return '<label class="opt ' + (v === '1' || v === 1 || v === true ? 'on' : '') + '"><input type="checkbox" id="' + id + '"' + (v === '1' || v === 1 || v === true ? ' checked' : '') + '><div><b>' + esc(f.label) + '</b></div></label>';
    var inner = f.type === 'select' ? '<select class="in full" id="' + id + '">' + (f.extra || []).map(function (o) { return '<option' + (o === v ? ' selected' : '') + '>' + esc(o) + '</option>'; }).join('') + '</select>'
      : '<input class="in full' + (f.type === 'number' ? ' mono' : '') + '" id="' + id + '" type="' + (f.type === 'secret' ? 'password' : 'text') + '" value="' + esc(f.type === 'secret' ? '' : v) + '" autocomplete="off"' + (f.type === 'secret' ? ' placeholder="' + (val ? 'unchanged' : '') + '"' : '') + '>';
    return '<div class="fg"><label class="lb" for="' + id + '">' + esc(f.label) + (f.required ? ' *' : '') + '</label>' + inner + (f.help ? '<div class="hint">' + esc(f.help) + '</div>' : '') + '</div>';
  }
  function readFields(el, fields, pre) {
    var o = {}; fields.forEach(function (f) { var e = P.$('#' + pre + f.key, el); if (!e) return; if (f.type === 'bool') o[f.key] = e.checked ? '1' : '0'; else if (f.type === 'secret' && !e.value) return; else o[f.key] = e.value.trim(); });
    return o;
  }
  /* a generic card for a service built from the router's own service description (OpenVPN, L2TP) */
  function svcCard(slug, d, title, hint) {
    if (!d) return '<div class="card pad" data-testid="card-' + slug + '"><b>' + title + '</b><div class="muted">' + esc(state.err[slug] || 'Not available in this build.') + '</div></div>';
    var s = d.settings || {}, sc = d.schema, coll = sc.collections[0], rows = (d.collections && d.collections[coll.key]) || [], on = s.enabled === '1' || s.enabled === 1 || s.enabled === true;
    var st = d.status && d.status.running != null ? (d.status.running ? P.pill('ok', 'Running') : P.pill('warn', 'Not running')) : on ? P.pill('', 'On') : P.pill('', 'Off');
    var cols = coll.fields.filter(function (f) { return f.type !== 'secret' && f.key !== 'enabled'; });
    var body = rows.length ? '<div class="tw"><table class="stack"><thead><tr>' + cols.map(function (f) { return '<th>' + esc(f.label) + '</th>'; }).join('') + '<th>Active</th><th></th></tr></thead><tbody>' + rows.map(function (r) {
      return '<tr data-testid="' + slug + '-user">' + cols.map(function (f) { return '<td>' + esc(r[f.key]) + '</td>'; }).join('') + '<td>' + (r.enabled === 1 || r.enabled === '1' || r.enabled === true ? P.pill('ok', 'Yes') : P.pill('', 'No')) + '</td><td><div class="acts">' +
        (slug === 'openvpn' && can() ? '<a class="btn sm" href="/api/svc/openvpn/export/' + encodeURIComponent(r.name) + '" download data-testid="ovpn-export">' + ic('download', 'sm') + 'Profile (.ovpn)</a>' : '') +
        (can() ? '<button class="btn sm icon ghost" data-act="rowdel" data-slug="' + slug + '" data-coll="' + coll.key + '" data-id="' + r.id + '" aria-label="Remove" title="Remove">' + ic('trash', 'sm') + '</button>' : '') + '</div></td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="hint" style="padding:8px 0">' + (on ? 'No ' + esc(coll.title.toLowerCase()) + ' yet.' : 'Turned off. Turn it on, then add a client.') + '</div>';
    return '<div class="card" data-testid="card-' + slug + '"><div class="ch">' + esc(title) + ' ' + st + '<span class="sp"></span>' + (can() ? '<button class="btn sm" data-act="settings" data-slug="' + slug + '" data-testid="settings-' + slug + '">Settings</button><button class="btn sm pri" data-act="rowadd" data-slug="' + slug + '" data-testid="add-' + slug + '">Add</button>' : '') + '</div><div class="cb"><div class="hint" style="margin:0 0 8px">' + esc(hint) + '</div>' + body + '</div></div>';
  }
  function rwCard(d) {
    if (!d) return '<div class="card pad" data-testid="card-rw"><b>IPsec road warrior</b><div class="muted">' + esc(state.err.rw || 'Not available in this build.') + '</div></div>';
    var rows = d.profiles.map(function (p) {
      var users = p.users.map(function (u) { return '<tr data-testid="rw-user"><td>' + esc(u.username) + '</td><td>' + (u.enabled ? P.pill('ok', 'Yes') : P.pill('', 'No')) + '</td><td><div class="acts">' +
        (can() ? d.formats.map(function (f) { return '<button class="btn sm" data-act="rwexp" data-id="' + u.id + '" data-fmt="' + f + '" data-cert="' + (p.profile.auth === 'cert' ? 1 : 0) + '">' + ({ mobileconfig: 'iPhone / Mac', sswan: 'Android', ps1: 'Windows', p12: 'Certificate' }[f]) + '</button>'; }).filter(function (b, i) { return p.profile.auth === 'cert' || d.formats[i] !== 'p12'; }).join('') + '<button class="btn sm icon ghost" data-act="rwudel" data-id="' + u.id + '" aria-label="Remove ' + esc(u.username) + '" title="Remove">' + ic('trash', 'sm') + '</button>' : '') + '</div></td></tr>'; }).join('');
      return '<div style="margin-bottom:10px"><div class="row"><b>' + esc(p.profile.name) + '</b> ' + P.pill(p.profile.enabled ? 'ok' : '', p.profile.enabled ? 'On' : 'Off') + ' <span class="muted">' + (p.profile.auth === 'eap' ? 'user name and password' : 'certificate') + ' · clients get ' + esc(p.profile.pool) + '</span><span class="sp"></span>' + (can() ? '<button class="btn sm" data-act="rwuadd" data-id="' + p.profile.id + '" data-testid="rw-add-user">Add a user</button><button class="btn sm icon ghost" data-act="rwpdel" data-id="' + p.profile.id + '" aria-label="Remove profile" title="Remove profile">' + ic('trash', 'sm') + '</button>' : '') + '</div>' +
        (p.users.length ? '<div class="tw"><table class="stack"><thead><tr><th>User</th><th>Active</th><th></th></tr></thead><tbody>' + users + '</tbody></table></div>' : '<div class="hint">No users yet.</div>') + '</div>'; }).join('');
    var ca = d.ca ? '<a class="btn sm" href="/api/vpn/ipsec/roadwarrior/ca" download data-testid="rw-ca">' + ic('download', 'sm') + 'CA certificate</a>' : '';
    return '<div class="card" data-testid="card-rw"><div class="ch">IPsec road warrior (IKEv2)<span class="sp"></span>' + ca + (can() ? '<button class="btn sm pri" data-act="rwpadd" data-testid="add-rw">Add</button>' : '') + '</div><div class="cb"><div class="hint" style="margin:0 0 8px">For iPhone, Mac, Windows and the Android strongSwan app. The built-in VPN client of the device is enough. Add a profile, add a user, then hand over the setup file for that device.</div><div id="rw-offer"></div>' + (rows || '<div class="hint">No profile yet. Add one to let devices connect with their built-in VPN client.</div>') + '</div></div>';
  }
  function draw() {
    root.removeAttribute('aria-busy');
    var b = state.built;
    root.innerHTML = P.pageHead('Other clients', 'For devices that cannot run the WireGuard app. Each service is off until you turn it on.', '') + '<div class="grid" style="gap:12px">' + (b.ipsec ? rwCard(state.rw) : '') + (b.openvpn ? svcCard('openvpn', state.ovpn, 'OpenVPN', 'Remote access for laptops and phones with an OpenVPN client. Add a client, then download its .ovpn profile.') : '') + (b.l2tp ? svcCard('l2tp', state.l2tp, 'L2TP', 'Dial-in L2TP with user name and password. L2TP is not encrypted by itself: use it over IPsec or another VPN on untrusted networks.') : '') + '</div>';
    if (location.hash && P.$(location.hash.replace('#', '[data-testid=card-') + ']')) { var c = P.$('[data-testid=card-' + location.hash.slice(1) + ']'); if (c) c.scrollIntoView(); }
    P.table.label(root);
  }
  function load() {
    return Promise.all([P.api.json(V.url), P.api.json('/api/vpn/ipsec/roadwarrior'), P.api.json('/api/svc/openvpn'), P.api.json('/api/svc/l2tp')]).then(function (a) {
      state.built = a[0].ok ? a[0].data.built : {}; state.rw = a[1].ok ? a[1].data : null; state.ovpn = a[2].ok ? a[2].data : null; state.l2tp = a[3].ok ? a[3].data : null;
      state.err = { rw: a[1].ok ? '' : V.err(a[1], 'Not available'), openvpn: a[2].ok ? '' : V.err(a[2], 'Not available'), l2tp: a[3].ok ? '' : V.err(a[3], 'Not available') };
      state.ipsecOff = a[0].ok && a[0].data.ipsec && a[0].data.ipsec.unavailable;
      draw();
      if (state.ipsecOff && P.$('#rw-offer')) V.offerInstall({ status: 424, data: { code: 'missing_program', component: 'strongswan', title: 'IPsec needs strongSwan, which is not installed', installable: true, error: state.ipsecOff } }, P.$('#rw-offer'), load);
    });
  }
  function dlg(title, inner, save, o) {
    var h = P.modal('<div class="dh"><h2>' + esc(title) + '</h2><span class="sp"></span><button class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div><div class="db"><div id="d-err"></div>' + inner + '</div><div class="df"><button class="btn" data-close>Cancel</button><button class="btn pri" id="d-save" data-testid="d-save">' + esc((o && o.ok) || 'Save') + '</button></div>', { drawer: true, label: title, testid: 'dialog' });
    P.$('#d-save', h.el).onclick = function () { var b = P.$('#d-save', h.el); b.disabled = true; save(h, function (r, again) { b.disabled = false; var box = P.$('#d-err', h.el); if (V.offerInstall(r, box, again)) return; box.innerHTML = P.banner('bad', ic('alert', 'sm') + '<span>' + esc(V.err(r, 'Not saved')) + '</span>'); }); };
    return h;
  }
  function shown(h, html) { P.$('.db', h.el).innerHTML = html; P.$('.df', h.el).innerHTML = '<span class="sp"></span><button class="btn pri" data-close data-testid="d-done">Done</button>'; P.$$('[data-close]', h.el).forEach(function (b) { b.onclick = function () { h.close(); load(); }; }); }
  function svcOf(slug) { return slug === 'openvpn' ? state.ovpn : state.l2tp; }
  var acts = {
    settings: function (b) {
      var slug = b.dataset.slug, d = svcOf(slug), sc = d.schema;
      dlg(sc.title + ' settings', sc.fields.map(function (f) { return fieldInput(f, d.settings[f.key], 'f-' + f.key); }).join(''), function (h, fail) {
        var body = readFields(h.el, sc.fields, 'f-'); P.api.json('/api/svc/' + slug, { method: 'PUT', body: body }).then(function (r) { if (r.ok) { h.close(); P.toast(sc.title + ' saved. It is live now.'); load(); } else fail(r, function () { P.$('#d-save', h.el).click(); }); });
      });
    },
    rowadd: function (b) {
      var slug = b.dataset.slug, d = svcOf(slug), c = d.schema.collections[0];
      dlg('Add (' + d.schema.title + ')', c.fields.map(function (f) { return fieldInput(f, '', 'f-' + f.key); }).join(''), function (h, fail) {
        P.api.json('/api/svc/' + slug + '/' + c.key, { method: 'POST', body: readFields(h.el, c.fields, 'f-') }).then(function (r) { if (r.ok) { h.close(); P.toast('Added. It is live now.'); load(); } else fail(r, function () { P.$('#d-save', h.el).click(); }); });
      }, { ok: 'Add' });
    },
    rowdel: function (b) { P.confirm({ title: 'Remove this entry?', body: 'It can no longer connect, and its current session ends.', ok: 'Remove', danger: true }).then(function (ok) { if (ok) P.api.json('/api/svc/' + b.dataset.slug + '/' + b.dataset.coll + '/' + b.dataset.id, { method: 'DELETE' }).then(function (r) { if (r.ok) { P.toast('Removed.'); load(); } else P.toast(V.err(r, 'Could not remove'), { kind: 'bad' }); }); }); },
    rwpadd: function () {
      dlg('Add an IPsec road-warrior profile', '<div class="fg"><label class="lb" for="p-name">Name</label><input class="in full" id="p-name" data-testid="p-name" placeholder="Laptops" autocomplete="off"></div><div class="fg"><label class="lb" for="p-server">Server name or address</label><input class="in full mono" id="p-server" placeholder="vpn.example.org" value="' + esc((state.dial || '')) + '"><div class="hint">What clients connect to. For certificates this name is in the server certificate.</div></div><div class="fg"><label class="lb" for="p-pool">Addresses for clients</label><input class="in full mono" id="p-pool" value="10.77.0.0/24"></div><div class="fg"><label class="lb" for="p-auth">Sign-in</label><select class="in full" id="p-auth"><option value="eap">User name and password</option><option value="cert">Certificate</option></select></div>', function (h, fail) {
        P.api.json('/api/vpn/ipsec/roadwarrior/profiles', { method: 'POST', body: { name: P.$('#p-name', h.el).value.trim(), server_id: P.$('#p-server', h.el).value.trim(), pool: P.$('#p-pool', h.el).value.trim(), auth: P.$('#p-auth', h.el).value } }).then(function (r) { if (r.ok) { h.close(); P.toast('Profile added. Add a user next.'); load(); } else fail(r, function () { P.$('#d-save', h.el).click(); }); });
      }, { ok: 'Add' });
    },
    rwuadd: function (b) {
      dlg('Add a user', '<div class="fg"><label class="lb" for="u-name">User name</label><input class="in full" id="u-name" data-testid="u-name" autocomplete="off"></div><div class="hint">A password is made for you and shown once.</div>', function (h, fail) {
        P.api.json('/api/vpn/ipsec/roadwarrior/profiles/' + b.dataset.id + '/users', { method: 'POST', body: { username: P.$('#u-name', h.el).value.trim() } }).then(function (r) {
          if (!r.ok) return fail(r, function () { P.$('#d-save', h.el).click(); });
          shown(h, '<p>User added.</p>' + (r.data.generated_password ? '<div class="banner warn" role="status"><span>Password (shown once, copy it now):<br><b class="mono" data-testid="rw-pw">' + esc(r.data.generated_password) + '</b></span></div>' : '') + '<div class="hint">Next, use the buttons beside the user to get the setup file for their device.</div>');
        });
      }, { ok: 'Add' });
    },
    rwexp: function (b) {
      var go = function (pw) { var a = document.createElement('a'); a.href = '/api/vpn/ipsec/roadwarrior/export/' + b.dataset.id + '/' + b.dataset.fmt + (pw ? '?password=' + encodeURIComponent(pw) : ''); a.download = ''; document.body.appendChild(a); a.click(); a.remove(); };
      if (b.dataset.fmt === 'p12' || b.dataset.cert === '1') dlg('Certificate password', '<div class="fg"><label class="lb" for="x-pw">Password for the file (8 or more characters)</label><input class="in full" id="x-pw" type="password" autocomplete="new-password"><div class="hint">The device asks for it when it imports the certificate.</div></div>', function (h) { go(P.$('#x-pw', h.el).value); h.close(); }, { ok: 'Download' }); else go('');
    },
    rwudel: function (b) { P.confirm({ title: 'Remove this user?', body: 'Their device can no longer connect.', ok: 'Remove', danger: true }).then(function (ok) { if (ok) P.api.json('/api/vpn/ipsec/roadwarrior/users/' + b.dataset.id, { method: 'DELETE' }).then(function (r) { if (r.ok) { P.toast('Removed.'); load(); } else P.toast(V.err(r, 'Could not remove'), { kind: 'bad' }); }); }); },
    rwpdel: function (b) { P.confirm({ title: 'Remove this profile?', body: 'All its users and its server certificate go with it.', ok: 'Remove', danger: true }).then(function (ok) { if (ok) P.api.json('/api/vpn/ipsec/roadwarrior/profiles/' + b.dataset.id, { method: 'DELETE' }).then(function (r) { if (r.ok) { P.toast('Removed.'); load(); } else P.toast(V.err(r, 'Could not remove'), { kind: 'bad' }); }); }); }
  };
  root.addEventListener('click', function (e) { var b = e.target.closest('[data-act]'); if (b && acts[b.dataset.act]) acts[b.dataset.act](b); });
  load();
})();
