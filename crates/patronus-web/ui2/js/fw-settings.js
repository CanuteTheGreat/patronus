/* Firewall > Settings (lane B): who can reach the router, WAN source checks, hardening, logging, re-apply. */
(function () {
  'use strict';
  var P = PK, $ = P.$, esc = P.esc, ic = P.ic, FW = window.FW, root = $('#fw');
  var canEdit = JSON.parse($('#pk-boot').textContent).canModify, dis = canEdit ? '' : ' disabled';
  var S = {};
  function load() {
    FW.loading(root, 'Reading the firewall settings…');
    return Promise.all([FW.get('/firewall/mgmt-only').catch(function () { return null; }), FW.get('/firewall/wan-guard').catch(function () { return null; }), FW.get('/firewall/hardening').catch(function () { return null; }), FW.get('/firewall/logs?limit=1').catch(function () { return null; }), FW.get('/firewall/rules').catch(function () { return []; }), FW.get('/firewall/interface-groups').catch(function () { return null; }), FW.get('/firewall/interfaces').catch(function () { return []; }), FW.boot()]).then(function (a) {
      S.mgmt = a[0]; S.wg = a[1]; S.hd = a[2]; S.logs = a[3]; S.rules = a[4]; S.groups = a[5]; S.ifs = a[6];
      return FW.caps.hits ? FW.get('/firewall/logs/default-deny').catch(function () { return null; }) : null;
    }).then(function (dd) { S.dd = dd; FW.loaded(root); draw(); FW.pollStaged(); });
  }
  var sw = function (id, on, label) { return '<button class="toggle ' + (on ? 'on' : '') + '" id="' + id + '" role="switch" aria-checked="' + !!on + '" aria-label="' + esc(label) + '"' + dis + '></button>'; };
  var card = function (id, title, sub, inner, foot) { return '<div class="card" style="margin-bottom:14px" data-testid="card-' + id + '"><div class="ch">' + esc(title) + '<span class="sub">' + esc(sub || '') + '</span></div><div class="cb">' + inner + (foot ? '<div class="row" style="margin-top:10px"><span class="sp"></span>' + foot + '</div>' : '') + '</div></div>'; };
  var saveBtn = function (id) { return '<button class="btn pri sm" data-save="' + id + '"' + dis + ' data-testid="save-' + id + '">Save</button>'; };
  function draw() {
    var lock = (S.rules || []).filter(function (r) { return r.origin === 'system'; });
    var h = S.hd, wg = S.wg, m = S.mgmt;
    root.innerHTML = FW.head('Firewall settings', 'What protects the router itself, and how the firewall behaves overall.', '<button class="btn" data-act="reapply" data-testid="reapply"' + dis + '>' + ic('refresh', 'sm') + 'Apply the saved rules again</button>') +
      '<div class="grid g2">' + '<div>' +
      card('lockout', 'Your own access', 'built in, always on', '<div class="muted">The router always keeps a rule that lets you in on the web and SSH ports, so a bad rule cannot lock you out.</div>' + (lock.length ? '<div style="margin-top:8px">' + lock.map(function (r) { return '<div class="row" style="padding:5px 0;border-top:1px solid var(--line)">' + ic('lock', 'sm') + '<span class="grow">' + esc(r.name || 'Anti-lockout') + '</span><span class="o mono">' + esc(FW.svc(r)) + '</span></div>'; }).join('') + '</div>' : '')) +
      (m ? card('mgmt', 'Management network only', m.enabled ? 'on' : 'off', '<label class="row">' + sw('mg', m.enabled, 'Only answer the web page and SSH on the management network') + ' Only answer the web page and SSH on the management network</label><div class="hint" style="margin-top:6px">Needs a port with the “management” role (Network, Interfaces). With it on, you must be on that network to reach this page.</div>', saveBtn('mgmt')) : '') +
      (wg ? card('wan', 'WAN source checks', 'on the Internet port', '<label class="row" style="margin-bottom:6px">' + sw('wp', wg.block_private, 'Block private addresses arriving from the internet') + ' Block private addresses coming in from the internet <span class="faint">(10.x, 192.168.x, 172.16–31.x)</span></label><label class="row">' + sw('wb', wg.block_bogons, 'Block unassigned addresses') + ' Block addresses that cannot exist on the internet <span class="faint">(bogons)</span></label><div class="hint" style="margin-top:6px">Turn the first one off only if your provider hands you a private address on the WAN.</div>', saveBtn('wan')) : '') +
      '</div><div>' +
      (h ? card('hard', 'Hardening', 'applies to the router and the networks behind it', FW.field('When something unwanted arrives from the internet', '<select class="in full" id="hi">' + FW.opts([['drop', 'Say nothing (drop) — slower for scanners'], ['reject', 'Answer “no” (reject)']], h.inbound_action) + '</select>') +
        '<label class="row" style="margin-bottom:6px">' + sw('hs', h.synflood_protect, 'SYN flood protection') + ' Limit floods of new connections (SYN flood protection)</label><div class="grid g2" id="hsx">' + FW.field('Rate', '<input class="in full mono" id="hr" value="' + esc(h.synflood_rate || '') + '" placeholder="25/second">') + FW.field('Burst', '<input class="in full" id="hb" type="number" min="1" value="' + esc(h.synflood_burst || '') + '">') + '</div>' +
        FW.field('Shrink TCP packets to fit (MSS clamp) on', '<input class="in full mono" id="hm" value="' + esc(h.mss_clamp || '') + '" placeholder="@wan">', 'A list like <code>@wan</code> or <code>@wan,wg0</code>. Fixes sites that hang over PPPoE or VPN links. Empty turns it off.') +
        '<label class="row">' + sw('ho', h.drop_ipv4_options, 'Drop IPv4 options') + ' Drop packets that carry IPv4 options</label>', saveBtn('hard')) : '') +
      (S.groups ? card('groups', 'Interface groups', 'name several ports once, use the name in rules', (S.groups.length ? S.groups.map(function (g) { return '<div class="row wrap" style="padding:6px 0;border-top:1px solid var(--line)" data-testid="group-row"><b class="mono">' + esc(g.name) + '</b><span class="muted grow trunc">' + esc((g.devices && g.devices.length ? g.devices.join(', ') : 'no port yet') + (g.description ? ' · ' + g.description : '')) + '</span>' + (g.used_by && g.used_by.length ? '<span class="st info">used by ' + g.used_by.length + '</span>' : '') + '<button class="btn sm icon ghost" data-act="g-edit" data-n="' + esc(g.name) + '" aria-label="Edit group ' + esc(g.name) + '">' + ic('edit', 'sm') + '</button><button class="btn sm icon ghost" data-act="g-del" data-n="' + esc(g.name) + '" aria-label="Delete group ' + esc(g.name) + '">' + ic('trash', 'sm') + '</button></div>'; }).join('') : '<div class="muted">No groups yet. A group such as “trusted” holds several ports or roles; a rule that names the group follows it when you add a port to it.</div>'), '<button class="btn sm" data-act="g-new"' + dis + ' data-testid="add-group">' + ic('plus', 'sm') + 'Add group</button>') : '') +
      card('log', 'Logging', 'what the live log records', '<label class="row">' + sw('ld', S.logs ? S.logs.log_default_deny : false, 'Log packets the default policy blocks') + ' Log packets the default policy blocks</label>' + (S.dd && S.dd.rate != null ? FW.field('At most this many lines per second', '<input class="in" id="lr" type="number" min="1" max="1000" value="' + S.dd.rate + '" style="width:120px">', 'Keeps a flood of blocked packets from filling the log.') : '<div class="hint" style="margin-top:6px">Lines from individual rules appear only for rules that have “write a line to the live log” switched on.</div>'), saveBtn('log')) +
      '</div></div>' +
      '<div class="hint">Changed something by mistake? System, History lists every version of the configuration with a difference and a restore button.</div>';
    root.querySelectorAll('.toggle').forEach(function (t) { t.onclick = function () { var on = t.getAttribute('aria-checked') !== 'true'; t.setAttribute('aria-checked', on); t.classList.toggle('on', on); }; });
  }
  var on = function (id) { var e = $('#' + id); return e ? e.getAttribute('aria-checked') === 'true' : false; };
  function groupEditor(g) {
    var isNew = !g; g = g || { name: '', description: '', members: [] };
    var opts = (S.ifs || []).filter(function (o) { return o.value !== 'any' && o.value.indexOf('@group:') !== 0; });
    var body = FW.field('Name', '<input class="in full mono" id="gf-name" maxlength="24" value="' + esc(g.name) + '"' + (isNew ? '' : ' readonly') + ' placeholder="trusted" data-testid="gf-name">', 'A letter, then letters, digits or underscore. In a rule it is written <code>@group:name</code> (the rule editor offers it as a tick box).') +
      FW.field('Members', '<div class="row wrap" id="gf-m">' + opts.map(function (o) { var on = g.members.indexOf(o.value) >= 0; return '<label class="chip ' + (on ? 'on' : '') + '" style="cursor:pointer"><input type="checkbox" value="' + esc(o.value) + '"' + (on ? ' checked' : '') + ' style="display:none">' + esc(o.label) + '</label>'; }).join('') + '</div>', 'Ports or roles. Roles (like LAN) are looked up when the rules are applied.') + FW.field('Notes', '<input class="in full" id="gf-d" value="' + esc(g.description || '') + '">') + '<div class="formerr" id="gf-err" role="alert"><span></span><div><b>Could not save</b> <span id="gf-errt"></span></div></div>';
    var d = FW.drawer(isNew ? 'Add an interface group' : 'Group ' + g.name, '', body, '<span class="sp"></span><button class="btn" data-close>Cancel</button><button class="btn pri" data-save data-testid="gf-save">' + (isNew ? 'Add group' : 'Save') + '</button>', { testid: 'group-editor' }), el = d.el;
    Array.prototype.forEach.call(el.querySelectorAll('#gf-m input'), function (c) { c.onchange = function () { c.parentNode.classList.toggle('on', c.checked); }; });
    $('[data-save]', el).onclick = function (ev) {
      var members = Array.prototype.map.call(el.querySelectorAll('#gf-m input:checked'), function (c) { return c.value; }), nm = $('#gf-name', el).value.trim();
      FW.busy(ev.currentTarget, function () { return FW.save({ method: isNew ? 'POST' : 'PUT', path: '/firewall/interface-groups' + (isNew ? '' : '/' + encodeURIComponent(g.name)), body: { name: nm, description: $('#gf-d', el).value, members: members }, what: 'the group' }); }).then(function (res) { d.close(); FW.saved(res, (isNew ? 'added' : 'saved') + ' group ' + nm); load(); }, function (er) { $('#gf-errt', el).textContent = er.message; $('#gf-err', el).classList.add('show'); });
    };
  }
  root.addEventListener('click', function (e) {
    var b = e.target.closest('[data-save]'), a = e.target.closest('[data-act]');
    if (a && a.dataset.act.indexOf('g-') === 0) {
      var g = (S.groups || []).filter(function (x) { return x.name === a.dataset.n; })[0];
      if (a.dataset.act === 'g-new') return groupEditor(null);
      if (a.dataset.act === 'g-edit' && g) return groupEditor(g);
      if (a.dataset.act === 'g-del' && g) return P.confirm({ title: 'Delete group ' + g.name + '?', danger: true, ok: 'Delete group', body: g.used_by && g.used_by.length ? 'Rules still use it, so the router will refuse until they stop.' : 'No rule uses it.' }).then(function (y) { if (y) FW.save({ method: 'DELETE', path: '/firewall/interface-groups/' + encodeURIComponent(g.name), what: 'the group' }).then(function (res) { FW.saved(res, 'deleted group ' + g.name); load(); }, function (er) { FW.fail(er, 'Not deleted'); }); });
    }
    if (a && a.dataset.act === 'reapply') return P.confirm({ title: 'Apply the saved rules again?', ok: 'Apply again', body: 'Re-renders the firewall from the saved configuration and loads it. Use it if the live rules and the list ever disagree. Connections stay up.' }).then(function (y) { if (y) FW.busy(a, function () { return P.api.json('/api/firewall/rules/apply', { method: 'POST', body: {} }); }).then(function (r) { r.ok ? P.toast('The saved rules were loaded again.') : FW.fail(new Error(FW.msg(r)), 'Not applied'); }); });
    if (!b) return; var k = b.dataset.save, req;
    if (k === 'mgmt') req = { method: 'PUT', path: '/firewall/mgmt-only', body: { enabled: on('mg') }, w: 'management-network-only ' + (on('mg') ? 'on' : 'off') };
    if (k === 'wan') req = { method: 'PUT', path: '/firewall/wan-guard', body: { block_private: on('wp'), block_bogons: on('wb') }, w: 'WAN source checks' };
    if (k === 'hard') req = { method: 'PUT', path: '/firewall/hardening', body: { inbound_action: $('#hi').value, synflood_protect: on('hs'), synflood_rate: $('#hr').value.trim() || undefined, synflood_burst: $('#hb').value ? Number($('#hb').value) : undefined, mss_clamp: $('#hm').value.trim(), drop_ipv4_options: on('ho') }, w: 'hardening' };
    if (k === 'log') { var body = { enabled: on('ld') }; if ($('#lr')) body.rate = Number($('#lr').value); FW.busy(b, function () { return P.api.json('/api/firewall/logs/default-deny', { method: 'PUT', body: body }); }).then(function (r) { r.ok ? P.toast('Logging settings saved.') : FW.fail(new Error(FW.msg(r)), 'Not saved'); }); return; }
    if (k === 'mgmt' && on('mg')) return P.confirm({ title: 'Turn on management network only?', danger: true, ok: 'Turn on', body: 'The web page and SSH will answer only on the management network. If you are not connected through it, you will lose access until it is turned off from there or from the console.' }).then(function (y) { if (y) go(b, req); });
    go(b, req);
  });
  function go(b, req) { FW.busy(b, function () { return FW.save({ method: req.method, path: req.path, body: req.body, what: req.w }); }).then(function (res) { FW.saved(res, 'saved ' + req.w); }, function (e) { FW.fail(e, 'Not saved'); }); }
  load().catch(function (e) { FW.err(root, e, load); });
})();
