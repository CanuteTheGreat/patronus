/* System > Packages (lane F): optional programs (installed with the package manager, one click), Portage repair,
 * signed plugins with their settings, and the keys that may sign them. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS, admin = false, D = null, timer = null, q = '';

  function load() {
    SYS.loading(root); clearTimeout(timer);
    return Promise.all([SYS.get('/api/packages'), P.api.json('/api/auth/me')]).then(function (a) {
      D = a[0]; admin = a[1].ok && String(a[1].data.role).toLowerCase() === 'admin'; SYS.loaded(root); draw();
      var busy = (D.components || []).some(function (c) { return c.last_job && c.last_job.status === 'running'; }) || (D.jobs || []).some(function (j) { return j.status === 'running'; });
      if (busy) timer = setTimeout(load, 4000);
    }, function (e) { SYS.err(root, e, load); });
  }
  var dis = function () { return admin && D.portage ? '' : ' disabled title="' + (admin ? 'This system has no package manager' : 'Only administrators can do this') + '"'; };
  function job(c) {
    var j = c.last_job; if (!j) return '<span class="faint">—</span>';
    var verb = { install: 'Install', update: 'Update', remove: 'Remove' }[j.action] || j.action;
    if (j.status === 'running') return P.pill('info', verb + ' running') + ' <span class="faint">since ' + esc(new Date(j.started_at * 1000).toLocaleTimeString()) + '</span>';
    if (j.status === 'ok') return P.pill('ok', verb + ' done');
    return P.pill('bad', verb + ' failed') + ' <span class="muted">' + esc(j.reason || '') + '</span> <a href="#" data-a="log" data-id="' + j.id + '">log</a>';
  }
  function comps() {
    var l = (D.components || []).filter(function (c) { return !q || (c.title + ' ' + c.feature + ' ' + c.atom).toLowerCase().indexOf(q) >= 0; });
    return '<div class="toolbar"><label class="field" style="width:280px">' + ic('search', 'sm') + '<input class="q in" type="search" id="pq" style="height:26px;border:0;background:none" placeholder="Filter programs…  ( / )" value="' + esc(q) + '" aria-label="Filter the programs" data-testid="pk-filter"></label><span class="sp"></span><span class="muted">' + (D.components || []).filter(function (c) { return c.installed; }).length + ' of ' + (D.components || []).length + ' installed</span></div>' +
      (D.portage ? '' : '<div class="banner info">' + ic('alert', 'sm') + '<span>This system has no package manager (Portage), so programs cannot be installed from here.</span></div>') +
      ((D.portage_problems || []).length ? '<div class="banner bad" role="alert" data-testid="repair">' + ic('alert', 'sm') + '<span><b>The package manager is not ready, so installs would fail.</b><ul style="margin:6px 0 6px 18px;padding:0">' + D.portage_problems.map(function (t) { return '<li>' + esc(t) + '</li>'; }).join('') + '</ul>' + (admin ? '<button class="btn sm pri" data-a="repair">Repair it</button>' : '') + '</span></div>' : '') +
      '<div class="tw"><table class="stack" data-testid="comp-table"><thead><tr><th>Program</th><th>Used for</th><th>Installed</th><th>Last job</th><th></th></tr></thead><tbody>' + l.map(function (c) {
        var run = c.last_job && c.last_job.status === 'running';
        return '<tr data-component="' + esc(c.id) + '"><td><b>' + esc(c.title) + '</b><div class="faint mono" style="font-size:12px">' + esc(c.atom) + '</div></td><td>' + esc(c.feature) + '</td><td>' + (c.installed ? P.pill('ok', 'Installed') : P.pill('warn', 'Not installed')) + '</td><td>' + job(c) + '</td><td class="acts">' + (c.installed ? '<button class="btn sm" data-a="update" data-id="' + esc(c.id) + '"' + dis() + (run ? ' disabled' : '') + '>Update</button><button class="btn sm ghost" data-a="remove" data-id="' + esc(c.id) + '" data-t="' + esc(c.title) + '"' + dis() + (run ? ' disabled' : '') + '>Remove</button>' : '<button class="btn sm pri" data-a="install" data-id="' + esc(c.id) + '"' + dis() + (run ? ' disabled' : '') + ' data-testid="install-' + esc(c.id) + '">Install</button>') + '</td></tr>';
      }).join('') + '</tbody></table></div><div class="hint" style="margin-top:8px">Programs come from the Gentoo package archive as ready-made packages when they exist, otherwise they are built here, which can take a while.</div>';
  }
  function plugins() {
    var l = D.plugins || [];
    return SYS.card('bolt', 'Plugins', l.length + ' installed', '<p class="muted">Plugins are signed bundles. Nothing installs unless its signature matches a key you trust below, and plugin services run with full rights, so trust only keys you control.</p>' + (l.length ? '<div class="tw"><table class="stack" data-testid="plugin-table"><thead><tr><th>Name</th><th>Version</th><th>Signed by</th><th>Trust</th><th>Runs</th><th></th></tr></thead><tbody>' + l.map(function (p) { return '<tr data-plugin="' + esc(p.name) + '"><td><b>' + esc(p.name) + '</b></td><td>' + esc(p.version) + '</td><td class="mono">' + esc(p.key_id) + '</td><td>' + esc(p.trust) + '</td><td>' + esc(p.service ? (p.running ? 'running' : p.enabled ? 'not running' : 'disabled') : 'files only') + '</td><td class="acts">' + (p.settings && p.settings.length ? '<button class="btn sm" data-a="pset" data-n="' + esc(p.name) + '">Settings</button>' : '') + (admin ? '<button class="btn sm" data-a="ptoggle" data-n="' + esc(p.name) + '" data-on="' + (p.enabled ? 1 : 0) + '">' + (p.enabled ? 'Disable' : 'Enable') + '</button><button class="btn sm ghost" data-a="pdel" data-n="' + esc(p.name) + '" aria-label="Remove ' + esc(p.name) + '">' + ic('trash', 'sm') + '</button>' : '') + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="muted">No plugins installed.</div>'), admin ? '<button class="btn sm" data-a="pinstall" data-testid="plugin-install">' + ic('upload', 'sm') + 'Install a plugin…</button>' : '', 'plugins-card');
  }
  function keys() {
    var l = D.keys || [];
    return SYS.card('key', 'Keys that may sign plugins', l.length + '', (l.length ? '<div class="tw"><table class="stack"><thead><tr><th>Key</th><th>Public key</th><th></th></tr></thead><tbody>' + l.map(function (k) { return '<tr><td class="mono">' + esc(k.key_id) + '</td><td class="mono trunc" style="max-width:420px" title="' + esc(k.public_key) + '">' + esc(k.public_key) + '</td><td class="acts">' + (admin ? '<button class="btn sm danger" data-a="kdel" data-id="' + esc(k.key_id) + '">Stop trusting</button>' : '') + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="muted">No key is trusted, so no plugin can be installed.</div>'), admin ? '<button class="btn sm" data-a="kadd">' + ic('plus', 'sm') + 'Add</button>' : '', 'keys-card');
  }
  function draw() {
    root.innerHTML = SYS.head('Packages', 'Optional programs and signed plugins that add features to this router.') + (admin ? '' : '<div class="banner info">' + ic('eye', 'sm') + '<span>Only administrators can install, update or remove.</span></div>') + '<div id="log"></div>' + comps() + '<div style="height:16px"></div>' + plugins() + keys();
    P.table.label(root);
    var pq = $('#pq'); if (pq) pq.oninput = function (e) { q = e.target.value.trim().toLowerCase(); var p = e.target.selectionStart; draw(); var i = $('#pq'); i.focus(); i.setSelectionRange(p, p); };
  }
  function call(m, u, body, what) { return SYS.send(m, u, body, what); }
  function pluginSettings(p) {
    var fieldsHtml = p.settings.map(function (s, i) {
      var id = 'ps-' + i, c;
      if (s.type === 'bool') c = '<label class="row" style="gap:8px"><input type="checkbox" id="' + id + '"' + (s.value === true ? ' checked' : '') + (admin ? '' : ' disabled') + '> ' + esc(s.label || s.key) + '</label>';
      else if (s.type === 'enum') c = '<select class="in" id="' + id + '"' + (admin ? '' : ' disabled') + '>' + SYS.opts(s.values.map(function (v) { return [v, v]; }), s.value) + '</select>';
      else if (s.type === 'list') c = '<textarea class="in full mono" rows="3" id="' + id + '"' + (admin ? '' : ' disabled') + '>' + esc(Array.isArray(s.value) ? s.value.join('\n') : '') + '</textarea>';
      else if (s.type === 'int' || s.type === 'port') c = '<input class="in" type="number" id="' + id + '" value="' + esc(s.value == null ? '' : s.value) + '"' + (admin ? '' : ' disabled') + ' style="width:140px">';
      else c = '<input class="in full" id="' + id + '" type="' + (s.secret ? 'password' : 'text') + '" autocomplete="off" value="' + (s.secret ? '' : esc(s.value == null ? '' : s.value)) + '" placeholder="' + (s.secret ? (s.is_set ? 'set; leave empty to keep it' : 'not set') : '') + '"' + (admin ? '' : ' disabled') + '>';
      return SYS.field(s.type === 'bool' ? '' : (s.label || s.key), c, esc(s.hint || ''), id);
    }).join('');
    var h = SYS.drawer('Settings: ' + p.name + ' ' + p.version, '<p class="muted">' + esc(p.description || '') + '</p>' + fieldsHtml, admin ? 'Save' : null, function () {
      var values = {}, clear = [];
      p.settings.forEach(function (s, i) {
        var el = $('#ps-' + i, h.el); if (!el) return;
        if (s.type === 'bool') values[s.key] = el.checked; else if (s.type === 'list') { var it = el.value.split('\n').map(function (x) { return x.trim(); }).filter(Boolean); if (it.length || s.required) values[s.key] = it; else clear.push(s.key); }
        else if (s.secret) { if (el.value !== '') values[s.key] = el.value; } else if (el.value.trim() === '' && s.type !== 'string') { clear.push(s.key); } else values[s.key] = el.value;
      });
      return call('PUT', '/api/packages/plugins/' + encodeURIComponent(p.name) + '/settings', { values: values, clear: clear }, 'the settings').then(function () { P.toast('Saved. The plugin was restarted with the new settings.'); load(); });
    }, { testid: 'plugin-drawer' });
  }
  root.addEventListener('click', function (e) {
    var b = e.target.closest('[data-a]'); if (!b) return; e.preventDefault(); var a = b.dataset.a, id = b.dataset.id, n = b.dataset.n;
    var done = function (t) { return function () { P.toast(t); load(); }; };
    if (a === 'install' || a === 'update') call('POST', '/api/packages/components/' + id + '/' + a, null, 'the ' + a).then(done(a === 'install' ? 'Install started. It continues in the background.' : 'Update started.'), function (er) { SYS.fail(er, 'Not started'); });
    else if (a === 'remove') P.confirm({ title: 'Remove ' + b.dataset.t + '?', body: 'The program is uninstalled. Features that need it stop working until it is installed again.', danger: true, ok: 'Remove' }).then(function (y) { if (y) call('POST', '/api/packages/components/' + id + '/remove', null, 'the removal').then(done('Removal started'), SYS.fail); });
    else if (a === 'repair') call('POST', '/api/packages/repair', null, 'the repair').then(done('Repair started. It syncs the package tree and can take a few minutes.'), SYS.fail);
    else if (a === 'log') SYS.get('/api/packages/jobs/' + id + '/log').then(function (j) { $('#log').innerHTML = '<div class="pre" style="max-height:260px;margin-bottom:12px" data-testid="job-log">' + esc(SYS.plain(j.log) || '(no output)') + '</div>'; }, SYS.fail);
    else if (a === 'pset') pluginSettings(D.plugins.filter(function (p) { return p.name === n; })[0]);
    else if (a === 'ptoggle') call('PUT', '/api/packages/plugins/' + encodeURIComponent(n), { enabled: b.dataset.on !== '1' }, 'the change').then(done('Done'), SYS.fail);
    else if (a === 'pdel') P.confirm({ title: 'Remove plugin ' + n + '?', body: 'Its files and settings are removed.', danger: true, ok: 'Remove' }).then(function (y) { if (y) call('DELETE', '/api/packages/plugins/' + encodeURIComponent(n), null, 'the removal').then(done('Removed'), SYS.fail); });
    else if (a === 'pinstall') {
      var h = SYS.drawer('Install a plugin', SYS.field('Signed bundle (.pplug)', '<input type="file" class="in full" id="pl-f" data-testid="pl-file">', 'It is checked against the keys you trust before anything is installed.', 'pl-f'), 'Install', function () {
        var f = $('#pl-f', h.el).files[0]; if (!f) throw new Error('Choose a bundle first.');
        return f.text().then(function (t) { return fetch('/api/packages/plugins', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: t }).then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) throw new Error(j.error || 'Refused (HTTP ' + r.status + ')'); P.toast('Plugin installed'); load(); }); }); });
      }, { testid: 'plugin-install-drawer' });
    }
    else if (a === 'kadd') { var g = SYS.drawer('Trust a signing key', SYS.field('Label', '<input class="in full" id="k-l">', '', 'k-l') + SYS.field('Public key (base64)', '<input class="in full mono" id="k-p">', 'From <code>patronus plugin keygen</code>.', 'k-p'), 'Trust this key', function () { return call('POST', '/api/packages/keys', { label: SYS.val(g.el, 'k-l'), public_key: SYS.val(g.el, 'k-p') }, 'the key').then(function () { P.toast('Key trusted'); load(); }); }, { testid: 'key-drawer' }); }
    else if (a === 'kdel') P.confirm({ title: 'Stop trusting this key?', body: 'Plugins signed by it stop running.', danger: true, ok: 'Stop trusting' }).then(function (y) { if (y) call('DELETE', '/api/packages/keys/' + encodeURIComponent(id), null, 'the change').then(done('Key removed'), SYS.fail); });
  });
  SYS.actions([{ title: 'Install an optional program', icon: 'download', words: 'packages install suricata keepalived frr openvpn squid haproxy plugin', href: '/system/packages' }]);
  load();
})();
