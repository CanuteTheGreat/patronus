/* Traffic shaping: say how fast the internet connection is (download and upload) and the router keeps it smooth for
 * everyone. Download is shaped where traffic leaves towards the networks, upload where it leaves towards the provider,
 * so one form creates the right shapers on the right ports; the table below shows each one and whether the system
 * really has it. One port can still be set by hand (Advanced). */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, N = NET, D = null, IFS = [];

  var MODES = [['cake', 'Smooth for everyone (CAKE, recommended)'], ['fq_codel', 'Smooth, no speed limit (fq_codel)'], ['limit', 'Plain speed limit']];
  var modeName = function (m) { return { cake: 'CAKE', fq_codel: 'fq_codel', limit: 'Speed limit' }[m] || m; };
  function role(n) { var d = IFS.filter(function (x) { return x.name === n; })[0]; return d && d.config ? String(d.config.role || '') : ''; }
  function isWan(n) { return /^wan/i.test(role(n)); }
  function wanPorts() { return IFS.filter(function (d) { return d.config && /^wan/i.test(d.config.role || ''); }).map(function (d) { return d.name; }); }
  function lanPorts() { return IFS.filter(function (d) { return d.config && d.config.role && !/^wan/i.test(d.config.role) && d.config.enabled !== false; }).map(function (d) { return d.name; }); }
  function mbit(k) { return k == null ? '' : String(Math.round(k / 100) / 10).replace(/\.0$/, ''); }
  function kbit(m) { var v = parseFloat(String(m).replace(',', '.')); return isFinite(v) ? Math.round(v * 1000) : null; }
  function shapers() { return (D && D.shapers) || []; }
  function liveOf(s) {
    if (!s.enabled) return P.pill('', 'off');
    var k = ((D.status || {}).shapers || []).filter(function (x) { return x.dev === s.interface; })[0];
    if (!k) return P.pill('warn', 'not in use yet');
    return k.active ? P.pill('ok', 'In use') : P.pill('bad', 'Not applied');
  }
  function current(wan) {
    var r = shapers().filter(function (s) { return isWan(s.interface) === wan && s.rate_kbit; });
    return { rate: r.length ? r[0].rate_kbit : null, mode: (shapers().filter(function (s) { return isWan(s.interface) === wan; })[0] || {}).mode };
  }

  function speedCard() {
    var dn = current(false), up = current(true), mode = dn.mode || up.mode || 'cake', wp = wanPorts(), lp = lanPorts();
    var can = wp.length || lp.length;
    return '<div class="card" data-testid="qos-speed"><div class="ch">Internet speed<span class="sub">what your provider gives you</span></div><div class="cb">' +
      (can ? '<div class="grid g3"><div>' + N.fg('Download (Mbit/s)', N.input('down', mbit(dn.rate), { mono: 1, ph: 'for example 500', testid: 'qos-down' }), 'Empty = do not shape download.') + '</div><div>' + N.fg('Upload (Mbit/s)', N.input('up', mbit(up.rate), { mono: 1, ph: 'for example 50', testid: 'qos-up' }), 'Empty = do not shape upload.') + '</div><div>' + N.fg('Method', N.select('mode', MODES, mode, 'qos-mode')) + '</div></div>' +
        '<div class="hint" data-testid="qos-plan">Upload is shaped on ' + (wp.length ? wp.map(function (x) { return '<b>' + esc(x) + '</b>'; }).join(', ') : '<i>(no internet port yet)</i>') + ', download on ' + (lp.length ? lp.map(function (x) { return '<b>' + esc(x) + '</b>'; }).join(', ') : '<i>(no network port yet)</i>') + '. Set the speeds a little below what a speed test shows, so the router, not the provider’s equipment, decides what waits.</div>' +
        '<div class="row" style="margin-top:10px"><button class="btn pri" data-testid="qos-apply" data-apply' + (N.canModify ? '' : ' disabled') + '>Apply speeds</button></div>'
        : P.empty('route', 'No ports to shape yet', 'Give a port the internet role and your networks their ports first (Networks & VLANs).', '<a class="btn pri" href="/interfaces">Open Networks & VLANs</a>')) +
      '<div id="qos-err" class="formerr" data-err hidden></div></div></div>';
  }

  function table() {
    var rows = shapers().map(function (s) {
      var up = isWan(s.interface), r = role(s.interface);
      return '<tr data-testid="shaper-row" data-iface="' + esc(s.interface) + '"><td class="mono"><b>' + esc(s.interface) + '</b>' + (r ? '<div class="faint" style="font-size:12px">' + esc(r.toUpperCase()) + '</div>' : '') + '</td><td>' + (up ? 'Upload' : r ? 'Download' : 'Leaving this port') + '</td><td>' + esc(modeName(s.mode)) + '</td><td class="num">' + (s.rate_kbit ? esc(P.fmt(s.rate_kbit / 1000)) + ' Mbit/s' : '<span class="muted">no limit</span>') + '</td><td>' + liveOf(s) + '</td><td><div class="acts"><button class="btn sm" data-edit="' + s.id + '">Edit</button><button class="btn sm" data-toggle="' + s.id + '">' + (s.enabled ? 'Turn off' : 'Turn on') + '</button><button class="btn sm danger" data-del="' + s.id + '" data-n="' + esc(s.interface) + '">Delete</button></div></td></tr>';
    }).join('');
    return '<div class="card" style="margin-top:12px"><div class="ch">Where it is applied<span class="sub">each line is one port; the state is read from the system</span><span class="sp"></span><button class="btn sm" data-add data-testid="qos-add">' + ic('plus', 'sm') + 'Shape one port</button></div>' +
      (rows ? '<div class="tw" data-testid="qos-table"><table class="stack"><thead><tr><th>Port</th><th>Direction</th><th>Method</th><th class="num">Speed</th><th>State</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="cb">' + P.empty('route', 'Nothing is shaped', 'Without shaping, one big download can make video calls stutter. Enter your speeds above to fix that.') + '</div>') + '</div>';
  }

  function notes() {
    return '<div class="hint" style="margin-top:12px" data-testid="qos-limits">Shaping applies to whole ports. Separate limits for one device or one kind of traffic (per-rule queues) are not offered by this router yet; CAKE already gives every device and every connection a fair share.</div>';
  }

  function draw() {
    N.mount(P.pageHead('Traffic shaping', 'Keep calls and games smooth while someone downloads.', '') + speedCard() + table() + notes()); bind();
  }

  function shaperBody(iface, mode, rate) { var b = { interface: iface, mode: mode }; if (mode !== 'fq_codel') b.rate_kbit = rate; return b; }

  function applySpeeds(btn) {
    var f = N.root, err = function (m) { var x = $('#qos-err', f); x.textContent = m; x.hidden = !m; x.classList.toggle('show', !!m); },
      dn = $('[name=down]', f).value.trim(), up = $('[name=up]', f).value.trim(), mode = $('[name=mode]', f).value, jobs = [], bad = '';
    err('');
    [['Download', dn, lanPorts(), false], ['Upload', up, wanPorts(), true]].forEach(function (d) {
      var k = kbit(d[1]);
      if (d[1] !== '' && (k == null || k < 64 || k > 100000000)) { bad = d[0] + ': write the speed in Mbit/s, like 500 or 4.5.'; return; }
      var have = shapers().filter(function (s) { return isWan(s.interface) === d[3]; });
      if (d[1] === '') { have.forEach(function (s) { jobs.push({ del: s }); }); return; }
      d[2].forEach(function (p) { var s = have.filter(function (x) { return x.interface === p; })[0]; jobs.push({ port: p, rate: k, s: s }); });
      have.forEach(function (s) { if (d[2].indexOf(s.interface) < 0) jobs.push({ del: s }); });
    });
    if (bad) { err(bad); return; }
    if (!jobs.length) { err('Nothing to change: enter a download or an upload speed.'); return; }
    N.once(btn, function () {
      var chain = Promise.resolve({ ok: true }), failed = null;
      jobs.forEach(function (j) {
        chain = chain.then(function () {
          if (failed) return;
          var p = j.del ? N.save('Removed shaper on ' + j.del.interface, '/api/qos/' + j.del.id, 'DELETE') : j.s ? N.save('Shaper on ' + j.port, '/api/qos/' + j.s.id, 'PUT', shaperBody(j.port, mode, j.rate)) : N.save('Shaper on ' + j.port, '/api/qos', 'POST', shaperBody(j.port, mode, j.rate));
          return p.then(function (r) { if (!r.ok && !r.cancelled) failed = (j.port || j.del.interface) + ': ' + N.why(r); });
        });
      });
      return chain.then(function () { if (failed) err(failed); return load(); });
    });
  }

  function shaperForm(s) {
    s = s || {}; var ports = IFS.filter(function (d) { return d.config && d.config.role; }).map(function (d) { return [d.name, d.name + ' (' + String(d.config.role).toUpperCase() + ')']; });
    if (s.interface && !ports.some(function (p) { return p[0] === s.interface; })) ports.push([s.interface, s.interface]);
    N.drawer(s.id ? 'Edit ' + s.interface : 'Shape one port', 'Traffic leaving this port is shaped: an internet port shapes upload, a network port shapes download.',
      N.fg('Port', N.select('interface', ports, s.interface || (ports[0] || [])[0], 'sh-if')) + N.fg('Method', N.select('mode', MODES, s.mode || 'cake', 'sh-mode')) + N.fg('Speed (Mbit/s)', N.input('rate', mbit(s.rate_kbit), { mono: 1, testid: 'sh-rate' }), 'Not needed for fq_codel.') + N.fg('Note', N.input('description', s.description || '')),
      function (f, close, err) {
        var m = N.val(f, 'mode'), k = kbit(N.val(f, 'rate'));
        if (m !== 'fq_codel' && (k == null || k < 64)) { err('Write the speed in Mbit/s, like 500 or 4.5.'); return; }
        var b = shaperBody(N.val(f, 'interface'), m, k); b.description = N.val(f, 'description') || null; b.enabled = s.id ? s.enabled : true;
        return N.save('Shaper on ' + b.interface, s.id ? '/api/qos/' + s.id : '/api/qos', s.id ? 'PUT' : 'POST', b).then(function (r) { if (r.ok) { close(); load(); } else if (!r.cancelled) err(N.why(r)); });
      }, { testid: 'sh-save', ok: s.id ? 'Save' : 'Add' });
  }

  function bind() {
    var r = N.root, on = function (sel, fn) { $$(sel, r).forEach(function (b) { b.addEventListener('click', function (e) { fn(b, e); }); }); }, byId = function (id) { return shapers().filter(function (x) { return String(x.id) === String(id); })[0]; };
    on('[data-apply]', function (b) { applySpeeds(b); });
    on('[data-add]', function () { shaperForm(); });
    on('[data-edit]', function (b) { shaperForm(byId(b.dataset.edit)); });
    on('[data-toggle]', function (b) { var s = byId(b.dataset.toggle); N.save((s.enabled ? 'Turned off ' : 'Turned on ') + s.interface, '/api/qos/' + s.id, 'PUT', { enabled: !s.enabled }).then(load); });
    on('[data-del]', function (b) { N.confirmDelete('shaping on ' + b.dataset.n, 'Traffic on that port is no longer smoothed or limited.').then(function (y) { if (y) N.save('Removed shaper on ' + b.dataset.n, '/api/qos/' + b.dataset.del, 'DELETE').then(load); }); });
    $$('input[name=down],input[name=up]', r).forEach(function (i) { i.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); applySpeeds($('[data-apply]', r)); } }); });
  }

  function load() {
    return N.many(['/api/qos', '/api/interfaces']).then(function (rs) {
      if (!rs[0].ok) { if (rs[0].status === 404) { N.unavailable('Traffic shaping', 'This build has no traffic shaping.'); return; } N.mount(P.errorState('Could not read traffic shaping', N.why(rs[0]), '<button class="btn" onclick="location.reload()">Try again</button>')); return; }
      D = rs[0].data; IFS = rs[1].ok ? (rs[1].data.devices || []) : [];
      if ($('[data-testid=drawer],[data-testid$=-drawer],[data-testid=modal]') || (document.activeElement && /INPUT|SELECT/.test(document.activeElement.tagName) && N.root.contains(document.activeElement))) return;
      draw();
    });
  }
  load(); N.live(load, 10000);
})();
