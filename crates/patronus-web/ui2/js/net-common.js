/* Lane C (Network): helpers shared by the net-*.js page scripts. Everything is read from, and saved through, the
 * existing JSON APIs; nothing here invents data. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic;
  var NET = window.NET = {};
  var bootEl = $('#net-boot');
  NET.boot = bootEl ? JSON.parse(bootEl.textContent) : {};
  NET.root = $('#net');
  NET.canModify = !!NET.boot.can_modify;
  NET.built = NET.boot.built || [];
  NET.has = function (f) { return NET.built.indexOf(f) >= 0; };

  NET.get = function (url) { return P.api.json(url).then(function (r) { if (r.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname); } return r; }, function (e) { return { ok: false, status: 0, data: null, error: String(e && e.message || e) }; }); };
  NET.many = function (urls) { return Promise.all(urls.map(NET.get)); };

  /** A sentence for a failed request: what went wrong and what to do. */
  NET.why = function (r) {
    if (r.network) return 'The router did not answer. Check that you can still reach it, then try again.';
    var e = r.data && (r.data.error || r.data.message);
    if (r.status === 401) return 'You were signed out. Sign in again and repeat the change.';
    if (r.status === 403) return 'Your account may look but not change. Ask an administrator.';
    if (r.status === 404) return 'This router does not have that part (' + (e || 'not found') + ').';
    if (r.status === 409 && e) return e;
    return (e ? String(e) : 'The router refused the change (' + r.status + ')') + (r.status >= 500 ? '. The previous settings were put back. Try again, or look at System > Logs.' : '. Fix the field it names and try again.');
  };

  /** Save through the staged-apply API when this kit has it, else at once (and say so). Anti-lockout refusals
   *  (409 + lockout) become a confirmation that names the risk. Resolves {ok, data}. */
  NET.save = function (label, url, method, body, o) {
    o = o || {};
    var go = function (b) {
      if (typeof P.stage === 'function') return P.stage(url, { method: method, body: b, label: label, group: o.group || 'network' });
      return P.api.json(url, { method: method, body: b });
    };
    return go(body).then(function (r) {
      if (r && r.status === 424 && r.data && r.data.code === 'missing_program') return missing(r.data);
      if (r && r.status === 409 && r.data && r.data.lockout) {
        return P.confirm({ title: 'This could cut your connection', body: r.data.error + ' If you apply it anyway and lose the connection, the previous settings are not put back by themselves.', ok: 'Apply anyway', danger: true }).then(function (yes) {
          if (!yes) return { ok: false, cancelled: true };
          return go(Object.assign({}, body || {}, { force: true })).then(done);
        });
      }
      return done(r);
    });
    /* the program behind this change is not installed: say so, install it with real progress, then repeat the change */
    function missing(d) {
      if (!d.installable) { P.toast(d.title + ' is not installed. ' + d.error + ' Install it with your package manager, then try again.', { kind: 'bad' }); return Promise.resolve({ ok: false, cancelled: true }); }
      return P.confirm({ title: d.title + ' is not installed', body: d.error + ' Install it now from the package repository? Your change is made again when it is done.', ok: 'Install now' }).then(function (y) {
        if (!y) return { ok: false, cancelled: true };
        return NET.installJob(d.component, d.title).then(function (ok) { return ok ? go(body).then(done) : { ok: false, cancelled: true }; });
      });
    }
    function done(r) {
      if (r && r.ok) { if (!o.quiet && !r.staged) P.toast(label + ': done' + (r.data && r.data.warnings && r.data.warnings.length ? ' (' + r.data.warnings.length + ' warning' + (r.data.warnings.length > 1 ? 's' : '') + ')' : '')); return r; }
      if (r && r.cancelled) return r;
      P.toast(label + ' did not work. ' + NET.why(r || {}), { kind: 'bad' });
      return r || { ok: false };
    }
  };

  NET.confirmDelete = function (what, extra) {
    return P.confirm({ title: 'Delete ' + what + '?', body: extra || 'This removes it from the router. You can add it again later.', ok: 'Delete', danger: true });
  };

  /* ---- form pieces ---- */
  NET.fg = function (label, input, hint, cls) { return '<div class="fg ' + (cls || '') + '"><label class="lb">' + esc(label) + '</label>' + input + (hint ? '<div class="hint">' + hint + '</div>' : '') + '</div>'; };
  NET.input = function (name, val, o) { o = o || {}; return '<input class="in full ' + (o.mono ? 'mono' : '') + '" name="' + esc(name) + '" value="' + esc(val == null ? '' : val) + '"' + (o.ph ? ' placeholder="' + esc(o.ph) + '"' : '') + (o.type ? ' type="' + o.type + '"' : '') + (o.req ? ' required' : '') + (o.auto ? ' autocomplete="' + o.auto + '"' : ' autocomplete="off"') + (o.testid ? ' data-testid="' + o.testid + '"' : '') + '>'; };
  NET.select = function (name, opts, cur, testid) { return '<select class="in full" name="' + esc(name) + '"' + (testid ? ' data-testid="' + testid + '"' : '') + '>' + opts.map(function (o) { var v = Array.isArray(o) ? o[0] : o, l = Array.isArray(o) ? o[1] : o; return '<option value="' + esc(v) + '"' + (String(v) === String(cur) ? ' selected' : '') + '>' + esc(l) + '</option>'; }).join('') + '</select>'; };
  NET.check = function (name, on, label, testid) { return '<label class="row" style="gap:8px;min-height:30px"><input type="checkbox" name="' + esc(name) + '"' + (on ? ' checked' : '') + (testid ? ' data-testid="' + testid + '"' : '') + '> <span>' + label + '</span></label>'; };
  NET.val = function (f, n) { var e = f.elements[n]; return e ? e.value.trim() : ''; };
  NET.on = function (f, n) { var e = f.elements[n]; return !!(e && e.checked); };
  NET.lines = function (s) { return String(s || '').split(/[\n,]+/).map(function (x) { return x.trim(); }).filter(Boolean); };
  NET.int = function (s) { s = String(s || '').trim(); return s === '' ? null : parseInt(s, 10); };

  /** A side drawer with a form. build(): html of the fields; submit(form, close): called on Save. */
  NET.drawer = function (title, sub, fieldsHtml, submit, o) {
    o = o || {};
    var h = P.modal('<form class="drawer-form" novalidate><div class="dh"><h2>' + esc(title) + '</h2><span class="sp"></span><button type="button" class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div><div class="db">' + (sub ? '<div class="muted" style="margin-bottom:10px">' + sub + '</div>' : '') + fieldsHtml + '<div class="formerr" data-err hidden></div></div><div class="df"><button type="button" class="btn" data-close>Cancel</button><button type="submit" class="btn pri" data-testid="' + (o.testid || 'drawer-save') + '"' + (NET.canModify ? '' : ' disabled title="Your account may look but not change"') + '>' + esc(o.ok || 'Save') + '</button></div></form>', { drawer: true, label: title, testid: o.testid ? o.testid + '-drawer' : 'drawer' });
    var f = $('form', h.el);
    f.addEventListener('submit', function (e) {
      e.preventDefault(); var btn = $('button[type=submit]', f); btn.classList.add('busy');
      Promise.resolve(submit(f, h.close, function (m) { var x = $('[data-err]', f); x.textContent = m; x.hidden = !m; x.classList.toggle('show', !!m); })).then(function () { btn.classList.remove('busy'); }, function (er) { btn.classList.remove('busy'); P.toast(String(er && er.message || er), { kind: 'bad' }); });
    });
    if (o.after) o.after(f, h);
    return h;
  };

  /** The page head with an Add menu etc; mounts html and labels tables for the phone. */
  NET.mount = function (html) { NET.root.removeAttribute('aria-busy'); NET.root.innerHTML = html; P.table.label(NET.root); };

  /** Live refresh while the page is open; keeps the UI honest after a change. */
  NET.live = function (load, every) { var t0 = Date.now(); /* the page has just loaded its data: the poller's first answer must not redraw it under a click */ return P.live.start({ url: '/api/features', every: every || 8000, onData: function () { if (Date.now() - t0 > 2500) { load(); t0 = 0; } }, onLost: function () {}, onBack: function () { load(); } }); };

  /* "g then a letter" for the pages of this section (letters the shell does not use: it has o f n v d t s) */
  [['i', 'Networks & VLANs', '/interfaces'], ['h', 'DHCP & fixed addresses', '/dhcp'], ['y', 'DNS & filtering', '/dns'], ['w', 'Internet & failover', '/network'], ['e', 'Routing', '/routing'], ['q', 'Traffic shaping', '/qos'], ['l', 'Wi-Fi & guests', '/wifi']].forEach(function (g) { P.shortcuts.go(g[0], g[1], g[2]); });

  /* the verbs of this section, findable by plain words from every Network page (the pages themselves are found from anywhere by the menu words) */
  P.palette.register([
    { group: 'Actions', title: 'Add a network or VLAN', sub: 'Network', icon: 'plus', words: 'new network vlan lan guest office kids iot', href: '/interfaces#add' },
    { group: 'Actions', title: 'Make a DHCP lease fixed', sub: 'Network · DHCP', icon: 'list', words: 'static dhcp reservation lease address keep printer', href: '/dhcp#leases' },
    { group: 'Actions', title: 'Add a fixed address by hand', sub: 'Network · DHCP', icon: 'plus', words: 'static dhcp reservation mac', href: '/dhcp#fixed' },
    { group: 'Actions', title: 'Block ads and trackers', sub: 'Network · DNS', icon: 'shield', words: 'blocklist adblock dns filter malware block lists', href: '/dns#filter' },
    { group: 'Actions', title: 'Add a local DNS name', sub: 'Network · DNS', icon: 'plus', words: 'host override dns name nas', href: '/dns#names' },
    { group: 'Actions', title: 'Dynamic DNS', sub: 'Network · DNS', icon: 'globe', words: 'ddns duckdns dyndns', href: '/dns#ddns' }
  ]);
  NET.ifaceSort = function (a, b) { return String(a.name).localeCompare(String(b.name), undefined, { numeric: true }); };
  NET.mbps = function (n) { return P.fmt(n); };
  NET.roleName = function (r) { return r ? String(r).toUpperCase() : ''; };

  /** Install one component with a progress window (the same job feed the old pages use). Resolves true when installed. */
  NET.installJob = function (id, title) {
    return new Promise(function (resolve) {
      var h = P.modal('<div class="dh"><h2>Installing ' + esc(title) + '</h2></div><div class="db"><div class="hint" data-testid="install-state">Starting…</div><div class="pre" style="max-height:240px;overflow:auto;margin-top:8px" data-testid="install-log"></div></div><div class="df"><button class="btn" data-close style="display:none" data-testid="install-close">Close</button></div>', { label: 'Installing ' + title, testid: 'install-job', sticky: true });
      var st = $('[data-testid=install-state]', h.el), lg = $('[data-testid=install-log]', h.el), cl = $('[data-testid=install-close]', h.el), fin = function (ok, msg) { st.textContent = msg; cl.style.display = ''; cl.addEventListener('click', function () { h.close(); resolve(ok); }); if (ok) setTimeout(function () { h.close(); resolve(true); }, 800); };
      P.api.json('/api/packages/components/' + encodeURIComponent(id) + '/install', { method: 'POST' }).then(function (r) {
        if (!r.ok || !r.data || !r.data.job) { fin(false, 'The install did not start. ' + NET.why(r)); return; }
        var tick = function () {
          NET.get('/api/packages/jobs/' + r.data.job).then(function (j) {
            var d = j.data || {}; lg.textContent = String(d.tail || d.log || '').split('\n').slice(-25).join('\n') || ''; lg.scrollTop = lg.scrollHeight;
            if (d.status === 'running' || d.status === 'queued' || !d.status) { st.textContent = 'Installing. This can take a few minutes.'; setTimeout(tick, 2000); return; }
            fin(d.status === 'ok' || !!d.installed, (d.status === 'ok' || d.installed) ? 'Installed.' : 'The install failed' + (d.result ? ': ' + d.result : '') + '.');
          });
        }; tick();
      });
    });
  };

  /** What to do when the program behind a service is not installed: offer the install, with the real log.
   *  need = component id of /api/packages (e.g. 'haproxy'); atom = what to install by hand when this router cannot
   *  install it itself. Never an error page: it says what is missing, what Install will do, and shows the real progress. */
  NET.installOffer = function (need, host, why, done, atom) {
    NET.get('/api/packages').then(function (r) {
      var comps = r.ok && r.data ? (r.data.components || []) : null, comp = comps ? comps.filter(function (c) { return c.id === need; })[0] : null;
      if (comp && comp.installed) { host.innerHTML = ''; return; }
      if (!comp || !r.data.portage) {
        host.innerHTML = '<div class="banner info" data-testid="install-offer" role="status"><span>' + esc(why) + ' ' + (comp ? 'This router cannot install programs by itself (it is not a Gentoo system).' : 'This build has no installer for it.') + ' Install <b class="mono">' + esc(atom || (comp && comp.atom) || need) + '</b> with your package manager, then reload this page.</span></div>';
        return;
      }
      host.innerHTML = '<div class="banner info" data-testid="install-offer" role="status"><span>' + esc(why) + ' Install it from the package repository (<span class="mono">' + esc(comp.atom) + '</span>).</span><span class="sp"></span><button class="btn pri sm" data-testid="install-go"' + (NET.canModify ? '' : ' disabled') + '>' + ic('download', 'sm') + 'Install ' + esc(comp.title) + '</button></div><div data-log></div>';
      $('[data-testid=install-go]', host).addEventListener('click', function (e) {
        var b = e.currentTarget; b.classList.add('busy'); b.disabled = true; var box = $('[data-log]', host);
        P.api.json('/api/packages/components/' + encodeURIComponent(need) + '/install', { method: 'POST' }).then(function (r2) {
          if (!r2.ok) { b.classList.remove('busy'); b.disabled = false; box.innerHTML = P.errorState('The install did not start', NET.why(r2), ''); return; }
          var job = r2.data && r2.data.job;
          var tick = function () {
            Promise.all([NET.get('/api/packages/jobs/' + job + '/log'), NET.get('/api/packages')]).then(function (rs) {
              var log = rs[0].ok && rs[0].data ? String(rs[0].data.log || '') : '';
              var jb = ((rs[1].data && rs[1].data.jobs) || []).filter(function (j) { return j.id === job; })[0] || {};
              var cp = ((rs[1].data && rs[1].data.components) || []).filter(function (c) { return c.id === need; })[0] || {};
              var fin = jb.status && jb.status !== 'running' && jb.status !== 'queued';
              box.innerHTML = '<div class="pre" style="max-height:200px;overflow:auto;margin-top:8px" data-testid="install-log">' + esc(log.split('\n').slice(-25).join('\n') || 'Starting…') + '</div><div class="hint" data-testid="install-state">' + (fin ? (cp.installed ? 'Installed.' : 'The install failed' + (jb.reason ? ': ' + esc(jb.reason) : '') + '. You can press Install again.') : 'Installing. This can take several minutes; you can leave this page and come back.') + '</div>';
              if (fin) { b.classList.remove('busy'); if (cp.installed) { P.toast('Installed ' + comp.title); if (done) done(); } else b.disabled = false; return; }
              setTimeout(tick, 2000);
            });
          };
          tick();
        });
      });
    });
  };

  /** A "this page is not for this build/tier" state, never an error page. */
  NET.unavailable = function (what, why) { NET.mount('<div class="card">' + P.empty('alert', what + ' is not part of this router', why || 'This build of Patronus does not include it, or this unit is an access point and the main router does it.', '<a class="btn" href="/">Back to overview</a>') + '</div>'); };

  /** A busy-safe wrapper so a double click does not send twice. */
  NET.once = function (btn, fn) { if (btn.classList.contains('busy')) return; btn.classList.add('busy'); return Promise.resolve(fn()).then(function (v) { btn.classList.remove('busy'); return v; }, function (e) { btn.classList.remove('busy'); throw e; }); };

  /** the tab strip of one network page */
  NET.tabs = function (items, cur) { return P.tabs(items.map(function (i) { return { key: i.key, label: i.label, n: i.n, href: i.href || ('#' + i.key) }; }), cur); };
  NET.hash = function (dflt) { return (location.hash || '').replace(/^#/, '') || dflt; };
})();
