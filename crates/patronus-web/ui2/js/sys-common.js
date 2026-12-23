/* System pages (lane F): shared helpers. One global SYS.
 * Reads go to the existing /api/* routes; a save that is a configuration change goes through PK.stage (held in the
 * bottom bar when this router offers staged changes, applied at once and said so when it does not). Actions that are
 * not configuration (reboot, restore, run an update) ask first, say what will happen, and report what really happened. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic;
  var SYS = (window.SYS = {});
  var boot = JSON.parse($('#pk-boot').textContent);
  SYS.boot = boot; SYS.canEdit = !!boot.canModify; SYS.ap = !!boot.ap;
  SYS.dis = SYS.canEdit ? '' : ' disabled title="Your account is read-only"';

  /** one sentence for a failed request: what went wrong and what to do next */
  SYS.msg = function (r, what) {
    var d = r.data || {}, m = d.error || d.message;
    if (r.network) return 'The router did not answer, so ' + (what || 'nothing') + ' was not changed. Check the connection and try again.';
    if (r.status === 401) return 'Your session ended. Sign in again; nothing was changed.';
    if (r.status === 403) return 'Your account may not do this. Sign in as an administrator.';
    if (r.status === 404 && !m) return 'The router has no such item any more. Reload the page.';
    if (r.status === 501 && m) return m;
    return (m || 'The router refused this (HTTP ' + r.status + ')') + (r.status >= 500 ? '. Nothing was reported as changed; try again, and look in System, Logs if it repeats.' : '');
  };
  SYS.get = function (url, what) {
    return P.api.json(url).then(function (r) { if (!r.ok) { var e = new Error(SYS.msg(r, what)); e.r = r; throw e; } return r.data; });
  };
  /** send(method, url, body) -> data; throws Error(sentence) */
  SYS.send = function (method, url, body, what) {
    return P.api.json(url, { method: method, body: body }).then(function (r) { if (!r.ok) { var e = new Error(SYS.msg(r, what)); e.r = r; throw e; } return r.data; });
  };
  SYS.stage = function (url, o) {
    return P.stage(url, o).then(function (r) { if (!r.ok) { var e = new Error(SYS.msg(r, o.what || o.label)); e.r = r; throw e; } return r; });
  };
  SYS.fail = function (e, title) { P.toast((title ? title + ': ' : '') + (e && e.message || e), { kind: 'bad' }); };

  SYS.head = function (title, sub, acts) { return P.pageHead(title, sub, acts); };
  SYS.loading = function (root, text) { root.setAttribute('aria-busy', 'true'); if (!root.firstChild || root.dataset.first !== '1') { root.dataset.first = '1'; root.innerHTML = '<div class="muted" style="padding:24px 4px">' + esc(text || 'Reading the router…') + '</div>'; } };
  SYS.loaded = function (root) { root.removeAttribute('aria-busy'); };
  SYS.err = function (root, e, retry) {
    SYS.loaded(root); root.innerHTML = P.errorState('Could not read this page', e.message || String(e), '<button class="btn" data-testid="retry">Try again</button>');
    var b = $('[data-testid=retry]', root); if (b) b.onclick = retry;
  };
  SYS.field = function (label, control, hint, id) { return '<div class="fg"><label class="lb"' + (id ? ' for="' + id + '"' : '') + '>' + esc(label) + '</label>' + control + (hint ? '<div class="hint">' + hint + '</div>' : '') + '</div>'; };
  SYS.opts = function (list, cur) { return list.map(function (o) { return '<option value="' + esc(o[0]) + '"' + (String(o[0]) === String(cur) ? ' selected' : '') + '>' + esc(o[1]) + '</option>'; }).join(''); };
  SYS.when = function (t) { if (!t) return 'never'; var d = typeof t === 'number' ? new Date(t * (t < 1e12 ? 1000 : 1)) : new Date(t); return isNaN(d) ? String(t) : d.toLocaleString([], { month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit' }); };
  SYS.ago = function (t) { if (!t) return ''; var s = Date.now() / 1000 - (t > 1e12 ? t / 1000 : t); return s < 90 ? 'just now' : P.ago(s * 1000) + ' ago'; };
  SYS.qs = function (k) { return new URLSearchParams(location.search).get(k); };
  SYS.kvs = function (rows) { return P.kv(rows); };
  SYS.card = function (icon, title, sub, body, acts, tid) {
    return '<div class="card"' + (tid ? ' data-testid="' + tid + '"' : '') + ' style="margin-bottom:16px"><div class="ch">' + (icon ? ic(icon, 'sm') : '') + esc(title) + (sub ? '<span class="sub">' + sub + '</span>' : '') + '<span class="sp"></span>' + (acts || '') + '</div><div class="cb">' + body + '</div></div>';
  };
  /** a small drawer with Save / Cancel; run(el, close) wires it */
  SYS.drawer = function (title, body, okLabel, onOk, o) {
    o = o || {};
    var h = P.modal('<div class="dh"><h2>' + esc(title) + '</h2><span class="sp"></span><button class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div><div class="db">' + '<div class="formerr" role="alert" data-testid="formerr"><div></div></div>' + body + '</div><div class="df"><button class="btn" data-close>Cancel</button>' + (okLabel ? '<button class="btn pri" data-ok data-testid="drawer-ok">' + esc(okLabel) + '</button>' : '') + '</div>', { drawer: true, label: title, testid: o.testid || 'drawer', wide: o.wide });
    $$('[data-close]', h.el).forEach(function (b) { b.onclick = function () { h.close(); }; });
    var ok = $('[data-ok]', h.el), er = $('.formerr', h.el);
    h.error = function (m) { er.classList.add('show'); $('div', er).innerHTML = '<b>Not saved</b>' + esc(m); er.scrollIntoView({ block: 'nearest' }); };
    if (ok) ok.onclick = function () { er.classList.remove('show'); ok.classList.add('busy'); Promise.resolve().then(function () { return onOk(h); }).then(function (v) { ok.classList.remove('busy'); if (v !== false) h.close(); }, function (e) { ok.classList.remove('busy'); h.error(e.message || String(e)); }); };
    return h;
  };
  SYS.val = function (el, id) { var x = $('#' + id, el); return x ? (x.type === 'checkbox' ? x.checked : x.value) : undefined; };
  SYS.pill = function (ok, yes, no) { return P.pill(ok ? 'ok' : 'warn', ok ? yes : no); };
  SYS.bytes = P.bytes;
  SYS.dur = function (secs) { secs = Math.round(secs || 0); var d = Math.floor(secs / 86400), h = Math.floor(secs % 86400 / 3600), m = Math.floor(secs % 3600 / 60); return (d ? d + ' d ' : '') + (h || d ? h + ' h ' : '') + m + ' min'; };
  /** keep polling `fn` until it returns true; returns a stop function */
  SYS.poll = function (fn, every) { var t, dead = false; (function tick() { if (dead) return; Promise.resolve(fn()).then(function (stop) { if (!stop && !dead) t = setTimeout(tick, every || 2000); }, function () { if (!dead) t = setTimeout(tick, (every || 2000) * 2); }); })(); return function () { dead = true; clearTimeout(t); }; };
  /** register the page's actions in Ctrl K */
  SYS.actions = function (list) { P.palette.register(list.map(function (a) { return { group: 'Actions', title: a.title, sub: a.sub || 'System', icon: a.icon || 'gear', words: a.words || '', run: a.run, href: a.href }; })); };
  /** SYS.need(hostEl, componentId): when an optional program (keepalived, suricata, ...) is not installed, say so and offer
   * the one-click install; follows a running install. Draws nothing when it is installed. */
  SYS.need = function (host, id) {
    var draw = function () {
      P.api.json('/api/packages').then(function (r) {
        if (!r.ok) return; var d = r.data, c = (d.components || []).filter(function (x) { return x.id === id; })[0];
        if (!c || c.installed) { host.innerHTML = ''; return; }
        var j = c.last_job, run = j && j.status === 'running', bad = j && j.status === 'failed', probs = (d.portage_problems || []).length;
        host.innerHTML = '<div class="banner warn" data-testid="need-' + esc(id) + '">' + ic('alert', 'sm') + '<span><b>' + esc(c.title) + ' is not installed.</b> ' + (run ? 'Installing now (started ' + new Date(j.started_at * 1000).toLocaleTimeString() + ')…' : bad ? 'The last install failed: ' + esc(j.reason || 'see Packages') + '. ' : 'This page cannot work until it is. ') + (!run && d.portage && !probs ? '<button class="btn sm pri" data-install>' + (bad ? 'Try again' : 'Install it') + '</button> ' : '') + (!d.portage ? 'This system has no package manager, so it has to be installed by hand. ' : '') + (probs ? 'The package manager needs repair first. ' : '') + '<a href="/system/packages">Packages</a></span></div>';
        var b = host.querySelector('[data-install]'); if (b) b.onclick = function () { b.disabled = true; P.api.json('/api/packages/components/' + id + '/install', { method: 'POST' }).then(function (x) { if (!x.ok) SYS.fail(new Error(SYS.msg(x, 'the install')), 'Install'); draw(); }); };
        if (run) setTimeout(draw, 4000);
      });
    };
    draw();
  };
  /* the go-to keys of the whole section, registered on every System page (g s is the shell's) */
  [['u', 'Updates', '/system/updates'], ['h', 'Backups & history', '/system/history'], ['a', 'Users & access', '/system/access'], ['c', 'Certificates', '/system/certs'],
   ['i', 'Diagnostics', '/system/diagnostics'], ['l', 'Logs', '/system/logs'], ['k', 'Packages', '/system/packages'], ['j', 'High availability', '/system/ha'], ['x', 'Power', '/system/power']
  ].forEach(function (k) { P.shortcuts.go(k[0], k[1], k[2]); });
  /** terminal colour codes out of command output */
  SYS.plain = function (t) { return String(t == null ? '' : t).replace(/\u001b\[[0-9;?]*[ -\/]*[@-~]/g, '').replace(/\r(?!\n)/g, '\n'); };
  SYS.denyNote = function () { return SYS.canEdit ? '' : '<div class="banner info" data-testid="readonly">' + ic('eye', 'sm') + '<span>Your account is read-only: you can look at everything here but not change it.</span></div>'; };
})();
