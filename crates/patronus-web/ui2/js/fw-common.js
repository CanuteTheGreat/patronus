/* Firewall pages (lane B): shared helpers. One global FW.
 * Saves go through FW.save: when the router answers GET /api/staged/count the call is sent with X-Stage: 1 and
 * is held in the bottom bar and the Review page; when it does not, it is applied at once and the page says so.
 * Counters, the deciding rule and the trace come from the firewall-truth API when this build has it; before
 * that the page shows a plain fallback and never invents a number. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic;
  var FW = (window.FW = { caps: { staged: false, hits: false, trace: false }, booted: null });

  /** rule id -> position in the list (the order the router checks them in); filled by whichever page reads the rules */
  FW.pos = {};
  FW.setPos = function (rules) { FW.pos = {}; rules.forEach(function (r, i) { FW.pos[r.id] = i + 1; }); };
  FW.posOf = function (id) { return FW.pos[id] || id; };
  FW.msg = function (r, what) {
    var d = r.data || {}, m = d.error || d.message;
    if (r.network) return 'The router did not answer, so ' + (what || 'nothing') + ' was not changed. Check the connection and try again.';
    if (r.status === 401) return 'Your session ended. Sign in again; nothing was changed.';
    if (r.status === 403) return 'Your account is read-only, so it cannot change the firewall. Sign in as an administrator.';
    return (m || 'The router refused this (HTTP ' + r.status + ')') + (r.status >= 500 ? '. Nothing was changed; try again, and look in System, Logs if it repeats.' : '');
  };
  FW.get = function (path) {
    return P.api.json('/api' + path).then(function (r) { if (!r.ok) { var e = new Error(FW.msg(r)); e.r = r; throw e; } return r.data; });
  };
  FW.boot = function () {
    if (FW.booted) return FW.booted;
    var q = function (u) { return P.api.json(u).then(function (r) { return r.ok; }, function () { return false; }); };
    FW.booted = Promise.all([q('/api/staged/count'), q('/api/firewall/rules/hits')]).then(function (a) { FW.caps.staged = a[0]; FW.caps.hits = a[1]; FW.caps.trace = a[1]; return FW.caps; });
    return FW.booted;
  };

  /** FW.save({method, path, body, label, run}) -> Promise<{staged, data}>. The only place a page changes the firewall. */
  FW.save = function (o) {
    return FW.boot().then(function () {
      var h = { 'Content-Type': 'application/json' }; if (FW.caps.staged) h['X-Stage'] = '1';
      var init = { method: o.method, credentials: 'same-origin', headers: h, cache: 'no-store' };
      if (o.body !== undefined) init.body = JSON.stringify(o.body);
      return fetch('/api' + o.path, init).then(function (r) {
        return r.text().then(function (t) {
          var d = null; try { d = t ? JSON.parse(t) : null; } catch (e) { d = { error: t.slice(0, 200) }; }
          var res = { ok: r.ok, status: r.status, data: d };
          if (!r.ok) { var er = new Error(FW.msg(res, o.what)); er.r = res; throw er; }
          var staged = r.status === 202 && d && d.staged;
          if (staged) { P.pending.refresh(); FW.noteStaged(d.count); }
          return { staged: !!staged, data: d };
        });
      }, function () { var er = new Error(FW.msg({ network: true }, o.what)); throw er; });
    });
  };
  /** after a save: say what happened in one sentence. */
  FW.saved = function (res, what) {
    if (res.staged) P.toast('Collected: ' + what + '. Nothing has changed yet; review and apply from the bar below.');
    else P.toast(what.charAt(0).toUpperCase() + what.slice(1) + '. Live now.');
  };
  FW.noteStaged = function (n) {
    var b = $('#fw-staged'); if (!b) return;
    b.hidden = false; b.style.display = ''; b.innerHTML = ic('diff', 'sm') + '<span><b>' + n + ' change' + (n === 1 ? '' : 's') + ' staged.</b> This list shows what is live now; your staged changes appear here after you apply them.</span><a class="btn sm" href="/review">Review &amp; apply</a>';
  };
  FW.stagedSlot = function () { return '<div class="banner info" id="fw-staged" hidden style="display:none" data-testid="staged-note"></div>'; };
  FW.pollStaged = function () {
    FW.boot().then(function (c) { if (!c.staged) return; P.api.json('/api/staged/count').then(function (r) { if (r.ok && r.data && r.data.count) FW.noteStaged(r.data.count); else { var b = $('#fw-staged'); if (b) { b.hidden = true; b.style.display = 'none'; } } }); });
  };

  FW.fail = function (e, what) { P.toast((what ? what + ': ' : '') + (e && e.message || e), { kind: 'bad' }); };
  FW.loading = function (el, text) { el.setAttribute('aria-busy', 'true'); el.innerHTML = '<div class="muted" style="padding:24px 4px">' + esc(text || 'Reading the router…') + '</div>'; };
  FW.loaded = function (el) { el.removeAttribute('aria-busy'); };
  FW.err = function (el, e, retry) {
    el.removeAttribute('aria-busy');
    el.innerHTML = P.errorState('Could not read the firewall', (e && e.message) || String(e), '<button class="btn sm" data-retry>Try again</button>');
    var b = $('[data-retry]', el); if (b) b.onclick = retry;
  };

  /* ---- words ---- */
  FW.verb = function (a) { a = String(a || '').toLowerCase(); return a === 'accept' || a === 'allow' ? { w: 'Allow', c: 'allow' } : a === 'reject' ? { w: 'Reject', c: 'reject' } : { w: 'Block', c: 'block' }; };
  FW.proto = function (p) { p = String(p || 'any').toLowerCase(); return p === 'any' ? '' : p.toUpperCase(); };
  FW.svc = function (r) {
    var pr = FW.proto(r.protocol), po = String(r.port || 'any'); if (po === 'any' || po === '') po = '';
    if (!pr && !po) return 'Any service';
    return (pr || 'TCP/UDP') + (po ? ' ' + po : '');
  };
  FW.chainWord = function (c) { return c === 'forward' ? 'through the router' : c === 'output' ? 'from the router itself' : 'to the router itself'; };
  FW.chip = function (tok, o) {
    tok = String(tok == null ? '' : tok).trim(); o = o || {};
    if (!tok || tok === 'any') return '<span class="o faint">' + (o.anywhere || 'Anywhere') + '</span>';
    if (tok.charAt(0) === '$') return '<a class="o alias" href="/firewall/aliases?name=' + encodeURIComponent(tok.slice(1)) + '" title="Alias ' + esc(tok.slice(1)) + ': click to see what it holds">' + esc(tok.slice(1)) + '</a>';
    return '<span class="o mono">' + esc(tok) + '</span>';
  };
  FW.sentence = function (r) {
    var v = FW.verb(r.action);
    return '<span class="sent"><span class="v ' + v.c + '">' + v.w + '</span>' + FW.chip(r.source) + '<span class="faint">to</span>' + FW.chip(r.destination) + '<span class="faint">on</span><span class="o">' + esc(FW.svc(r)) + '</span>' + (r.schedule ? '<span class="faint">during</span><a class="o" href="/firewall/schedules" title="Schedule">' + ic('clock', 'sm') + esc(r.schedule) + '</a>' : '') + '</span>';
  };
  FW.when = function (t) { if (!t) return ''; return new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }); };
  FW.ago = function (t) { return t ? P.ago(Date.now() - t * 1000) + ' ago' : ''; };
  FW.n = function (v) { v = +v || 0; return v >= 1e9 ? (v / 1e9).toFixed(1) + ' G' : v >= 1e6 ? (v / 1e6).toFixed(1) + ' M' : v >= 1e4 ? Math.round(v / 1e3) + ' k' : String(v); };

  /** the body PUT/POST wants, made from an item of GET /firewall/rules */
  FW.ruleBody = function (r, over) {
    var b = { name: r.name, action: String(r.action).toLowerCase(), chain: r.chain, interface: r.interface, direction: r.direction || 'in', interface_out: r.chain === 'forward' && (r.direction || 'in') === 'in' ? (r.interface_out || 'any') : null,
      ip_version: r.ip_version, protocol: r.protocol, source: r.source, destination: r.destination, port: r.port, schedule: r.schedule || null,
      description: r.description, gateway: r.gateway || null, log: !!r.log, enabled: !!r.enabled };
    Object.keys(over || {}).forEach(function (k) { b[k] = over[k]; });
    return b;
  };

  /** page head + a slot for the staged note; returns html */
  FW.head = function (title, sub, acts) { return P.pageHead(title, sub, acts) + FW.stagedSlot(); };

  /** a form-field helper used by the drawers */
  FW.field = function (label, inner, hint, o) { o = o || {}; return '<div class="fg"' + (o.hidden ? ' hidden' : '') + (o.id ? ' id="' + o.id + '"' : '') + '><label class="lb">' + esc(label) + '</label>' + inner + (hint ? '<div class="hint">' + hint + '</div>' : '') + '</div>'; };
  FW.opts = function (list, cur) { return list.map(function (o) { var v = Array.isArray(o) ? o[0] : o, l = Array.isArray(o) ? o[1] : o; return '<option value="' + esc(v) + '"' + (String(v) === String(cur) ? ' selected' : '') + '>' + esc(l) + '</option>'; }).join(''); };
  FW.drawer = function (title, sub, body, foot, o) {
    o = o || {};
    return P.modal('<div class="dh"><div><h2>' + esc(title) + '</h2>' + (sub ? '<div class="muted">' + esc(sub) + '</div>' : '') + '</div><span class="sp"></span><button class="btn ghost icon" data-close aria-label="Close">' + ic('x') + '</button></div><div class="db">' + body + '</div><div class="df">' + foot + '</div>', { drawer: true, label: title, testid: o.testid || 'drawer', sticky: !!o.sticky });
  };
  /** run an async action on a button: busy state, error to the toast */
  FW.busy = function (btn, fn) { btn.classList.add('busy'); return Promise.resolve().then(fn).then(function (v) { btn.classList.remove('busy'); return v; }, function (e) { btn.classList.remove('busy'); throw e; }); };
  FW.qs = function (k) { return new URLSearchParams(location.search).get(k); };

  FW.traceResult = function (t) {
    var by = t.decided_by || {}, ok = t.verdict === 'accept', rule = by.kind === 'rule' && by.id != null;
    return '<div class="banner ' + (ok ? 'info' : 'bad') + '" style="align-items:flex-start;margin-top:12px">' + ic(ok ? 'check' : 'ban') + '<div><b>' + (ok ? 'Allowed' : 'Blocked') + '</b>' + (rule ? ' by rule ' + FW.posOf(by.id) + ', ' + esc(by.name || '') : by.kind === 'default' ? ' by the default policy: ' + esc(by.name || '') : by.kind === 'system' ? ' by a built-in system rule' : '') +
      (by.sentence ? '<div class="muted" style="margin-top:4px">' + esc(by.sentence) + '</div>' : '') + (rule ? '<div style="margin-top:6px"><a style="color:var(--accent-text)" href="/firewall?rule=' + by.id + '">Open rule ' + by.id + ' →</a></div>' : '') +
      (t.complete === false ? '<div class="hint" style="margin-top:6px">The router could not evaluate everything in the rule set (' + esc((t.unknown || []).join(', ')) + '), so treat this answer as a hint, not as certain.</div>' : '') + '</div></div>';
  };
})();
