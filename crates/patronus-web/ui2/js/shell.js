/* Patronus v2 shell: palette entries, shortcuts, the side list, the Live dot and the staged-changes adapter. */
(function () {
  'use strict';
  var boot = JSON.parse(document.getElementById('pk-boot').textContent), P = PK, $ = P.$, esc = P.esc;
  P.shell.init();

  /* ---- search palette: every page, every section, and the verbs ---- */
  var go = { overview: 'o', firewall: 'f', network: 'n', vpn: 'v', devices: 'd', traffic: 't', system: 's' };
  boot.menu.forEach(function (s) {
    P.palette.register({ group: 'Pages', title: s.label, icon: s.icon, href: s.href, words: s.key });
    s.items.forEach(function (i) { if (i.href !== s.href || i.label !== s.label) P.palette.register({ group: 'Pages', title: i.label, sub: s.label, icon: s.icon, href: i.href, words: i.words }); });
    if (go[s.key]) P.shortcuts.go(go[s.key], s.label, s.href);
  });
  P.palette.register([
    { group: 'Actions', title: 'Switch dark / light', icon: 'sun', run: function () { P.theme.toggle(); } },
    { group: 'Actions', title: 'Show keyboard shortcuts', icon: 'help', run: function () { P.shortcuts.sheet(); } },
    { group: 'Actions', title: 'Use the previous interface', icon: 'undo', words: 'old classic ui v1', run: function () { P.api.json('/api/v1/ui/preference?ui=1', { method: 'POST' }).then(function () { location.href = '/'; }); } },
    { group: 'Actions', title: 'Sign out', icon: 'x', words: 'logout', run: function () { P.api.json('/api/auth/logout', { method: 'POST' }).then(function () { location.href = '/login'; }); } }
  ]);

  /* ---- which build this is: version, channel, commit, built time in this browser's zone ---- */
  var bi = boot.build || {}, when = bi.built_epoch ? new Date(bi.built_epoch * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short', timeZoneName: 'short' }) : 'time not recorded';
  var buildText = 'Patronus ' + (bi.version || boot.version) + ' · ' + (bi.channel || 'unknown') + ' build · commit ' + (bi.commit_short || 'unknown') + ' · built ' + when;
  P.palette.register({ group: 'Actions', title: 'About this build', sub: buildText, icon: 'help', words: 'version release daily commit built about', run: function () { P.toast(buildText); } });
  var treeEl = $('#tree'); if (treeEl && treeEl.parentNode) { var bl = document.createElement('div'); bl.className = 'pk-build hint'; bl.textContent = buildText; bl.style.cssText = 'padding:8px 12px;font-size:11px;opacity:.7;word-break:break-word'; treeEl.parentNode.appendChild(bl); }

  /* ---- the side list: ports by role, straight from the kernel list the router already keeps ---- */
  var tree = $('#tree'), ports = [], chip = 'all';
  function drawTree() {
    if (!tree) return;
    var by = function (f) { return ports.filter(f).map(function (p) { return { href: '/interfaces', name: p.name, right: (p.addrs && p.addrs[0] ? String(p.addrs[0]).split('/')[0] : ''), dot: p.up ? 'up' : 'down', words: p.role }; }); };
    var keep = function (r) { return chip === 'all' || (chip === 'up' && r.dot === 'up') || (chip === 'down' && r.dot === 'down'); };
    var wan = by(function (p) { return p.role === 'wan'; }).filter(keep), lan = by(function (p) { return p.role === 'lan'; }).filter(keep), other = by(function (p) { return p.role !== 'wan' && p.role !== 'lan'; }).filter(keep);
    var up = ports.filter(function (p) { return p.up; }).length;
    P.tree.render(tree, { placeholder: 'Filter ports…', onchip: function (c) { chip = c; drawTree(); }, chips: [{ key: 'all', label: 'All', n: ports.length }, { key: 'up', label: 'Up', n: up }, { key: 'down', label: 'Down', n: ports.length - up }],
      groups: [{ key: 'wan', title: 'Internet', rows: wan, empty: 'No port has the Internet role' }, { key: 'lan', title: 'Networks', rows: lan, empty: 'No port has the LAN role' }, { key: 'oth', title: 'Other ports', rows: other, empty: 'None' }] });
  }
  P.live.start({ url: '/api/v1/ui/shell', every: 10, onData: function (d) {
    ports = d.ports || []; drawTree();
    var b = document.querySelector('[data-attn]'); if (b) { b.textContent = d.attention; b.style.display = d.attention ? '' : 'none'; }
  }, onBack: function () { P.toast('The router answers again'); } });

  /* ---- staged changes: the adapter over /api/staged (api-staged.md). Hidden until that API answers. ---- */
  var J = function (url, o) { return P.api.json(url, o); }, fail = function (r) { var e = new Error((r.data && r.data.error) || ('HTTP ' + r.status)); e.r = r; throw e; };
  var Adapter = {
    status: function (o) {
      return J('/api/staged').then(function (r) {
        if (!r.ok) throw new Error('unavailable');
        var items = r.data.items || [], out = { staged: items.map(function (i) { return { id: i.id, title: i.label || (i.method + ' ' + i.path), detail: (i.area || '') + (i.state === 'error' ? ' · ' + (i.error || 'error') : ''), lines: [] }; }), confirm: null, last: null, safety_secs: 120, risk: null };
        var jobs = [J('/api/system/generations/pending').then(function (p) { var c = p.ok && p.data && p.data.pending; if (c) out.confirm = { deadline: c.deadline * 1000, total_secs: Math.max(c.seconds_left, 120), items: ['change'], checks: [] }; })];
        if (o && o.detail && items.length) jobs.push(J('/api/staged/review', { method: 'POST' }).then(function (v) {
          if (!v.ok) return; var d = v.data || {}; if (d.suggest) out.safety_secs = d.suggest.confirm_in_seconds || 120; if (d.risk) out.risk = { level: d.risk.cuts_your_connection, reasons: d.risk.reasons || [] };
          var by = {}; (d.items || []).forEach(function (i) { by[i.id] = i; });
          out.staged.forEach(function (s) { var i = by[s.id]; if (i) { s.detail = i.sentence || s.detail; if (i.error) s.reason = i.error; } });
          var lines = []; ((d.diff && d.diff.tables) || []).forEach(function (t) { (t.added || []).forEach(function (x) { lines.push({ op: '+', text: t.label + ': ' + (x.sentence || x.key) }); }); (t.removed || []).forEach(function (x) { lines.push({ op: '-', text: t.label + ': ' + (x.sentence || x.key) }); }); (t.changed || []).forEach(function (x) { lines.push({ op: ' ', text: t.label + ': ' + (x.sentence || x.key) }); (x.fields || []).forEach(function (f) { lines.push({ op: '-', text: f.field + ': ' + f.from }); lines.push({ op: '+', text: f.field + ': ' + f.to }); }); }); });
          if (out.staged.length) out.staged[0].lines = lines;
        }));
        return Promise.all(jobs).then(function () { return out; });
      });
    },
    discard: function (id) { return J(id == null ? '/api/staged' : '/api/staged/' + encodeURIComponent(id), { method: 'DELETE' }).then(function (r) { if (!r.ok) fail(r); }); },
    apply: function (o) { return J('/api/staged/apply', { method: 'POST', body: { confirm_in_seconds: 120 } }).then(function (r) { if (!r.ok) fail(r); var d = r.data || {}; if (d.rolled_back) { throw new Error('Rolled back: the check "' + (d.failed_check || 'after apply') + '" failed' + (d.detail ? ' (' + d.detail + ')' : '') + '. Nothing was lost; your changes are still staged.'); } return d; }); },
    keep: function () { return J('/api/system/generations/pending/confirm', { method: 'POST' }).then(function (r) { if (!r.ok) fail(r); }); },
    rollback: function () { return J('/api/system/generations/pending/revert-now', { method: 'POST' }).then(function (r) { if (!r.ok) fail(r); }); }
  };
  P.pending.mount(Adapter, { reviewHref: '/review' });
  P.palette.register({ group: 'Actions', title: 'Review & apply staged changes', icon: 'diff', words: 'staged pending apply', href: '/review' });
  document.addEventListener('pk:theme', function () {});
})();
