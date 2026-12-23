/* Firewall > Connections (lane B): the live connection table, with Kill. */
(function () {
  'use strict';
  var P = PK, $ = P.$, esc = P.esc, ic = P.ic, FW = window.FW, root = $('#fw');
  var canEdit = JSON.parse($('#pk-boot').textContent).canModify;
  var S = { q: '', proto: '', r: null, paused: false, started: false };
  var ep = function (a, p) { return esc(a) + (p ? '<span class="faint">:' + p + '</span>' : ''); };
  var url = function () { var p = new URLSearchParams({ q: S.q, proto: S.proto, limit: '500' }); return '/api/firewall/states?' + p; };
  function frame() {
    root.innerHTML = FW.head('Connections', 'Every connection the router is tracking right now.', '<button class="btn" data-act="pause" data-testid="conn-pause">' + ic('pause', 'sm') + 'Pause</button>') +
      '<div class="toolbar"><label class="field" style="width:320px">' + ic('search', 'sm') + '<input class="q in" type="search" id="cq" style="height:26px;border:0;background:none" placeholder="Address, port, state…  ( / )" value="' + esc(S.q) + '" aria-label="Filter connections" data-testid="conn-q"></label><select class="in" id="cp" aria-label="Protocol" style="width:auto">' + FW.opts([['', 'All protocols'], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP']], S.proto) + '</select><span class="sp"></span><span class="muted" id="csum" data-testid="conn-summary"></span></div><div id="cbody"></div><div class="hint" style="margin-top:8px">“Kill” ends the connection at once; the device just opens a new one if it is still allowed. A rule change that blocks something does not end connections that are already open: kill them here.</div>';
    $('#cq').addEventListener('input', function (e) { S.q = e.target.value; clearTimeout(S.t); S.t = setTimeout(pull, 250); });
    $('#cp').addEventListener('change', function (e) { S.proto = e.target.value; pull(); });
    draw();
  }
  function draw() {
    var r = S.r; if (!r || !$('#csum')) return;
    $('#csum').textContent = r.matched + ' of ' + r.total + ' connections' + (r.shown < r.matched ? ' (first ' + r.shown + ' shown)' : '');
    $('#cbody').innerHTML = r.states.length ? '<div class="tw" style="max-height:calc(100vh - 290px)"><table class="dense stack" data-testid="conn-table"><thead><tr><th>Protocol</th><th>From</th><th>To</th><th>State</th><th class="num">Left</th><th class="num hp">Bytes</th><th></th></tr></thead><tbody>' + r.states.map(function (x, i) {
      return '<tr data-testid="conn-row"><td class="mono">' + esc(String(x.proto).toUpperCase()) + '</td><td class="mono">' + ep(x.src, x.sport) + '</td><td class="mono">' + ep(x.dst, x.dport) + '</td><td>' + esc(x.state || '') + '</td><td class="num mono">' + (x.timeout != null ? x.timeout + ' s' : '') + '</td><td class="num hp mono">' + P.bytes(x.bytes || 0) + '</td><td><div class="acts"><button class="btn sm" data-act="kill" data-i="' + i + '" data-testid="conn-kill"' + (canEdit ? '' : ' disabled') + '>Kill</button><button class="btn sm ghost" data-act="killsrc" data-i="' + i + '"' + (canEdit ? '' : ' disabled') + ' title="End every connection from ' + esc(x.src) + '">Kill all from this address</button></div></td></tr>';
    }).join('') + '</tbody></table></div>' : '<div class="card">' + P.empty('link', S.q || S.proto ? 'No connection matches' : 'No connections tracked', S.q || S.proto ? 'Nothing matches this filter right now.' : 'Nothing is passing through the router at the moment.', '') + '</div>';
    P.table.label(root);
  }
  function pull() { return FW.get(url().replace('/api', '')).then(function (r) { S.r = r; draw(); }, function (e) { FW.fail(e, 'Could not read the connections'); }); }
  function kill(p, ask, done) {
    P.confirm({ title: ask, danger: true, ok: 'Kill', body: 'They end at once. Devices reconnect if the rules still allow it.' }).then(function (y) {
      if (!y) return; var qs = new URLSearchParams(); Object.keys(p).forEach(function (k) { if (p[k] !== '' && p[k] != null) qs.set(k, p[k]); });
      P.api.json('/api/firewall/states?' + qs, { method: 'DELETE' }).then(function (r) { if (r.ok) { P.toast((r.data.deleted || 0) + ' connection' + (r.data.deleted === 1 ? '' : 's') + ' ended.'); pull(); } else FW.fail(new Error(FW.msg(r)), 'Not ended'); });
    });
  }
  root.addEventListener('click', function (e) {
    var a = e.target.closest('[data-act]'); if (!a) return; var k = a.dataset.act, x = S.r && S.r.states[+a.dataset.i];
    if (k === 'pause') { S.paused = !S.paused; a.innerHTML = ic(S.paused ? 'play' : 'pause', 'sm') + (S.paused ? 'Resume' : 'Pause'); if (!S.paused) pull(); }
    else if (k === 'kill' && x) kill({ proto: x.proto, src: x.src, dst: x.dst, sport: x.sport, dport: x.dport }, 'End this connection?');
    else if (k === 'killsrc' && x) kill({ src: x.src }, 'End every connection from ' + x.src + '?');
  });
  FW.loading(root, 'Reading the connection table…');
  FW.boot().then(pull).then(function () { FW.loaded(root); frame(); FW.pollStaged(); P.live.start({ url: '/api/firewall/states?limit=1', every: 5, onData: function () { if (!S.paused && !document.querySelector('[data-testid=confirm]')) pull(); } }); }, function (e) { FW.err(root, e, function () { location.reload(); }); });
  P.palette.register({ group: 'Actions', title: 'Show connections', icon: 'link', words: 'states conntrack kill', href: '/firewall/connections' });
})();
