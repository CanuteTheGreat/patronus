/* Add a phone or laptop in three steps: who, install (QR code), connect. Creating the device makes the tunnel (the first
 * time), the keys, the address and the firewall rules in one request; the last step waits for the first real handshake. */
(function () {
  'use strict';
  var P = PK, V = VPN, esc = P.esc, ic = P.ic, root = V.root(), S = { step: 1, name: '', reach: 'home+internet', at: '', dev: null, made: null, data: null, timer: null };
  var qs = new URLSearchParams(location.search);
  function steps() { return '<div class="steps">' + ['Who', 'Install', 'Connect'].map(function (t, i) { return '<i class="' + (i < S.step ? 'on' : '') + '" title="' + t + '"></i>'; }).join('') + '</div>'; }
  function err(m) { var e = P.$('#verr'); if (e) e.innerHTML = m ? P.banner('bad', ic('alert', 'sm') + '<span>' + esc(m) + '</span>') : ''; }
  function plan() {
    var d = S.data, t = d.tunnels[0], r = S.reach, lines = [];
    lines.push(t ? 'Use the VPN already on this router (' + esc(t.name) + ', UDP ' + esc(t.port) + ').' : 'Create the VPN on this router (UDP 51820) because there is none yet.');
    lines.push('Make this device its own keys on the router and give it the next free VPN address.');
    lines.push('Add firewall rules: ' + (r === 'home+internet' ? 'this device may reach home and the internet' : r === 'home' ? 'this device may reach home only' : 'this device may reach the internet only') + '.');
    return '<div class="hint" data-testid="plan"><b>What will happen</b><ul style="margin:4px 0 0 18px">' + lines.map(function (l) { return '<li>' + l + '</li>'; }).join('') + '</ul></div>';
  }
  function step1() {
    var d = S.data, at = S.at || d.dial_default || '';
    var opts = ['home+internet', 'home', 'internet'].map(function (r) { return '<label class="opt ' + (S.reach === r ? 'on' : '') + '"><input type="radio" name="va" value="' + r + '"' + (S.reach === r ? ' checked' : '') + '><div><b>' + V.reachLabel(r) + '</b><div class="hint">' + esc(V.reachHelp[r]) + '</div></div></label>'; }).join('');
    var tun = d.tunnels[0];
    var needAt = !(tun && tun.endpoint) && !d.dial_default;
    return '<h2>Add a phone or laptop</h2><div id="verr"></div><div class="fg" style="margin-top:12px"><label class="lb" for="vname">Name</label><input class="in full" id="vname" data-testid="name" value="' + esc(S.name) + '" placeholder="for example: My phone" maxlength="48" autocomplete="off"></div>' +
      '<label class="lb">What can it reach?</label>' + opts +
      '<details' + (needAt ? ' open' : '') + ' style="margin:10px 0"><summary class="muted" style="cursor:pointer">More options</summary><div class="fg" style="margin-top:8px"><label class="lb" for="vat">Reach it at (the name or address the phone dials)</label><input class="in full mono" id="vat" data-testid="reach-at-input" value="' + esc(tun && tun.endpoint ? tun.endpoint : at) + '"' + (tun && tun.endpoint ? ' disabled' : '') + ' placeholder="vpn.example.org"><div class="hint">' + (tun && tun.endpoint ? 'Already set on the VPN.' : at ? 'Found from this router. Change it if phones should use a name instead.' : 'This router could not find a public address: type one.') + '</div></div></details>' + plan();
  }
  function step2() {
    var d = S.dev, m = S.made || {};
    return '<h2>Scan this with the phone</h2><div class="row" style="align-items:flex-start;gap:20px;flex-wrap:wrap"><div><img class="qr" data-testid="qr" alt="QR code of the WireGuard configuration of ' + esc(d.name) + '" src="/api/v1/ui/vpn/phones/' + d.id + '/qr" width="240" height="240" style="background:#fff;padding:10px;border-radius:8px"><div class="hint center">Made with the keys of this device.<br>Anyone who sees it can connect as it.</div></div>' +
      '<div class="grow"><ol style="margin-left:18px;line-height:2"><li>Install <b>WireGuard</b> from the app store.</li><li>Open it, tap <b>+</b>, then <b>Scan from QR code</b>.</li><li>Point the camera here and name it “Home”.</li><li>Switch it on.</li></ol>' +
      '<div class="muted">On a laptop? <a class="btn sm" data-testid="download-config" href="/api/v1/ui/vpn/phones/' + d.id + '/config" download>' + ic('download', 'sm') + 'Download the config file</a></div>' +
      (m.id ? '<div class="hint" data-testid="made" style="margin-top:10px">Done for you: ' + (m.created_tunnel ? 'the VPN ' + esc(m.tunnel) + ' (UDP ' + esc(m.port) + ') was created, ' : '') + 'address ' + esc(m.address) + ', ' + m.rules + ' firewall rule' + (m.rules === 1 ? '' : 's') + ', dialing ' + esc(m.endpoint) + '.</div>' : '') + '</div></div>';
  }
  function step3() {
    var d = S.dev, x = (S.data && S.data.devices.filter(function (y) { return y.id === d.id; })[0]) || d;
    if (x.status === 'connected') return '<h2>' + esc(x.name) + ' is connected</h2><div class="card pad row" style="margin:12px 0" data-testid="connected">' + ic('check') + '<div class="grow"><b style="color:var(--good-text)">Connected</b><div class="muted">Handshake ' + esc(V.last(x)) + ' · it can reach ' + esc(V.reachLabel(x.reach).toLowerCase()) + '</div></div></div>';
    return '<h2>Waiting for “' + esc(x.name) + '”…</h2><div class="card pad row" style="margin:12px 0" data-testid="waiting">' + ic('refresh') + '<div class="grow"><b>Listening for the first connection</b><div class="muted">Switch the VPN on in the app. This page updates by itself. Nothing arrives until the app sends its first packet.</div></div></div>';
  }
  function draw() {
    root.removeAttribute('aria-busy');
    var connected = S.step === 3 && S.data && S.data.devices.some(function (y) { return S.dev && y.id === S.dev.id && y.status === 'connected'; });
    var body = S.step === 1 ? step1() : S.step === 2 ? step2() : step3();
    var nav = '<div class="row" style="margin-top:18px">' + (S.step === 2 ? '' : S.step === 3 && !connected ? '<button class="btn" data-go="2">Back to the QR code</button>' : '') + '<span class="sp"></span>' +
      (S.step === 1 ? '<button class="btn pri" id="vnext" data-testid="create">Create and show QR</button>' : S.step === 2 ? '<button class="btn pri" id="vnext" data-testid="scanned">I scanned it</button>' : connected ? '<a class="btn pri" href="/vpn" data-testid="done">Done</a>' : '<a class="btn" href="/vpn" data-testid="finish-later">Finish later</a>') + '</div>';
    root.innerHTML = P.pageHead('Add a phone', 'About a minute. You will not need to type a key.', S.step < 3 || !connected ? '<a class="btn ghost" href="/vpn">' + (S.step === 1 ? 'Cancel' : 'Close') + '</a>' : '') + '<div class="card" style="max-width:760px"><div class="cb">' + steps() + body + nav + '</div></div>';
    var n = P.$('#vname'); if (n) { n.oninput = function () { S.name = n.value; }; if (!S.name) n.focus(); }
    $all('input[name=va]').forEach(function (r) { r.onchange = function () { S.reach = r.value; draw(); P.$('input[name=va]:checked').focus(); }; });
    var at = P.$('#vat'); if (at) at.oninput = function () { S.at = at.value; };
    var nx = P.$('#vnext'); if (nx) nx.onclick = next;
    $all('[data-go]').forEach(function (b) { b.onclick = function () { S.step = +b.dataset.go; draw(); }; });
    if (n) n.onkeydown = function (e) { if (e.key === 'Enter') next(); };
  }
  function $all(s) { return P.$$(s, root); }
  function next() {
    if (S.step === 2) { S.step = 3; draw(); return; }
    if (S.step !== 1) return;
    S.name = (P.$('#vname').value || '').trim(); if (!S.name) { err('Give the device a name, like “My phone”.'); P.$('#vname').focus(); return; }
    var b = P.$('#vnext'); b.disabled = true; b.textContent = 'Creating…';
    var body = { name: S.name, reach: S.reach }; var at = P.$('#vat'); if (at && !at.disabled && at.value.trim()) body.endpoint = at.value.trim();
    P.api.json('/api/v1/ui/vpn/phones', { method: 'POST', body: body }).then(function (r) {
      if (!r.ok) { b.disabled = false; b.textContent = 'Create and show QR'; err(V.err(r, 'The device could not be added')); return; }
      S.made = r.data; S.dev = { id: r.data.id, name: S.name }; S.step = 2; history.replaceState(null, '', '/vpn/add?id=' + r.data.id); P.toast(S.name + ' was added and is live.'); draw();
    });
  }
  function tick() { return P.api.json(V.url).then(function (r) { if (!r.ok) return; S.data = r.data; if (S.step === 3) { var was = P.$('[data-testid=connected]'); var d = r.data.devices.filter(function (y) { return y.id === S.dev.id; })[0]; if (d && (d.status === 'connected') !== !!was) draw(); } }); }
  P.api.json(V.url).then(function (r) {
    if (!r.ok) { root.innerHTML = P.errorState('The VPN state could not be read', V.err(r, 'The router refused'), '<a class="btn" href="">Try again</a>'); return; }
    S.data = r.data;
    if (!V.canModify()) { root.innerHTML = P.pageHead('Add a phone or laptop', '', '') + P.empty('lock', 'Your account cannot add devices', 'Ask an administrator or operator to add the device.', '<a class="btn" href="/vpn">Back</a>'); return; }
    if (!r.data.built.wireguard) { root.innerHTML = P.pageHead('Add a phone or laptop', '', '') + P.empty('lock', 'WireGuard is not part of this build', 'Phones cannot be added on this unit.'); return; }
    var id = +qs.get('id'); var d = id && r.data.devices.filter(function (y) { return y.id === id; })[0];
    if (d) { S.dev = d; S.name = d.name; S.step = d.status === 'connected' ? 3 : 2; }
    draw(); S.timer = setInterval(tick, 2000);
  });
})();
