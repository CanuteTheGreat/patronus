/* Setup wizard: Internet port, your network, updates (track and policy), check and apply. Reads /api/setup/status, writes /api/setup/apply. */
(function () {
  'use strict';
  var P = PK, $ = P.$, esc = P.esc; P.shell.init();
  var body = $('#wizbody'); if (!body) return;
  var S = { step: 1, ports: [], wanPort: '', wanMode: 'dhcp', wanIp: '', wanGw: '', lanPort: '', lanIp: '', dhcp: true, dhcpStart: '', dhcpEnd: '', dns: '', done: false, upd: null, updTrack: '', updPolicy: 'in-series' };
  var next = $('#next'), back = $('#back'), steps = $$('#steps i'), sub = $('.authcard .muted');
  function $$(s) { return PK.$$(s); }
  function poolFrom(cidr) { var m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(cidr || ''); if (!m || +m[5] < 16 || +m[5] > 29) return ['', '']; var b = m[1] + '.' + m[2] + '.' + m[3] + '.'; return +m[5] === 24 ? [b + '100', b + '240'] : ['', '']; }
  function validCidr(c) { var m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(c || ''); return !!m && [1, 2, 3, 4].every(function (i) { return +m[i] <= 255; }) && +m[5] >= 8 && +m[5] <= 30; }
  function validIp(c) { var m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(c || ''); return !!m && [1, 2, 3, 4].every(function (i) { return +m[i] <= 255; }); }
  function portOpt(p, sel, other) { return '<option value="' + esc(p.name) + '"' + (p.name === sel ? ' selected' : '') + (p.name === other ? ' disabled' : '') + '>' + esc(p.name) + ' · ' + (p.up ? 'cable connected' : 'no cable') + (p.mac ? ' · ' + esc(p.mac) : '') + '</option>'; }
  function err(msg) { var e = $('#wiz-err'); if (e) { e.innerHTML = msg ? P.banner('bad', P.ic('alert', 'sm') + '<span>' + esc(msg) + '</span>') : ''; } }
  function draw() {
    steps.forEach(function (s, i) { s.classList.toggle('on', i < S.step); });
    sub.textContent = 'Step ' + S.step + ' of 4';
    back.hidden = S.step === 1 || S.done; next.textContent = S.step === 4 ? 'Apply and finish' : 'Continue';
    var h = '<div id="wiz-err"></div>';
    if (S.step === 1) {
      h += '<h2>Connect to the internet</h2><p class="muted" style="margin:4px 0 14px">Pick the port the modem or provider cable is plugged into.</p>' +
        '<div class="fg"><label class="lb" for="wp">Internet port</label><select class="in full" id="wp">' + S.ports.map(function (p) { return portOpt(p, S.wanPort, ''); }).join('') + '</select><div class="hint" id="wphint"></div></div>' +
        ['dhcp:Automatic (DHCP):Works for most cable, fibre and LTE modems.', 'static:Fixed address:Your provider gave you an address and a gateway.'].map(function (o) { var a = o.split(':'); return '<label class="opt ' + (S.wanMode === a[0] ? 'on' : '') + '"><input type="radio" name="wm" value="' + a[0] + '"' + (S.wanMode === a[0] ? ' checked' : '') + '><div><b>' + a[1] + '</b><div class="hint">' + a[2] + '</div></div></label>'; }).join('') +
        (S.wanMode === 'static' ? '<div class="grid g2"><div class="fg"><label class="lb" for="wi">Address with prefix</label><input class="in full mono" id="wi" placeholder="203.0.113.10/24" value="' + esc(S.wanIp) + '"></div><div class="fg"><label class="lb" for="wg">Gateway</label><input class="in full mono" id="wg" placeholder="203.0.113.1" value="' + esc(S.wanGw) + '"></div></div>' : '');
    } else if (S.step === 2) {
      h += '<h2>Your network</h2><p class="muted" style="margin:4px 0 14px">The defaults suit most homes and offices. Change them only if you know why.</p>' +
        '<div class="grid g2"><div class="fg"><label class="lb" for="lp">Network port</label><select class="in full" id="lp">' + S.ports.map(function (p) { return portOpt(p, S.lanPort, S.wanPort); }).join('') + '</select></div>' +
        '<div class="fg"><label class="lb" for="li">Router address on your network</label><input class="in full mono" id="li" value="' + esc(S.lanIp) + '" placeholder="192.168.1.1/24"></div></div>' +
        '<label class="opt ' + (S.dhcp ? 'on' : '') + '"><input type="checkbox" id="dh"' + (S.dhcp ? ' checked' : '') + '><div><b>Hand out addresses automatically (DHCP)</b><div class="hint">Devices on this network get an address from the pool below.</div></div></label>' +
        (S.dhcp ? '<div class="grid g2"><div class="fg"><label class="lb" for="ds">Pool start</label><input class="in full mono" id="ds" value="' + esc(S.dhcpStart) + '"></div><div class="fg"><label class="lb" for="de">Pool end</label><input class="in full mono" id="de" value="' + esc(S.dhcpEnd) + '"></div></div>' : '');
    } else if (S.step === 3) {
      h += updatesStep();
    } else {
      h += '<h2>' + (S.done ? 'Done' : 'Check and apply') + '</h2>' + (S.done ? '' : '<p class="muted" style="margin:4px 0 12px">This is exactly what will change. If a step fails, the router puts back what it had and says why; nothing is left half done.</p>') +
        '<div class="diffbox" data-testid="wizard-diff">' + diffLines().map(function (l) { return '<div class="diffl add">+ ' + esc(l) + '</div>'; }).join('') + '</div>' +
        (S.done ? '<div class="banner info" style="margin-top:12px">' + P.ic('check', 'sm') + '<span>Applied. Taking you to the overview.</span></div>' : '');
    }
    body.innerHTML = h; bind();
  }
  function diffLines() {
    var l = ['Internet port ' + S.wanPort + ': ' + (S.wanMode === 'static' ? 'fixed address ' + S.wanIp + ' via ' + S.wanGw : 'automatic address (DHCP)'), 'Network port ' + S.lanPort + ': router address ' + S.lanIp];
    l.push(S.dhcp ? 'DHCP on ' + S.lanPort + ': pool ' + S.dhcpStart + ' to ' + S.dhcpEnd : 'DHCP off: devices need fixed addresses');
    l.push('Updates: ' + (S.updTrack ? 'track ' + trackLabel(S.updTrack) + ', ' : '') + polLabel(S.updPolicy)); return l;
  }
  var NONE_WARN = 'Nothing is installed and nothing is checked automatically. Check and Update still work when you press them. Security fixes will not arrive.';
  var POL = { 'none': ['None', NONE_WARN], 'in-series': ['In-series', 'Only updates inside the installed series (1.2 to 1.5, never 2.0; before 1.0: 0.3.1 to 0.3.4, never 0.4.0). A newer series is shown, never installed.'], 'all': ['All', 'Also moves to a new series.'] };
  function polLabel(p) { return POL[p] ? POL[p][0] : p; }
  function trackLabel(t) { if (t === 'default') return 'Default (Stable)'; var x = ((S.upd && S.upd.tracks) || []).filter(function (y) { return y.track === t; })[0]; return x ? x.label : t; }
  function updatesStep() {
    var u = S.upd || { tracks: [] }, tr = u.tracks || [];
    var dflt = '<option value="default"' + (S.updTrack === 'default' ? ' selected' : '') + ' data-testid="wizard-track-default">Default: Stable releases' + (u.installed_info && u.installed_info.track === 'daily' ? ' (this build is a daily build, so the router follows Daily until a Stable release is newer than it)' : '') + '</option>';
    var rows = dflt + tr.map(function (t) {
      return t.available ? '<option value="' + esc(t.track) + '"' + (t.track === S.updTrack ? ' selected' : '') + '>' + esc(t.label) + ' (' + esc(t.describe) + '): ' + esc(t.version) + ', ' + esc(t.date) + '</option>' : '';
    }).join('');
    var stable = tr.filter(function (t) { return t.track === 'stable'; })[0];
    var h = '<h2>Updates</h2><p class="muted" style="margin:4px 0 14px">Which versions this router follows, and how much it may install by itself. You can change both later in System, Updates.</p>';
    h += '<div class="fg"><label class="lb" for="ut">Track</label><select class="in full" id="ut" data-testid="wizard-track">' + rows + '</select>' + (S.updTrack === 'default' && u.track_note ? '<div class="hint" data-testid="wizard-following">' + esc(u.track_note) + '</div>' : '') + (stable && !stable.available && S.updTrack !== 'default' ? '<div class="hint" data-testid="wizard-no-stable">Stable has no release yet. Only the tracks listed here exist for this router.</div>' : '') + '</div>';
    h += '<div class="lb" style="margin-top:8px">Updates</div>' + ['in-series', 'all', 'none'].map(function (k) {
      return '<label class="opt ' + (S.updPolicy === k ? 'on' : '') + '"><input type="radio" name="up" value="' + k + '"' + (S.updPolicy === k ? ' checked' : '') + '><div><b>' + POL[k][0] + (k === 'in-series' ? ' (recommended)' : '') + '</b><div class="hint">' + esc(POL[k][1]) + '</div></div></label>';
    }).join('');
    if (S.updPolicy === 'none') h += '<div class="banner warn" data-testid="wizard-none-warning" style="margin-top:8px">' + P.ic('alert', 'sm') + '<span>' + NONE_WARN + '</span></div>';
    return h;
  }
  function bind() {
    var g = function (i) { return document.getElementById(i); };
    if (S.step === 1) {
      var upd = function () { var p = S.ports.filter(function (x) { return x.name === S.wanPort; })[0]; var h = g('wphint'); if (h && p) h.textContent = p.up ? 'A cable is connected to ' + p.name + '.' : 'No cable is connected to ' + p.name + ' right now.'; }; upd();
      g('wp').onchange = function () { S.wanPort = this.value; upd(); };
      PK.$$('input[name=wm]').forEach(function (r) { r.onchange = function () { S.wanMode = r.value; draw(); }; });
      if (g('wi')) { g('wi').oninput = function () { S.wanIp = this.value.trim(); }; g('wg').oninput = function () { S.wanGw = this.value.trim(); }; }
    } else if (S.step === 2) {
      g('lp').onchange = function () { S.lanPort = this.value; }; g('li').oninput = function () { S.lanIp = this.value.trim(); var p = poolFrom(S.lanIp); S.dhcpStart = p[0] || S.dhcpStart; S.dhcpEnd = p[1] || S.dhcpEnd; if (g('ds')) { g('ds').value = S.dhcpStart; g('de').value = S.dhcpEnd; } };
      g('dh').onchange = function () { S.dhcp = this.checked; draw(); };
      if (g('ds')) { g('ds').oninput = function () { S.dhcpStart = this.value.trim(); }; g('de').oninput = function () { S.dhcpEnd = this.value.trim(); }; }
    }
    else if (S.step === 3) {
      if (g('ut')) g('ut').onchange = function () { S.updTrack = this.value; };
      PK.$$('input[name=up]').forEach(function (r) { r.onchange = function () { S.updPolicy = r.value; draw(); }; });
    }
    var f = body.querySelector('input,select'); if (f && S.step < 3) f.focus();
  }
  function validate() {
    if (S.step === 1) { if (!S.wanPort) return 'Choose the Internet port.'; if (S.wanMode === 'static') { if (!validCidr(S.wanIp)) return 'Type the fixed address with its prefix, for example 203.0.113.10/24.'; if (!validIp(S.wanGw)) return 'Type the gateway your provider gave you, for example 203.0.113.1.'; } }
    if (S.step === 2) { if (!S.lanPort) return 'Choose the network port.'; if (S.lanPort === S.wanPort) return 'The network port must be a different port from the Internet port.'; if (!validCidr(S.lanIp)) return 'Type the router address with its prefix, for example 192.168.1.1/24.'; if (S.dhcp && (!validIp(S.dhcpStart) || !validIp(S.dhcpEnd))) return 'Type a start and an end address for the DHCP pool.'; }
    return '';
  }
  next.onclick = function () {
    if (S.done) { location.href = '/'; return; }
    var m = validate(); if (m) { err(m); return; } err('');
    if (S.step < 4) { S.step++; draw(); return; }
    next.classList.add('busy'); back.hidden = true;
    var b = { wan_interface: S.wanPort, wan_mode: S.wanMode, lan_interface: S.lanPort, lan_ipv4: S.lanIp, dhcp: S.dhcp };
    if (S.wanMode === 'static') { b.wan_ipv4 = S.wanIp; b.wan_gateway = S.wanGw; } if (S.dhcp) { b.dhcp_start = S.dhcpStart; b.dhcp_end = S.dhcpEnd; }
    // the preselected default (Default track, In-series) is not a choice: the router keeps following the rules for a default install
    if (S.updTrack === 'default' && S.updPolicy === 'in-series') b.update_default = true;
    else if (S.updTrack) b.update_track = S.updTrack === 'default' ? 'stable' : S.updTrack;
    b.update_policy = S.updPolicy;
    P.api.json('/api/setup/apply', { method: 'POST', body: b }).then(function (r) {
      if (!r.ok) {
        next.classList.remove('busy'); back.hidden = false; var m2 = (r.data && r.data.error) || '';
        err(r.network ? 'The router did not answer. If you changed the address you are connected through, reach it at its new address.' : r.status === 409 ? m2 + ' Nothing was changed. Choose other ports or addresses and try again.' : (m2 || 'The setup failed (error ' + r.status + ').') + ' Nothing was changed.'); return;
      }
      return P.api.json('/api/setup/complete', { method: 'POST' }).then(function () { S.done = true; next.classList.remove('busy'); next.textContent = 'Go to overview'; $('#cancel').hidden = true; draw(); setTimeout(function () { location.href = '/'; }, 1800); });
    });
  };
  back.onclick = function () { if (S.step > 1) { S.step--; err(''); draw(); } };
  P.api.json('/api/setup/status').then(function (r) {
    if (r.status === 401) { location.href = '/login'; return; }
    if (!r.ok) { body.innerHTML = P.errorState('Could not read the ports', (r.data && r.data.error) || 'The router did not answer.', '<a class="btn sm" href="">Try again</a>'); next.hidden = true; return; }
    var d = r.data; S.ports = (d.interfaces || []).map(function (p) { return { name: p.name, up: !!p.up, mac: p.mac || '', role: p.role || '' }; });
    if (!S.ports.length) { body.innerHTML = P.errorState('No network ports found', 'This router reports no ethernet ports to set up.'); next.hidden = true; return; }
    var wan = S.ports.filter(function (p) { return p.role === 'wan'; })[0] || S.ports.filter(function (p) { return p.up; })[0] || S.ports[0];
    S.wanPort = wan.name; var lan = S.ports.filter(function (p) { return p.role === 'lan' && p.name !== wan.name; })[0] || S.ports.filter(function (p) { return p.name !== wan.name; })[0]; S.lanPort = lan ? lan.name : '';
    S.lanIp = d.suggested_lan || '192.168.1.1/24'; var pl = poolFrom(S.lanIp); S.dhcpStart = pl[0]; S.dhcpEnd = pl[1];
    S.upd = d.updates || null;
    // Stable + In-series are the defaults, but only when Stable is really offered; otherwise the
    // newest offered track is shown and nothing is invented
    var offered = ((S.upd && S.upd.tracks) || []).filter(function (t) { return t.available; });
    var st = offered.filter(function (t) { return t.track === 'stable'; })[0];
    S.updTrack = 'default';
    if (d.updates && d.updates.settings && d.updates.settings.chosen) { S.updPolicy = d.updates.settings.policy; if (d.updates.settings.origin !== 'default' && d.updates.settings.track && offered.some(function (t) { return t.track === d.updates.settings.track; })) S.updTrack = d.updates.settings.track; }
    if (d.completed) body.insertAdjacentHTML('beforebegin', P.banner('warn', P.ic('alert', 'sm') + '<span>This router was already set up. Running the wizard again changes its ports and addresses.</span>'));
    draw();
  });
})();
