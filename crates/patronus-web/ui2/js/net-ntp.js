/* Time (NTP): the router asks the internet for the time and tells your networks. Upstream servers, which networks may ask,
 * the access list and an optional GPS clock. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, N = NET, S = null, ST = null, IFS = [];
  var BAUDS = [4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800];
  function ports() { return IFS.filter(function (d) { return d.config && d.config.role && !/^wan/i.test(d.config.role); }).map(function (d) { return d.name; }); }
  function chips(sel) { return ports().map(function (n) { return N.check('if_' + n, sel.indexOf(n) >= 0, n); }).join(''); }
  function status() {
    var a = ST.available, run = ST.running;
    return (a ? (run ? P.pill('ok', 'Clock service running') : P.pill('warn', 'Clock service stopped')) : P.pill('bad', 'Clock program not installed')) + ' ' + (S.enabled ? P.pill('info', 'Serving time to your networks') : P.pill('', 'Not serving time'));
  }
  function draw() {
    var dis = N.canModify ? '' : ' disabled', sel = S.interfaces || [], g = S.gps || {}, gs = ST.gps || {};
    N.mount(P.pageHead('Time (NTP)', 'The router keeps the exact time and tells every device on your networks.', '') +
      '<form data-testid="ntp-form"><div class="card"><div class="ch">Time server<span class="sub" data-testid="ntp-status">' + status() + '</span></div><div class="cb">' +
      N.check('enabled', S.enabled, 'Serve time to my networks', 'ntp-enabled') +
      N.fg('Ask these servers for the time', N.input('servers', (S.servers || []).join(', '), { mono: 1, testid: 'ntp-servers', ph: 'pool.ntp.org' }), 'Separate with commas.') +
      '<div class="fg"><label class="lb">Networks that may ask</label>' + (ports().length ? chips(sel) : '<div class="muted">No network has a port yet.</div>') + '<div class="hint">Devices are told to use the router as their time server while this is on (unless a DHCP pool lists its own).</div></div>' +
      '<div id="ntp-err" class="formerr" data-err hidden></div><div class="row"><button class="btn pri" type="submit" data-testid="ntp-save"' + dis + '>Save</button></div></div></div>' +
      '<details class="card" style="margin-top:12px"' + ((S.acl_allow || []).length || (S.acl_deny || []).length || S.acl_mode === 'explicit' ? ' open' : '') + '><summary class="ch" style="cursor:pointer">Who may ask for the time<span class="sub">optional</span></summary><div class="cb">' +
      N.fg('Answer', N.select('acl_mode', [['interfaces', 'the networks above plus my allow list'], ['explicit', 'only my allow list']], S.acl_mode)) +
      N.fg('Always allow', N.input('acl_allow', (S.acl_allow || []).join(', '), { mono: 1, ph: '10.9.0.0/24' }), 'Addresses or blocks, separated by commas. The most specific entry wins.') +
      N.fg('Never answer', N.input('acl_deny', (S.acl_deny || []).join(', '), { mono: 1, ph: '192.168.50.99' })) + N.check('ratelimit', S.ratelimit, 'Limit request bursts from one device') + '</div></details>' +
      '<details class="card" style="margin-top:12px"' + (g.enabled ? ' open' : '') + '><summary class="ch" style="cursor:pointer">GPS clock<span class="sub">optional</span></summary><div class="cb">' +
      '<div class="hint" data-testid="gps-status">GPS program: ' + (g.available ? (g.running ? 'running' : 'stopped') : 'not installed') + ' · receiver ' + esc((S.gps || {}).device || '') + ': ' + (g.device_present ? 'present' : 'not found') + '</div>' +
      N.check('gps_enabled', g.enabled, 'Use a GPS receiver as a time source') + N.fg('Receiver port', N.input('gps_device', g.device || '', { mono: 1 })) +
      N.fg('Speed', N.select('gps_baud', BAUDS.map(function (b) { return [String(b), b + ' baud']; }), String(g.baud))) + N.fg('Pulse (PPS) device', N.input('gps_pps_device', g.pps_device || '', { mono: 1, ph: '/dev/pps0, optional' })) +
      N.fg('Time correction (seconds)', N.input('gps_offset', g.offset == null ? 0 : g.offset, { mono: 1 })) + N.check('gps_prefer', g.prefer, 'Trust it over internet servers') + '</div></details></form>' +
      '<div id="ntp-install"></div>');
    if (ST && !ST.available) N.installOffer('chrony', $('#ntp-install'), 'Time service needs the program chrony.', load, 'net-misc/chrony');
    $('form', N.root).addEventListener('submit', function (e) {
      e.preventDefault(); var f = e.target, err = function (m) { var x = $('#ntp-err'); x.textContent = m; x.hidden = !m; x.classList.toggle('show', !!m); }, off = N.val(f, 'gps_offset');
      var off_n = off === '' ? 0 : parseFloat(off.replace(',', '.')); if (!isFinite(off_n) || off_n < -1 || off_n > 1) { err('The GPS time correction is a number of seconds between -1 and 1.'); return; }
      var b = { enabled: N.on(f, 'enabled'), servers: N.val(f, 'servers'), interfaces: ports().filter(function (n) { return N.on(f, 'if_' + n); }).join(', '), acl_mode: N.val(f, 'acl_mode'), acl_allow: N.val(f, 'acl_allow'), acl_deny: N.val(f, 'acl_deny'), ratelimit: N.on(f, 'ratelimit'), gps_enabled: N.on(f, 'gps_enabled'), gps_device: N.val(f, 'gps_device'), gps_baud: N.int(N.val(f, 'gps_baud')), gps_pps_device: N.val(f, 'gps_pps_device'), gps_offset: off_n, gps_prefer: N.on(f, 'gps_prefer') };
      err(''); N.once($('[type=submit]', f), function () { return N.save('Time settings', '/api/ntp', 'PUT', b).then(function (r) { if (!r.ok && !r.cancelled) err(N.why(r)); else load(true); }); });
    });
  }
  function load(force) {
    return N.many(['/api/ntp', '/api/interfaces']).then(function (rs) {
      if (!rs[0].ok) { if (rs[0].status === 404) { N.unavailable('Time (NTP)', 'This build has no time server.'); return; } N.mount(P.errorState('Could not read the time settings', N.why(rs[0]), '<button class="btn" onclick="location.reload()">Try again</button>')); return; }
      S = rs[0].data.settings; ST = rs[0].data.status || {}; IFS = rs[1].ok ? (rs[1].data.devices || []) : [];
      if (!force && (document.activeElement && /INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName) && N.root.contains(document.activeElement))) return;
      draw();
    });
  }
  load(); N.live(load, 15000);
})();
