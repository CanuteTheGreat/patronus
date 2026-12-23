/* Wi-Fi on an access-point unit: the networks (name, key, who may join), who is connected (disconnect, block, steering),
 * the radios and their channels (with the reason for each choice and a survey), and every fine-tuning number of steering,
 * channel choice and airtime. Reads /api/wifi, /api/wifi/clients, /api/wifi/survey; saves with PUT /api/wifi. Guest
 * networks of a router are the Guest network service (linked). */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, N = NET, W = null, CFG = null, CL = [], SV = null, tab = 'networks', busy = false;

  var CH24 = ['auto', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
  var CH5 = ['auto', 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];
  var TXP = ['auto', 30, 27, 24, 22, 20, 18, 17, 15, 14, 12, 10, 8, 6, 5, 3, 1];
  var opt = function (a, fmt) { return a.map(function (v) { return [String(v), fmt ? fmt(v) : String(v)]; }); };
  var bandName = function (b) { return String(b) === '5' ? '5 GHz' : '2.4 GHz'; };
  var when = function (t) { return t ? new Date(t * 1000).toLocaleString() : ''; };
  var dur = function (s) { if (s == null) return ''; var h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60); return h ? h + ' h ' + m + ' min' : m + ' min'; };
  var list = function (s) { return String(s || '').split(/[\s,]+/).filter(Boolean); };
  var netOfIf = function (i) { var m = /^wl(?:24|5)-(.+)$/.exec(i || ''); return m ? m[1] : null; };

  /* every number of steering / channel choice / airtime, with what it means in words */
  var TUNE = [
    ['Steering (moving weak devices to a closer access point)', [
      ['steer', 'Steering', 'sel', [['auto', 'Automatic (only when another access point of this network is found)'], ['on', 'On'], ['off', 'Off']], 'Asks devices that stay connected here with a weak signal to move (802.11v); they roam without dropping.'],
      ['steer_signal', 'Weak signal at or below (dBm)', 'num', -65, 'About two walls away is -65.'], ['steer_after', 'Weak for at least (s)', 'num', 600],
      ['steer_idle', 'Idle below (kbit/s)', 'num', 64], ['steer_block', 'Do not let it back for (s)', 'num', 30], ['steer_retry', 'Ask again after (s)', 'num', 21600], ['steer_retry_max', 'Ask again after at most (s)', 'num', 604800],
      ['steer_max', 'Devices moved at once', 'num', 2], ['steer_interval', 'Check every (s)', 'num', 30], ['steer_margin', 'Other access point better by (dB)', 'num', 8],
      ['steer_btm_every', 'Ask the same device at most every (s)', 'num', 1800], ['steer_btm_wait', 'Wait for its answer (s)', 'num', 300],
      ['steer_report', 'Measurement', 'sel', [['active', 'Active (the device scans the other access point’s channel)'], ['passive', 'Passive (listens on that channel)'], ['table', 'From its own scan results'], ['off', 'Off (the device decides itself)']]],
      ['steer_kick', 'Disconnect as last resort', 'sel', [['quiet', 'Only in the quiet hours'], ['never', 'Never']]], ['steer_quiet', 'Quiet hours', 'text', '01:00-05:00', 'HH:MM-HH:MM, may cross midnight.'],
      ['steer_legacy', 'Devices that cannot be asked (no 802.11v)', 'sel', [['quiet', 'May be disconnected in the quiet hours'], ['never', 'Are never moved']]],
      ['steer_quiet_idle', 'No traffic for at least (s) before a disconnect', 'num', 1800], ['steer_kick_every', 'Disconnect the same device at most every (s)', 'num', 86400], ['steer_history', 'History entries kept', 'num', 500],
      ['steer_exempt', 'Never steer these devices (MAC addresses)', 'list', '', 'Separated by spaces. The switch in the device list edits this too.'],
      ['bandsteer', 'Move devices from 2.4 to 5 GHz', 'bool'], ['band_signal', '5 GHz move: 2.4 GHz signal at or above (dBm)', 'num', -60], ['band_min5', '5 GHz move: 5 GHz signal at least (dBm)', 'num', -70], ['band_busy', '5 GHz move: 2.4 GHz busy over (%)', 'num', 0], ['band_after', '5 GHz move: after (s)', 'num', 120],
      ['bss_transition', 'Allow move requests (802.11v)', 'bool'], ['rrm', 'Allow “what do you hear” requests (802.11k)', 'bool'], ['wnm_sleep', 'Allow sleep mode (WNM)', 'bool'],
      ['timezone', 'Time zone for the quiet hours', 'text', 'UTC0']]],
    ['Weak devices on a busy cell', [
      ['active_signal5', '5 GHz: weak at or below (dBm)', 'num', -70], ['active_signal24', '2.4 GHz: weak at or below (dBm)', 'num', -72], ['active_poor', 'Poor at or below (dBm)', 'num', -78], ['active_after', 'Poor for (s)', 'num', 15],
      ['active_margin', 'Better elsewhere by (dB)', 'num', 10], ['active_legacy_margin', 'Better elsewhere, old devices (dB)', 'num', 15], ['active_min_other', 'Other access point at least (dBm)', 'num', -75], ['active_btm_every', 'Ask every (s)', 'num', 45], ['active_btm_max', 'Ask for at most (s)', 'num', 900],
      ['active_escalate', 'Escalate after (s)', 'num', 25], ['active_timer', 'Timer (s)', 'num', 10], ['active_kick_every', 'Disconnect at most every (s)', 'num', 300], ['active_block', 'Keep away for (s)', 'num', 20], ['active_settle', 'Settle for (s)', 'num', 60], ['active_hold', 'Hold for (s)', 'num', 600],
      ['active_interval', 'Check every (s)', 'num', 5], ['reject_rssi5', 'Refuse 5 GHz devices weaker than (dBm)', 'num', -85], ['reject_rssi24', 'Refuse 2.4 GHz devices weaker than (dBm)', 'num', -90]]],
    ['Devices that misbehave', [
      ['authfail_max', 'Wrong-key attempts before a pause', 'num', 10], ['authfail_window', 'counted over (s)', 'num', 60], ['authfail_hold', 'Pause for (s)', 'num', 60], ['authfail_hold_max', 'Pause grows up to (s)', 'num', 3600],
      ['xbss_max', 'Joins between networks before a pause', 'num', 6], ['xbss_window', 'counted over (s)', 'num', 60], ['xbss_hold', 'Pause for (s)', 'num', 30]]],
    ['Channel choice', [
      ['chan_smart5', 'Choose the automatic 5 GHz channel by measurement', 'bool'], ['chan_smart24', 'Same on 2.4 GHz', 'bool'], ['chan_recheck5', 'Re-check the 5 GHz channel every night', 'bool'], ['chan_recheck24', 'Same on 2.4 GHz', 'bool'],
      ['chan_time', 'Nightly re-check at', 'text', '03:30', 'HH:MM; empty = never.'], ['chan_hyst', 'Move when better by at least (%)', 'num', 20], ['chan_min_gain', 'and by (points)', 'num', 10], ['chan_confirm', 'in samples in a row', 'num', 3], ['chan_confirm_gap', 'taken every (s)', 'num', 300],
      ['chan_csa', 'Move by', 'sel', [['auto', 'Channel switch announcement (devices stay connected)'], ['off', 'Restarting the radio']]], ['chan_rounds', 'Scan rounds', 'num', 4], ['chan_dwell', 'per channel (ms)', 'num', 105], ['chan_sample_secs', 'over (s)', 'num', 30],
      ['chan_bss_cost', 'Points per access point heard', 'num', 2], ['chan_min_signal', 'Count access points from (dBm)', 'num', -90], ['chan_csa_count', 'Announce the switch (beacons ahead)', 'num', 10], ['chan_wait', 'Wait for units that pick first (s)', 'num', 90], ['chan_jitter', 'random extra (s)', 'num', 30],
      ['chan_sync_wait', 'Wait for a started radio (s)', 'num', 90], ['chan_stagger', 'Nightly offset per unit (s)', 'num', 1800], ['chan_forget', 'Forget a unit not heard for (s)', 'num', 604800], ['chan_history', 'History entries kept', 'num', 200]]],
    ['Airtime', [
      ['aql', 'Airtime queue limit', 'bool'], ['atf', 'Airtime fairness', 'bool'], ['aql_low24', '2.4 GHz queue low', 'num', 2500], ['aql_high24', '2.4 GHz queue high', 'num', 5000], ['aql_low5', '5 GHz queue low', 'num', 5000], ['aql_high5', '5 GHz queue high', 'num', 12000]]]
  ];
  var TUNE_KEYS = [];
  TUNE.forEach(function (g) { g[1].forEach(function (f) { TUNE_KEYS.push(f); }); });

  function put(label, body) {
    return N.save(label, '/api/wifi', 'PUT', body).then(function (r) {
      if (r.ok && r.data && r.data.note) P.toast(r.data.note); else if (r.ok && r.data && r.data.changed === false) P.toast('Nothing changed.');
      return r;
    });
  }
  function nets() { return (CFG.networks || []); }
  function netBody(n) { var b = { ssid: n.ssid, enabled: n.enabled !== false, security: n.security || 'wpa2', bands: n.bands || 'both', hidden: !!n.hidden, isolate: !!n.isolate, guest: !!n.guest, fast_transition: !!n.fast_transition }; if (n.id) b.id = n.id; return b; }
  function clientsOn(n) { return CL.filter(function (c) { return netOfIf(c.interface) === n.id || c.ssid === n.ssid; }).length; }

  /* ---------- tabs ---------- */
  function head() {
    return P.pageHead('Wi-Fi & guests', 'Your wireless networks, who is on them and how the radios behave.', '<button class="btn pri" data-testid="add-wifi" data-addnet' + (N.canModify ? '' : ' disabled') + '>' + ic('plus', 'sm') + 'Add network</button>') +
      guardBanner();
  }
  function guardBanner() {
    var g = W.guard, gf = W.guest_filter || {}, out = '';
    if (g && g.mode === 'safe-mode') out += P.banner('warn', '<span>Safe mode: only the first network of each radio is on' + (g.reason ? ' (' + esc(g.reason) + ')' : '') + (g.hold_s ? '; the others come back by themselves after ' + Math.round(g.hold_s / 60) + ' min without another crash.' : '.') + '</span>');
    if (CFG.country_unset) out += P.banner('warn', '<span>The country is not set. Set it under Radios & channels: it decides which channels and power are allowed.</span>');
    if (gf.available === false) out += P.banner('info', '<span>Guest filtering is not available on this unit (' + esc(gf.reason || 'unknown') + '): a guest network is only kept apart from other devices on the Wi-Fi.</span>');
    return out;
  }
  function tabs() { return N.tabs([{ key: 'networks', label: 'Networks', n: nets().length }, { key: 'devices', label: 'Devices', n: CL.length }, { key: 'radios', label: 'Radios & channels' }, { key: 'tuning', label: 'Steering & fine tuning' }, { key: 'survey', label: 'Channel survey' }], tab); }

  function netsTab() {
    var rows = nets().map(function (n) {
      var pills = (n.enabled === false ? P.pill('', 'off') : P.pill('ok', 'on')) + (n.guest ? ' ' + P.pill('info', 'Guest') : '') + (n.hidden ? ' ' + P.pill('', 'Hidden') : '') + (n.isolate ? ' ' + P.pill('', 'Devices kept apart') : '') + (n.fast_transition ? ' ' + P.pill('', 'Fast roaming') : '') + ((n.blocked || []).length ? ' ' + P.pill('warn', n.blocked.length + ' blocked') : '');
      return '<tr data-testid="wifi-net" data-id="' + esc(n.id || '') + '"><td><b>' + esc(n.ssid) + '</b></td><td>' + esc({ both: '2.4 + 5 GHz', 24: '2.4 GHz', 5: '5 GHz' }[n.bands || 'both'] || n.bands) + '</td><td>' + esc({ wpa2: 'WPA2', 'wpa2+3': 'WPA2/WPA3', wpa3: 'WPA3' }[n.security || 'wpa2'] || n.security) + '</td><td>' + pills + '</td><td class="num hp">' + clientsOn(n) + '</td><td><div class="acts"><button class="btn sm" data-editnet="' + esc(n.id || '') + '"' + (N.canModify ? '' : ' disabled') + '>Edit</button><button class="btn sm danger" data-delnet="' + esc(n.id || '') + '"' + (N.canModify ? '' : ' disabled') + '>Remove</button></div></td></tr>';
    }).join('');
    return '<div class="card"><div class="ch">Wireless networks<span class="sub">each name your devices can join</span></div>' +
      (rows ? '<div class="tw"><table class="stack"><thead><tr><th>Name</th><th>Bands</th><th>Security</th><th>State</th><th class="num hp">Devices</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="cb">' + P.empty('wifi', 'Wi-Fi is off', 'No network is set up. Add one and the radios start.', '<button class="btn pri" data-addnet>Add network</button>') + '</div>') + '</div>' +
      '<div class="hint" style="margin-top:12px">A guest network gets only internet access. A router can also run a separate guest network with vouchers and a portal: <a href="/svc/guest" data-testid="guest-link">Guest network</a>.</div>';
  }
  function devicesTab() {
    var rows = CL.slice().sort(function (a, b) { return (b.signal_dbm || -999) - (a.signal_dbm || -999); }).map(function (c) {
      var ex = (CFG.steer_exempt || []).indexOf(c.mac) >= 0;
      return '<tr data-testid="wifi-client" data-mac="' + esc(c.mac) + '"><td><b>' + esc(c.hostname || 'unnamed device') + '</b><div class="faint mono" style="font-size:12px">' + esc(c.mac) + '</div></td><td class="mono hp">' + esc(c.ipv4 || '') + '</td><td>' + esc(c.ssid || c.interface) + '<div class="faint" style="font-size:12px">' + esc(c.band || '') + '</div></td><td class="' + (c.signal_dbm != null && c.signal_dbm < -75 ? 'bad' : '') + '">' + (c.signal_dbm != null ? c.signal_dbm + ' dBm' : '') + '</td><td class="hp">' + esc(((c.tx_rate || c.rx_rate) ? (c.tx_rate || '').split(' ').slice(0, 2).join(' ') + ' / ' + (c.rx_rate || '').split(' ').slice(0, 2).join(' ') : '')) + '</td><td class="hp">' + dur(c.connected_s) + '</td><td class="hp"><label class="row" style="gap:6px"><input type="checkbox" data-steer="' + esc(c.mac) + '"' + (ex ? '' : ' checked') + (N.canModify ? '' : ' disabled') + '> may be moved</label></td><td><div class="acts"><button class="btn sm" data-kick="' + esc(c.mac) + '" data-if="' + esc(c.interface) + '"' + (N.canModify ? '' : ' disabled') + '>Disconnect</button><button class="btn sm danger" data-block="' + esc(c.mac) + '" data-if="' + esc(c.interface) + '"' + (N.canModify ? '' : ' disabled') + '>Block</button></div></td></tr>';
    }).join('');
    var bl = [];
    (CFG.blocked || []).forEach(function (m) { bl.push([m, null, 'every network']); });
    nets().forEach(function (n) { (n.blocked || []).forEach(function (m) { bl.push([m, n.id, n.ssid]); }); });
    return '<div class="card"><div class="ch">Connected now<span class="sub">' + CL.length + ' device' + (CL.length === 1 ? '' : 's') + '</span></div>' + (rows ? '<div class="tw" data-testid="wifi-clients"><table class="stack"><thead><tr><th>Device</th><th class="hp">Address</th><th>Network</th><th>Signal</th><th class="hp">Speed</th><th class="hp">Connected</th><th class="hp">Steering</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div class="cb">' + P.empty('wifi', 'Nobody is connected', 'Devices appear here as soon as they join one of your networks.') + '</div>') + '</div>' +
      '<div class="card" style="margin-top:12px"><div class="ch">Blocked devices<span class="sub">cannot join until unblocked</span><span class="sp"></span><button class="btn sm" data-addblock' + (N.canModify ? '' : ' disabled') + '>' + ic('plus', 'sm') + 'Block a device</button></div>' +
      (bl.length ? '<div class="tw"><table class="stack"><thead><tr><th>Device</th><th>Blocked on</th><th></th></tr></thead><tbody>' + bl.map(function (b) { return '<tr data-testid="wifi-blocked"><td class="mono">' + esc(b[0]) + '</td><td>' + esc(b[2]) + '</td><td><button class="btn sm" data-unblock="' + esc(b[0]) + '" data-net="' + esc(b[1] || '') + '"' + (N.canModify ? '' : ' disabled') + '>Unblock</button></td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="cb muted">No device is blocked.</div>') + '</div>';
  }
  function radiosTab() {
    var rc = (W.radios || []).map(function (r) {
      var up = r.state === 'ENABLED';
      return '<div class="card pad" data-testid="wifi-radio"><div class="row"><b>' + bandName(r.band) + '</b>' + (up ? P.pill('ok', 'on') : P.pill('', esc(r.state || 'off'))) + '</div><div class="muted" style="margin-top:4px">' + (r.channel && r.channel !== '0' ? 'Channel ' + esc(r.channel) + ' (' + esc(r.freq) + ' MHz)' + (r.width_mhz ? ', ' + esc(r.width_mhz) + ' MHz wide' : '') + (r.wifi6 ? ', Wi-Fi 6' : '') + (CFG[r.band === '5' ? 'chan5' : 'chan24'] === 'auto' ? ', picked automatically' : ', fixed') : r.state === 'ACS' ? 'Choosing the least busy channel…' : r.state === 'DFS' ? 'Radar check before broadcasting…' : 'Not broadcasting') + '</div>' + (r.bss || []).map(function (b) { return '<div class="faint" style="font-size:12px">' + esc(b.ssid) + ' · ' + esc(b.clients) + ' device(s)</div>'; }).join('') + '</div>';
    }).join('') || P.banner('warn', '<span>No Wi-Fi radio is up on this unit right now: settings are saved and apply when the radios start.</span>');
    var f = function (n, v) { return N.input(n, v == null ? '' : v, { mono: 1 }); };
    return '<div class="grid g2">' + rc + '</div><form class="card" style="margin-top:12px" data-testid="wifi-radio-form"><div class="ch">Radio settings</div><div class="cb"><div class="grid g2"><div>' +
      N.fg('Country', N.input('country', CFG.country_unset ? '' : CFG.country, { mono: 1, ph: 'US', testid: 'wifi-country' }), 'Two letters. Decides the allowed channels and power.') + N.fg('2.4 GHz channel', N.select('chan24', opt(CH24), String(CFG.chan24))) + N.fg('2.4 GHz width', N.select('width24', [['20', '20 MHz'], ['40', '40 MHz']], String(CFG.width24 || 20))) + N.fg('2.4 GHz transmit power', N.select('txpower24', opt(TXP, function (v) { return v === 'auto' ? 'auto' : v + ' dBm'; }), String(CFG.txpower24 || 'auto'))) + N.fg('Automatic 2.4 GHz channels', f('chanlist24', (CFG.chanlist24 || []).join(' ')), 'Empty = every channel the country allows. 1 6 11 = the three that do not overlap.') + N.check('coord24', CFG.coord24 !== false, 'Keep the automatic 2.4 GHz channel off channels other access points of this network use') +
      '</div><div>' + N.fg('5 GHz channel', N.select('chan5', opt(CH5), String(CFG.chan5))) + N.fg('5 GHz width', N.select('width5', [['20', '20 MHz'], ['40', '40 MHz'], ['80', '80 MHz']], String(CFG.width5))) + N.fg('5 GHz transmit power', N.select('txpower5', opt(TXP, function (v) { return v === 'auto' ? 'auto' : v + ' dBm'; }), String(CFG.txpower5 || 'auto'))) + N.fg('Automatic 5 GHz channels', f('chanlist5', (CFG.chanlist5 || []).join(' ')), 'Empty = every channel the country allows.') + N.check('coord5', CFG.coord5 !== false, 'Keep the automatic 5 GHz channel off channels other access points of this network use') + '</div></div>' +
      N.check('wifi6', CFG.wifi6, 'Wi-Fi 6 (802.11ax)') + N.check('dfs', CFG.dfs, 'Automatic choice may use radar (DFS) channels 52–144') + N.check('unii4', CFG.unii4, 'Automatic choice may use 5.9 GHz channels 169–177 (many phones and laptops cannot see them)') +
      '<div class="grid g2"><div>' + N.fg('Survey rounds', f('acs_scans', CFG.acs_scans || 5), 'How many times the automatic choice measures every channel before it picks one.') + N.fg('Other access points of this network (MACs)', f('coord_peers', (CFG.coord_peers || []).join(' ')), 'Empty = found by network name.') + N.fg('Client names', N.input('names', CFG.names || 'dhcp', { mono: 1 }), 'dhcp, off, or the address of a DNS server that knows the names.') + '</div><div>' +
      N.fg('Ignore access points weaker than (dBm)', f('coord_min_signal', CFG.coord_min_signal == null ? -90 : CFG.coord_min_signal)) + N.fg('First re-check after (s)', f('coord_delay', CFG.coord_delay == null ? 120 : CFG.coord_delay)) + N.fg('Re-check every (s)', f('coord_interval', CFG.coord_interval == null ? 3600 : CFG.coord_interval), '0 = only the first check.') + N.fg('Quiet hours for moves', N.input('coord_quiet', CFG.coord_quiet == null ? '1-5' : CFG.coord_quiet, { mono: 1 }), 'Hours like 1-5; empty = any time.') + N.fg('Channel scan time (s)', f('coord_scan_secs', CFG.coord_scan_secs || 25)) + '</div></div>' +
      '<div id="radio-err" class="formerr" data-err hidden></div><div class="row"><button class="btn pri" type="submit" data-testid="wifi-radio-save"' + (N.canModify ? '' : ' disabled') + '>Save and restart Wi-Fi</button></div></div></form>' + why();
  }
  function why() {
    var ch = W.channels || {}, out = '<div class="card" style="margin-top:12px" data-testid="wifi-why"><div class="ch">Why this channel</div><div class="cb">';
    if (!Object.keys(ch).length) out += '<div class="muted">No measurement yet: the unit measures the channels the next time its radios start (a fixed channel is never measured).</div>';
    ['5', '24'].forEach(function (b) {
      var s = ch[b]; if (!s) return; var prim = s.primary || s.current || s.chosen, blk = s.block || [];
      out += '<p><b>' + bandName(b) + ': ' + (blk.length > 1 ? 'block ' + blk[0] + '–' + blk[blk.length - 1] + (s.width ? ' (' + s.width + ' MHz)' : '') + ', primary ' + prim + ' in use' : 'channel ' + prim) + '</b> ' + esc((s.mode === 'start' ? 'chosen at start' : 'last re-check') + ' ' + when(s.time) + ': ' + (s.reason || '')) + '</p>' +
        (s.csa === false ? '<p class="muted">This radio’s driver cannot announce a channel switch: a nightly move restarts the radio instead (devices reconnect).</p>' : '') +
        '<div class="tw"><table class="stack"><thead><tr><th>Candidate</th><th>Busy %</th><th>Access points</th><th>Score</th></tr></thead><tbody>' + (s.candidates || []).map(function (c) { return '<tr><td>' + esc(c.channel) + (c.channel === prim ? ' (in use)' : blk.indexOf(c.channel) >= 0 ? ' (same block)' : '') + '</td><td>' + esc(c.busy) + '</td><td>' + esc(c.neighbours) + '</td><td>' + esc(c.score) + '</td></tr>'; }).join('') + '</tbody></table></div>';
    });
    var h = (W.channel_history || []).slice().reverse();
    out += '<h3 style="margin:14px 0 6px;font-size:14px">History</h3>' + (h.length ? '<div class="tw"><table class="stack"><thead><tr><th>When</th><th>Band</th><th>What</th><th>Channel</th><th>Busy</th><th>Access points</th><th>Why</th></tr></thead><tbody>' + h.map(function (x) { return '<tr><td>' + esc(when(x.t)) + '</td><td>' + bandName(x.band) + '</td><td>' + esc(x.event) + '</td><td>' + esc(x.channel == null ? '' : x.channel) + '</td><td>' + esc(x.busy == null ? '' : x.busy) + '</td><td>' + esc(x.neighbours == null ? '' : x.neighbours) + '</td><td>' + esc(x.reason || '') + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="muted">Nothing yet.</div>');
    return out + '</div></div>';
  }
  function tuningTab() {
    var s = W.steer_status, st = '';
    if (!s) st = '<div class="muted">Steering has not run yet (it starts with the radios).</div>';
    else st = '<p data-testid="wifi-steer-state"><b>' + (s.active ? 'Steering is on. ' : 'Steering is idle: ') + '</b>' + esc((s.active ? '' : (s.reason || '') + '. ') + 'Disconnects: ' + (s.kick === 'quiet' ? 'only in the quiet hours ' + s.quiet + (s.quiet_now ? ' (now)' : '') : 'never') + '. Other access points known: ' + ((s.peers || []).map(function (p) { return p.bssid + ' (' + bandName(p.band) + ' ch ' + p.channel + ')'; }).join(', ') || 'none') + '.') + '</p>' +
      (s.band ? '<p>' + esc('Band steering: ' + (s.band.on ? 'on' : 'off') + (s.band.busy24 >= 0 ? '; 2.4 GHz channel ' + s.band.busy24 + '% busy' : '')) + '</p>' : '') + (s.stations || []).filter(function (x) { return x.state !== 'ok'; }).map(function (x) { return '<div class="faint" style="font-size:12px">' + esc(x.mac + ' on ' + x.bss + ' at ' + x.signal + ' dBm: ' + x.state) + '</div>'; }).join('');
    var hist = (W.steer_history || []).slice().reverse(), what = { measure: 'asked what it hears', btm: 'asked to move', 'btm-answer': 'answer', roamed: 'moved', stay: 'left alone', kick: 'disconnected (last resort)', back: 'came back' };
    var groups = TUNE.map(function (g, gi) {
      return '<details class="card" style="margin-top:12px"' + (gi === 0 ? ' open' : '') + '><summary class="ch" style="cursor:pointer">' + esc(g[0]) + '</summary><div class="cb"><div class="grid g2">' + g[1].map(function (f) { return '<div>' + field(f) + '</div>'; }).join('') + '</div></div></details>';
    }).join('');
    return '<div class="card" data-testid="wifi-steering"><div class="ch">Steering now</div><div class="cb">' + st + (hist.length ? '<div class="tw"><table class="stack"><thead><tr><th>When</th><th>Device</th><th>What</th><th>Access point</th><th>Signal</th><th>Detail</th></tr></thead><tbody>' + hist.slice(0, 50).map(function (h) { return '<tr><td>' + esc(when(h.t)) + '</td><td class="mono">' + esc(h.mac) + '</td><td>' + esc(what[h.event] || h.event) + '</td><td>' + esc(h.bss || '') + '</td><td>' + (h.signal ? h.signal + ' dBm' : '') + '</td><td>' + esc(h.detail || '') + '</td></tr>'; }).join('') + '</tbody></table></div>' : '') + '</div></div>' +
      (W.airtime && W.airtime.supported === false ? P.banner('info', '<span>This unit’s Wi-Fi driver has no airtime queue limit or fairness: those settings are saved but have no effect until it runs firmware with them.</span>') : '') +
      '<form data-testid="wifi-tune-form">' + groups + '<div id="tune-err" class="formerr" data-err hidden></div><div class="row" style="margin-top:12px"><button class="btn pri" type="submit" data-testid="wifi-tune-save"' + (N.canModify ? '' : ' disabled') + '>Save</button><span class="muted">These apply at once, without restarting the radios.</span></div></form>';
  }
  function field(f) {
    var k = f[0], t = f[2], v = CFG[k], hint = f[4];
    if (t === 'bool') return N.check(k, f[3] === undefined ? v !== false : !!v, f[1]);
    if (t === 'sel') return N.fg(f[1], N.select(k, f[3], String(v == null ? f[3][0][0] : v)), hint);
    if (t === 'list') return N.fg(f[1], N.input(k, (v || []).join(' '), { mono: 1 }), hint);
    return N.fg(f[1], N.input(k, v == null ? f[3] : v, { mono: t === 'num' }), hint);
  }
  function surveyTab() {
    if (!SV) return '<div class="card"><div class="cb"><div class="muted">Reading the air…</div></div></div>';
    var out = '<div class="card"><div class="ch">Channel survey<span class="sub">what each channel looks like right now</span><span class="sp"></span><button class="btn sm" data-scan data-testid="wifi-scan"' + (N.canModify ? '' : ' disabled') + '>Scan now</button></div><div class="cb">' + (SV.note ? '<p class="muted">' + esc(SV.note) + '</p>' : '');
    (SV.radios || []).forEach(function (r) {
      var s = r.suggestion, chans = {};
      (r.channels || []).forEach(function (c) { if (c.channel) chans[c.channel] = { busy: c.busy_pct, inuse: c.in_use, n: 0, best: null }; });
      (r.neighbours || []).forEach(function (n) { var c = chans[n.channel] || (chans[n.channel] = { busy: null, n: 0, best: null }); c.n++; if (c.best == null || n.signal_dbm > c.best) c.best = n.signal_dbm; });
      out += '<h3 style="margin:10px 0 6px;font-size:14px">' + bandName(r.band) + (r.current_channel ? ' (now channel ' + esc(r.current_channel) + ')' : '') + '</h3>' + (s ? '<p>Least crowded: channel <b>' + esc(s.channel) + '</b> – ' + esc(s.reason) + '.</p>' : '') +
        '<div class="tw"><table class="stack"><thead><tr><th>Channel</th><th>Busy</th><th>Networks heard</th><th>Strongest</th></tr></thead><tbody>' + (Object.keys(chans).sort(function (a, b) { return a - b; }).map(function (ch) { var c = chans[ch]; return '<tr><td>' + esc(ch) + (c.inuse ? ' (in use)' : '') + '</td><td>' + (c.busy != null ? c.busy + ' %' : '') + '</td><td>' + c.n + '</td><td>' + (c.best != null ? c.best + ' dBm' : '') + '</td></tr>'; }).join('') || '<tr><td colspan="4" class="muted">The radio reported no survey data yet: press Scan now.</td></tr>') + '</tbody></table></div>';
    });
    return out + '</div></div>';
  }

  function draw() {
    var body = { networks: netsTab, devices: devicesTab, radios: radiosTab, tuning: tuningTab, survey: surveyTab }[tab]();
    N.mount(head() + tabs() + '<div data-testid="wifi-' + tab + '">' + body + '</div>'); bind();
  }

  /* ---------- forms ---------- */
  function netForm(n) {
    n = n || { enabled: true, security: 'wpa2', bands: 'both' };
    N.drawer(n.id ? 'Edit ' + n.ssid : 'Add Wi-Fi network', 'Devices see the name and join with the key.',
      N.check('enabled', n.enabled !== false, 'On') + N.fg('Name', N.input('ssid', n.ssid || '', { testid: 'wf-ssid' }), 'Up to 32 characters.') + N.fg('Key (password)', '<div class="row" style="gap:6px"><div style="flex:1">' + N.input('key', '', { testid: 'wf-key', ph: n.has_key ? '(unchanged)' : '8 to 63 characters', type: 'password' }) + '</div>' + (n.id && n.has_key ? '<button type="button" class="btn sm" data-reveal>Show</button>' : '') + '</div>') +
      '<div class="grid g2"><div>' + N.fg('Bands', N.select('bands', [['both', '2.4 + 5 GHz'], ['24', '2.4 GHz only'], ['5', '5 GHz only']], n.bands || 'both')) + '</div><div>' + N.fg('Security', N.select('security', [['wpa2', 'WPA2'], ['wpa2+3', 'WPA2/WPA3'], ['wpa3', 'WPA3']], n.security || 'wpa2')) + '</div></div>' +
      N.check('hidden', n.hidden, 'Hide the name') + N.check('isolate', n.isolate, 'Keep devices on this network apart from each other') + N.check('guest', n.guest, 'Guest network: internet only') + N.check('fast_transition', n.fast_transition, 'Fast roaming (802.11r) on this network'),
      function (f, close, err) {
        var ssid = N.val(f, 'ssid'), key = f.elements.key.value;
        if (!ssid || ssid.length > 32) { err('Give the network a name of 1 to 32 characters.'); return; }
        if (!n.has_key && (key.length < 8 || key.length > 63)) { err('The key needs 8 to 63 characters.'); return; }
        if (key && (key.length < 8 || key.length > 63)) { err('The key needs 8 to 63 characters.'); return; }
        var nb = { ssid: ssid, enabled: N.on(f, 'enabled'), security: N.val(f, 'security'), bands: N.val(f, 'bands'), hidden: N.on(f, 'hidden'), isolate: N.on(f, 'isolate'), guest: N.on(f, 'guest'), fast_transition: N.on(f, 'fast_transition') };
        if (n.id) nb.id = n.id; if (key) nb.key = key;
        var all = nets().map(function (x) { return x.id === n.id && n.id ? nb : netBody(x); }); if (!n.id) all.push(nb);
        var go = all.some(function (x) { return x.enabled; }) ? Promise.resolve(true) : P.confirm({ title: 'Turn Wi-Fi off?', body: 'No network is switched on: this turns Wi-Fi off on this unit.', ok: 'Turn off', danger: true });
        return go.then(function (y) { if (!y) return; return put('Wi-Fi network ' + ssid, { networks: all }).then(function (r) { if (r.ok) { close(); load(true); } else if (!r.cancelled) err(N.why(r)); }); });
      }, { testid: 'wf-save', ok: n.id ? 'Save' : 'Add network', after: function (f) { var b = $('[data-reveal]', f); if (b) b.addEventListener('click', function () { P.api.json('/api/wifi/networks/' + encodeURIComponent(n.id) + '/reveal', { method: 'POST' }).then(function (r) { if (r.ok && r.data) { f.elements.key.type = 'text'; f.elements.key.value = r.data.key; } else P.toast('Could not show the key. ' + N.why(r), { kind: 'bad' }); }); }); } });
  }
  function blockForm() {
    N.drawer('Block a device', 'It is disconnected and cannot join again until unblocked.', N.fg('Device address (MAC)', N.input('mac', '', { mono: 1, ph: 'aa:bb:cc:dd:ee:ff', testid: 'bl-mac' })) + N.fg('Block on', N.select('network', [['', 'every network']].concat(nets().filter(function (n) { return n.id; }).map(function (n) { return [n.id, n.ssid]; })), '')),
      function (f, close, err) { var m = N.val(f, 'mac').toLowerCase(); if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(m)) { err('Write the address like aa:bb:cc:dd:ee:ff.'); return; } return setBlock(m, N.val(f, 'network'), true).then(function (r) { if (r.ok) close(); else if (!r.cancelled) err(N.why(r)); }); }, { testid: 'bl-save', ok: 'Block' });
  }
  function setBlock(mac, network, block) { return N.save((block ? 'Blocked ' : 'Unblocked ') + mac, '/api/wifi/block', 'POST', { mac: mac, network: network || null, block: block }).then(function (r) { if (r.ok) load(true); return r; }); }
  function numBody(f, keys) {
    var b = {}, bad = '';
    keys.forEach(function (fd) {
      var k = fd[0], t = fd[2], e = f.elements[k]; if (!e) return;
      if (t === 'bool') b[k] = !!e.checked; else if (t === 'list') b[k] = list(e.value);
      else if (t === 'num') { var v = e.value.trim(); if (v === '') return; var x = Number(v.replace(',', '.')); if (!isFinite(x)) { bad = fd[1] + ' needs a number.'; return; } b[k] = x; }
      else b[k] = e.value.trim();
    });
    return bad ? { bad: bad } : { body: b };
  }

  function bind() {
    var r = N.root, on = function (sel, fn) { $$(sel, r).forEach(function (b) { b.addEventListener('click', function (e) { fn(b, e); }); }); }, netById = function (id) { return nets().filter(function (x) { return x.id === id; })[0]; };
    $$('.tabs a', r).forEach(function (a) { a.addEventListener('click', function (e) { e.preventDefault(); tab = a.getAttribute('href').slice(1); history.replaceState(null, '', '#' + tab); if (tab === 'survey' && !SV) loadSurvey(false); draw(); }); });
    on('[data-addnet]', function () { netForm(); });
    on('[data-editnet]', function (b) { netForm(netById(b.dataset.editnet)); });
    on('[data-delnet]', function (b) { var n = netById(b.dataset.delnet); N.confirmDelete('the network ' + n.ssid, 'Devices on it are disconnected.').then(function (y) { if (y) put('Removed ' + n.ssid, { networks: nets().filter(function (x) { return x.id !== n.id; }).map(netBody) }).then(function () { load(true); }); }); });
    on('[data-addblock]', blockForm);
    on('[data-unblock]', function (b) { setBlock(b.dataset.unblock, b.dataset.net, false); });
    on('[data-block]', function (b) { var net = netOfIf(b.dataset.if); P.confirm({ title: 'Block ' + b.dataset.block + '?', body: 'It is disconnected and cannot join ' + (net ? 'this network' : 'any network') + ' again until unblocked.', ok: 'Block', danger: true }).then(function (y) { if (y) setBlock(b.dataset.block, net, true); }); });
    on('[data-kick]', function (b) { P.confirm({ title: 'Disconnect ' + b.dataset.kick + '?', body: 'It can join again at once.', ok: 'Disconnect' }).then(function (y) { if (y) N.save('Disconnected ' + b.dataset.kick, '/api/wifi/clients/kick', 'POST', { interface: b.dataset.if, mac: b.dataset.kick }).then(function () { setTimeout(function () { load(true); }, 1500); }); }); });
    $$('[data-steer]', r).forEach(function (c) { c.addEventListener('change', function () { var cur = CFG.steer_exempt || [], m = c.dataset.steer, l = c.checked ? cur.filter(function (x) { return x !== m; }) : cur.filter(function (x) { return x !== m; }).concat([m]); put(c.checked ? m + ' may be steered again' : m + ' is never steered', { steer_exempt: l }).then(function () { load(true); }); }); });
    on('[data-scan]', function (b) { b.classList.add('busy'); loadSurvey(true).then(draw); });
    var rf = $('[data-testid=wifi-radio-form]', r);
    if (rf) rf.addEventListener('submit', function (e) {
      e.preventDefault(); var err = function (m) { var x = $('#radio-err', r); x.textContent = m; x.hidden = !m; x.classList.toggle('show', !!m); }, el = function (k) { return rf.elements[k]; };
      var ch = list(el('chanlist24').value).concat(list(el('chanlist5').value)).filter(function (x) { return !/^\d+$/.test(x); }); if (ch.length) { err('Automatic channel lists take channel numbers separated by spaces.'); return; }
      var nb = numBody(rf, [['coord_min_signal', 'Ignore weaker than', 'num'], ['coord_delay', 'First re-check', 'num'], ['coord_interval', 'Re-check every', 'num'], ['coord_scan_secs', 'Channel scan time', 'num'], ['acs_scans', 'Survey rounds', 'num']]); if (nb.bad) { err(nb.bad); return; }
      var b = nb.body; b.country = el('country').value.trim() || undefined; b.chan24 = el('chan24').value; b.chan5 = el('chan5').value; b.width24 = Number(el('width24').value); b.width5 = Number(el('width5').value); b.txpower24 = el('txpower24').value; b.txpower5 = el('txpower5').value;
      b.chanlist24 = list(el('chanlist24').value).map(Number); b.chanlist5 = list(el('chanlist5').value).map(Number); b.coord_peers = list(el('coord_peers').value); b.coord_quiet = el('coord_quiet').value.trim(); b.names = el('names').value.trim() || 'dhcp';
      b.coord24 = el('coord24').checked; b.coord5 = el('coord5').checked; b.wifi6 = el('wifi6').checked; b.dfs = el('dfs').checked; b.unii4 = el('unii4').checked;
      err(''); N.once($('[type=submit]', rf), function () { return put('Radio settings', b).then(function (x) { if (!x.ok && !x.cancelled) err(N.why(x)); else load(true); }); });
    });
    var tf = $('[data-testid=wifi-tune-form]', r);
    if (tf) tf.addEventListener('submit', function (e) {
      e.preventDefault(); var err = function (m) { var x = $('#tune-err', r); x.textContent = m; x.hidden = !m; x.classList.toggle('show', !!m); }, nb = numBody(tf, TUNE_KEYS);
      if (nb.bad) { err(nb.bad); return; } err('');
      N.once($('[type=submit]', tf), function () { return put('Wi-Fi tuning', nb.body).then(function (x) { if (!x.ok && !x.cancelled) err(N.why(x)); else load(true); }); });
    });
  }

  function loadSurvey(fresh) { return P.api.json('/api/wifi/survey' + (fresh ? '?fresh=true' : '')).then(function (r) { SV = r.ok ? r.data : { note: N.why(r), radios: [] }; }, function () { SV = { note: 'The router did not answer.', radios: [] }; }); }
  function load(force) {
    if (busy) return Promise.resolve(); busy = true;
    return N.many(['/api/wifi', '/api/wifi/clients']).then(function (rs) {
      busy = false;
      if (!rs[0].ok) { N.unavailable('Wi-Fi', rs[0].status === 404 || rs[0].status === 409 || rs[0].status === 501 ? 'This router does not run its own access points here. Networks that come from device segmentation are under Devices › Segmentation (Wi-Fi tab); a guest network is a service: Network › Guest network.' : N.why(rs[0])); return; }
      W = rs[0].data; CL = rs[1].ok && rs[1].data ? (rs[1].data.clients || []) : [];
      if (!W.backend) { N.unavailable('Wi-Fi', 'This unit does not manage Wi-Fi from here. Networks of device segmentation are under Devices › Segmentation (Wi-Fi tab); a guest network is a service: Network › Guest network.'); return; }
      CFG = W.config || {};
      if (!force && ($('[data-testid=drawer],[data-testid$=-drawer],[data-testid=modal]') || (document.activeElement && /INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName) && N.root.contains(document.activeElement)))) return;
      draw();
    }, function () { busy = false; });
  }
  var h = N.hash('networks'); if (['networks', 'devices', 'radios', 'tuning', 'survey'].indexOf(h) >= 0) tab = h;
  load(true).then(function () { if (tab === 'survey') loadSurvey(false).then(draw); }); N.live(load, 10000);
})();
