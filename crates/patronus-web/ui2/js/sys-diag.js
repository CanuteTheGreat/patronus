/* System > Diagnostics (lane F): "Can this router reach X?" in one step, ping and trace, DNS lookup, packet capture
 * (with a download), the internet speed test, the neighbour / route / socket tables, and what the router itself is
 * busy with. Every result is what the router measured just now; nothing is a stored sample. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  var TABS = [['reach', 'Can it reach?'], ['ping', 'Ping & trace'], ['dns', 'DNS lookup'], ['capture', 'Packet capture'], ['speed', 'Speed test'], ['tables', 'Tables'], ['router', 'This router']];
  var tab = (location.hash || '#reach').slice(1); if (!TABS.some(function (t) { return t[0] === tab; })) tab = 'reach';
  var timer = null, ifaces = null;

  function diag(body) { return SYS.send('POST', '/api/system/diag', body, 'the test'); }
  function draw() {
    clearTimeout(timer);
    root.innerHTML = SYS.head('Diagnostics', 'Tests run from the router itself, so they show what the router sees, not what your computer sees.') +
      '<div class="toolbar"><div class="seg" role="tablist">' + TABS.map(function (t) { return '<button role="tab" data-tab="' + t[0] + '" class="' + (tab === t[0] ? 'on' : '') + '" aria-selected="' + (tab === t[0]) + '" data-testid="tab-' + t[0] + '">' + t[1] + '</button>'; }).join('') + '</div></div><div id="pane"></div>';
    $$('[data-tab]', root).forEach(function (b) { b.onclick = function () { tab = b.dataset.tab; history.replaceState(null, '', '#' + tab); draw(); }; });
    ({ reach: reach, ping: ping, dns: dns, capture: capture, speed: speed, tables: tables, router: router })[tab]($('#pane', root));
  }
  var run = function (btn, fn) { btn.classList.add('busy'); btn.disabled = true; return Promise.resolve().then(fn).then(function (v) { btn.classList.remove('busy'); btn.disabled = false; return v; }, function (e) { btn.classList.remove('busy'); btn.disabled = false; throw e; }); };
  var input = function (id, label, ph, extra, hint) { return SYS.field(label, '<input class="in full" id="' + id + '" placeholder="' + esc(ph || '') + '" ' + (extra || '') + ' data-testid="' + id + '">', hint, id); };
  var v = function (id) { var x = $('#' + id, root); return x ? x.value.trim() : ''; };
  var ok = function (s, t) { return '<div class="row" style="gap:8px;padding:6px 0;align-items:flex-start">' + P.pill(s, t[0]) + '<div class="grow">' + t[1] + '</div></div>'; };

  /* ---- can it reach ---- */
  function reach(el) {
    el.innerHTML = SYS.card('route', 'Can this router reach…', '', '<div class="grid g2"><div>' + input('r-host', 'A name or an address', 'example.com or 192.0.2.10', 'maxlength="253" autofocus') + '</div><div>' + input('r-port', 'A TCP port (optional)', '443', 'type="number" min="1" max="65535"', 'Fill it to also check that a service answers.') + '</div></div><button class="btn pri" id="r-go" data-testid="r-go">Check</button><div id="r-out" style="margin-top:14px" data-testid="r-out"></div>' +
      '<div class="hint" style="margin-top:12px">This tests from the router to the target. To see whether the <i>firewall</i> would let one device reach another, use Firewall, Live log and its Why? button.</div>', '', 'reach-card');
    $('#r-go').onclick = function () {
      var host = v('r-host'), port = v('r-port'); if (!host) return SYS.fail(new Error('Type a name or an address first.'));
      var out = $('#r-out'); out.innerHTML = '<div class="muted">Checking…</div>'; var rows = [], verdict = null;
      var show = function () { out.innerHTML = rows.join('') + (verdict ? '<div class="banner ' + verdict[0] + '" style="margin-top:10px">' + verdict[1] + '</div>' : ''); };
      run($('#r-go'), function () {
        var isIp = /^[0-9a-f:.]+$/i.test(host) && /[.:]/.test(host), addr = host;
        var step1 = isIp ? Promise.resolve() : diag({ tool: 'dns', name: host, type: 'A' }).then(function (j) {
          var a = (j.answers || []).filter(function (x) { return /^(A|AAAA)$/.test(x.type); })[0];
          if (!a) { rows.push(ok('bad', ['Name', 'The name <b>' + esc(host) + '</b> has no address (' + esc(j.rcode) + ' from ' + esc(j.server) + '). Check the spelling, or the DNS settings of this router.'])); throw 'stop'; }
          addr = a.data; rows.push(ok('ok', ['Name', '<b>' + esc(host) + '</b> is ' + esc(a.data) + ' (answered by ' + esc(j.server) + ' in ' + j.ms + ' ms)'])); show();
        }, function (e) { rows.push(ok('bad', ['Name', 'The router could not look the name up: ' + esc(e.message)])); throw 'stop'; });
        return step1.then(function () { return diag({ tool: 'ping', target: addr, count: 3 }); }).then(function (j) {
          var good = j.received > 0; rows.push(ok(good ? 'ok' : 'warn', ['Ping', good ? j.received + ' of ' + j.transmitted + ' replies from ' + esc(addr) : 'No reply from ' + esc(addr) + '. Some hosts ignore ping on purpose, so this alone does not mean it is down.'])); show(); return good;
        }, function (e) { rows.push(ok('warn', ['Ping', esc(e.message)])); return false; }).then(function (pinged) {
          if (!port) { verdict = pinged ? ['info', '<b>Yes.</b> ' + esc(host) + ' answers from this router.'] : ['warn', '<b>No answer to ping.</b> Try a port above if you know a service it runs.']; return; }
          return diag({ tool: 'tcp', host: addr, port: +port }).then(function (j) {
            var m = { open: ['ok', 'open: something answered'], closed: ['warn', 'closed: the host answered and refused'], filtered: ['bad', 'filtered: no answer in ' + j.timeout + ' s, usually a firewall dropping it'], unreachable: ['bad', 'unreachable: this router has no route there'] }[j.state] || ['bad', esc(j.state) + ' ' + esc(j.error || '')];
            rows.push(ok(m[0], ['Port ' + port, 'TCP ' + esc(port) + ' on ' + esc(addr) + ' is ' + m[1] + ' (' + j.ms + ' ms)'])); verdict = j.state === 'open' ? ['info', '<b>Yes.</b> The service on port ' + esc(port) + ' answers.'] : j.state === 'closed' ? ['warn', '<b>The host is there but nothing listens on port ' + esc(port) + '.</b>'] : ['warn', '<b>No.</b> Nothing answered on port ' + esc(port) + '. If the host is on another network of yours, a firewall rule may block it.'];
          }, function (e) { rows.push(ok('bad', ['Port ' + port, esc(e.message)])); });
        });
      }).then(show, function (e) { if (e !== 'stop') SYS.fail(e); show(); });
    };
  }

  /* ---- ping and trace ---- */
  function ping(el) {
    el.innerHTML = SYS.card('pulse', 'Ping and traceroute', '', '<div class="grid g2"><div>' + input('p-host', 'Name or address', 'example.com', 'maxlength="253"') + '</div><div>' + SYS.field('Ping how many times', '<input class="in" id="p-n" type="number" min="1" max="10" value="3" style="width:90px">', '', 'p-n') + '</div></div><details><summary class="muted" style="cursor:pointer">More options</summary><div class="grid g2" style="margin-top:8px"><div>' + SYS.field('IP version', '<select class="in" id="p-fam">' + SYS.opts([['auto', 'Automatic'], ['4', 'IPv4'], ['6', 'IPv6']], 'auto') + '</select>', '', 'p-fam') + '</div><div>' + input('p-if', 'Send from port', '(the routing table decides)', 'maxlength="15"') + '</div></div></details><div class="row" style="gap:8px;margin-top:10px"><button class="btn pri" id="p-ping" data-testid="p-ping">Ping</button><button class="btn" id="p-trace" data-testid="p-trace">Trace the route</button></div><div id="p-status" class="muted" style="margin-top:10px" role="status"></div><div class="pre" id="p-out" style="margin-top:6px;max-height:340px;display:none" data-testid="p-out"></div>', '', 'ping-card');
    var go = function (tool) {
      var b = { tool: tool, target: v('p-host') }; if (!b.target) return SYS.fail(new Error('Type a name or an address first.'));
      if (tool === 'ping') b.count = +v('p-n') || 3; else b.max_hops = 15; if (v('p-fam') !== 'auto') b.family = v('p-fam'); if (v('p-if')) b.interface = v('p-if');
      $('#p-status').textContent = 'Running…'; run($(tool === 'ping' ? '#p-ping' : '#p-trace'), function () { return diag(b); }).then(function (j) {
        $('#p-status').textContent = (tool === 'ping' ? (j.received + ' of ' + j.transmitted + ' replies') : 'Route to ' + b.target) + (j.timed_out ? ' (stopped at the time limit)' : '');
        var o = $('#p-out'); o.style.display = ''; o.textContent = (j.output || []).join('\n');
      }, function (e) { $('#p-status').textContent = (tool === 'ping' ? 'Ping' : 'Trace') + ' did not run: ' + e.message; SYS.fail(e, tool === 'ping' ? 'Ping' : 'Trace'); });
    };
    $('#p-ping').onclick = function () { go('ping'); }; $('#p-trace').onclick = function () { go('traceroute'); };
  }

  /* ---- dns ---- */
  function dns(el) {
    el.innerHTML = SYS.card('search', 'DNS lookup', '', '<div class="grid g2"><div>' + input('d-name', 'Name (or an address for a reverse lookup)', 'example.com', 'maxlength="253"') + '</div><div>' + SYS.field('Record', '<select class="in" id="d-type">' + SYS.opts(['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'SRV', 'CAA', 'PTR'].map(function (x) { return [x, x]; }), 'A') + '</select>', '', 'd-type') + '</div></div>' + input('d-srv', 'Ask this server (optional)', "(the router's own resolver)", '', 'Ask 1.1.1.1 to compare with what the router\'s resolver says.') + '<button class="btn pri" id="d-go" data-testid="d-go">Look up</button><div id="d-status" class="muted" style="margin-top:10px" role="status"></div><div id="d-out"></div>', '', 'dns-card');
    $('#d-go').onclick = function () {
      var b = { tool: 'dns', name: v('d-name'), type: v('d-type') }; if (!b.name) return SYS.fail(new Error('Type a name first.')); if (v('d-srv')) b.server = v('d-srv');
      run($('#d-go'), function () { return diag(b); }).then(function (j) {
        $('#d-status').textContent = j.rcode + ' from ' + j.server + ' in ' + j.ms + ' ms' + (j.authenticated_data ? ' (DNSSEC validated)' : '') + (j.truncated ? ' (truncated)' : '');
        var l = (j.answers || []).concat(j.authority || []);
        $('#d-out').innerHTML = l.length ? '<div class="tw"><table class="stack"><thead><tr><th>Name</th><th>Type</th><th>TTL</th><th>Data</th></tr></thead><tbody>' + l.map(function (a) { return '<tr><td class="mono">' + esc(a.name) + '</td><td>' + esc(a.type) + '</td><td>' + esc(a.ttl) + '</td><td class="mono">' + esc(a.data) + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="muted">No records. ' + esc(j.rcode) + ' means ' + (j.rcode === 'NXDOMAIN' ? 'the name does not exist.' : 'the server had no data of that type.') + '</div>';
        P.table.label($('#d-out'));
      }, function (e) { $('#d-status').textContent = ''; SYS.fail(e, 'Lookup'); });
    };
  }

  /* ---- capture ---- */
  function capture(el) {
    var draw2 = function (names) {
      el.innerHTML = SYS.card('eye', 'Packet capture', '', '<p class="muted">Looks at the packets crossing one port of this router, for at most 500 packets or 30 seconds. Leave a box empty to match everything.</p><div class="grid g2"><div>' + SYS.field('Port', names.length ? '<select class="in" id="c-if" data-testid="c-if">' + SYS.opts(names.map(function (n) { return [n, n]; }), names[0]) + '</select>' : '<input class="in" id="c-if" maxlength="15" placeholder="eth1">', '', 'c-if') + '</div><div>' + SYS.field('Protocol', '<select class="in" id="c-proto">' + SYS.opts([['', 'Any'], ['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP'], ['icmp6', 'ICMPv6'], ['arp', 'ARP']], '') + '</select>', '', 'c-proto') + '</div><div>' + input('c-host', 'Only this address', '192.168.1.10') + '</div><div>' + SYS.field('Only this port', '<input class="in" id="c-port" type="number" min="1" max="65535" style="width:110px">', '', 'c-port') + '</div><div>' + SYS.field('Stop after packets', '<input class="in" id="c-n" type="number" min="1" max="500" value="50" style="width:110px">', '', 'c-n') + '</div><div>' + SYS.field('Stop after seconds', '<input class="in" id="c-s" type="number" min="1" max="30" value="10" style="width:110px">', '', 'c-s') + '</div></div><div class="row" style="gap:8px"><button class="btn pri" id="c-go" data-testid="c-go">Capture</button><button class="btn" id="c-pcap" data-testid="c-pcap" title="Runs the capture again and saves the raw file, which Wireshark opens">Capture and save as .pcap</button><button class="btn" id="c-dl" hidden data-testid="c-dl">' + ic('download', 'sm') + 'Download as text</button></div><div id="c-status" class="muted" style="margin-top:10px" role="status"></div><div class="pre" id="c-out" style="margin-top:6px;max-height:420px;display:none;white-space:pre-wrap" data-testid="c-out"></div><div class="hint">Packets are shown as readable lines. "Capture and save as .pcap" saves the raw file for Wireshark; the text download keeps what you see here.</div>', '', 'capture-card');
      var last = '';
      var request = function () { var b = { interface: v('c-if') }; if (!b.interface) throw new Error('Choose a port.'); if (v('c-proto')) b.proto = v('c-proto'); if (v('c-host')) b.host = v('c-host'); ['port', 'n', 's'].forEach(function (k) { if (v('c-' + k)) b[{ port: 'port', n: 'count', s: 'seconds' }[k]] = +v('c-' + k); }); return b; };
      $('#c-pcap').onclick = function () {
        var b; try { b = request(); } catch (e) { return SYS.fail(e); }
        $('#c-status').textContent = 'Capturing for up to ' + (b.seconds || 10) + ' s…'; var btn = $('#c-pcap'); btn.classList.add('busy'); btn.disabled = true;
        fetch('/api/v1/ui/system/capture.pcap', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) }).then(function (r) {
          if (!r.ok) return r.json().catch(function () { return {}; }).then(function (j) { throw new Error(j.error || 'Refused (HTTP ' + r.status + ')'); });
          return r.blob().then(function (bl) { var a = document.createElement('a'); a.href = URL.createObjectURL(bl); a.download = 'capture-' + b.interface + '.pcap'; document.body.appendChild(a); a.click(); a.remove(); $('#c-status').textContent = 'Saved capture-' + b.interface + '.pcap (' + P.bytes(bl.size) + ').'; });
        }).catch(function (e) { $('#c-status').textContent = 'Capture did not run: ' + e.message; SYS.fail(e, 'Capture'); }).then(function () { btn.classList.remove('busy'); btn.disabled = false; });
      };
      $('#c-go').onclick = function () {
        var b = { interface: v('c-if') }; if (!b.interface) return SYS.fail(new Error('Choose a port.')); if (v('c-proto')) b.proto = v('c-proto'); if (v('c-host')) b.host = v('c-host'); ['port', 'n', 's'].forEach(function (k) { if (v('c-' + k)) b[{ port: 'port', n: 'count', s: 'seconds' }[k]] = +v('c-' + k); });
        $('#c-status').textContent = 'Capturing for up to ' + (b.seconds || 10) + ' s…'; $('#c-dl').hidden = true;
        run($('#c-go'), function () { return SYS.send('POST', '/api/system/capture', b, 'the capture'); }).then(function (j) {
          $('#c-status').textContent = j.count + ' packet' + (j.count === 1 ? '' : 's') + ' on ' + j.interface + (j.filter ? ' (filter: ' + j.filter + ')' : '') + (j.truncated ? ', stopped at the packet limit' : '');
          last = (j.packets || []).join('\n'); var o = $('#c-out'); o.style.display = ''; o.textContent = last || '(no packets in that time)'; $('#c-dl').hidden = !last;
        }, function (e) { $('#c-status').textContent = 'Capture did not run: ' + e.message; SYS.fail(e, 'Capture'); });
      };
      $('#c-dl').onclick = function () { var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([last], { type: 'text/plain' })); a.download = 'capture-' + v('c-if') + '.txt'; document.body.appendChild(a); a.click(); a.remove(); };
    };
    if (ifaces) return draw2(ifaces);
    P.api.json('/api/interfaces').then(function (r) { var dv = r.ok && r.data && Array.isArray(r.data.devices) ? r.data.devices : []; ifaces = dv.filter(function (i) { return i.name && i.name !== 'lo'; }).map(function (i) { return i.name; }); draw2(ifaces); });
  }

  /* ---- speed test ---- */
  function speed(el) {
    var mb = function (b) { return b == null ? '—' : (b / 1e6).toFixed(b < 1e7 ? 2 : 1) + ' Mb/s'; };
    var load = function () {
      SYS.get('/api/system/speedtest').then(function (j) {
        var s = j.settings, last = j.results[0];
        el.innerHTML = SYS.card('bolt', 'Internet speed test', j.running ? P.pill('info', 'running') : '', '<p class="muted">Measures delay, download and upload from the router to a test server (about ' + Math.round(s.bytes_down / 1e6) + ' MB down and ' + Math.round(s.bytes_up / 1e6) + ' MB up). On a metered connection, keep the schedule off.</p>' + (last ? '<div class="hero" style="margin-bottom:12px" data-testid="st-last"><div class="ico">' + ic(last.ok ? 'check' : 'alert', 'lg') + '</div><div><h2>' + (last.ok ? mb(last.down_bps) + ' down · ' + mb(last.up_bps) + ' up' : 'The last test failed') + '</h2><div class="muted">' + (last.ok ? 'Delay ' + last.latency_ms + ' ms · ' : esc(last.error || '') + ' · ') + esc(SYS.when(last.ts)) + (last.trigger === 'schedule' ? ' (scheduled)' : '') + '</div></div></div>' : '') + '<div class="row" style="gap:8px"><button class="btn pri" id="st-run"' + SYS.dis + ' data-testid="st-run">' + ic('play', 'sm') + 'Run the test</button><span class="sp"></span><button class="btn ghost" id="st-set"' + SYS.dis + '>Settings…</button></div><div id="st-status" class="muted" role="status" style="margin-top:8px"></div>' +
          (j.results.length ? '<div class="tw" style="margin-top:10px"><table class="stack" data-testid="st-table"><thead><tr><th>When</th><th class="num">Down</th><th class="num">Up</th><th class="num">Delay</th><th>Server</th><th>Result</th></tr></thead><tbody>' + j.results.map(function (r) { return '<tr><td>' + esc(SYS.when(r.ts)) + (r.trigger === 'schedule' ? ' <span class="faint">(scheduled)</span>' : '') + '</td><td class="num">' + mb(r.down_bps) + '</td><td class="num">' + mb(r.up_bps) + '</td><td class="num">' + (r.latency_ms == null ? '—' : r.latency_ms + ' ms') + '</td><td>' + esc(r.server || '') + '</td><td>' + (r.ok ? P.pill('ok', 'ok') : P.pill('bad', esc(r.error || 'failed'))) + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="hint" style="margin-top:8px">No speed test has run yet.</div>'), '', 'speed-card');
        P.table.label(el);
        $('#st-run').onclick = function () { $('#st-status').textContent = 'Testing (up to a minute)…'; run($('#st-run'), function () { return SYS.send('POST', '/api/system/speedtest', null, 'the test'); }).then(function (r) { if (!r.ok) SYS.fail(new Error(r.error || 'failed'), 'Speed test'); load(); }, function (e) { SYS.fail(e, 'Speed test'); load(); }); };
        $('#st-set').onclick = function () {
          var h = SYS.drawer('Speed test settings', SYS.field('Download address ({bytes} = size)', '<input class="in full mono" id="s-d" value="' + esc(s.down_url) + '">', '', 's-d') + SYS.field('Upload address (empty = no upload test)', '<input class="in full mono" id="s-u" value="' + esc(s.up_url) + '">', '', 's-u') + '<div class="grid g2"><div>' + SYS.field('Download bytes', '<input class="in" type="number" id="s-bd" value="' + s.bytes_down + '">', '', 's-bd') + '</div><div>' + SYS.field('Upload bytes', '<input class="in" type="number" id="s-bu" value="' + s.bytes_up + '">', '', 's-bu') + '</div></div>' + SYS.field('Run on a schedule every (hours, 0 = only when I press the button)', '<input class="in" type="number" id="s-i" min="0" max="168" value="' + s.interval_hours + '" style="width:110px">', '', 's-i'), 'Save', function () {
            return SYS.stage('/api/system/speedtest/settings', { method: 'PUT', body: { down_url: SYS.val(h.el, 's-d'), up_url: SYS.val(h.el, 's-u'), bytes_down: +SYS.val(h.el, 's-bd'), bytes_up: +SYS.val(h.el, 's-bu'), interval_hours: +SYS.val(h.el, 's-i') }, label: 'Speed test settings', what: 'the settings', done: 'Speed test settings saved' }).then(load);
          }, { testid: 'st-drawer' });
        };
      }, function (e) { SYS.err(el, e, load); });
    };
    load();
  }

  /* ---- tables ---- */
  function tables(el) {
    el.innerHTML = '<div id="t-nb"></div><div id="t-rt"></div><div id="t-sk"></div>';
    var card = function (id, title, body, tid) { $(id).innerHTML = SYS.card('list', title, '', body, '<button class="btn sm" data-r="' + id + '">' + ic('refresh', 'sm') + 'Refresh</button>', tid); $('[data-r="' + id + '"]').onclick = function () { fill(id); }; };
    var fill = function (id) {
      if (id === '#t-nb') diag({ tool: 'neighbors' }).then(function (j) { card(id, 'Neighbours (ARP and NDP)', j.neighbors.length ? '<div class="tw"><table class="stack" data-testid="nb-table"><thead><tr><th>Address</th><th>MAC</th><th>Port</th><th>State</th></tr></thead><tbody>' + j.neighbors.map(function (n) { return '<tr><td class="mono">' + esc(n.address) + (n.router ? ' ' + P.pill('info', 'router') : '') + '</td><td class="mono">' + esc(n.mac || '—') + '</td><td>' + esc(n.device) + '</td><td>' + esc(n.state) + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="muted">No neighbours.</div>', 'nb-card'); P.table.label(el); }, function (e) { card(id, 'Neighbours (ARP and NDP)', P.errorState('Could not read', e.message), 'nb-card'); });
      else if (id === '#t-rt') diag({ tool: 'routes' }).then(function (j) { card(id, 'Routing tables', '<div class="pre" style="max-height:340px" data-testid="routes-out">' + esc(['# IPv4'].concat(j.ipv4, ['', '# IPv6'], j.ipv6, ['', '# IPv4 rules'], j.rules4, ['', '# IPv6 rules'], j.rules6).join('\n')) + '</div><div class="hint">All tables except the kernel\'s local one, then the policy rules.</div>', 'rt-card'); }, function (e) { card(id, 'Routing tables', P.errorState('Could not read', e.message), 'rt-card'); });
      else diag({ tool: 'sockets' }).then(function (j) { card(id, 'Listening sockets', '<div class="pre" style="max-height:340px" data-testid="sockets-out">' + esc(j.command + '\n\n' + j.sockets.join('\n')) + '</div>', 'sk-card'); }, function (e) { card(id, 'Listening sockets', P.errorState('Could not read', e.message), 'sk-card'); });
    };
    ['#t-nb', '#t-rt', '#t-sk'].forEach(fill);
  }

  /* ---- this router (activity) ---- */
  function router(el) {
    var sort = 'cpu', limit = 25, daemon = '';
    var fmt = function (b) { return P.bytes(b); };
    el.innerHTML = '<div id="act"></div>';
    var go = function () {
      fetch('/api/v1/system/activity?sort=' + sort + '&order=desc&limit=' + limit + (daemon ? '&daemon=' + encodeURIComponent(daemon) : ''), { credentials: 'same-origin' }).then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || r.status); return j; }); }).then(function (j) {
        if (tab !== 'router') return;
        var box = $('#act'); if (!box) return;
        if (!j.ready) { box.innerHTML = '<div class="muted">Taking the first measurements…</div>'; timer = setTimeout(go, 1000); return; }
        var used = j.memory.total - j.memory.available;
        box.innerHTML = '<div class="hero" data-testid="act-hero"><div class="ico">' + ic('pulse', 'lg') + '</div><div><h2>' + j.cpu_percent.toFixed(0) + '% busy</h2><div class="muted">' + j.cpus + (j.cpus === 1 ? ' processor' : ' processors') + ', measured over ' + j.interval_secs.toFixed(1) + ' s · ' + j.process_count + (j.process_count === 1 ? ' process' : ' processes') + '</div></div><span class="sp"></span><div class="mini" title="Load averages over 1, 5 and 15 minutes"><b>' + j.load.one.toFixed(2) + '</b><span>load · ' + j.load.five.toFixed(2) + ' · ' + j.load.fifteen.toFixed(2) + '</span></div><div class="mini"><b>' + (j.memory.total ? Math.round(used * 100 / j.memory.total) : 0) + '%</b><span>memory · ' + fmt(used) + ' of ' + fmt(j.memory.total) + '</span></div></div><div style="height:16px"></div>' +
          SYS.card('server', 'Services of the router', j.daemons.length + ' running', j.daemons.length ? '<div class="tw"><table class="stack"><thead><tr><th>Service</th><th>Does</th><th class="num">Processes</th><th class="num">CPU</th><th class="num">Memory</th><th class="num">Threads</th></tr></thead><tbody>' + j.daemons.map(function (d) { return '<tr><td class="mono">' + esc(d.name) + '</td><td>' + esc(d.description) + '</td><td class="num">' + d.processes + '</td><td class="num">' + d.cpu_percent.toFixed(1) + '%</td><td class="num">' + fmt(d.rss_bytes) + '</td><td class="num">' + d.threads + '</td></tr>'; }).join('') + '</tbody></table></div>' : '<div class="muted">None of the services Patronus manages are running.</div>', '', 'daemons-card') +
          SYS.card('list', 'Busiest processes', 'updated every ' + (j.sample_every_secs || 3) + ' s', '<div class="toolbar"><label class="muted">Sort by <select class="in" id="a-sort">' + SYS.opts([['cpu', 'CPU'], ['memory', 'Memory'], ['pid', 'Process number'], ['name', 'Name']], sort) + '</select></label><label class="muted">Show <select class="in" id="a-lim">' + SYS.opts([[10, 10], [25, 25], [50, 50], [100, 100]], limit) + '</select></label><label class="muted">Only <select class="in" id="a-d"><option value="">all processes</option>' + j.daemons.map(function (d) { return '<option' + (d.name === daemon ? ' selected' : '') + '>' + esc(d.name) + '</option>'; }).join('') + '</select></label></div><div class="tw"><table class="stack dense" data-testid="proc-table"><thead><tr><th class="num">PID</th><th>User</th><th>Process</th><th class="num">CPU</th><th class="num">Memory</th><th>State</th><th>Command</th></tr></thead><tbody>' + j.processes.map(function (p) { return '<tr><td class="num">' + p.pid + '</td><td>' + esc(p.user) + '</td><td class="mono">' + esc(p.name) + '</td><td class="num">' + p.cpu_percent.toFixed(1) + '%</td><td class="num">' + fmt(p.rss_bytes) + '</td><td>' + esc(p.state) + '</td><td class="mono trunc" style="max-width:360px" title="' + esc(p.command) + '">' + esc(p.command) + '</td></tr>'; }).join('') + '</tbody></table></div><div class="hint">Showing ' + j.processes.length + ' of ' + j.matched + '.</div>', '', 'proc-card');
        P.table.label(box);
        $('#a-sort').onchange = function (e) { sort = e.target.value; go(); }; $('#a-lim').onchange = function (e) { limit = +e.target.value; go(); }; $('#a-d').onchange = function (e) { daemon = e.target.value; go(); };
        clearTimeout(timer); timer = setTimeout(go, Math.max(2000, (j.sample_every_secs || 3) * 1000));
      }, function (e) { var box = $('#act'); if (box) SYS.err(box, e, go); });
    };
    go();
  }

  SYS.actions([
    { title: 'Can the router reach a host or port?', icon: 'pulse', words: 'test reach ping port tcp dns', href: '/system/diagnostics#reach' },
    { title: 'Ping or trace a route', icon: 'route', words: 'ping traceroute trace', href: '/system/diagnostics#ping' },
    { title: 'Capture packets', icon: 'eye', words: 'tcpdump pcap sniff capture', href: '/system/diagnostics#capture' },
    { title: 'Run an internet speed test', icon: 'bolt', words: 'speed test bandwidth download upload', href: '/system/diagnostics#speed' },
    { title: 'See what the router is busy with', icon: 'pulse', words: 'processes cpu memory load activity daemons', href: '/system/diagnostics#router' },
    { title: 'Look up a DNS name', icon: 'search', words: 'dns lookup dig nslookup', href: '/system/diagnostics#dns' }
  ]);
  window.addEventListener('hashchange', function () { var t = (location.hash || '#reach').slice(1); if (TABS.some(function (x) { return x[0] === t; })) { tab = t; draw(); } });
  draw(); SYS.loaded(root);
})();
