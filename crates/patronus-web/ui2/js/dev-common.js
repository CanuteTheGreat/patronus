/* Lane E shared helpers (Devices and Traffic pages): boot data, section tabs, one place that turns a failed request
 * into a sentence, device icons, byte and rate formatting. Loaded before every dev-*.js and trf-*.js page script. */
(function () {
  'use strict';
  var P = PK, esc = P.esc, ic = P.ic, $ = P.$;
  var D = window.DEV = {};
  D.boot = function (id) { var el = document.getElementById(id + '-boot'); try { return el ? JSON.parse(el.textContent) : {}; } catch (e) { return {}; } };
  /** the page's mount point; it stays aria-busy until the page script first draws into it */
  D.root = function (id) { var r = document.getElementById(id); if (r && window.MutationObserver) { var mo = new MutationObserver(function () { r.removeAttribute('aria-busy'); mo.disconnect(); }); mo.observe(r, { childList: true }); } return r; };
  /** head(section, title, sub, actionsHtml, boot) -> the page head. The section tabs are drawn by the frame itself. */
  D.head = function (section, title, sub, acts) { return P.pageHead(title, sub, acts); };
  D.can = function (boot) { return !!(boot && boot.can_modify); };
  /** say(res, what) -> one sentence for a failed request: what went wrong and what to do next */
  D.say = function (r, what) {
    if (r.network) return 'Could not reach the router to ' + what + '. Check that you are still connected, then try again.';
    if (r.status === 401) return 'Your session ended. Sign in again, then ' + what + '.';
    if (r.status === 403) return 'Your account can look but not change things, so it cannot ' + what + '. Ask an administrator.';
    var m = r.data && (r.data.error || r.data.message); if (m) return 'Could not ' + what + ': ' + String(m).replace(/^Invalid /, 'invalid ') + '.';
    return 'Could not ' + what + ' (the router answered ' + r.status + '). Try again; if it keeps happening, look in System > Logs.';
  };
  D.fail = function (r, what) { PK.toast(D.say(r, what), { kind: 'bad' }); };
  D.get = function (url) { return P.api.json(url); };
  D.bytes = P.bytes;
  D.bps = function (b) { var bits = (+b || 0) * 8; if (bits >= 1e9) return P.fmt(bits / 1e9) + ' Gb/s'; if (bits >= 1e6) return P.fmt(bits / 1e6) + ' Mb/s'; if (bits >= 1e3) return P.fmt(bits / 1e3) + ' kb/s'; return Math.round(bits) + ' b/s'; };
  D.when = function (sec) { if (!sec) return ''; return new Date(sec * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }); };
  D.icon = function (d) { var k = d.kind, n = (d.name || '').toLowerCase(); if (k === 'wifi') return 'wifi'; if (/phone|pixel|iphone|android|galaxy/.test(n)) return 'phone'; return 'laptop'; };
  D.dot = function (d) { return d['new'] ? 'warn' : d.online ? 'online' : 'off'; };
  /** inline rename: click the name, type, Enter saves, Esc leaves it. cb(newName) after a saved change. */
  D.rename = function (mac, cur, cb, anchor) {
    var inp = document.createElement('input'); inp.className = 'in'; inp.value = cur; inp.setAttribute('aria-label', 'Device name'); inp.dataset.testid = 'rename-input'; inp.style.cssText = 'height:26px;width:200px;max-width:60vw';
    anchor.replaceWith(inp); inp.focus(); inp.select(); var done = false;
    function finish(save) {
      if (done) return; done = true; var v = inp.value.trim();
      if (!save || v === cur) { cb(null); return; }
      P.stage('/api/v1/ui/dev/devices/' + encodeURIComponent(mac) + '/name', { method: 'PUT', body: { name: v }, label: 'Rename device to ' + (v || 'its own name'), done: v ? 'Renamed to ' + v : 'Name cleared: the router uses what the device calls itself' }).then(function (r) { if (!r.ok) { D.fail(r, 'rename this device'); cb(null); } else cb(v); });
    }
    inp.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); finish(true); } else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finish(false); } });
    inp.addEventListener('blur', function () { finish(true); });
  };
  D.err = function (root, what, again) { root.innerHTML = P.errorState('Could not load ' + what, 'The router did not answer, or answered with an error. Nothing was changed.', '<button class="btn" data-again>Try again</button>'); var b = $('[data-again]', root); if (b) b.onclick = again; };
})();
