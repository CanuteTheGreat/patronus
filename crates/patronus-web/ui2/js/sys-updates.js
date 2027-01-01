/* System > Updates (lane F): the version that runs, whether a newer one exists, check and install with live
 * progress, the update channel, what an update did to the configuration files (and putting them back), and the
 * firmware card on units that run from a flash image. Nothing is installed without a button press. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  var S = { up: null, ch: null, set: null, draft: null, merge: null, fw: null, feed: null }, stopPoll = null;

  function load() {
    SYS.loading(root);
    var soft = function (u) { return P.api.json(u).then(function (r) { return r.ok ? r.data : null; }); };
    return SYS.get('/api/system/updates').then(function (up) {
      return Promise.all([soft('/api/system/updates/channel'), soft('/api/system/config-merge'), soft('/api/system/firmware'), soft('/api/system/updates/settings')]).then(function (a) {
        S.up = up; S.ch = a[0]; S.merge = a[1]; S.fw = a[2] && a[2].available ? a[2] : null; S.set = a[3]; S.draft = a[3] ? draftOf(a[3]) : null; SYS.loaded(root); draw(); watch();
      });
    }, function (e) { SYS.err(root, e, load); });
  }
  function job() { return S.up && S.up.job || { state: 'none' }; }
  function pend() { return S.up && S.up.last_check || { pending: [] }; }

  function hero() {
    var u = S.up, j = job(), lc = pend(), p = lc.patronus, run = j.state === 'running';
    var kind = '', title, sub;
    if (!u.portage) { title = 'Patronus ' + u.version; sub = 'This unit is not updated from the web page: it has no package manager (Portage).' + (S.fw ? ' It runs from a flash image; see Firmware below.' : ' ' + (u.note || '')); kind = 'warn'; }
    else if (run) { title = 'Working: ' + (j.kind === 'check' ? 'looking for updates' : 'installing ' + (j.scope === 'world' ? 'everything' : 'Patronus')); sub = 'Started ' + SYS.when(j.started_at) + '. You can leave this page; the router keeps going.'; }
    else if (p) { title = 'Patronus ' + esc(p.version) + ' is available'; sub = 'You run ' + u.version + '. Checked ' + SYS.when(lc.checked_at) + '.'; kind = 'warn'; }
    else if (lc.checked_at) { title = 'Patronus is up to date'; sub = 'You run ' + u.version + '. Last checked ' + SYS.when(lc.checked_at) + (lc.pending.length ? ', and ' + lc.pending.length + ' other package' + (lc.pending.length > 1 ? 's have' : ' has') + ' updates.' : '.'); }
    else { title = 'Patronus ' + u.version; sub = 'Not checked for updates yet. Press Check now.'; }
    var btn = '';
    if (u.portage) btn = '<button class="btn" data-act="check"' + (run ? ' disabled' : SYS.dis) + ' data-testid="check-now">' + ic('refresh', 'sm') + 'Check now</button>' +
      '<button class="btn pri" data-act="apply-patronus"' + (run || !p ? ' disabled' : SYS.dis) + ' data-testid="install-patronus" title="' + (p ? 'Installs even if the policy would not do it by itself.' : 'Nothing newer found. Check first.') + '">' + ic('download', 'sm') + 'Update now' + (p ? ' to ' + esc(p.version) : '') + '</button>';
    return '<div class="hero ' + kind + '" data-testid="update-hero"><div class="ico">' + ic(kind ? 'alert' : 'check', 'lg') + '</div><div><h2>' + title + '</h2><div class="muted">' + esc(sub) + '</div></div><span class="sp"></span>' + btn + '</div>';
  }
  function jobCard() {
    var j = job(); if (j.state === 'none') return '';
    var cls = j.state === 'ok' ? 'ok' : j.state === 'running' ? 'info' : 'bad', words = { ok: 'Finished', running: 'Running', failed: 'Failed', interrupted: 'Stopped before it finished' }[j.state] || j.state;
    var what = j.kind === 'check' ? 'Check for updates' : (j.scope === 'world' ? 'Update everything' : 'Update Patronus');
    var after = '';
    if (j.state === 'failed' || j.state === 'interrupted') after = '<div class="banner bad" style="margin-top:10px">' + ic('alert', 'sm') + '<span><b>It did not work' + (j.exit_code != null ? ' (exit code ' + j.exit_code + ')' : '') + '.</b> Nothing half-installed is left on purpose: the package manager stops before it changes anything it could not finish. Read the last lines below, fix what they name (often disk space or no internet), and press Check now again.</span></div>';
    else if (j.state === 'ok' && j.kind !== 'check') after = '<div class="banner info" style="margin-top:10px">' + ic('check', 'sm') + '<span><b>Installed.</b> Services restart on their own. If the web page does not come back in a minute, the Power page has Restart.</span></div>';
    return SYS.card('log', what, P.pill(cls, words) + ' ' + esc(SYS.when(j.started_at)), '<div class="pre" id="joblog" style="max-height:260px;margin-top:6px" data-testid="job-log">' + esc(SYS.plain(j.log_tail) || '(no output yet)') + '</div>' + after, '', 'job-card');
  }
  function pendingCard() {
    var lc = pend(), list = lc.pending || []; if (!S.up.portage || !lc.checked_at) return '';
    var rows = list.map(function (x) { return '<tr><td class="mono">' + esc(x.atom) + '</td><td>' + esc(x.from || '(new)') + ' → <b>' + esc(x.version) + '</b></td><td>' + esc({ N: 'New', U: 'Upgrade', D: 'Downgrade', R: 'Rebuild' }[x.kind] || x.kind) + '</td></tr>'; }).join('');
    var acts = list.length ? '<button class="btn" data-act="apply-world"' + (job().state === 'running' ? ' disabled' : SYS.dis) + ' data-testid="install-world">Update everything (' + list.length + ')</button>' : '';
    return SYS.card('list', 'What a check found', 'checked ' + esc(SYS.when(lc.checked_at)), list.length ? '<div class="tw"><table class="stack" data-testid="pending-table"><thead><tr><th>Package</th><th>Version</th><th>Kind</th></tr></thead><tbody>' + rows + '</tbody></table></div><div class="hint" style="margin-top:8px"><b>Update now</b> only replaces Patronus. <b>Update everything</b> also updates the rest of the system and can take a long time.</div>' : P.empty('check', 'Nothing to update', 'Every package is at the newest version in the track you follow.'), acts, 'pending-card');
  }
  var NONE_WARN = 'Nothing is installed and nothing is checked automatically. Check and Update still work when you press them. Security fixes will not arrive.';
  var RESULT = { none: 'No automatic update has run yet', updated: 'Updated', 'up-to-date': 'Up to date', ok: 'Done', skipped: 'Skipped', failed: 'Failed', 'rolled-back': 'Rolled back' };
  function draftOf(v) { var s = v.settings; return { track: s.track, policy: s.policy, ws: s.window_start, we: s.window_end, restart: !!s.restart_in_window }; }
  function dirty() {
    var v = S.set, d = S.draft; if (!v || !d) return false; var s = v.settings;
    return d.track !== s.track || d.policy !== s.policy || d.ws !== s.window_start || d.we !== s.window_end || d.restart !== !!s.restart_in_window;
  }
  function trackOf(v, id) { return (v.tracks || []).filter(function (t) { return t.track === id; })[0]; }
  // the newest version on each track, plainly (a track with nothing says why), the same words as `patronus update status`
  function newestWords(v) {
    return (v.tracks || []).map(function (t) { return t.label + ': ' + (t.available ? t.version + ' (' + t.date + ')' : 'none' + (t.unavailable_note ? ' (' + t.unavailable_note + ')' : '')); }).join(' · ');
  }
  function followWords(v) {
    var eff = trackOf(v, v.effective_track), lab = eff ? eff.label : v.effective_track;
    return lab + (v.track_note ? '. ' + v.track_note : (v.effective_track === v.settings.track ? '' : ''));
  }
  function statusCard() {
    var v = S.set; if (!v) return '';
    var st = v.status, inst = v.installed_info;
    var res = RESULT[st.last_result] || st.last_result;
    var rows = [['Installed', inst ? 'Patronus ' + inst.version + ' (series ' + inst.series + ')' : 'unknown'],
      ['Newest on each track', newestWords(v)],
      ['Following', followWords(v)],
      ['Newer version', v.why_not_installed || ''],
      ['Last check', st.last_check ? SYS.when(st.last_check) : 'never'],
      ['Last result', res + (st.message ? ': ' + st.message : '')],
      ['Next run', st.next_run],
      [st.reboot_word === 'restart' ? 'Restart needed' : 'Reboot needed', st.reboot_needed ? 'Yes: the new version is installed, the running one is the old one.' : 'No']];
    if (st.ha_note) rows.push(['High availability', st.ha_note]);
    var rb = '';
    if (st.rolled_back) {
      rb = '<div class="banner bad" style="margin-bottom:12px" data-testid="rolled-back">' + ic('alert', 'sm') + '<span><b>The last automatic update was rolled back.</b> ' + esc(st.to_version ? 'Version ' + st.to_version + ' did not stay' : 'The new version did not stay') + (st.from_version ? '; the router is back on ' + esc(st.from_version) : '') + '. After it was installed, this got worse:' +
        '<ul style="margin:6px 0 0 18px;padding:0" data-testid="regressions">' + ((st.regressions || []).length ? st.regressions.map(function (r) { return '<li><b>' + esc(r.what) + '</b>: ' + esc(r.detail) + '</li>'; }).join('') : '<li>' + esc(st.message || 'the checks did not pass') + '</li>') + '</ul></span></div>';
    }
    return SYS.card('check', 'Status', 'what the updater did and will do', rb + SYS.kvs(rows), '', 'status-card');
  }
  function settingsCard() {
    var v = S.set; if (!v) return '';
    var d = S.draft, s = v.settings, emb = v.embedded;
    var offered = (v.tracks || []).filter(function (t) { return t.available; });
    var trk = offered.length ? offered.map(function (t) {
      var sel = t.track === d.track;
      return '<label class="opt ' + (sel ? 'on' : '') + '"><input type="radio" name="trk" value="' + esc(t.track) + '"' + (sel ? ' checked' : '') + SYS.dis + ' data-testid="track-' + esc(t.track) + '"><div><b>' + esc(t.label) + '</b> <span class="muted">(' + esc(t.describe) + ')</span><div class="hint">Newest: <b>' + esc(t.version) + '</b>, ' + esc(t.date) + '</div></div></label>';
    }).join('') : '<div class="muted" data-testid="no-tracks">' + (v.checked ? 'No track has a version for this router yet.' : 'Not checked yet. Press Check now to find out which tracks exist for this router.') + '</div>';
    var stable = trackOf(v, 'stable'), notes = '';
    if (v.checked && stable && !stable.available) notes += '<div class="hint" data-testid="no-stable">' + esc(stable.unavailable_note) + '. Only tracks that have something for this router are offered.</div>';
    if (v.track_note && d.track === s.track) notes += '<div class="banner info" style="margin-top:8px" data-testid="track-following">' + ic('alert', 'sm') + '<span>' + esc(v.track_note) + '</span></div>';
    else if (v.checked && !v.selected_track_available && d.track === s.track) notes += '<div class="banner warn" style="margin-top:8px" data-testid="track-missing">' + ic('alert', 'sm') + '<span>The ' + esc(s.track) + ' track has no version for this router at the moment, so nothing is installed from it.</span></div>';
    var cur = trackOf(v, d.track);
    if (cur && cur.behind_note) notes += '<div class="banner info" style="margin-top:8px" data-testid="track-behind">' + ic('alert', 'sm') + '<span>' + esc(cur.behind_note) + '</span></div>';
    var pol = (v.policies || []).map(function (p) {
      var words = p.describe;
      return '<label class="opt ' + (d.policy === p.id ? 'on' : '') + '"><input type="radio" name="pol" value="' + esc(p.id) + '"' + (d.policy === p.id ? ' checked' : '') + SYS.dis + ' data-testid="policy-' + esc(p.id) + '"><div><b>' + esc(p.label) + '</b><div class="hint">' + esc(words) + '</div></div></label>';
    }).join('');
    var pn = '';
    if (d.policy === 'none') pn += '<div class="banner warn" style="margin-top:8px" data-testid="none-warning">' + ic('alert', 'sm') + '<span>' + esc(NONE_WARN) + '</span></div>';
    if (d.policy === s.policy && v.pick && v.pick.note && !v.pick.track_behind) pn += '<div class="banner info" style="margin-top:8px" data-testid="series-note">' + ic('check', 'sm') + '<span>' + esc(v.pick.note) + '</span></div>';
    else if (d.policy !== s.policy) pn += '<div class="hint" data-testid="series-pending">Save to see what this policy does with the versions available now.</div>';
    var win = '';
    if (emb) win += '<label class="opt ' + (d.restart ? 'on' : '') + '"><input type="checkbox" id="u-restart"' + (d.restart ? ' checked' : '') + SYS.dis + ' data-testid="restart-in-window"><div><b>Allow the restart in the window</b><div class="hint">An update of this router needs a restart. Until you allow it, newer versions are shown but nothing is installed automatically.</div></div></label>';
    if (!emb || d.restart) {
      var dev = v.window.device_start;
      win += '<div class="grid g2" style="margin-top:8px"><div class="fg"><label class="lb" for="u-ws">Window starts</label><input class="in" type="time" id="u-ws" value="' + esc(d.ws) + '"' + SYS.dis + ' data-testid="window-start"></div>' +
        '<div class="fg"><label class="lb" for="u-we">Window ends</label><input class="in" type="time" id="u-we" value="' + esc(d.we) + '"' + SYS.dis + ' data-testid="window-end"></div></div>' +
        '<div class="hint" data-testid="device-start">' + (dev ? 'Automatic updates run once a night inside this window. <b>Your device starts at ' + esc(dev) + '</b>: a random time in the window, fixed for this device so a fleet does not update all at once.' : 'Automatic updates run once a night inside this window, at a random time that is fixed for this device when you save.') + '</div>';
    }
    var body = '<h3 style="margin:0 0 6px;font-size:13px">Track</h3>' + trk + notes +
      '<h3 style="margin:16px 0 6px;font-size:13px">Updates</h3>' + pol + pn +
      '<h3 style="margin:16px 0 6px;font-size:13px">' + (emb ? 'Restart and window' : 'Window') + '</h3>' + win;
    var acts = '<button class="btn ghost" data-act="mirror">Mirror and binary host…</button><button class="btn pri" data-act="save-settings"' + (dirty() ? '' : ' disabled') + SYS.dis + ' data-testid="save-settings">Save</button>';
    return SYS.card('route', 'Track and updates', 'which versions this router follows, and what it may install by itself', body, acts, 'settings-card');
  }
  function mergeCard() {
    var m = S.merge; if (!m) return '';
    var files = (m.files || []).filter(function (f) { return f.outcome; });
    if (!files.length && !(m.files || []).some(function (f) { return f.cfg_pending; })) return SYS.card('diff', 'Configuration files after an update', '', '<div class="muted">No update has changed the files in /etc/patronus on this router yet. When one does, what it added, kept and could not merge is listed here, and you can put the old files back.</div>', '', 'merge-card');
    var rows = (m.files || []).map(function (f) {
      var o = f.outcome; if (!o) return f.cfg_pending ? '<tr><td class="mono">' + esc(f.file) + '</td><td colspan="2">' + P.pill('warn', 'A new default file is waiting') + ' <span class="muted">(<code>._cfg0000_…</code>): the update could not merge it by itself.</span></td></tr>' : '';
      var r = o.report || {};
      return '<tr><td class="mono">' + esc(o.file) + '</td><td>' + esc(o.message || '') + '<div class="faint" style="font-size:12px">' + esc(SYS.when(o.at)) + ' · version ' + esc(o.version) + '</div></td><td class="acts">' + P.pill('ok', (r.added || []).length + ' added') + ' ' + P.pill('info', (r.kept || []).length + ' kept') + ' ' + ((r.conflicts || []).length ? P.pill('bad', r.conflicts.length + ' conflicts') : '') + (o.reverted ? ' ' + P.pill('warn', 'put back') : '') +
        ' <button class="btn sm" data-act="merge-diff" data-file="' + esc(o.file) + '">Show changes</button>' + (o.backup && !o.reverted ? '<button class="btn sm" data-act="merge-revert" data-file="' + esc(o.file) + '"' + SYS.dis + '>Put the old file back</button>' : '') + '</td></tr>';
    }).join('');
    return SYS.card('diff', 'Configuration files after an update', esc(m.summary || ''), '<div class="tw"><table class="stack" data-testid="merge-table"><thead><tr><th>File</th><th>What the update did</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>', '', 'merge-card');
  }
  function pkgCard() {
    var p = S.set && S.set.packages; if (!p) return '';
    var body = p.available
      ? (p.text ? '<pre class="mono" data-testid="pkg-text" style="white-space:pre-wrap;margin:0">' + esc(p.text) + '</pre>' : '<p class="muted" data-testid="pkg-text">No package check has been made yet.</p>')
      : '<p class="muted" data-testid="pkg-note">' + esc(p.note || '') + '</p>';
    return SYS.card('bolt', 'Packages', p.available ? 'each package on its own: installed, available, what changes, what restarts' : '', body, '', 'pkg-card');
  }
  function fwCard() {
    var f = S.fw; if (!f) return '';
    var bg = f.boot_guard, g = bg ? ({ idle: 'no trial running', ok: 'the running image is confirmed', trial: 'on trial: it has not confirmed itself yet', revert: 'a rollback is pending for the next restart', reverted: 'the bootloader put the previous image back', 'revert-failed': 'the last rollback FAILED in the bootloader' }[bg.state] || bg.state) : '';
    var body = SYS.kvs([['Running', f.build || 'unknown build'], ['Init system', f.init || '—'], ['Waiting', f.staged ? 'staged for the next start: ' + f.staged : f.uploaded ? 'an uploaded image is waiting to be installed' : 'nothing']]) +
      (bg ? '<h3 style="margin:14px 0 6px;font-size:13px">Boot rollback</h3><p class="muted">A new image starts on trial. Unless its checks pass in time, the device restarts and the bootloader puts the previous image back by itself.</p>' + SYS.kvs([['State', bg.installed ? g : 'not active: ' + (bg.env_ok ? 'the bootloader script is not installed' : 'the bootloader settings cannot be read')], ['Previous image', (bg.prev_build || 'none') + (bg.rollback_image ? ' (kept on flash)' : '')]]) : '') +
      (SYS.canEdit ? '<h3 style="margin:14px 0 6px;font-size:13px">Install a new image</h3><div class="row" style="gap:8px;flex-wrap:wrap"><input type="file" class="in" id="fw-file" accept=".tar" data-testid="fw-file"><button class="btn" data-act="fw-upload">Upload and check</button><button class="btn pri" data-act="fw-install"' + (f.uploaded ? '' : ' hidden') + '>Install and restart</button><button class="btn ghost" data-act="fw-discard"' + (f.uploaded || f.staged ? '' : ' hidden') + '>Discard</button></div>' +
        '<div class="row" style="gap:8px;flex-wrap:wrap;margin-top:10px"><input class="in mono" id="fw-feed" style="min-width:260px" placeholder="https://… update feed" value="' + esc(S.feed || '') + '"><button class="btn" data-act="fw-feed-save">Save feed</button><button class="btn" data-act="fw-feed-check">Check for updates</button></div><div class="hint">Images are checked (board, signature, checksums) before anything is installed. Installing keeps every setting and restarts the device (about two minutes offline). The feed must carry a valid signature of the release key.</div><div class="pre" id="fw-out" style="margin-top:8px;display:none"></div>' +
        (bg && bg.state === 'trial' ? '<div style="margin-top:10px"><button class="btn pri" data-act="fw-confirm">Confirm this image now</button></div>' : '') + (bg && bg.rollback_image && bg.installed && bg.state !== 'trial' ? '<div style="margin-top:10px"><button class="btn danger" data-act="fw-rollback">Go back to the previous image</button></div>' : '') : '');
    return SYS.card('bolt', 'Firmware', '', body, '', 'fw-card');
  }
  function draw() {
    root.innerHTML = SYS.head('Updates', 'Which version runs, whether there is a newer one, and what an update did to your settings.', '') + SYS.denyNote() + hero() + '<div style="height:16px"></div>' + jobCard() + statusCard() + settingsCard() + pendingCard() + mergeCard() + pkgCard() + fwCard() +
      '<div class="hint" data-testid="auto-hint">' + (S.set && S.set.settings.policy !== 'none' && S.set.settings.chosen ? 'Automatic updates follow the settings above. The buttons always work, whatever the policy says.' : 'This router installs an update only when you press the button. It does not update itself on a schedule.') + '</div>';
    bindSettings();
    P.table.label(root);
  }
  function bindSettings() {
    var d = S.draft; if (!d) return;
    $$('input[name=trk]', root).forEach(function (r) { r.onchange = function () { d.track = r.value; draw(); }; });
    $$('input[name=pol]', root).forEach(function (r) { r.onchange = function () { d.policy = r.value; draw(); }; });
    var rs = $('#u-restart', root); if (rs) rs.onchange = function () { d.restart = rs.checked; draw(); };
    var ws = $('#u-ws', root), we = $('#u-we', root);
    if (ws) ws.onchange = function () { d.ws = ws.value; var b = $('[data-act=save-settings]', root); if (b && SYS.canEdit) b.disabled = !dirty(); };
    if (we) we.onchange = function () { d.we = we.value; var b = $('[data-act=save-settings]', root); if (b && SYS.canEdit) b.disabled = !dirty(); };
  }
  function watch() {
    if (stopPoll) stopPoll(); stopPoll = null;
    if (job().state !== 'running') return;
    stopPoll = SYS.poll(function () {
      return SYS.get('/api/system/updates').then(function (u) {
        var was = job(); S.up = u;
        if (u.job.state !== 'running') { load(); return true; }
        var l = $('#joblog'); if (l) { l.textContent = SYS.plain(u.job.log_tail) || '(no output yet)'; l.scrollTop = l.scrollHeight; }
        return false;
      });
    }, 2500);
  }

  function start(path, body, what) {
    return P.api.json(path, { method: 'POST', body: body }).then(function (r) {
      if (!r.ok) { SYS.fail(new Error(r.status === 409 ? 'An update job is already running. Wait for it to finish.' : SYS.msg(r, what)), 'Not started'); return load(); }
      P.toast(what + ' started'); return load();
    });
  }

  root.addEventListener('click', function (e) {
    var b = e.target.closest('[data-act]'); if (!b) return; var a = b.dataset.act;
    if (a === 'check') start('/api/system/updates/check', { sync: true }, 'The check');
    else if (a === 'apply-patronus') P.confirm({ title: 'Update Patronus ' + (pend().patronus ? pend().patronus.version : '') + ' now?', body: 'Patronus is replaced and its services restart. Your settings are kept; the configuration files are merged and the changes listed here afterwards. The web page may be unreachable for a moment.', ok: 'Update now' }).then(function (y) { if (y) start('/api/system/updates/apply', { scope: 'patronus' }, 'The Patronus update'); });
    else if (a === 'apply-world') P.confirm({ title: 'Update everything?', html: '<p>This updates <b>' + (pend().pending || []).length + ' packages</b> including the system itself. It can take a long time and restarts services. Patronus keeps your settings.</p><p class="hint">If the router is part of a high-availability pair it hands over to the other one first.</p>', danger: true, ok: 'Update everything' }).then(function (y) { if (y) start('/api/system/updates/apply', { scope: 'world' }, 'The full update'); });
    else if (a === 'save-settings') {
      var v = S.set, d = S.draft, st = v.settings, body = {};
      if (d.track !== st.track) body.track = d.track;
      if (d.policy !== st.policy) body.policy = d.policy;
      if (d.ws !== st.window_start || d.we !== st.window_end) { body.window_start = d.ws; body.window_end = d.we; }
      if (d.restart !== !!st.restart_in_window) body.restart_in_window = d.restart;
      b.classList.add('busy');
      SYS.stage('/api/system/updates/settings', { method: 'PUT', body: body, label: 'Update settings', what: 'the update settings', done: 'Update settings saved.' }).then(function () { b.classList.remove('busy'); load(); }, function (er) { b.classList.remove('busy'); SYS.fail(er, 'Not saved'); });
    }
    else if (a === 'mirror') mirror();
    else if (a === 'merge-diff') mergeDiff(b.dataset.file);
    else if (a === 'merge-revert') P.confirm({ title: 'Put the old ' + b.dataset.file + ' back?', body: 'The file goes back to how it was before the update, and keys the update added are gone again. Patronus may need a restart to read it. The settings you have now are saved in History first.', danger: true, ok: 'Put it back' }).then(function (y) { if (y) SYS.send('POST', '/api/system/config-merge/revert', { file: b.dataset.file }, 'the restore').then(function () { P.toast('Old ' + b.dataset.file + ' put back'); load(); }, function (er) { SYS.fail(er); }); });
    else if (a.indexOf('fw-') === 0) fw(a, b);
  });

  function mirror() {
    var e = (S.ch && S.ch.effective) || {}, st = (S.ch && S.ch.stored) || {};
    var h = SYS.drawer('Mirror and binary package host', SYS.field('Overlay mirror', '<input class="in full mono" id="m-ov" value="' + esc(st['update.overlay_uri'] || '') + '" placeholder="' + esc((S.ch && S.ch.default_overlay_uri) || '') + '" data-testid="m-ov">', 'Where Patronus packages come from. Empty = the built-in address. Now in use: <code>' + esc(e.overlay_uri || '') + '</code>', 'm-ov') +
      SYS.field('Binary package host', '<input class="in full mono" id="m-bin" value="' + esc(st['update.binhost_uri'] || '') + '" placeholder="https://…  (or none)" data-testid="m-bin">', 'Prebuilt packages. Type <code>none</code> to build everything on this router. Empty = built-in.', 'm-bin'), 'Save', function () {
      var body = {}; var ov = SYS.val(h.el, 'm-ov'), bin = SYS.val(h.el, 'm-bin');
      body.overlay_uri = ov; body.binhost_uri = bin;
      return SYS.stage('/api/system/updates/channel', { method: 'PUT', body: body, label: 'Update mirror', what: 'the mirror', done: 'Mirror saved' }).then(function () { load(); });
    }, { testid: 'mirror-drawer' });
  }
  function mergeDiff(file) {
    var f = (S.merge.files || []).filter(function (x) { return x.outcome && x.outcome.file === file; })[0]; if (!f) return;
    var o = f.outcome, r = o.report || {};
    var body = '<p>' + esc(o.message || '') + '</p>' + SYS.kvs([['Added with defaults', (r.added || []).join(', ') || 'none'], ['Kept (you changed them)', (r.kept || []).join(', ') || 'none'], ['No longer in this version', (r.removed || []).map(function (x) { return x.key || x; }).join(', ') || 'none'], ['Conflicts', (r.conflicts || []).map(function (x) { return x.key || JSON.stringify(x); }).join(', ') || 'none']]) +
      '<h3 style="margin:14px 0 6px;font-size:13px">The change</h3><div class="diffbox">' + String(o.diff || '(no text difference)').split('\n').map(function (l) { return '<div class="diffl ' + (l[0] === '+' && l.slice(0, 3) !== '+++' ? 'add' : l[0] === '-' && l.slice(0, 3) !== '---' ? 'del' : '') + '">' + esc(l) + '</div>'; }).join('') + '</div><div class="hint">Secret-looking values are hidden.</div>';
    SYS.drawer('What the update did to ' + file, body, null, null, { wide: true, testid: 'merge-drawer' });
  }
  function fw(a, b) {
    var out = $('#fw-out'); var say = function (t) { out.style.display = ''; out.textContent = t; };
    var call = function (m, u, body, hd) { return fetch(u, { method: m, credentials: 'same-origin', headers: hd || {}, body: body }).then(function (r) { return r.json().catch(function () { return null; }).then(function (d) { if (!r.ok) throw new Error((d && d.error) || ('HTTP ' + r.status)); return d; }); }); };
    if (a === 'fw-upload') { var f = $('#fw-file').files[0]; if (!f) return SYS.fail(new Error('Choose a .tar image first.')); say('Uploading and checking…'); call('POST', '/api/system/firmware', f, { 'content-type': 'application/octet-stream' }).then(function (s) { say(s.output || 'Checked. Ready to install.'); load(); }, function (e) { say('Not accepted: ' + e.message); }); }
    else if (a === 'fw-install') P.confirm({ title: 'Install and restart?', body: 'The device installs the checked image and restarts. It is offline for about two minutes. Settings are kept, and if the new image fails its checks the bootloader puts the old one back.', danger: true, ok: 'Install and restart' }).then(function (y) { if (y) call('POST', '/api/system/firmware/install').then(function (s) { say((s.output || '') + '\nRestarting. This page reconnects when the device is back.'); }, function (e) { say('Not done: ' + e.message); }); });
    else if (a === 'fw-discard') call('DELETE', '/api/system/firmware').then(function () { P.toast('Discarded'); load(); }, function (e) { SYS.fail(e); });
    else if (a === 'fw-feed-save') call('PUT', '/api/system/firmware/feed', JSON.stringify({ feed: $('#fw-feed').value.trim() }), { 'content-type': 'application/json' }).then(function () { P.toast('Feed saved'); }, function (e) { say('Feed not saved: ' + e.message); });
    else if (a === 'fw-feed-check') { say('Checking the update feed…'); call('POST', '/api/system/firmware/feed/check').then(function (c) { var l = c.latest || {}; say(c.update_available ? 'Update available: ' + l.build + (l.version ? ' (' + l.version + ')' : '') + ' – running ' + c.current + '. Signed by the release key.' : 'Up to date: running ' + c.current + ', the newest signed build.'); }, function (e) { say('Update check failed: ' + e.message); }); }
    else if (a === 'fw-confirm') call('POST', '/api/system/firmware/confirm').then(function () { P.toast('Image confirmed'); load(); }, function (e) { SYS.fail(e); });
    else if (a === 'fw-rollback') P.confirm({ title: 'Go back to the previous image?', body: 'The device restarts now into the previous image. Settings are kept.', danger: true, ok: 'Restart into it' }).then(function (y) { if (y) call('POST', '/api/system/firmware/rollback').then(function () { say('Restarting. This page reconnects when the device is back.'); }, function (e) { say('Not done: ' + e.message); }); });
  }

  SYS.actions([
    { title: 'Check for updates', icon: 'refresh', words: 'update upgrade new version', href: '/system/updates' },
    { title: 'Change the update track or policy', icon: 'route', words: 'stable testing daily development none in-series all automatic', href: '/system/updates' }
  ]);
  load();
  fetch('/api/system/firmware/feed', { credentials: 'same-origin' }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) { if (d) { S.feed = d.feed; var i = $('#fw-feed'); if (i) i.value = d.feed || ''; } }).catch(function () {});
})();
