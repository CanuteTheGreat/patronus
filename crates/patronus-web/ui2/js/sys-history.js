/* System > Backups & history (lane F): every revision of the configuration with a readable difference and a way
 * back; backup files (create, download, upload, restore); remote copies on a schedule. Restoring says what it will
 * change before it does, and what it did after. */
(function () {
  'use strict';
  var P = PK, $ = P.$, $$ = P.$$, esc = P.esc, ic = P.ic, root = $('#sys'), SYS = window.SYS;
  var S = { tab: (location.hash || '#history').slice(1), revs: null, backups: null, targets: null, shown: 40, q: '' };
  if (['history', 'backups', 'remote'].indexOf(S.tab) < 0) S.tab = 'history';

  function load() {
    SYS.loading(root);
    var t = function (u) { return P.api.json(u).then(function (r) { return r.ok ? r.data : null; }); };
    return Promise.all([SYS.get('/api/system/history'), t('/api/system/backups'), t('/api/system/backup-targets')]).then(function (a) {
      S.revs = a[0]; S.backups = a[1]; S.targets = a[2]; SYS.loaded(root); draw();
    }, function (e) { SYS.err(root, e, load); });
  }
  function tabs() {
    var n = function (x) { return x ? x.length : 0; };
    return '<div class="toolbar"><div class="seg" role="tablist">' + [['history', 'History', n(S.revs)], ['backups', 'Backup files', n(S.backups)], ['remote', 'Remote copies', n(S.targets)]].map(function (t) {
      return '<button role="tab" data-tab="' + t[0] + '" class="' + (S.tab === t[0] ? 'on' : '') + '" aria-selected="' + (S.tab === t[0]) + '" data-testid="tab-' + t[0] + '">' + t[1] + ' <span class="faint">' + t[2] + '</span></button>';
    }).join('') + '</div></div>';
  }
  function draw() {
    var acts = '<button class="btn" data-act="upload"' + SYS.dis + ' data-testid="upload-restore">' + ic('upload', 'sm') + 'Restore from a file…</button><button class="btn pri" data-act="backup-now"' + SYS.dis + ' data-testid="backup-now">' + ic('download', 'sm') + 'Back up now</button>';
    root.innerHTML = SYS.head('Backups & history', 'Every change to the router is kept. See exactly what a past version would change, then go back to it.', acts) + SYS.denyNote() + tabs() + '<div id="pane"></div>';
    pane();
    $$('[data-tab]', root).forEach(function (b) { b.onclick = function () { S.tab = b.dataset.tab; history.replaceState(null, '', '#' + S.tab); draw(); }; });
    $('[data-act=backup-now]', root).onclick = backupNow;
    $('[data-act=upload]', root).onclick = uploadRestore;
  }
  function pane() {
    var el = $('#pane', root);
    el.innerHTML = S.tab === 'history' ? history_() : S.tab === 'backups' ? backups_() : remote_();
    P.table.label(el); wire(el);
  }

  /* ---------------- history ---------------- */
  function history_() {
    if (!S.revs.length) return '<div class="card">' + P.empty('log', 'No history yet', 'The first change you make to the router will appear here, with the time and what it was.') + '</div>';
    var q = S.q.trim().toLowerCase(), rs = S.revs.filter(function (r) { return !q || (r.summary + ' ' + r.user + ' ' + r.when).toLowerCase().indexOf(q) >= 0; });
    var cur = S.revs[0] && S.revs[0].id;
    // the old store records every change as made by 'web' (the service); a Who column of one word says nothing
    var who = S.revs.some(function (r) { return r.user && r.user !== 'web' && r.user !== 'system'; });
    return '<div class="toolbar"><label class="field" style="width:300px">' + ic('search', 'sm') + '<input class="q in" type="search" id="hq" style="height:26px;border:0;background:none" placeholder="Filter by what or when…  ( / )" value="' + esc(S.q) + '" aria-label="Filter the history" data-testid="history-filter"></label><span class="sp"></span><span class="muted">' + rs.length + ' of ' + S.revs.length + ' versions, newest first</span></div>' +
      (rs.length ? '<div class="tw"><table class="stack" data-testid="history-table"><thead><tr><th>When</th>' + (who ? '<th>Who</th>' : '') + '<th>What changed</th><th></th></tr></thead><tbody>' + rs.slice(0, S.shown).map(function (r) {
        return '<tr data-rev="' + r.id + '" data-testid="rev-row"><td class="nowrap">' + esc(SYS.when(r.created_at)) + '<div class="faint" style="font-size:12px">' + esc(SYS.ago(r.created_at)) + '</div></td>' + (who ? '<td>' + esc(r.user || 'system') + '</td>' : '') + '<td>' + esc(r.summary || '(no description)') + '</td><td class="acts"><button class="btn sm" data-act="diff" data-id="' + r.id + '" data-testid="rev-diff">' + ic('diff', 'sm') + 'What would change</button><button class="btn sm" data-act="restore-rev" data-id="' + r.id + '"' + SYS.dis + ' data-testid="rev-restore">' + ic('undo', 'sm') + 'Go back to this</button></td></tr>';
      }).join('') + '</tbody></table></div>' + (rs.length > S.shown ? '<div style="margin-top:10px"><button class="btn" data-act="more">Show 40 more</button></div>' : '') : '<div class="card">' + P.empty('search', 'No version matches', 'Try another word.') + '</div>') +
      '<div class="hint" style="margin-top:10px">A version is the state of the settings <i>before</i> the change named on its row. Going back keeps the state you leave as a new version, so it can be undone. The newest version is ' + (cur ? '#' + cur : '') + '.</div>';
  }

  /* ---------------- backup files ---------------- */
  function backups_() {
    var b = S.backups;
    if (b == null) return '<div class="card">' + P.empty('alert', 'Backup files are not available', 'The router did not list them. Your account may not be allowed to, or the backup folder cannot be read.') + '</div>';
    if (!b.length) return '<div class="card">' + P.empty('download', 'No backup files yet', 'A backup file holds every setting of the router (and its passwords and keys, so keep it safe). Make one before a big change.', '<button class="btn pri" data-act="backup-now"' + SYS.dis + '>Back up now</button>') + '</div>';
    return '<div class="tw"><table class="stack" data-testid="backup-table"><thead><tr><th>File</th><th>Made</th><th class="num">Size</th><th></th></tr></thead><tbody>' + b.map(function (f) {
      return '<tr data-backup="' + esc(f.id) + '" data-testid="backup-row"><td><b class="mono">' + esc(f.name) + '</b>' + (f.is_valid ? '' : ' ' + P.pill('bad', 'Not a valid backup')) + '</td><td>' + esc(f.created_at) + '</td><td class="num">' + esc(f.size) + '</td><td class="acts">' +
        '<a class="btn sm" href="/api/system/backups/' + encodeURIComponent(f.id) + '" download data-testid="backup-download">' + ic('download', 'sm') + 'Download</a>' +
        (f.is_valid ? '<button class="btn sm" data-act="diff-backup" data-id="' + esc(f.id) + '">' + ic('diff', 'sm') + 'What would change</button><button class="btn sm" data-act="restore-backup" data-id="' + esc(f.id) + '"' + SYS.dis + ' data-testid="backup-restore">' + ic('undo', 'sm') + 'Restore</button>' : '') +
        '<button class="btn sm ghost" data-act="del-backup" data-id="' + esc(f.id) + '"' + SYS.dis + ' aria-label="Delete ' + esc(f.name) + '">' + ic('trash', 'sm') + '</button></td></tr>';
    }).join('') + '</tbody></table></div><div class="hint" style="margin-top:10px">Backup files hold password hashes and VPN keys. Download them only to a place you trust.</div>';
  }

  /* ---------------- remote copies ---------------- */
  function remote_() {
    var t = S.targets;
    if (t == null) return '<div class="card">' + P.empty('alert', 'Remote copies are not available', 'Only administrators can see or change them.') + '</div>';
    var head = '<div class="toolbar"><span class="muted">A remote copy sends a backup to another place on a schedule, so losing this router does not lose its settings.</span><span class="sp"></span><button class="btn pri" data-act="add-target"' + SYS.dis + ' data-testid="add-target">' + ic('plus', 'sm') + 'Add</button></div>';
    if (!t.length) return head + '<div class="card">' + P.empty('upload', 'No remote copy is set up', 'Add a web (WebDAV), SFTP or FTPS address. Backups can be encrypted with a passphrase before they leave the router.') + '</div>';
    return head + '<div class="tw"><table class="stack" data-testid="target-table"><thead><tr><th>Name</th><th>Where</th><th>Every</th><th>Last run</th><th></th></tr></thead><tbody>' + t.map(function (x) {
      var ok = x.last_status && /^ok/i.test(x.last_status);
      return '<tr data-target="' + x.id + '"><td><b>' + esc(x.name) + '</b> ' + (x.enabled ? '' : P.pill('warn', 'Off')) + (x.encrypted ? ' ' + P.pill('info', 'Encrypted') : '') + '</td><td class="mono trunc" style="max-width:300px" title="' + esc(x.url) + '">' + esc(x.url) + '</td><td>' + x.interval_hours + ' h</td><td>' + (x.last_run ? esc(SYS.when(x.last_run)) + '<div class="' + (ok ? 'faint' : '') + '" style="font-size:12px">' + (ok ? P.pill('ok', 'Worked') : P.pill('bad', 'Failed')) + ' ' + esc(x.last_status || '') + '</div>' : '<span class="faint">never ran</span>') + '</td><td class="acts"><button class="btn sm" data-act="run-target" data-id="' + x.id + '"' + SYS.dis + '>Run now</button><button class="btn sm ghost" data-act="del-target" data-id="' + x.id + '"' + SYS.dis + ' aria-label="Delete ' + esc(x.name) + '">' + ic('trash', 'sm') + '</button></td></tr>';
    }).join('') + '</tbody></table></div><div class="hint" style="margin-top:10px">Getting a file back from a remote copy: download it from there, then use <b>Restore from a file…</b> above. This router cannot browse a remote copy itself.</div>';
  }

  /* ---------------- the readable difference ---------------- */
  function diffHtml(d) {
    var hid = d.hidden ? '<div class="hint" style="margin:6px 0 0">' + d.hidden + ' stored value' + (d.hidden === 1 ? '' : 's') + ' (keys, tokens and internal bookkeeping such as update times) also differ and are never shown.</div>' : '';
    if (d.same) return '<div class="banner info">' + ic('check', 'sm') + '<span><b>Nothing you set would change.</b> This is the same as the settings now.</span></div>' + hid;
    var t = d.totals;
    var sum = '<div class="banner warn" data-testid="diff-summary">' + ic('diff', 'sm') + '<span><b>' + t.changed + '</b> changed, <b>' + t.added + '</b> brought back, <b>' + t.removed + '</b> removed, in <b>' + t.sections + '</b> area' + (t.sections === 1 ? '' : 's') + '. The lists below say exactly which.</span></div>';
    var body = d.sections.map(function (s) {
      var rows = '';
      s.changed.forEach(function (c) { rows += '<div class="diffl" style="font-weight:600">~ ' + esc(c.title) + '</div>' + c.fields.map(function (f) { return '<div class="diffl del">  ' + esc(f.name) + ': ' + esc(f.from) + '</div><div class="diffl add">  ' + esc(f.name) + ': ' + esc(f.to) + '</div>'; }).join(''); });
      s.added.forEach(function (c) { rows += '<div class="diffl add">+ ' + esc(c.title) + '  <span style="opacity:.7">' + esc(c.fields.slice(0, 4).map(function (f) { return f[0] + '=' + f[1]; }).join(', ')) + '</span></div>'; });
      s.removed.forEach(function (c) { rows += '<div class="diffl del">- ' + esc(c.title) + '  <span style="opacity:.7">' + esc(c.fields.slice(0, 4).map(function (f) { return f[0] + '=' + f[1]; }).join(', ')) + '</span></div>'; });
      return '<h3 style="margin:14px 0 6px;font-size:13px">' + esc(s.label) + '</h3><div class="diffbox">' + rows + '</div>';
    }).join('');
    return sum + hid + '<div class="hint" style="margin:6px 0 0">Red = what is there now and would go. Green = what would be there afterwards. ' + esc(d.note) + '</div>' + body;
  }
  function effects(d) { return '<ul style="margin:8px 0 0 18px;padding:0">' + d.effects.map(function (e) { return '<li style="margin:3px 0">' + esc(e) + '</li>'; }).join('') + '</ul>'; }
  function showDiff(url, title, restore) {
    return SYS.get(url, 'the comparison').then(function (d) {
      var h = SYS.drawer(title, diffHtml(d) + '<h3 style="margin:16px 0 4px;font-size:13px">If you restore</h3>' + effects(d), restore ? 'Restore this' : null, function () { h.close(); restore(d); return false; }, { wide: true, testid: 'diff-drawer' });
      return d;
    }, function (e) { SYS.fail(e, 'Could not compare'); });
  }
  function doRestore(url, what, name) {
    return P.api.json(url, { method: 'POST' }).then(function (r) {
      if (!r.ok) { SYS.fail(new Error(SYS.msg(r, 'the restore')), 'Restore failed. The settings are as they were'); return; }
      var lines = (r.data && r.data.applied) || [];
      // the router names each part it set up; the ones that say they left something alone are listed apart, so "restored" is never read as "everything now matches"
      var left = lines.filter(function (l) { return /untouched|unchanged|not configured|no .* configured|up to date|skipped|warning/i.test(l); }), did = lines.filter(function (l) { return left.indexOf(l) < 0; });
      var h = P.modal('<div class="dh">' + ic('check') + '<h2>Restored ' + esc(name) + '</h2></div><div class="db" data-testid="restore-result"><p>The settings of ' + esc(what) + ' were put back and the router applied them.</p>' + (did.length ? '<h3 style="font-size:13px;margin:10px 0 4px">Set up again</h3><div class="pre" style="max-height:180px" data-testid="restore-did">' + esc(did.join('\n')) + '</div>' : '') + (left.length ? '<h3 style="font-size:13px;margin:10px 0 4px">Left as it was, or with a warning</h3><div class="pre" style="max-height:180px" data-testid="restore-left">' + esc(left.join('\n')) + '</div><p class="hint">A part whose settings are empty in that version is not changed on the running router. For example, a host name that was not set then keeps the name it has now.</p>' : '') + (lines.length ? '' : '<p class="muted">Every part accepted the settings; nothing needed a note.</p>') + '<p class="hint">The settings you left were saved as a new version in History, so you can undo this.</p></div><div class="df"><button class="btn pri" data-close>Done</button></div>', { label: 'Restore finished', testid: 'restore-done', onclose: function () { load(); } });
    });
  }
  function confirmRestore(kind, id, label) {
    var url = '/api/v1/ui/system/diff/' + (kind === 'revision' ? 'revision/' + id : 'backup/' + encodeURIComponent(id));
    // the drawer IS the confirmation: it lists what changes and what the restore does, and its button says so
    return showDiff(url, 'Go back to ' + label, function () {
      return doRestore(kind === 'revision' ? '/api/system/history/' + id + '/restore' : '/api/system/backups/' + encodeURIComponent(id) + '/restore', label, label);
    });
  }

  /* ---------------- actions ---------------- */
  function backupNow() {
    var b = $('[data-act=backup-now]', root); b.classList.add('busy');
    SYS.send('POST', '/api/system/backups', null, 'the backup').then(function (f) { b.classList.remove('busy'); P.toast('Backup made: ' + (f && f.name || 'done')); S.tab = 'backups'; history.replaceState(null, '', '#backups'); return load(); }, function (e) { b.classList.remove('busy'); SYS.fail(e, 'No backup was made'); });
  }
  function uploadRestore() {
    var h = SYS.drawer('Restore from a file', '<p class="muted">Pick a backup file you downloaded earlier. Next you see exactly what it would change. Nothing changes until you confirm.</p>' + SYS.field('Backup file', '<input type="file" class="in full" id="up-file" accept=".json,application/json,*/*" data-testid="up-file">', 'A file made by <b>Back up now</b> or <b>Download</b>, or a remote copy you fetched.', 'up-file') + SYS.field('Passphrase (only if the copy is encrypted)', '<input type="password" class="in full" id="up-phrase" autocomplete="off" data-testid="up-phrase">', '', 'up-phrase'), 'Compare', function () {
      var f = $('#up-file', h.el).files[0], phrase = $('#up-phrase', h.el).value; if (!f) throw new Error('Choose a file first.');
      return f.arrayBuffer().then(function (buf) {
        var hd = { 'Content-Type': 'application/octet-stream' }; if (phrase) hd['X-Backup-Passphrase'] = phrase;
        return fetch('/api/v1/ui/system/diff/upload', { method: 'POST', credentials: 'same-origin', headers: hd, body: buf }).then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) {
          if (!r.ok) throw new Error(d.error || 'The file was refused (HTTP ' + r.status + ').');
          setTimeout(function () {
            var g = SYS.drawer('What restoring ' + f.name + ' would change', diffHtml(d) + '<h3 style="margin:16px 0 4px;font-size:13px">If you restore</h3>' + effects(d), 'Restore this file', function () {
              return P.confirm({ title: 'Restore ' + f.name + '?', body: 'The router will use those settings now.', danger: true, ok: 'Restore' }).then(function (y) {
                if (!y) return false;
                return fetch('/api/system/restore', { method: 'POST', credentials: 'same-origin', headers: hd, body: buf }).then(function (r2) { return r2.json().catch(function () { return {}; }).then(function (d2) {
                  if (!r2.ok) throw new Error(d2.error || 'The restore was refused (HTTP ' + r2.status + '). The settings are as they were.');
                  var lines = d2.applied || [];
                  P.modal('<div class="dh">' + ic('check') + '<h2>Restored ' + esc(f.name) + '</h2></div><div class="db" data-testid="restore-result"><p>Those settings are live now.</p>' + (lines.length ? '<div class="pre" style="max-height:220px">' + esc(lines.join('\n')) + '</div>' : '') + '<p class="hint">The settings you left were saved as a new version in History, so you can undo this.</p></div><div class="df"><button class="btn pri" data-close>Done</button></div>', { label: 'Restore finished', testid: 'restore-done', onclose: function () { load(); } });
                }); });
              });
            }, { wide: true, testid: 'diff-drawer' });
          }, 0);
        }); });
      });
    }, { testid: 'upload-drawer' });
  }
  function targetForm() {
    var h = SYS.drawer('Add a remote copy', SYS.field('Name', '<input class="in full" id="t-name" maxlength="64" placeholder="Office NAS" data-testid="t-name">', '', 't-name') +
      SYS.field('Address', '<input class="in full mono" id="t-url" placeholder="sftp://nas.example.net/backups/" data-testid="t-url">', 'Starts with https://, http:// (WebDAV), sftp:// or ftps://.', 't-url') +
      '<div class="grid g2"><div>' + SYS.field('User name', '<input class="in full" id="t-user" autocomplete="off">', '', 't-user') + '</div><div>' + SYS.field('Password', '<input class="in full" id="t-pass" type="password" autocomplete="new-password">', 'Kept on the router; never shown again.', 't-pass') + '</div></div>' +
      SYS.field('Passphrase (optional)', '<input class="in full" id="t-phrase" type="password" autocomplete="new-password">', 'Encrypts each backup before it leaves the router. Without it you cannot read the copy: keep it somewhere safe.', 't-phrase') +
      SYS.field('How often', '<select class="in" id="t-int">' + SYS.opts([[6, 'Every 6 hours'], [24, 'Every day'], [168, 'Every week']], 24) + '</select>', '', 't-int'), 'Add', function () {
      var v = function (i) { return SYS.val(h.el, i); };
      return SYS.send('POST', '/api/system/backup-targets', { name: v('t-name'), url: v('t-url'), username: v('t-user'), password: v('t-pass'), passphrase: v('t-phrase'), interval_hours: +v('t-int'), enabled: true }, 'the remote copy').then(function () { P.toast('Remote copy added. Use Run now to test it.'); load(); });
    }, { testid: 'target-drawer' });
  }

  function wire(el) {
    var hq = $('#hq', el); if (hq) hq.oninput = function (e) { S.q = e.target.value; var p = e.target.selectionStart; pane(); var i = $('#hq'); i.focus(); i.setSelectionRange(p, p); };
    el.onclick = function (e) {
      var b = e.target.closest('[data-act]'); if (!b) return; var id = b.dataset.id, a = b.dataset.act;
      if (a === 'more') { S.shown += 40; pane(); }
      else if (a === 'diff') { var r = S.revs.filter(function (x) { return String(x.id) === id; })[0]; showDiff('/api/v1/ui/system/diff/revision/' + id, 'What going back to version ' + id + ' would change', SYS.canEdit ? function () { return confirmRestore('revision', id, 'version ' + id + ' (' + (r ? r.summary : '') + ')'); } : null); }
      else if (a === 'restore-rev') { var r2 = S.revs.filter(function (x) { return String(x.id) === id; })[0]; confirmRestore('revision', id, 'version ' + id + (r2 ? ' · ' + SYS.when(r2.created_at) : '')); }
      else if (a === 'diff-backup') showDiff('/api/v1/ui/system/diff/backup/' + encodeURIComponent(id), 'What restoring ' + id + ' would change', SYS.canEdit ? function () { return confirmRestore('backup', id, id); } : null);
      else if (a === 'restore-backup') confirmRestore('backup', id, id);
      else if (a === 'del-backup') P.confirm({ title: 'Delete ' + id + '?', body: 'The file is removed from this router. Other copies you downloaded are not affected.', danger: true, ok: 'Delete' }).then(function (y) { if (y) SYS.send('DELETE', '/api/system/backups/' + encodeURIComponent(id), null, 'the delete').then(function () { P.toast('Deleted ' + id); load(); }, function (er) { SYS.fail(er); }); });
      else if (a === 'backup-now') backupNow();
      else if (a === 'add-target') targetForm();
      else if (a === 'run-target') { b.classList.add('busy'); SYS.send('POST', '/api/system/backup-targets/' + id + '/run', null, 'the copy').then(function (d) { P.toast('Copied: ' + (d && d.file || 'done')); load(); }, function (er) { b.classList.remove('busy'); SYS.fail(er, 'The copy failed'); load(); }); }
      else if (a === 'del-target') P.confirm({ title: 'Remove this remote copy?', body: 'Backups already sent stay where they are; no new ones are sent.', danger: true, ok: 'Remove' }).then(function (y) { if (y) SYS.send('DELETE', '/api/system/backup-targets/' + id, null, 'the removal').then(function () { P.toast('Removed'); load(); }, function (er) { SYS.fail(er); }); });
    };
  }

  SYS.actions([
    { title: 'Back up now', icon: 'download', words: 'backup export save config', run: function () { location.href = '/system/history#backups'; } },
    { title: 'Go back to an earlier version of the settings', icon: 'undo', words: 'restore revert undo history rollback', href: '/system/history' }
  ]);
  load();
})();
