'use strict';
(function () {
  // Mock mode (sample data, no network) only on this computer, never on a real console.
  var LOOPBACK = ['127.0.0.1', 'localhost', '[::1]'].indexOf(location.hostname) >= 0;
  var MOCK = LOOPBACK && new URLSearchParams(location.search).get('mock') === '1';
  var S = { me: null, csrf: null, pending: { '/claim': null, '/join': null }, flash: null };
  var uid = 0;

  // ---------- small DOM helpers (text only, never innerHTML) ----------
  function el(tag, attrs) {
    var n = document.createElement(tag);
    attrs = attrs || {};
    Object.keys(attrs).forEach(function (k) {
      if (k === 'text') n.textContent = attrs[k];
      else if (k === 'class') n.className = attrs[k];
      else if (attrs[k] === true) n.setAttribute(k, '');
      else if (attrs[k] !== false && attrs[k] != null) n.setAttribute(k, attrs[k]);
    });
    var kids = [];
    for (var i = 2; i < arguments.length; i++) {
      // A child may be one node, a string, or a list of them.
      if (Array.isArray(arguments[i])) kids = kids.concat(arguments[i]);
      else kids.push(arguments[i]);
    }
    kids.forEach(function (c) {
      if (c == null || c === false) return;
      n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    });
    return n;
  }
  function field(label, attrs, hint) {
    var id = 'f' + (++uid);
    attrs = Object.assign({ id: id }, attrs || {});
    var input = el('input', attrs);
    var lab = el('label', { for: id }, label, hint ? el('span', { class: 'hint', text: ' ' + hint }) : null);
    return { wrap: el('div', {}, lab, input), input: input };
  }
  function msgBox() { return el('p', { class: 'msg', role: 'alert' }); }
  function fail(box, e) { box.className = 'msg err'; box.textContent = (e && e.message) || 'Something went wrong. Try again.'; }
  function note(box, text) { box.className = 'msg ok'; box.textContent = text; }
  function clear(box) { box.className = 'msg'; box.textContent = ''; }
  function tag(text, kind) { return el('span', { class: 'tag' + (kind ? ' ' + kind : ''), text: text }); }
  function busy(btn, on) { btn.disabled = on; }
  function show() {
    var app = document.getElementById('app');
    app.replaceChildren.apply(app, arguments);
  }
  function copyBtn(getText) {
    var b = el('button', { type: 'button', class: 'small', text: 'Copy' });
    b.addEventListener('click', function () {
      var t = getText();
      function done() { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(t).then(done, function () { b.textContent = 'Select and copy'; });
      } else {
        var ta = el('textarea'); ta.value = t; document.body.appendChild(ta); ta.select();
        try { document.execCommand('copy'); done(); } catch (e) { b.textContent = 'Select and copy'; }
        document.body.removeChild(ta);
      }
    });
    return b;
  }
  function fmtTime(s) {
    if (!s) return '';
    var d = new Date(s);
    return isNaN(d.getTime()) ? String(s) : d.toLocaleString();
  }
  function enc(s) { return encodeURIComponent(s); }

  // ---------- api ----------
  function ApiError(status, code, message) {
    var e = new Error(message || 'Something went wrong. Try again.');
    e.status = status; e.code = code; return e;
  }
  var NO_CSRF = { '/api/claim': 1, '/api/login': 1, '/api/invites/accept': 1, '/api/invites/check': 1 };
  function api(method, path, body) {
    if (MOCK) return mockApi(method, path, body);
    var headers = {};
    var opts = { method: method, credentials: 'same-origin', headers: headers };
    if (body !== undefined) { headers['content-type'] = 'application/json'; opts.body = JSON.stringify(body); }
    if ((method === 'POST' || method === 'DELETE') && S.csrf && !NO_CSRF[path]) headers['x-licit-csrf'] = S.csrf;
    return fetch(path, opts).then(function (r) {
      return r.text().then(function (t) {
        var data = {};
        try { data = t ? JSON.parse(t) : {}; } catch (e) { data = {}; }
        if (r.ok) return data;
        if (r.status === 401 && !NO_CSRF[path]) {
          S.me = null; S.csrf = null;
          if (location.hash !== '#/signin') location.hash = '#/signin'; else render();
        }
        throw ApiError(r.status, data.error, data.message);
      });
    }, function () { throw ApiError(0, 'network', 'Could not reach Licit. Check your connection and try again.'); });
  }

  // ---------- routing ----------
  function parseHash() {
    var h = location.hash.replace(/^#/, '') || '/';
    var i = h.indexOf('?');
    var path = i < 0 ? h : h.slice(0, i);
    var q = new URLSearchParams(i < 0 ? '' : h.slice(i + 1));
    return { path: path, q: q };
  }
  function takeToken(r) {
    var t = r.q.get('token');
    if (t && (r.path === '/claim' || r.path === '/join')) {
      S.pending[r.path] = t;
      history.replaceState(null, '', location.pathname + location.search + '#' + r.path);
    }
  }
  function go(h) { if (location.hash === h) render(); else location.hash = h; }

  function topbar(me) {
    var bar = document.getElementById('topbar');
    if (!me) { bar.hidden = true; bar.replaceChildren(); return; }
    var out = el('button', { type: 'button', class: 'small', text: 'Sign out' });
    out.addEventListener('click', function () {
      api('POST', '/api/logout', {}).catch(function () {}).then(function () { S.me = null; S.csrf = null; go('#/signin'); });
    });
    bar.hidden = false;
    bar.replaceChildren(
      el('span', { class: 'brand', text: 'Licit' }),
      el('span', { class: 'muted', text: (me.org && me.org.name) || '' }),
      el('span', { class: 'spacer' }),
      el('span', { text: me.name || me.email }),
      out);
  }

  function render() {
    var r = parseHash();
    takeToken(r);
    api('GET', '/api/state').then(function (st) {
      if (r.path === '/join') { topbar(null); return screenJoin(); }
      if (!st.claimed) { topbar(null); return screenClaim(); }
      if (!st.signed_in) { topbar(null); return screenSignIn(); }
      return api('GET', '/api/me').then(function (me) {
        S.me = me; S.csrf = me.csrf; topbar(me);
        if (!st.org_set && !(me.org && me.org.mode)) return screenChoose();
        if (r.path === '/invite') return screenInvite();
        return screenHome(r.path);
      });
    }).catch(function (e) {
      if (e.status === 401) return;
      show(el('div', { class: 'narrow' }, el('h1', { text: 'Licit' }), el('p', { class: 'msg err', role: 'alert', text: e.message })));
    });
  }

  // ---------- first screens ----------
  function formScreen(title, intro, fields, label, onSubmit) {
    var err = msgBox();
    var btn = el('button', { type: 'submit', class: 'primary', text: label });
    var form = el('form', {});
    fields.forEach(function (f) { form.appendChild(f.wrap); });
    form.appendChild(el('p', {}, btn));
    form.appendChild(err);
    form.addEventListener('submit', function (ev) {
      ev.preventDefault(); clear(err); busy(btn, true);
      Promise.resolve(onSubmit(err)).catch(function (e) { fail(err, e); }).then(function () { busy(btn, false); });
    });
    show(el('div', { class: 'narrow' }, el('h1', { text: title }), intro ? el('p', { class: 'muted', text: intro }) : null, form));
    document.getElementById('app').focus();
    return form;
  }
  function screenClaim() {
    var token = S.pending['/claim'];
    if (!token) {
      show(el('div', { class: 'narrow' }, el('h1', { text: 'Welcome to your Licit.' }),
        el('p', { text: 'This page needs a one-time link to set up. The setup app opens it for you when it finishes.' }),
        el('p', { class: 'muted', text: 'Open the link from the setup app, or run the setup again.' })));
      return;
    }
    var name = field('Your name', { type: 'text', autocomplete: 'name', required: true });
    var email = field('Email', { type: 'email', autocomplete: 'email', required: true });
    var pw = field('Password', { type: 'password', autocomplete: 'new-password', required: true, minlength: '8' }, '(at least 8 characters)');
    formScreen('Welcome to your Licit.', 'Set up the owner account. This works once.', [name, email, pw], 'Create account', function () {
      var body = { token: token, email: email.input.value.trim(), name: name.input.value.trim(), password: pw.input.value };
      return api('POST', '/api/claim', body).then(function () {
        pw.input.value = ''; S.pending['/claim'] = null; go('#/');
      });
    });
  }
  function screenSignIn() {
    var email = field('Email', { type: 'email', autocomplete: 'username', required: true });
    var pw = field('Password', { type: 'password', autocomplete: 'current-password', required: true });
    formScreen('Sign in', null, [email, pw], 'Sign in', function () {
      var body = { email: email.input.value.trim(), password: pw.input.value };
      return api('POST', '/api/login', body).then(function () { pw.input.value = ''; go('#/'); });
    });
  }
  function screenJoin() {
    var token = S.pending['/join'];
    if (!token) { show(el('div', { class: 'narrow' }, el('h1', { text: 'Join your team' }), el('p', { text: 'This page needs an invite link. Ask your founder to send you one.' }))); return; }
    api('POST', '/api/invites/check', { token: token }).then(function (c) {
      if (!c.valid) { show(el('div', { class: 'narrow' }, el('h1', { text: 'Join your team' }), el('p', { text: 'This invite link is not valid any more. Ask your founder for a new one.' }))); return; }
      var name = field('Your name', { type: 'text', autocomplete: 'name', required: true });
      var pw = field('Password', { type: 'password', autocomplete: 'new-password', required: true, minlength: '8' }, '(at least 8 characters)');
      formScreen('Join ' + (c.org || 'your team'), c.email ? 'You were invited as ' + c.email + '.' : null, [name, pw], 'Join', function () {
        return api('POST', '/api/invites/accept', { token: token, name: name.input.value.trim(), password: pw.input.value }).then(function () {
          pw.input.value = ''; S.pending['/join'] = null; go('#/');
        });
      });
    }).catch(function (e) { show(el('div', { class: 'narrow' }, el('h1', { text: 'Join your team' }), el('p', { class: 'msg err', role: 'alert', text: e.message }))); });
  }

  function screenChoose() {
    var err = msgBox();
    var teamForm = el('form', { hidden: true });
    var tname = field('Team name', { type: 'text', required: true });
    var yes = el('input', { type: 'radio', name: 'founder', value: 'yes', id: 'fy', required: true });
    var no = el('input', { type: 'radio', name: 'founder', value: 'no', id: 'fn' });
    var go1 = el('button', { type: 'submit', class: 'primary', text: 'Continue' });
    teamForm.appendChild(tname.wrap);
    teamForm.appendChild(el('fieldset', {}, el('legend', { text: 'Are you the founder?' }),
      el('div', { class: 'choice' }, el('label', { for: 'fy' }, yes, 'Yes'), el('label', { for: 'fn' }, no, 'No'))));
    teamForm.appendChild(el('p', {}, go1));
    function send(body, next, btn) {
      clear(err); busy(btn, true);
      api('POST', '/api/org', body).then(function () { go(next); }, function (e) { fail(err, e); busy(btn, false); });
    }
    var me = el('button', { type: 'button', text: 'Just me' }, el('span', { class: 'sub', text: 'Your own tools and your own agents.' }));
    var team = el('button', { type: 'button', text: 'A team' }, el('span', { class: 'sub', text: 'Share tools. Invite teammates.' }));
    me.addEventListener('click', function () { send({ mode: 'individual', name: null, founder: true }, '#/tools', me); });
    team.addEventListener('click', function () { teamForm.hidden = false; tname.input.focus(); });
    teamForm.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var founder = yes.checked;
      send({ mode: 'team', name: tname.input.value.trim(), founder: founder }, founder ? '#/invite' : '#/tools', go1);
    });
    show(el('div', { class: 'narrow' }, el('h1', { text: 'How will you use Licit?' }),
      el('div', { class: 'big' }, me, team), teamForm, err));
    document.getElementById('app').focus();
  }

  // ---------- invites ----------
  function inviteBox(onSent) {
    var results = el('div', {});
    var err = msgBox();
    var email = field('Teammate email', { type: 'email', required: true, autocomplete: 'off' });
    var btn = el('button', { type: 'submit', class: 'primary', text: 'Invite' });
    var form = el('form', {}, el('div', { class: 'inline' }, el('div', { class: 'grow' }, email.wrap), btn), err);
    form.addEventListener('submit', function (ev) {
      ev.preventDefault(); clear(err); busy(btn, true);
      var addr = email.input.value.trim();
      api('POST', '/api/invites', { email: addr, name: null }).then(function (r) {
        email.input.value = '';
        results.appendChild(inviteCard(addr, r));
        if (onSent) onSent();
      }, function (e) { fail(err, e); }).then(function () { busy(btn, false); });
    });
    return el('div', {}, form, results);
  }
  function inviteCard(addr, r) {
    var card = el('div', { class: 'card' });
    if (r.emailed) {
      card.appendChild(el('div', { class: 'row' }, el('span', { text: addr }), tag('Emailed', 'ok')));
    } else {
      var url = r.invite_url;
      var body = 'You are invited to join our team on Licit. Open this link to set up your account:\n\n' + url;
      var mail = el('a', { class: 'btn small', href: 'mailto:' + addr + '?subject=' + enc('Join our team on Licit') + '&body=' + enc(body), text: 'Send from my mail app' });
      card.appendChild(el('div', { class: 'row' }, el('span', { text: addr }), tag('Not emailed', 'warn')));
      card.appendChild(el('p', { class: 'small muted', text: 'Send this link to ' + addr + '.' }));
      card.appendChild(el('div', { class: 'step' }, el('div', { class: 'row' }, el('pre', { class: 'cmd', text: url }), copyBtn(function () { return url; }))));
      card.appendChild(el('p', {}, mail));
    }
    return card;
  }
  function screenInvite() {
    var done = el('button', { type: 'button', class: 'primary', text: 'Done' });
    var skip = el('button', { type: 'button', text: 'Skip for now' });
    done.addEventListener('click', function () { go('#/tools'); });
    skip.addEventListener('click', function () { go('#/tools'); });
    show(el('div', { class: 'narrow' }, el('h1', { text: 'Add teammates' }),
      el('p', { class: 'muted', text: 'Each teammate gets a link to join. You can do this later on the People page.' }),
      inviteBox(), el('p', {}, done, ' ', skip)));
    document.getElementById('app').focus();
  }

  // ---------- home ----------
  function isBoss() { return S.me && (S.me.role === 'founder' || S.me.role === 'admin'); }
  function isTeam() { return S.me && S.me.org && S.me.org.mode === 'team'; }
  function screenHome(path) {
    var tabs = [['/tools', 'Tools'], ['/agents', 'Agents'], ['/activity', 'Activity']];
    if (isTeam() && isBoss()) tabs.push(['/people', 'People']);
    var cur = tabs.some(function (t) { return t[0] === path; }) ? path : '/tools';
    var nav = el('nav', { class: 'tabs', 'aria-label': 'Sections' });
    tabs.forEach(function (t) {
      var a = el('a', { href: '#' + t[0], text: t[1] });
      if (t[0] === cur) a.setAttribute('aria-current', 'page');
      nav.appendChild(a);
    });
    var body = el('div', {});
    show(nav, body);
    var fn = { '/tools': tabTools, '/agents': tabAgents, '/activity': tabActivity, '/people': tabPeople }[cur];
    fn(body);
  }
  function loadError(body, e) { body.replaceChildren(el('p', { class: 'msg err', role: 'alert', text: e.message })); }
  function reload() { render(); }

  // ----- Tools -----
  function tabTools(body) {
    api('GET', '/api/tools').then(function (d) {
      var flash = S.flash; S.flash = null;
      body.replaceChildren(el('h2', { class: 'first', text: 'Your tools' }));
      if (flash) body.appendChild(el('p', { class: 'msg ok', role: 'status', text: flash }));
      if (!d.tools.length) body.appendChild(el('p', { class: 'muted', text: 'No tools yet. Add one below to get started.' }));
      d.tools.forEach(function (t) { body.appendChild(toolCard(t)); });
      body.appendChild(el('h2', { text: 'Add a tool' }));
      body.appendChild(directoryBox());
    }).catch(function (e) { loadError(body, e); });
  }
  function toolCard(t) {
    var err = msgBox();
    var isMcp = t.source === 'mcp';
    var tags = el('div', { class: 'tags' },
      tag(t.kind === 'mcp' ? 'Other tool' : t.connector),
      tag(t.scope === 'shared' ? 'Shared' : 'Private'),
      isMcp ? null : tag(t.key_set ? 'Key set' : 'No key', t.key_set ? 'ok' : 'bad'),
      tag(t.commands + (t.commands === 1 ? ' command' : ' commands')),
      (!isMcp && t.held > 0) ? tag(t.held + ' held', 'warn') : null);
    var actions = el('div', {});
    var keyArea = el('div', {});
    if (t.kind === 'connector' && !t.key_set) {
      var add = el('button', { type: 'button', class: 'small', text: 'Add key' });
      add.addEventListener('click', function () {
        add.hidden = true;
        keyArea.replaceChildren(keyForm(t.id || t.name, err));
        keyArea.querySelector('input').focus();
      });
      actions.appendChild(add); actions.appendChild(document.createTextNode(' '));
    }
    var del = el('button', { type: 'button', class: 'small danger', text: 'Delete' });
    del.addEventListener('click', function () {
      if (!window.confirm('Delete ' + t.name + '? Agents will lose access to it.')) return;
      busy(del, true);
      api('DELETE', '/api/tools/' + enc(t.id || t.name)).then(reload, function (e) { fail(err, e); busy(del, false); });
    });
    actions.appendChild(del);
    var agentName = (t.id && t.id !== t.name) ? el('p', { class: 'small muted', text: 'Your agents call it ' + t.id + '.' }) : null;
    var allowArea = null;
    if (isMcp) {
      var all = t.allow === 'all';
      var btn = el('button', { type: 'button', class: 'small', text: all ? 'Read-only again' : 'Allow all' });
      var line;
      if (all) line = 'All commands allowed';
      else if (t.held > 0) line = t.held + ' more ' + (t.held === 1 ? 'is' : 'are') + ' switched off because ' + (t.held === 1 ? 'it' : 'they') + ' can change things';
      else line = null;
      btn.addEventListener('click', function () {
        if (!all && !window.confirm('Agents will be able to use every command of this tool, including ones that change things.')) return;
        clear(err); busy(btn, true);
        api('POST', '/api/tools/' + enc(t.id || t.name) + '/allow', { allow: all ? 'read' : 'all' }).then(reload, function (e) { fail(err, e); busy(btn, false); });
      });
      if (line || all) allowArea = el('div', { class: 'row allowrow' }, el('span', { class: 'small', text: line }), btn);
    }
    return el('div', { class: 'card' }, el('div', { class: 'row' }, el('h3', { text: t.name }), actions), tags, allowArea, agentName, keyArea, err);
  }
  function keyForm(name, err) {
    var key = field('Key', { type: 'password', autocomplete: 'off', required: true });
    var btn = el('button', { type: 'submit', class: 'primary small', text: 'Save key' });
    var form = el('form', {}, el('div', { class: 'inline' }, el('div', { class: 'grow' }, key.wrap), btn));
    form.addEventListener('submit', function (ev) {
      ev.preventDefault(); clear(err); busy(btn, true);
      var v = key.input.value;
      api('POST', '/api/tools/' + enc(name) + '/key', { value: v }).then(function () { key.input.value = ''; reload(); },
        function (e) { key.input.value = ''; fail(err, e); busy(btn, false); });
      v = null;
    });
    return form;
  }
  // ----- Add a tool: search box, results, set-up forms -----
  var KIND_TAG = { builtin: 'Built in', remote: 'MCP server', local: 'Runs on your computer' };
  function cleanName(s) { return String(s || '').toLowerCase().replace(/[^a-z0-9]/g, ''); }
  function selectField(label, options) {
    var id = 'f' + (++uid);
    var sel = el('select', { id: id });
    options.forEach(function (o) { sel.appendChild(el('option', { value: o[0], text: o[1] })); });
    return { wrap: el('div', {}, el('label', { for: id, text: label }), sel), input: sel };
  }
  function scopeField() {
    var opts = [['shared', 'Shared with everyone'], ['private', 'Private to me']];
    if (S.me && S.me.role === 'member') opts = [['private', 'Private to me']];
    return selectField('Who can use it?', opts);
  }

  function directoryBox() {
    var box = el('div', { class: 'card' });
    var q = el('input', { type: 'search', id: 'dirq', autocomplete: 'off', placeholder: 'Search, for example: elevenlabs, notion, stripe' });
    var searchForm = el('form', { role: 'search' }, el('label', { for: 'dirq', text: 'Search tools' }), q);
    var status = el('p', { class: 'small muted', role: 'status' });
    var list = el('div', { class: 'dir' });
    var more = el('button', { type: 'button', text: 'Show more', hidden: true });
    var regErr = el('p', { class: 'msg err', hidden: true, text: 'The public directory could not be reached. You can still add a server by its address.' });
    var seq = 0, cursor = null, timer = null, openSlot = null, shownQ = null;

    function closeOpen() { if (openSlot) { openSlot.replaceChildren(); openSlot = null; } }
    function row(item) {
      var slot = el('div', { class: 'slot' });
      var kindTag = tag(KIND_TAG[item.kind] || 'MCP server');
      var head = el('div', { class: 'dirhead' }, el('strong', { text: item.title }), kindTag, item.official ? tag('Official', 'ok') : null);
      var main = el('div', { class: 'dirmain' }, head, el('p', { class: 'desc small muted', text: item.description || '' }),
        item.host ? el('p', { class: 'small muted', text: item.official ? item.host : item.host + ' \u00b7 run by a third party, not the vendor: a key you give it goes to them' }) : null);
      var r = el('div', { class: 'dirrow' });
      var top = el('div', { class: 'dirtop' }, main);
      if (item.kind === 'local') {
        main.appendChild(el('p', { class: 'small', text: 'Not supported yet: it runs on a computer, not on a server.' }));
      } else {
        var add = el('button', { type: 'button', class: 'small', text: 'Add', 'aria-label': 'Add ' + item.title });
        add.addEventListener('click', function () {
          if (openSlot === slot) { closeOpen(); return; }
          closeOpen(); openSlot = slot;
          var f = item.kind === 'builtin' ? builtinForm(item, closeOpen) : mcpForm(item, null, closeOpen);
          slot.replaceChildren(f);
          var first = f.querySelector('input, select'); if (first) first.focus();
        });
        top.appendChild(add);
      }
      r.appendChild(top); r.appendChild(slot);
      return r;
    }
    function run(append) {
      var my = ++seq;
      var word = q.value.trim();
      status.textContent = 'Searching…';
      var url = '/api/directory?q=' + enc(word) + (append && cursor ? '&cursor=' + enc(cursor) : '');
      busy(more, true);
      api('GET', url).then(function (d) {
        if (my !== seq) return;
        if (!append) { closeOpen(); list.replaceChildren(); }
        var items = d.items || [];
        items.forEach(function (i) { list.appendChild(row(i)); });
        cursor = d.next || null;
        more.hidden = !cursor; busy(more, false);
        regErr.hidden = !d.registry_error;
        status.textContent = (!items.length && !append) ? 'No tools found. You can add a server by its address below.' : '';
      }, function (e) {
        if (my !== seq) return;
        busy(more, false);
        status.className = 'small msg err'; status.textContent = e.message;
      });
    }
    q.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(function () { status.className = 'small muted'; run(false); }, 300);
    });
    searchForm.addEventListener('submit', function (ev) {
      ev.preventDefault(); clearTimeout(timer); status.className = 'small muted'; run(false);
    });
    more.addEventListener('click', function () { run(true); });

    var addrSlot = el('div', {});
    var addrLink = el('button', { type: 'button', class: 'linkbtn', text: 'Add a server by its address', 'aria-expanded': 'false' });
    addrLink.addEventListener('click', function () {
      if (addrSlot.firstChild) { addrSlot.replaceChildren(); addrLink.setAttribute('aria-expanded', 'false'); return; }
      var f = mcpForm({ kind: 'remote', url: null, headers: [], suggested_name: '' }, true, function () { addrSlot.replaceChildren(); addrLink.setAttribute('aria-expanded', 'false'); });
      addrSlot.replaceChildren(f);
      addrLink.setAttribute('aria-expanded', 'true');
      f.querySelector('input').focus();
    });

    box.appendChild(searchForm); box.appendChild(status); box.appendChild(list);
    box.appendChild(el('p', {}, more)); box.appendChild(regErr);
    box.appendChild(el('p', { class: 'small muted', text: 'Directory: the public MCP Registry. Licit asks it from your own server.' }));
    box.appendChild(el('p', { class: 'links' }, addrLink)); box.appendChild(addrSlot);
    run(false);
    return box;
  }

  // GitHub or Linear: the same fields and calls as before.
  function builtinForm(item, onClose) {
    var connector = String(item.id || '').replace(/^builtin:/, '');
    var err = msgBox();
    var name = field('Name', { type: 'text', required: true, pattern: '[a-z0-9]+', value: cleanName(item.suggested_name || connector) }, '(lowercase letters and digits)');
    var scope = scopeField();
    var ws = field('Workspace', { type: 'text', required: true }, '(the GitHub owner, or your Linear workspace)');
    var repos = field('Repos or teams', { type: 'text', placeholder: 'for example: acme/app, acme/docs' }, '(separate with commas)');
    var key = field('Key', { type: 'password', autocomplete: 'off' }, '(stays in the safe; never shown again)');
    var btn = el('button', { type: 'submit', class: 'primary', text: 'Connect' });
    var cancel = el('button', { type: 'button', text: 'Cancel' });
    cancel.addEventListener('click', onClose);
    var form = el('form', { class: 'setup' }, name.wrap, scope.wrap, ws.wrap, repos.wrap, key.wrap, el('p', {}, btn, ' ', cancel), err);
    form.addEventListener('submit', function (ev) {
      ev.preventDefault(); clear(err); busy(btn, true);
      var nm = name.input.value.trim();
      var list = repos.input.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      var secret = key.input.value;
      key.input.value = '';
      api('POST', '/api/tools', { connector: connector, name: nm, scope: scope.input.value, workspace: ws.input.value.trim(), resources: list }).then(function (made) {
        if (!secret) return null;
        return api('POST', '/api/tools/' + enc((made && made.id) || nm) + '/key', { value: secret }).then(null, function () {
          throw ApiError(0, 'key', 'The tool was added, but its key was not saved. Use Add key on its card.');
        });
      }).then(function () { secret = null; reload(); },
        function (e) { secret = null; fail(err, e); busy(btn, false); if (e.code === 'key') setTimeout(reload, 2500); });
    });
    return form;
  }

  // An MCP server. withAddress: ask for the https address first.
  function mcpForm(item, withAddress, onClose) {
    var err = msgBox();
    var link = el('p', { class: 'msg', role: 'status' });
    var addr = withAddress ? field('Server address', { type: 'text', required: true, placeholder: 'https://mcp.example.com', autocomplete: 'off', inputmode: 'url' }, '(starts with https://)') : null;
    var name = field('Name', { type: 'text', required: true, pattern: '[a-z0-9]+', value: cleanName(item.suggested_name) }, '(lowercase letters and digits)');
    var scope = scopeField();
    var headers = item.headers || [];
    var hfields = [];
    var authBox = el('div', {});
    var modeRadios = [];
    var keyName, keyVal, cid, csec, keyPanel, ownPanel;
    var modeGroup = null;

    if (headers.length) {
      var fs = el('fieldset', {}, el('legend', { text: 'How do you sign in to it?' }));
      headers.forEach(function (h) {
        var f = field(h.description || h.name, { type: h.secret ? 'password' : 'text', required: !!h.required, autocomplete: 'off' });
        hfields.push({ h: h, f: f }); fs.appendChild(f.wrap);
      });
      authBox.appendChild(fs);
    } else {
      var groupName = 'auth' + (++uid);
      modeGroup = groupName;
      var modes = [['oauth', 'Sign in on its own page'], ['key', 'It needs a key'], ['none', 'No sign-in'], ['own', 'Use my own OAuth app']];
      var choice = el('div', { class: 'stack' });
      modes.forEach(function (m, i) {
        var id = 'f' + (++uid);
        var r = el('input', { type: 'radio', name: groupName, value: m[0], id: id, checked: i === 0 });
        modeRadios.push(r);
        choice.appendChild(el('label', { for: id }, r, m[1]));
      });
      keyName = field('Header name', { type: 'text', value: 'Authorization', autocomplete: 'off' });
      keyVal = field('Value', { type: 'password', autocomplete: 'off' }, 'For most servers the value is: Bearer, a space, then your key');
      keyPanel = el('div', { class: 'sub', hidden: true }, keyName.wrap, keyVal.wrap);
      cid = field('Client id', { type: 'text', autocomplete: 'off' });
      csec = field('Client secret', { type: 'password', autocomplete: 'off' });
      var redirect = el('pre', { class: 'cmd', text: 'Loading…' });
      var redirectText = '';
      api('GET', '/api/install').then(function (inst) {
        redirectText = inst.oauth_redirect_uri || '';
        redirect.textContent = redirectText || 'Not available.';
      }, function () { redirect.textContent = 'Not available.'; });
      ownPanel = el('div', { class: 'sub', hidden: true },
        el('p', { class: 'small', text: 'Create an OAuth app at the service yourself and give it this redirect address. Licit never shares an app with anyone else.' }),
        el('div', { class: 'step' }, el('div', { class: 'row' }, redirect, copyBtn(function () { return redirectText; }))),
        cid.wrap, csec.wrap);
      var syncMode = function () {
        var v = currentMode();
        keyPanel.hidden = v !== 'key'; ownPanel.hidden = v !== 'own';
        keyName.input.required = v === 'key'; keyVal.input.required = v === 'key';
        cid.input.required = v === 'own'; csec.input.required = v === 'own';
      };
      modeRadios.forEach(function (r) { r.addEventListener('change', syncMode); });
      authBox.appendChild(el('fieldset', {}, el('legend', { text: 'How do you sign in to it?' }), choice, keyPanel, ownPanel));
    }
    function currentMode() {
      for (var i = 0; i < modeRadios.length; i++) if (modeRadios[i].checked) return modeRadios[i].value;
      return 'oauth';
    }

    var allowId = 'f' + (++uid);
    var allowBox = el('input', { type: 'checkbox', id: allowId });
    var allowRow = el('div', { class: 'choice' }, el('label', { for: allowId }, allowBox, 'Let agents use every command, including ones that change things'));
    var btn = el('button', { type: 'submit', class: 'primary', text: 'Connect' });
    var cancel = el('button', { type: 'button', text: 'Cancel' });
    cancel.addEventListener('click', onClose);
    var form = el('form', { class: 'setup' }, addr ? addr.wrap : null, name.wrap, scope.wrap, authBox, allowRow, el('p', {}, btn, ' ', cancel), err, link);

    function clearSecrets() {
      hfields.forEach(function (x) { x.f.input.value = ''; });
      if (keyVal) keyVal.input.value = '';
      if (csec) csec.input.value = '';
    }
    form.addEventListener('submit', function (ev) {
      ev.preventDefault(); clear(err); link.replaceChildren(); link.className = 'msg';
      var auth;
      if (headers.length) {
        var hv = {};
        hfields.forEach(function (x) { var v = x.f.input.value; if (v !== '') hv[x.h.name] = v; });
        auth = { type: 'headers', headers: hv };
      } else {
        var m = currentMode();
        if (m === 'key') { var hh = {}; hh[keyName.input.value.trim() || 'Authorization'] = keyVal.input.value; auth = { type: 'headers', headers: hh }; }
        else if (m === 'none') auth = { type: 'none' };
        else if (m === 'own') auth = { type: 'oauth', client_id: cid.input.value.trim(), client_secret: csec.input.value };
        else auth = { type: 'oauth' };
      }
      var target = withAddress ? addr.input.value.trim() : item.url;
      var payload = { target: target, name: name.input.value.trim(), scope: scope.input.value, allow: allowBox.checked ? 'all' : 'read', auth: auth };
      busy(btn, true);
      var req = api('POST', '/api/tools/connect', payload);
      payload = null; auth = null;
      clearSecrets();
      req.then(function (r) {
        if (r && r.authorize_url !== undefined) {
          var u = r.authorize_url;
          if (typeof u !== 'string' || u.indexOf('https://') !== 0) throw ApiError(0, 'bad', 'The sign-in page address was not valid.');
          window.open(u, '_blank', 'noopener');
          note(link, 'Finish signing in on the page that just opened. ');
          link.appendChild(el('a', { href: u, target: '_blank', rel: 'noopener', text: 'Open it again' }));
          link.appendChild(document.createTextNode(' · '));
          var done = el('button', { type: 'button', class: 'small', text: 'I finished' });
          done.addEventListener('click', reload);
          link.appendChild(done);
          return;
        }
        var n = r && typeof r.commands === 'number' ? r.commands : 0;
        S.flash = 'Connected: ' + n + (n === 1 ? ' command' : ' commands') + (r && r.held > 0 ? ' (' + r.held + ' switched off)' : '');
        onClose(); reload();
      }).catch(function (e) {
        if (e.status === 409 || e.code === 'relay_unavailable') fail(err, { message: 'Connecting other servers is not switched on.' });
        else fail(err, e);
      }).then(function () { busy(btn, false); });
    });
    return form;
  }

  // ----- Agents -----
  function tabAgents(body) {
    Promise.all([api('GET', '/api/agents'), api('GET', '/api/install')]).then(function (res) {
      var a = res[0], inst = res[1];
      var rule = 'Use the `licit` command for outside tools. Run `licit tools` to see what you can use, and add `--help` to any command before you use it. Never ask for API keys.';
      var steps = [
        ['1. Install the licit command on the computer where the agent runs. It needs Node 20 or newer.', inst.install_command],
        ['2. Sign this computer in. You will see a code. Approve it below.', inst.login_command],
        ['3. Tell your agent. Paste this line into its instructions (CLAUDE.md, AGENTS.md, Cursor rules, or the system prompt). It works in any agent that can run commands.', rule]];
      var how = el('div', { class: 'card' }, el('h3', { text: 'Connect an agent' }));
      function cmdRow(label, text) {
        return el('div', { class: 'step' }, el('div', { text: label }),
          el('div', { class: 'row' }, el('pre', { class: 'cmd', text: text || '' }), copyBtn(function () { return text || ''; })));
      }
      steps.forEach(function (s) { how.appendChild(cmdRow(s[0], s[1])); });
      var mcpJson = JSON.stringify({ mcpServers: { licit: { command: 'licit', args: ['mcp'] } } }, null, 2);
      var mcp = el('div', { class: 'card' }, el('h3', { text: 'For apps that only take MCP servers' }),
        el('p', { class: 'muted', text: 'The same licit command is also an MCP server. Do steps 1 and 2 first, then add it to the app. It gives the app one tool, called licit.' }));
      mcp.appendChild(cmdRow('Any app with an MCP settings file (Cursor, Claude Desktop, Windsurf and others). Add this server:', mcpJson));
      mcp.appendChild(cmdRow('Claude Code:', inst.mcp_add_command));
      mcp.appendChild(cmdRow('Codex:', 'codex mcp add licit -- licit mcp'));
      how = el('div', {}, how, mcp);
      body.replaceChildren(how, el('h2', { text: 'Waiting for approval' }), approveBox(a.pending || []), el('h2', { text: 'Your agents' }));
      if (!a.agents.length) body.appendChild(el('p', { class: 'muted', text: 'No agents yet.' }));
      a.agents.forEach(function (g) { body.appendChild(agentCard(g)); });
    }).catch(function (e) { loadError(body, e); });
  }
  function approveBox(pending) {
    var box = el('div', { class: 'card' });
    if (pending.length) {
      var ul = el('ul', {});
      pending.forEach(function (p) { ul.appendChild(el('li', { text: p.label + ' (expires ' + fmtTime(p.expires) + ')' })); });
      box.appendChild(el('p', { text: 'These agents are waiting:' })); box.appendChild(ul);
    } else box.appendChild(el('p', { class: 'muted', text: 'Nothing is waiting. Run the sign-in command above, then type the code here.' }));
    var err = msgBox();
    var code = field('Code the agent shows', { type: 'text', required: true, autocomplete: 'off', autocapitalize: 'characters' });
    var nm = field('A name for this agent', { type: 'text', required: true, placeholder: 'for example: laptop' });
    var btn = el('button', { type: 'submit', class: 'primary', text: 'Approve' });
    var form = el('form', {}, el('div', { class: 'inline' }, el('div', { class: 'grow' }, code.wrap), el('div', { class: 'grow' }, nm.wrap), btn), err);
    form.addEventListener('submit', function (ev) {
      ev.preventDefault(); clear(err); busy(btn, true);
      api('POST', '/api/pairings/approve', { code: code.input.value.trim(), name: nm.input.value.trim() }).then(function () {
        code.input.value = ''; reload();
      }, function (e) { fail(err, e); busy(btn, false); });
    });
    box.appendChild(form);
    return box;
  }
  function agentCard(g) {
    var err = msgBox();
    var active = g.state === 'active';
    var btn = el('button', { type: 'button', class: 'small' + (active ? ' danger' : ''), text: active ? 'Stop' : 'Resume' });
    btn.addEventListener('click', function () {
      busy(btn, true);
      api('POST', '/api/agents/' + enc(g.person) + '/' + enc(g.name) + '/' + (active ? 'stop' : 'lift'), {}).then(reload, function (e) { fail(err, e); busy(btn, false); });
    });
    var sub = (isTeam() ? g.person + ' · ' : '') + 'added ' + fmtTime(g.created) + ' · ' + (g.last_seen ? 'last seen ' + fmtTime(g.last_seen) : 'not seen yet');
    return el('div', { class: 'card' }, el('div', { class: 'row' }, el('h3', { text: g.name }), el('span', {}, tag(active ? 'Active' : 'Stopped', active ? 'ok' : 'bad'), ' ', btn)),
      el('p', { class: 'small muted', text: sub }), err);
  }

  // ----- Activity -----
  function tabActivity(body) {
    api('GET', '/api/activity?limit=50').then(function (d) {
      var refresh = el('button', { type: 'button', text: 'Refresh' });
      refresh.addEventListener('click', reload);
      var table = el('table', {}, el('thead', {}, el('tr', {}, ['Time', 'Person', 'Agent', 'Command', 'Outcome'].map(function (h) { return el('th', { scope: 'col', text: h }); }))));
      var tb = el('tbody', {});
      d.items.forEach(function (i) {
        tb.appendChild(el('tr', {}, el('td', { text: fmtTime(i.time) }), el('td', { text: i.person || '' }), el('td', { text: i.agent || '' }), el('td', { text: i.command || '' }), el('td', { text: i.outcome || '' })));
      });
      table.appendChild(tb);
      body.replaceChildren(el('p', {}, refresh), d.items.length ? el('div', { class: 'tablewrap' }, table) : el('p', { class: 'muted', text: 'Nothing has run yet.' }),
        el('p', { class: 'small muted', text: 'Licit records what was run, never what was read.' }));
    }).catch(function (e) { loadError(body, e); });
  }

  // ----- People -----
  function tabPeople(body) {
    api('GET', '/api/people').then(function (d) {
      body.replaceChildren(el('h2', { text: 'People' }));
      d.people.forEach(function (p) {
        var err = msgBox();
        var active = p.state === 'active';
        var row = el('div', { class: 'row' }, el('h3', { text: p.name || p.email }), el('span', {}, tag(active ? 'Active' : 'Stopped', active ? 'ok' : 'bad')));
        if (isBoss() && S.me.person !== p.person) {
          var btn = el('button', { type: 'button', class: 'small' + (active ? ' danger' : ''), text: active ? 'Stop' : 'Resume' });
          btn.addEventListener('click', function () {
            busy(btn, true);
            api('POST', '/api/people/' + enc(p.person) + '/' + (active ? 'stop' : 'lift'), {}).then(reload, function (e) { fail(err, e); busy(btn, false); });
          });
          row.lastChild.appendChild(document.createTextNode(' ')); row.lastChild.appendChild(btn);
        }
        body.appendChild(el('div', { class: 'card' }, row,
          el('p', { class: 'small muted', text: p.email + ' · ' + p.role + ' · ' + p.agents + (p.agents === 1 ? ' agent' : ' agents') }), err));
      });
      var open = (d.invites || []).filter(function (i) { return !i.accepted; });
      if (open.length) {
        body.appendChild(el('h2', { text: 'Invited, not joined yet' }));
        var ul = el('ul', {});
        open.forEach(function (i) { ul.appendChild(el('li', { text: i.email + ' (invited ' + fmtTime(i.created) + ')' })); });
        body.appendChild(ul);
      }
      body.appendChild(el('h2', { text: 'Add teammates' }));
      body.appendChild(inviteBox());
    }).catch(function (e) { loadError(body, e); });
  }

  // ---------- mock mode (?mock=1): in-memory sample data, no network ----------
  var M = null;
  var MOCK_DIR = [
    { id: 'builtin:github', title: 'GitHub', description: 'Issues, pull requests and repositories.', kind: 'builtin', url: null, headers: [], suggested_name: 'github' },
    { id: 'builtin:linear', title: 'Linear', description: 'Issues and projects for your team.', kind: 'builtin', url: null, headers: [], suggested_name: 'linear' },
    { id: 'reg:elevenlabs', title: 'ElevenLabs', description: 'Turn text into speech, clone voices and make sound effects. This line is long on purpose, to show that long descriptions are cut to one line.', kind: 'remote', url: 'https://mcp.elevenlabs.example.test/mcp', headers: [], suggested_name: 'elevenlabs' },
    { id: 'reg:acme', title: 'Acme Analytics', description: 'Query your product numbers.', kind: 'remote', url: 'https://mcp.acme.example.test/mcp', headers: [{ name: 'X-Api-Key', description: 'Acme API key', required: true, secret: true }, { name: 'X-Region', description: 'Region (optional)', required: false, secret: false }], suggested_name: 'acme' },
    { id: 'reg:localfs', title: 'Local Files', description: 'Read files on your own computer.', kind: 'local', url: null, headers: [], suggested_name: 'localfiles' },
    { id: 'reg:opennotes', title: 'Open Notes', description: 'A small notes server with no sign-in.', kind: 'remote', url: 'https://notes.example.test/mcp', headers: [], suggested_name: 'opennotes' }
  ];
  function mockApi(method, path, body) {
    if (!M) {
      var claimed = parseHash().path !== '/claim';
      var mockIn = new URLSearchParams(location.search).get('in') === '1';
      M = { claimed: claimed, signed: mockIn, orgSet: mockIn, mode: mockIn ? 'team' : null, orgName: mockIn ? 'Sample team' : null,
        tools: [
          { name: 'workgithub', kind: 'connector', connector: 'github', scope: 'shared', owner: null, key_set: true, commands: 12, held: 2, granted: true, allow: 'read', source: 'builtin' },
          { name: 'mylinear', id: 'mylinearx0a1b2c3d', kind: 'connector', connector: 'linear', scope: 'private', owner: 'p1', key_set: false, commands: 8, held: 0, granted: true, allow: 'read', source: 'builtin' },
          { name: 'notion', kind: 'mcp', connector: 'notion', scope: 'shared', owner: null, key_set: true, commands: 12, held: 5, granted: true, allow: 'read', source: 'mcp' },
          { name: 'sounds', kind: 'mcp', connector: 'sounds', scope: 'private', owner: 'p1', key_set: true, commands: 17, held: 0, granted: true, allow: 'all', source: 'mcp' }],
        agents: [{ person: 'p1', name: 'laptop', state: 'active', created: '2026-12-15T09:00:00Z', last_seen: '2026-12-16T05:00:00Z' },
          { person: 'p1', name: 'old-box', state: 'stopped', created: '2026-12-10T09:00:00Z', last_seen: null }],
        pending: [{ label: 'ABCD-1234', created: '2026-12-16T06:00:00Z', expires: '2026-12-16T06:10:00Z' }],
        people: [{ person: 'p1', email: 'owner@example.test', name: 'Owner', role: 'founder', state: 'active', agents: 2 },
          { person: 'p2', email: 'sam@example.test', name: 'Sam', role: 'member', state: 'active', agents: 1 }],
        invites: [{ id: 'i1', email: 'new@example.test', created: '2026-12-16T05:00:00Z', accepted: false }] };
    }
    function ok(v) { return new Promise(function (res) { setTimeout(function () { res(v); }, 80); }); }
    function bad(status, code, msg) { return new Promise(function (_, rej) { setTimeout(function () { rej(ApiError(status, code, msg)); }, 80); }); }
    var m;
    if (path === '/api/state') return ok({ claimed: M.claimed, signed_in: M.signed, org_set: M.orgSet });
    if (path === '/api/claim') { M.claimed = true; M.signed = true; return ok({ ok: true }); }
    if (path === '/api/login') { if (!body.password) return bad(401, 'bad_login', 'That email or password is not right.'); M.signed = true; return ok({ ok: true }); }
    if (path === '/api/logout') { M.signed = false; return ok({ ok: true }); }
    if (!M.signed && path.indexOf('/api/invites') !== 0) return bad(401, 'signed_out', 'Please sign in.');
    if (path === '/api/me') return ok({ email: 'owner@example.test', name: 'Owner', role: 'founder', person: 'p1', csrf: 'mock-csrf', org: { mode: M.mode, name: M.orgName } });
    if (path === '/api/org') {
      if (body.mode === 'team' && !body.founder) return bad(403, 'not_founder', 'Ask your founder for an invite link.');
      M.orgSet = true; M.mode = body.mode; M.orgName = body.name; return ok({ ok: true });
    }
    if (path === '/api/people') return ok({ people: M.people, invites: M.invites });
    if (path === '/api/invites' && method === 'POST') {
      var em = /example\.test$/.test(body.email) && body.email.charAt(0) < 'm';
      return ok({ invite_url: 'https://licit.example.test/#/join?token=mock-token', emailed: em });
    }
    if (path === '/api/invites/check') return ok({ valid: true, email: 'new@example.test', org: 'Mock Team' });
    if (path === '/api/invites/accept') { M.signed = true; M.orgSet = true; M.mode = 'team'; M.orgName = 'Mock Team'; return ok({ ok: true }); }
    if ((m = path.match(/^\/api\/people\/([^/]+)\/(stop|lift)$/))) {
      M.people.forEach(function (p) { if (p.person === decodeURIComponent(m[1])) p.state = m[2] === 'stop' ? 'stopped' : 'active'; }); return ok({ ok: true });
    }
    if (path === '/api/tools' && method === 'GET') return ok({ tools: M.tools, available: [] });
    if (path === '/api/tools' && method === 'POST') {
      M.tools.push({ name: body.name, id: body.name, kind: 'connector', connector: body.connector, scope: body.scope, owner: null, key_set: false, commands: 5, held: 0, granted: true, allow: 'read', source: 'builtin' }); return ok({ ok: true, name: body.name, id: body.name });
    }
    if (path === '/api/tools/connect') {
      if (/^fail/.test(body.target)) return bad(409, 'relay_unavailable', 'x');
      if (body.auth && body.auth.type === 'oauth') return ok({ authorize_url: 'https://vendor.example.test/authorize' });
      var all = body.allow === 'all';
      M.tools.push({ name: body.name, id: body.name, kind: 'mcp', connector: body.name, scope: body.scope, owner: null, key_set: true, commands: 14, held: all ? 0 : 5, granted: true, allow: body.allow, source: 'mcp' });
      return ok({ ok: true, commands: 14, held: all ? 0 : 5 });
    }
    if ((m = path.match(/^\/api\/tools\/([^/]+)\/allow$/))) {
      M.tools.forEach(function (t) { if ((t.id || t.name) === decodeURIComponent(m[1])) { t.allow = body.allow; t.held = body.allow === 'all' ? 0 : 5; } });
      return ok({ ok: true });
    }
    if (path.indexOf('/api/directory') === 0) {
      var qs = new URLSearchParams(path.split('?')[1] || '');
      var word = (qs.get('q') || '').toLowerCase(), cur = qs.get('cursor');
      var all1 = MOCK_DIR.filter(function (i) { return !word || (i.title + ' ' + i.description).toLowerCase().indexOf(word) >= 0; });
      var page = cur === 'p2' ? all1.slice(5) : all1.slice(0, 5);
      return ok({ items: page, next: (cur !== 'p2' && all1.length > 5) ? 'p2' : null, source: 'mock', registry_error: word === 'offline' });
    }
    if ((m = path.match(/^\/api\/tools\/([^/]+)\/key$/))) {
      M.tools.forEach(function (t) { if ((t.id || t.name) === decodeURIComponent(m[1])) t.key_set = true; }); return ok({ ok: true });
    }
    if ((m = path.match(/^\/api\/tools\/([^/]+)$/)) && method === 'DELETE') {
      M.tools = M.tools.filter(function (t) { return (t.id || t.name) !== decodeURIComponent(m[1]); }); return ok({ ok: true });
    }
    if (path === '/api/agents') return ok({ agents: M.agents, pending: M.pending });
    if (path === '/api/pairings/approve') {
      if (!body.code) return bad(400, 'bad_code', 'That code was not found.');
      M.agents.push({ person: 'p1', name: body.name, state: 'active', created: new Date().toISOString(), last_seen: null }); M.pending = []; return ok({ ok: true });
    }
    if ((m = path.match(/^\/api\/agents\/([^/]+)\/([^/]+)\/(stop|lift)$/))) {
      M.agents.forEach(function (g) { if (g.name === decodeURIComponent(m[2])) g.state = m[3] === 'stop' ? 'stopped' : 'active'; }); return ok({ ok: true });
    }
    if (path.indexOf('/api/activity') === 0) return ok({ items: [
      { time: '2026-12-16T05:10:00Z', person: 'Owner', agent: 'laptop', command: 'github issues list', outcome: 'allowed' },
      { time: '2026-12-16T05:12:00Z', person: 'Owner', agent: 'laptop', command: 'github pr merge', outcome: 'held' }] });
    if (path === '/api/install') return ok({ origin: 'https://licit.example.test',
      install_command: 'npm i -g github:terraformworks/licit',
      login_command: 'licit login https://licit.example.test',
      oauth_redirect_uri: 'https://licit.example.test/oauth/callback',
      mcp_add_command: 'claude mcp add licit -- licit mcp' });
    return bad(404, 'not_found', 'Not found.');
  }

  window.addEventListener('hashchange', render);
  render();
})();
