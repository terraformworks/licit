'use strict';

// Set to false when the installer is safe to use again.
var PAUSED = false;
var PAUSED_TEXT = 'Setup is paused while a security problem in the installer is fixed. Please do not install yet.';
var TEMPLATE_URL = 'https://licit-install.s3.ap-southeast-2.amazonaws.com/licit-template.json';
var TOKEN_KEY = 'licit-owner-token';
var POLL_MS = 5000;
var GIVE_UP_MS = 10 * 60 * 1000;

// ---- Pure functions (tested under Node) ----

function toBase64Url(bytes) {
  var table = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  var out = '';
  var i;
  for (i = 0; i + 2 < bytes.length; i += 3) {
    var n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += table[(n >> 18) & 63] + table[(n >> 12) & 63] + table[(n >> 6) & 63] + table[n & 63];
  }
  var rest = bytes.length - i;
  if (rest === 1) {
    var a = bytes[i] << 16;
    out += table[(a >> 18) & 63] + table[(a >> 12) & 63];
  } else if (rest === 2) {
    var b = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += table[(b >> 18) & 63] + table[(b >> 12) & 63] + table[(b >> 6) & 63];
  }
  return out;
}

function toHex(bytes) {
  var out = '';
  for (var i = 0; i < bytes.length; i++) {
    out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  }
  return out;
}

function quickCreateUrl(region, hash) {
  var inner = new URLSearchParams();
  inner.set('templateURL', TEMPLATE_URL);
  inner.set('stackName', 'licit');
  inner.set('param_OwnerTokenHash', hash);
  var url = new URL('https://' + region + '.console.aws.amazon.com/cloudformation/home');
  url.searchParams.set('region', region);
  return url.toString() + '#/stacks/quickcreate?' + inner.toString();
}

function isConsoleUrl(text) {
  return /^https:\/\/[a-z0-9]{10,}\.execute-api\.[a-z0-9-]+\.amazonaws\.com\/?$/.test(text);
}

if (typeof module !== 'undefined') {
  module.exports = { toBase64Url: toBase64Url, toHex: toHex, quickCreateUrl: quickCreateUrl, isConsoleUrl: isConsoleUrl, TEMPLATE_URL: TEMPLATE_URL };
}

// ---- Page behaviour (browser only) ----

if (typeof document !== 'undefined') {
  (function () {
    var $ = function (id) { return document.getElementById(id); };
    var currentStep = 1;
    var ownerHash = null;
    var pollGeneration = 0;

    function showStep(n) {
      currentStep = n;
      var steps = document.querySelectorAll('.step');
      for (var i = 0; i < steps.length; i++) {
        steps[i].hidden = Number(steps[i].getAttribute('data-step')) !== n;
      }
      var marks = $('progress').querySelectorAll('li');
      for (var j = 0; j < marks.length; j++) {
        var s = Number(marks[j].getAttribute('data-step'));
        marks[j].className = s < n ? 'done' : (s === n ? 'current' : '');
        if (s === n) { marks[j].setAttribute('aria-current', 'step'); } else { marks[j].removeAttribute('aria-current'); }
      }
      var heading = $('h-' + n);
      if (heading) { heading.setAttribute('tabindex', '-1'); heading.focus(); }
      if (n === 3) { prepareLaunch(); }
    }

    function cryptoReady() {
      return !!(window.crypto && window.crypto.subtle && window.crypto.getRandomValues);
    }

    function getOrCreateToken() {
      var token = null;
      try { token = sessionStorage.getItem(TOKEN_KEY); } catch (e) { token = null; }
      if (token) { return token; }
      var bytes = new Uint8Array(32);
      window.crypto.getRandomValues(bytes);
      token = toBase64Url(bytes);
      sessionStorage.setItem(TOKEN_KEY, token);
      return token;
    }

    function prepareLaunch() {
      var err = $('launch-error');
      var btn = $('launch');
      err.hidden = true;
      btn.disabled = true;
      if (!cryptoReady()) {
        err.textContent = 'This page needs a secure connection (https) to make your private token. Open it from its https address and try again.';
        err.hidden = false;
        return;
      }
      var token;
      try {
        token = getOrCreateToken();
      } catch (e) {
        err.textContent = 'Your browser would not let this page keep the token for this tab. Allow site storage for this tab and try again.';
        err.hidden = false;
        return;
      }
      var data = new TextEncoder().encode(token);
      window.crypto.subtle.digest('SHA-256', data).then(function (buf) {
        ownerHash = toHex(new Uint8Array(buf));
        btn.disabled = false;
      }, function () {
        err.textContent = 'Could not compute the token hash in this browser.';
        err.hidden = false;
      });
    }

    function launch() {
      if (!ownerHash) { return; }
      var url = quickCreateUrl($('region').value, ownerHash);
      window.open(url, '_blank', 'noopener');
      showStep(4);
    }

    function setStatus(text) { $('status').textContent = text; }

    function stopPolling() { pollGeneration++; }

    function startPolling(base) {
      var gen = ++pollGeneration;
      var started = Date.now();
      var slowShown = false;
      setStatus('Your server is still installing…');

      function tick() {
        if (gen !== pollGeneration) { return; }
        var ctl = new AbortController();
        var timer = setTimeout(function () { ctl.abort(); }, 4000);
        fetch(base + '/healthz', { cache: 'no-store', signal: ctl.signal })
          .then(function (r) { return r.ok ? r.json() : null; })
          .then(function (j) {
            clearTimeout(timer);
            if (gen !== pollGeneration) { return; }
            if (j && j.ok === true) { ready(); return; }
            again();
          })
          .catch(function () {
            clearTimeout(timer);
            if (gen !== pollGeneration) { return; }
            again();
          });
      }

      function again() {
        if (!slowShown && Date.now() - started > GIVE_UP_MS) {
          slowShown = true;
          setStatus('It is taking longer than it should. In AWS, open EC2 → your instance → Monitor → Get system log, or delete the stack and try again.');
        }
        setTimeout(tick, POLL_MS);
      }

      function ready() {
        setStatus('Your server is ready.');
        $('open-wrap').hidden = false;
        $('open-note').hidden = false;
      }

      tick();
    }

    function onUrlInput() {
      stopPolling();
      $('open-wrap').hidden = true;
      $('open-note').hidden = true;
      setStatus('');
      var text = $('console-url').value.trim();
      var err = $('url-error');
      if (text === '') { err.hidden = true; return; }
      if (!isConsoleUrl(text)) {
        err.textContent = 'That does not look like the ConsoleUrl. It starts with https:// and ends with amazonaws.com.';
        err.hidden = false;
        return;
      }
      err.hidden = true;
      startPolling(text.replace(/\/$/, ''));
    }

    function openLicit() {
      var text = $('console-url').value.trim();
      if (!isConsoleUrl(text)) { return; }
      var token = null;
      try { token = sessionStorage.getItem(TOKEN_KEY); } catch (e) { token = null; }
      if (!token) {
        setStatus('This tab lost its token, so the link cannot be made. Delete the stack named licit in AWS and start over.');
        return;
      }
      var base = text.replace(/\/$/, '');
      window.open(base + '/#/claim?token=' + encodeURIComponent(token), '_blank', 'noopener');
    }

    function startOver() {
      var ok = window.confirm('Start over? A new token would not match a stack that was already created. If you already pressed Create stack in AWS, delete the stack named licit there first.');
      if (!ok) { return; }
      stopPolling();
      try { sessionStorage.clear(); } catch (e) { /* nothing to clear */ }
      ownerHash = null;
      $('console-url').value = '';
      onUrlInput();
      showStep(1);
    }

    $('next-1').addEventListener('click', function () { showStep(2); });
    $('back-2').addEventListener('click', function () { showStep(1); });
    $('next-2').addEventListener('click', function () { showStep(3); });
    $('back-3').addEventListener('click', function () { showStep(2); });
    $('launch').addEventListener('click', function () {
      if (PAUSED) { var e = $('launch-error'); e.textContent = PAUSED_TEXT; e.hidden = false; return; }
      launch();
    });
    if (PAUSED) { var note = $('paused-note'); if (note) { note.textContent = PAUSED_TEXT; note.hidden = false; } }
    $('console-url').addEventListener('input', onUrlInput);
    $('open').addEventListener('click', openLicit);
    $('start-over').addEventListener('click', startOver);

    showStep(1);
  })();
}
