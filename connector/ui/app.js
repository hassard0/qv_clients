// The connector window. It only reads state from the core and draws it.
(function () {
  'use strict';
  var invoke = window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke;
  var $ = function (id) { return document.getElementById(id); };
  var stage = $('stage'), feed = $('feed'), rows = new Map();

  function bytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }
  function clock(ms) {
    var d = new Date(ms);
    return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0') + ':' + String(d.getSeconds()).padStart(2, '0');
  }
  function set(el, text) { if (el.textContent !== text) el.textContent = text; }

  function row(e) {
    var li = document.createElement('li');
    var dot = document.createElement('span');
    dot.className = 'row__dot';
    var body = document.createElement('div');
    var title = document.createElement('p');
    title.className = 'row__title';
    var detail = document.createElement('p');
    detail.className = 'row__detail';
    var time = document.createElement('span');
    time.className = 'row__time';
    time.textContent = clock(e.at);
    body.append(title, detail);
    li.append(dot, body, time);
    return { li: li, title: title, detail: detail };
  }

  function draw(s) {
    var state = s.error ? 'error' : !s.listening ? 'starting' : s.active > 0 || s.feed.some(function (e) { return e.kind === 'sweep' && e.state === 'working'; }) ? 'working' : s.pages > 0 ? 'linked' : 'waiting';
    stage.dataset.state = state;
    set($('title'), { error: 'Could not start', starting: 'Starting', working: 'Scanning from this computer', linked: 'Linked to your browser', waiting: 'Waiting for the Quantum Ready page' }[state]);
    set($('text'), s.error ? s.error
      : state === 'working' ? (s.active > 0 ? s.active + (s.active === 1 ? ' handshake' : ' handshakes') + ' in flight. The TLS itself happens in your browser tab.' : 'Finding which addresses have a TLS service.')
      : state === 'linked' ? 'Type targets in the browser. Hosts on this network are now in reach.'
      : state === 'waiting' ? 'Open the Quantum Ready page in your browser. It finds this connector by itself.' : '\u00a0');
    var nets = $('nets');
    var want = s.networks.join(' ');
    if (nets.dataset.v !== want) {
      nets.dataset.v = want;
      nets.replaceChildren.apply(nets, s.networks.map(function (n) { var c = document.createElement('span'); c.className = 'net'; c.textContent = n; return c; }));
    }
    set($('s-hand'), String(s.handshakes));
    set($('s-hybrid'), String(s.hybrid));
    set($('s-classical'), String(s.classical));
    set($('s-bytes'), bytes(s.bytes_in + s.bytes_out));
    set($('version'), 'v' + s.version);

    var seen = new Set();
    var prev = null;
    if (!s.feed.length) {
      rows.clear();
      if (!feed.querySelector('.empty')) { var p = document.createElement('li'); p.className = 'empty'; p.textContent = 'Nothing yet.'; feed.replaceChildren(p); }
      return;
    }
    var empty = feed.querySelector('.empty');
    if (empty) empty.remove();
    for (var i = 0; i < s.feed.length; i++) {
      var e = s.feed[i];
      seen.add(e.id);
      var r = rows.get(e.id);
      if (!r) { r = row(e); rows.set(e.id, r); }
      set(r.title, e.title);
      set(r.detail, e.detail);
      var cls = 'row row--' + e.state;
      if (r.li.className !== cls) r.li.className = cls;
      var after = prev ? prev.nextSibling : feed.firstChild;
      if (after !== r.li) feed.insertBefore(r.li, after);
      prev = r.li;
    }
    rows.forEach(function (r, id) { if (!seen.has(id)) { r.li.remove(); rows.delete(id); } });
  }

  function tick() {
    if (!invoke) return;
    invoke('snapshot').then(draw).catch(function () { /* the core is shutting down */ });
  }
  $('clear').addEventListener('click', function () { if (invoke) invoke('clear').then(tick); });
  document.addEventListener('contextmenu', function (e) { e.preventDefault(); });
  tick();
  setInterval(tick, 300);
})();
