namespace TIREXNET.Core.Engines;

/// <summary>
/// TirexNet compact-messages layer injected into the bundled TheFeed client
/// (upstream MIT UI, unmodified) inside the Telegram page WebView. The
/// upstream feed renders every cached message of a channel at once, which is
/// a very long page; this layer only post-processes the rendered DOM
/// (#messages &gt; .msg, the upstream markup) and adds:
///   * pagination — newest 20 messages first, «۲۰ پیام قبلی‌تر» at the end
///     of the list reveals older ones 20 at a time without losing scroll
///     position; media of hidden messages is not downloaded until shown,
///   * search/filter inside the open channel (Persian/Arabic letter and
///     ZWNJ tolerant), suspending pagination while searching;
///   * long posts collapsed with an «ادامه» / «بستن» toggle;
///   * a «کپی» button at the top corner of every text message card;
///   * compact bubbles and capped media previews (download cards untouched).
/// It never touches the client's data, API calls or other sections
/// (Mirror, chat, Telegram, resolvers, settings stay exactly upstream).
/// </summary>
public static class TheFeedCompactUi
{
    public const string Script = """
(function () {
  'use strict';
  var PAGE = 20, COLLAPSE_CHARS = 600, COLLAPSE_LINES = 9;
  function norm(s) {
    return (s || '').toLowerCase()
      .replace(/ي/g, 'ی').replace(/ك/g, 'ک').replace(/\u200C/g, ' ')
      .replace(/\s+/g, ' ').trim();
  }
  function matches(text, q) { q = norm(q); return !q || norm(text).indexOf(q) >= 0; }
  function needsCollapse(text) {
    if (!text) return false;
    return text.length > COLLAPSE_CHARS || text.split('\n').length > COLLAPSE_LINES;
  }
  function pageWindow(total, revealed) {
    var shown = Math.min(total, PAGE + Math.max(0, revealed || 0));
    return { shown: shown, hidden: total - shown, start: total - shown };
  }
  var api = { PAGE: PAGE, norm: norm, matches: matches, needsCollapse: needsCollapse, pageWindow: pageWindow };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (typeof window !== 'undefined') window.__tirexFeedCompact = api;
  if (typeof document === 'undefined' || !document.querySelector) return;
  if (window.__tirexFeedCompactInstalled) return;
  window.__tirexFeedCompactInstalled = true;

  var css = [
    '.messages{gap:6px!important;padding:8px 10px!important}',
    '.msg{position:relative;max-width:min(88%,620px)!important;padding:6px 52px 3px 9px!important;line-height:1.55!important;border-radius:14px!important}',
    '.tf-copy{position:absolute;top:5px;right:6px;z-index:2;padding:3px 9px;border-radius:999px;border:1px solid var(--border,#444);background:var(--bg-elevated,var(--bg,#222));color:var(--accent,#4da3ff);cursor:pointer;font:inherit;font-size:12px;line-height:1.4}',
    '.msg.has-media{max-width:min(95%,380px)!important}',
    '.msg .media-card img,.msg .media-card video{max-height:300px!important;object-fit:cover}',
    '.msg .media-album img,.msg .media-album video{max-height:180px!important;object-fit:cover}',
    '.msg-date-sep{padding:4px 0!important}',
    '.tf-toolbar{display:flex;gap:6px;align-items:center;padding:6px 10px;flex-wrap:wrap}',
    '.tf-search{flex:1;min-width:140px;padding:7px 10px;border-radius:10px;border:1px solid var(--border,#444);background:var(--bg-elevated,var(--bg,#222));color:var(--text,#eee);font:inherit;font-size:13px}',
    '.tf-older,.tf-more{padding:6px 12px;border-radius:10px;border:1px solid var(--border,#444);background:var(--bg-elevated,var(--bg,#222));color:var(--accent,#4da3ff);cursor:pointer;font:inherit;font-size:13px}',
    '.tf-more{display:block;margin:4px 0 2px;padding:2px 10px;font-size:12.5px}',
    '.tf-count{font-size:12px;color:var(--text-dim,#999);white-space:nowrap}',
    '.tf-text{display:block;white-space:pre-wrap;word-break:break-word}',
    '.tf-clamped{max-height:8.4em;overflow:hidden}',
    '.tf-hidden{display:none!important}'
  ].join('\n');
  var style = document.createElement('style');
  style.id = 'tf-compact-style';
  style.textContent = css;
  (document.head || document.documentElement).appendChild(style);

  var state = { revealed: 0, query: '', channel: null, applying: false };
  var toolbar = null, searchInput = null, olderBtn = null, countEl = null, observer = null, footer = null;

  function ensureToolbar(el) {
    if (toolbar && toolbar.isConnected) return;
    toolbar = document.createElement('div');
    toolbar.className = 'tf-toolbar';
    toolbar.dir = 'rtl';
    searchInput = document.createElement('input');
    searchInput.className = 'tf-search';
    searchInput.type = 'search';
    searchInput.placeholder = 'جستجو در پیام‌ها…';
    searchInput.setAttribute('aria-label', 'جستجو در پیام‌ها');
    searchInput.value = state.query;
    var searchTimer = null;
    searchInput.addEventListener('input', function () {
      state.query = searchInput.value;
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(apply, 180);
    });
    olderBtn = document.createElement('button');
    olderBtn.type = 'button';
    olderBtn.className = 'tf-older';
    olderBtn.addEventListener('click', function () {
      var el2 = document.getElementById('messages');
      var beforeH = el2 ? el2.scrollHeight : 0;
      var beforeTop = el2 ? el2.scrollTop : 0;
      state.revealed += PAGE;
      apply();
      if (el2) el2.scrollTop = beforeTop + (el2.scrollHeight - beforeH);
    });
    countEl = document.createElement('span');
    countEl.className = 'tf-count';
    toolbar.appendChild(searchInput);
    toolbar.appendChild(countEl);
    el.parentNode.insertBefore(toolbar, el);
    // The load-older button lives at the END of the message list: the user
    // scrolls through the newest 20 and taps it for the previous 20.
    footer = document.createElement('div');
    footer.className = 'tf-toolbar';
    footer.dir = 'rtl';
    footer.style.justifyContent = 'center';
    olderBtn.style.width = '100%';
    footer.appendChild(olderBtn);
    el.parentNode.insertBefore(footer, el.nextSibling);
  }

  var KEEP = ['msg-meta', 'media-card', 'media-album', 'media-tag', 'reply-preview', 'poll-card'];
  function messageText(msg) {
    var clone = msg.cloneNode(true);
    var remove = clone.querySelectorAll(
      '.msg-meta,.media-card,.media-album,.media-tag,.reply-preview,.poll-card,.tf-copy,.tf-more,script,style');
    for (var i = 0; i < remove.length; i++) remove[i].remove();
    return (clone.innerText || clone.textContent || '').replace(/\n{3,}/g, '\n\n').trim();
  }
  function copyMessage(msg, btn) {
    var text = messageText(msg);
    if (!text) return;
    function done() {
      btn.textContent = 'کپی شد';
      setTimeout(function () { btn.textContent = 'کپی'; }, 1200);
    }
    function fallback() {
      var area = document.createElement('textarea');
      area.value = text;
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      try { if (document.execCommand('copy')) done(); } catch (e) {}
      area.remove();
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else fallback();
  }
  function ensureCopyButton(msg, text) {
    if (!text.trim() || msg.querySelector(':scope > .tf-copy')) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'tf-copy';
    btn.textContent = 'کپی';
    btn.title = 'کپی پیام';
    btn.setAttribute('aria-label', 'کپی پیام');
    btn.addEventListener('click', function (event) {
      event.stopPropagation();
      copyMessage(msg, btn);
    });
    msg.appendChild(btn);
  }
  function collapseMsg(msg) {
    if (msg.dataset.tfDone) return;
    msg.dataset.tfDone = '1';
    var nodes = [], text = '';
    for (var i = 0; i < msg.childNodes.length; i++) {
      var child = msg.childNodes[i];
      if (child.nodeType === 1 && child.classList) {
        var keep = false;
        for (var k = 0; k < KEEP.length; k++) if (child.classList.contains(KEEP[k])) keep = true;
        if (keep) continue;
      }
      nodes.push(child);
      text += child.textContent || '';
    }
    ensureCopyButton(msg, text);
    if (!nodes.length || !needsCollapse(text)) return;
    var wrap = document.createElement('span');
    wrap.className = 'tf-text tf-clamped';
    msg.insertBefore(wrap, nodes[0]);
    nodes.forEach(function (n) { wrap.appendChild(n); });
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'tf-more';
    btn.textContent = 'ادامه';
    btn.addEventListener('click', function () {
      var clamped = wrap.classList.toggle('tf-clamped');
      btn.textContent = clamped ? 'ادامه' : 'بستن';
    });
    var meta = msg.querySelector(':scope > .msg-meta');
    msg.insertBefore(btn, meta || null);
  }

  function apply() {
    var el = document.getElementById('messages');
    if (!el || state.applying) return;
    state.applying = true;
    try {
      ensureToolbar(el);
      var channel = (typeof window.selectedChannel === 'number') ? window.selectedChannel : null;
      if (channel !== null && state.channel !== null && channel !== state.channel) {
        state.revealed = 0;
        state.query = '';
        if (searchInput) searchInput.value = '';
      }
      if (channel !== null) state.channel = channel;

      var msgs = Array.prototype.slice.call(el.querySelectorAll(':scope > .msg'));
      var searching = norm(state.query).length > 0;
      var win = pageWindow(msgs.length, state.revealed);
      var visible = 0;
      msgs.forEach(function (msg, i) {
        var show = searching ? matches(msg.textContent, state.query) : i >= win.start;
        msg.classList.toggle('tf-hidden', !show);
        if (show) { visible++; collapseMsg(msg); }
        // Hidden messages must not download media: park img/video sources
        // until the message is revealed (20 at a time), restore on show.
        var media = msg.querySelectorAll('img,video');
        for (var m = 0; m < media.length; m++) {
          var node = media[m];
          node.loading = 'lazy';
          if (!show && node.getAttribute('src')) {
            node.dataset.tfSrc = node.getAttribute('src');
            node.removeAttribute('src');
            if (node.tagName === 'VIDEO') { node.preload = 'none'; try { node.pause(); } catch (e) {} }
          } else if (show && node.dataset.tfSrc) {
            node.setAttribute('src', node.dataset.tfSrc);
            delete node.dataset.tfSrc;
          }
        }
      });
      // Hide a date separator when no visible message follows it.
      var children = Array.prototype.slice.call(el.children);
      var sepHasVisible = false;
      for (var i = children.length - 1; i >= 0; i--) {
        var c = children[i];
        if (c.classList.contains('msg')) {
          if (!c.classList.contains('tf-hidden')) sepHasVisible = true;
        } else if (c.classList.contains('msg-date-sep') || c.classList.contains('msg-gap-sep')) {
          c.classList.toggle('tf-hidden', !sepHasVisible);
          sepHasVisible = false;
        }
      }
      if (olderBtn) {
        var showOlder = !searching && win.hidden > 0;
        olderBtn.style.display = showOlder ? '' : 'none';
        olderBtn.textContent = '۲۰ پیام قبلی‌تر (' + win.hidden + ' پیام قدیمی‌تر مانده)';
      }
      if (countEl) {
        countEl.textContent = msgs.length === 0 ? '' :
          searching ? visible + ' نتیجه از ' + msgs.length
                    : visible + ' از ' + msgs.length + ' پیام';
      }
      toolbar.style.display = msgs.length === 0 ? 'none' : '';
      if (footer) footer.style.display = (!searching && win.hidden > 0) ? '' : 'none';
    } finally {
      state.applying = false;
    }
  }

  var scheduled = false;
  function schedule() {
    if (scheduled) return;
    scheduled = true;
    setTimeout(function () { scheduled = false; apply(); }, 60);
  }
  function watch() {
    var el = document.getElementById('messages');
    if (!el) { setTimeout(watch, 400); return; }
    if (observer) observer.disconnect();
    observer = new MutationObserver(function () { if (!state.applying) schedule(); });
    observer.observe(el, { childList: true });
    apply();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', watch);
  else watch();
})();
""";
}
