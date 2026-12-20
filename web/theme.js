// Applies the saved light/dark choice before the page paints. Loaded from
// <head>, from this origin, so the strict Content-Security-Policy allows it.
(function () {
  'use strict';
  var KEY = 'siegetower-theme', OLD_KEY = 'siege_theme';
  function saved() {
    try {
      var v = localStorage.getItem(KEY);
      if (v === null) {
        // One-time move from the key older builds used.
        var old = localStorage.getItem(OLD_KEY);
        if (old !== null) {
          v = old === 'dark' ? 'dark' : 'light';
          localStorage.setItem(KEY, v);
          localStorage.removeItem(OLD_KEY);
        }
      }
      return v === 'dark' ? 'dark' : 'light';
    } catch (e) { return 'light'; }
  }
  function apply(t) {
    if (t === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
    else document.documentElement.removeAttribute('data-theme');
  }
  apply(saved());
  window.stTheme = {
    current: saved,
    apply: apply,
    set: function (t) {
      t = t === 'dark' ? 'dark' : 'light';
      try { localStorage.setItem(KEY, t); } catch (e) { /* private mode: lasts for this page only */ }
      apply(t);
      return t;
    },
  };
}());
