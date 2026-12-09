// Applies the saved theme before first paint (no flash). A separate file keeps a strict CSP possible.
try {
  var t = localStorage.getItem('rg-theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch (e) {
  /* storage unavailable: follow the system setting */
}
