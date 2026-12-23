// Applies the chosen theme before the page paints. Storage can be missing, and
// then the system's setting counts.
(function () {
  try {
    const theme = localStorage.getItem("vigil-theme");
    if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
  } catch { /* the system's setting counts */ }
})();
