// Match the page chrome to the user's colour scheme before RapiDoc upgrades the
// custom element, and keep following later OS theme changes.
(function () {
  var el = document.getElementById("api");
  if (!el || !window.matchMedia) return;

  var query = window.matchMedia("(prefers-color-scheme: dark)");
  function apply() {
    el.setAttribute("theme", query.matches ? "dark" : "light");
  }

  apply();
  if (query.addEventListener) {
    query.addEventListener("change", apply);
  } else if (query.addListener) {
    query.addListener(apply);
  }
})();
