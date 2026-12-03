// Runs before the page draws, so a dark-mode phone never flashes white. Same rule as the app: the person's
// own choice first, then the phone's setting. The analyst desk is always dark.
(function () {
  var t = null;
  try { t = localStorage.getItem("checkam.theme"); } catch (e) {}
  if (location.pathname.indexOf("/analyst") === 0) t = "dark";
  if (t !== "light" && t !== "dark") t = window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", t);
  // the right language for screen readers before the page script runs
  try {
    var l = localStorage.getItem("checkam.lang") || (navigator.language || "en").slice(0, 2);
    if (l === "fr" || l === "en") document.documentElement.setAttribute("lang", l);
  } catch (e) {}
})();
