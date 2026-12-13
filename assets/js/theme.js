// Before first paint: mark JS as available and restore a theme the reader picked.
document.documentElement.classList.add("js");
try {
  var t = localStorage.getItem("vapt-theme");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
} catch (e) { /* storage blocked: follow the system theme */ }
