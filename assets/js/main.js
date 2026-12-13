/* vapt-squad project page: theme toggle, navigation state, copy buttons, install tabs,
 * team diagram tips and the benchmark chart. No dependencies. */
(function () {
  "use strict";
  var root = document.documentElement;
  var $ = function (s, el) { return (el || document).querySelector(s); };
  var $$ = function (s, el) { return Array.prototype.slice.call((el || document).querySelectorAll(s)); };
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---------------------------------------------------------------- theme */
  var themeBtn = $("#theme");
  function isDark() {
    if (root.dataset.theme) return root.dataset.theme === "dark";
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  function labelTheme() { themeBtn.setAttribute("aria-label", isDark() ? "Switch to light theme" : "Switch to dark theme"); }
  if (themeBtn) {
    labelTheme();
    themeBtn.addEventListener("click", function () {
      root.dataset.theme = isDark() ? "light" : "dark";
      try { localStorage.setItem("vapt-theme", root.dataset.theme); } catch (e) {}
      labelTheme();
      drawChart(false); recolorLegend();
    });
  }
  function recolorLegend() { $$("#legend i").forEach(function (i, k) { i.style.background = color(PACKS[k].key); }); }

  /* ---------------------------------------------------------------- scroll state */
  var bar = $(".progress"), top = $(".topbar"), back = $(".top-link");
  var links = $$(".toc a"), sections = links.map(function (a) { return $(a.getAttribute("href")); });
  function onScroll() {
    var h = document.documentElement.scrollHeight - innerHeight;
    bar.style.width = (h > 0 ? (scrollY / h) * 100 : 0) + "%";
    top.classList.toggle("scrolled", scrollY > 8);
    back.classList.toggle("show", scrollY > 900);
    var current = -1;
    sections.forEach(function (s, i) { if (s && s.getBoundingClientRect().top < 120) current = i; });
    links.forEach(function (a, i) {
      a.classList.toggle("active", i === current);
      if (i === current) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current");
    });
  }
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  /* ---------------------------------------------------------------- reveal */
  if ("IntersectionObserver" in window && !reduce) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } });
    }, { rootMargin: "0px 0px -8% 0px" });
    $$(".reveal").forEach(function (el) { io.observe(el); });
  } else {
    $$(".reveal").forEach(function (el) { el.classList.add("in"); });
  }

  /* ---------------------------------------------------------------- copy buttons */
  $$(".copy").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var code = btn.parentNode.querySelector("code").cloneNode(true);
      $$(".c", code).forEach(function (c) { c.remove(); });
      var text = code.textContent.split("\n").map(function (l) { return l.replace(/\s+$/, ""); }).join("\n").trim();
      var done = function () {
        btn.classList.add("done"); btn.setAttribute("aria-label", "Copied");
        setTimeout(function () { btn.classList.remove("done"); btn.setAttribute("aria-label", "Copy"); }, 1600);
      };
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, function () {});
    });
  });

  /* ---------------------------------------------------------------- tabs */
  var tabs = $$('[role="tab"]');
  function select(tab, focus) {
    tabs.forEach(function (t) {
      var on = t === tab;
      t.setAttribute("aria-selected", on ? "true" : "false");
      t.tabIndex = on ? 0 : -1;
      $("#" + t.getAttribute("aria-controls")).hidden = !on;
    });
    if (focus) tab.focus();
  }
  tabs.forEach(function (t, i) {
    t.addEventListener("click", function () { select(t, false); });
    t.addEventListener("keydown", function (e) {
      var n = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
      if (e.key === "Home") { e.preventDefault(); select(tabs[0], true); }
      if (e.key === "End") { e.preventDefault(); select(tabs[tabs.length - 1], true); }
      if (n) { e.preventDefault(); select(tabs[(i + n + tabs.length) % tabs.length], true); }
    });
  });

  /* ---------------------------------------------------------------- team tips */
  var tip = $("#role-tip");
  $$(".team-svg .node").forEach(function (n) {
    var show = function () {
      tip.textContent = "";
      var b = document.createElement("b"); b.textContent = n.dataset.id;
      tip.appendChild(b); tip.appendChild(document.createTextNode(n.dataset.desc));
    };
    n.addEventListener("mouseenter", show);
    n.addEventListener("focus", show);
  });

  /* ---------------------------------------------------------------- chart */
  var RUNS = window.VAPT_RESULTS || [];
  var PACKS = [
    { key: "go", label: "Go", css: "--p-go" },
    { key: "django", label: "Django", css: "--p-django" },
    { key: "laravel", label: "Laravel", css: "--p-laravel" }
  ];
  var hidden = {};
  var chart = $("#chart"), tipEl = $("#tip");
  function color(pack) {
    var p = PACKS.filter(function (x) { return x.key === pack; })[0];
    return getComputedStyle(root).getPropertyValue(p ? p.css : "--accent").trim();
  }
  function el(name, attrs, text) {
    var e = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  }
  function drawChart(animate) {
    if (!chart || !RUNS.length) return;
    chart.textContent = "";
    var W = Math.max(chart.clientWidth, 320), rowH = 38, padL = W < 560 ? 112 : 160, padR = 64, padT = 22;
    var H = padT + RUNS.length * rowH + 8, inner = W - padL - padR;
    var svg = el("svg", { viewBox: "0 0 " + W + " " + H, width: W, height: H });
    [0, 0.25, 0.5, 0.75, 1].forEach(function (f) {
      var x = padL + f * inner;
      svg.appendChild(el("line", { class: "grid", x1: x, x2: x, y1: padT - 6, y2: H - 6 }));
      svg.appendChild(el("text", { x: x, y: 12, "text-anchor": "middle", "font-size": 11 }, Math.round(f * 100) + "%"));
    });
    var bars = [];
    RUNS.forEach(function (r, i) {
      var y = padT + i * rowH;
      var g = el("g", { class: "row" + (hidden[r.pack] ? " off" : ""), tabindex: 0 });
      g.appendChild(el("text", { x: padL - 12, y: y + 20, "text-anchor": "end", "font-size": 13, "font-weight": 600 },
        r.packLabel + " · v" + r.version));
      g.appendChild(el("rect", { class: "track", x: padL, y: y + 6, width: inner, height: 20, rx: 5 }));
      var w = inner * (r.found / r.planted);
      var b = el("rect", { class: "bar", x: padL, y: y + 6, height: 20, rx: 5, width: animate ? 0 : w, fill: color(r.pack) });
      b.style.width = (animate ? 0 : w) + "px";
      g.appendChild(b);
      g.appendChild(el("text", { x: padL + inner + 10, y: y + 21, "font-size": 13, "font-weight": 700 }, r.found + "/" + r.planted));
      bars.push([b, w]);
      var tipText = r.packLabel + " sample app, v" + r.version + ": " + r.found + " of " + r.planted + " planted issues found · " +
        r.minutes + " min · $" + r.cost + (r.note ? " · " + r.note : "");
      var show = function (ev) {
        tipEl.textContent = tipText; tipEl.style.opacity = 1;
        var box = chart.getBoundingClientRect();
        var x = ev && ev.clientX ? ev.clientX - box.left + 12 : padL + 20;
        tipEl.style.left = Math.min(x, box.width - 310) + "px";
        tipEl.style.top = (y + rowH + 4) + "px";
      };
      g.addEventListener("mousemove", show);
      g.addEventListener("focus", function () { show(null); });
      g.addEventListener("mouseleave", function () { tipEl.style.opacity = 0; });
      g.addEventListener("blur", function () { tipEl.style.opacity = 0; });
      svg.appendChild(g);
    });
    chart.appendChild(svg);
    if (animate) requestAnimationFrame(function () { requestAnimationFrame(function () {
      bars.forEach(function (p, i) { setTimeout(function () { p[0].setAttribute("width", p[1]); p[0].style.width = p[1] + "px"; }, i * 90); });
    }); });
  }
  function legend() {
    var ul = $("#legend");
    if (!ul) return;
    PACKS.forEach(function (p) {
      var li = document.createElement("li"), b = document.createElement("button"), i = document.createElement("i");
      b.type = "button"; b.setAttribute("aria-pressed", "true");
      i.style.background = color(p.key);
      b.appendChild(i); b.appendChild(document.createTextNode(p.label));
      b.addEventListener("click", function () {
        hidden[p.key] = !hidden[p.key];
        b.setAttribute("aria-pressed", hidden[p.key] ? "false" : "true");
        drawChart(false);
      });
      li.appendChild(b); ul.appendChild(li);
    });
  }
  function table() {
    var tb = $("#data-rows");
    if (!tb) return;
    RUNS.forEach(function (r) {
      var tr = document.createElement("tr");
      [r.version, r.packLabel, r.found + " / " + r.planted, r.sevWithin, r.minutes, r.cost, r.note].forEach(function (v, i) {
        var td = document.createElement("td"); td.textContent = v;
        if (i > 1 && i < 6) td.className = "n";
        tr.appendChild(td);
      });
      tb.appendChild(tr);
    });
  }
  legend(); table();
  var started = false;
  if ("IntersectionObserver" in window && !reduce && chart) {
    var cio = new IntersectionObserver(function (es) {
      if (es[0].isIntersecting && !started) { started = true; drawChart(true); cio.disconnect(); }
    }, { threshold: 0.3 });
    drawChart(false); cio.observe(chart);
  } else { drawChart(false); }
  var replay = $("#replay");
  if (replay) replay.addEventListener("click", function () { drawChart(!reduce); });
  var tog = $("#toggle-data");
  if (tog) tog.addEventListener("click", function () {
    var t = $("#data-table"), open = t.hidden;
    t.hidden = !open; tog.setAttribute("aria-expanded", open ? "true" : "false");
    tog.textContent = open ? "Hide data" : "View data";
  });
  var rt;
  addEventListener("resize", function () { clearTimeout(rt); rt = setTimeout(function () { drawChart(false); }, 150); });
  matchMediaListener();
  function matchMediaListener() {
    var mq = window.matchMedia("(prefers-color-scheme: dark)");
    var f = function () { if (!root.dataset.theme) { labelTheme(); drawChart(false); recolorLegend(); } };
    if (mq.addEventListener) mq.addEventListener("change", f);
  }
})();
