"use strict";

(function () {
  var PAGES = [
    { href: "/dashboard", label: "Dashboard" },
    { href: "/consent", label: "Consent" },
    { href: "/lineage", label: "Lineage" },
    { href: "/erasure", label: "Erasure" },
    { href: "/retention", label: "Retention" },
    { href: "/breach", label: "Breach" }
  ];

  function mountNav() {
    var topbar = document.querySelector(".topbar-inner");
    if (!topbar) return;
    var existing = topbar.querySelector("nav.nav-links, nav.pg-shared-nav");
    if (existing) existing.parentNode.removeChild(existing);

    var nav = document.createElement("nav");
    nav.className = "pg-shared-nav";
    nav.setAttribute("aria-label", "Privacy governance navigation");

    var currentPath = window.location.pathname || "/dashboard";
    PAGES.forEach(function (p) {
      var a = document.createElement("a");
      a.href = p.href;
      a.textContent = p.label;
      if (currentPath === p.href) {
        a.setAttribute("aria-current", "page");
      }
      nav.appendChild(a);
    });

    var userBar = document.getElementById("user-bar");
    if (userBar && userBar.parentNode === topbar) {
      topbar.insertBefore(nav, userBar);
    } else {
      topbar.appendChild(nav);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountNav);
  } else {
    mountNav();
  }
})();
