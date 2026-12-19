"use strict";

(function () {
  var currentCaller = null;
  var currentPlan = null;
  var currentCertId = null;
  var lastFocusedBeforeModal = null;

  function el(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showBanner(msg, kind) {
    var b = el("status-banner");
    b.textContent = msg;
    b.className = "banner " + (kind || "");
    b.classList.remove("hidden");
  }

  function hideBanner() {
    el("status-banner").classList.add("hidden");
  }

  async function api(url, opts) {
    var res = await fetch(url, opts || {});
    var data = await res.json();
    return { status: res.status, data: data };
  }

  async function loadLimitations() {
    var r = await api("/api/governance/limitations");
    if (r.status === 200) {
      if (r.data.guidance) {
        el("disclaimer-box").textContent = r.data.guidance;
      }
      var ul = el("limitations-list");
      clearNode(ul);
      (r.data.limitations || []).forEach(function (lim) {
        var li = document.createElement("li");
        var strong = document.createElement("strong");
        strong.textContent = lim.title + ": ";
        li.appendChild(strong);
        li.appendChild(document.createTextNode(lim.description));
        ul.appendChild(li);
      });
    }
  }

  async function checkSession() {
    var r = await api("/auth/me");
    if (r.status === 200 && r.data.authenticated) {
      currentCaller = r.data;
      el("login-section").classList.add("hidden");
      el("workspace").classList.remove("hidden");
      el("user-bar").classList.remove("hidden");
      el("user-identity").textContent = r.data.actor + " (" + r.data.role + ")";
      if (r.data.role === "customer") {
        el("subject-id").value = r.data.user_id || "";
        el("subject-id").disabled = true;
      } else {
        el("subject-id").disabled = false;
      }
    } else {
      currentCaller = null;
      el("login-section").classList.remove("hidden");
      el("workspace").classList.add("hidden");
      el("user-bar").classList.add("hidden");
    }
  }

  function renderPlan(plan) {
    currentPlan = plan;
    el("plan-section").classList.remove("hidden");
    el("result-section").classList.add("hidden");
    el("plan-meta").textContent =
      "Plan #" + plan.plan_id + " | Mode: " + plan.mode + " | Expires: " + plan.expires_at;

    var strip = el("counts-strip");
    clearNode(strip);
    Object.keys(plan.before_after_counts || {}).forEach(function (tbl) {
      var info = plan.before_after_counts[tbl];
      var box = document.createElement("div");
      box.className = "count-box";
      var lbl = document.createElement("span");
      lbl.className = "muted";
      lbl.textContent = tbl + " rows";
      var val = document.createElement("strong");
      val.textContent = info.before + " \u2192 " + info.after;
      box.appendChild(lbl);
      box.appendChild(val);
      strip.appendChild(box);
    });

    var groups = el("plan-groups");
    clearNode(groups);
    var catMeta = [
      ["deleted", "\u2716 Deleted"],
      ["anonymised", "\u270E Anonymised"],
      ["inaccessible", "\u26D4 Inaccessible"],
      ["retained", "\u2714 Retained"],
      ["review", "\u26A0 Needs Review (Not Modified)"]
    ];

    catMeta.forEach(function (pair) {
      var cat = pair[0];
      var title = pair[1];
      var items = (plan.items || []).filter(function (it) { return it.category === cat; });
      if (!items.length) return;

      var h3 = document.createElement("h3");
      h3.textContent = title + " (" + items.length + ")";
      groups.appendChild(h3);

      var grouped = {};
      items.forEach(function (it) {
        var key = it.layer + "|" + it.location + "|" + it.reason;
        if (!grouped[key]) {
          grouped[key] = {
            layer: it.layer,
            location: it.location,
            action: it.category,
            fields: it.fields || [],
            reason: it.reason,
            count: 0
          };
        }
        grouped[key].count += 1;
      });

      var tbl = document.createElement("table");
      var thead = document.createElement("thead");
      var hr = document.createElement("tr");
      ["Layer", "Location", "Action", "Fields", "Records", "Reason"].forEach(function (col) {
        var th = document.createElement("th");
        th.textContent = col;
        hr.appendChild(th);
      });
      thead.appendChild(hr);
      tbl.appendChild(thead);

      var tbody = document.createElement("tbody");
      Object.keys(grouped).forEach(function (k) {
        var g = grouped[k];
        var tr = document.createElement("tr");

        var tdLayer = document.createElement("td");
        var badge = document.createElement("span");
        badge.className = "badge";
        badge.textContent = g.layer;
        tdLayer.appendChild(badge);
        tr.appendChild(tdLayer);

        var tdLoc = document.createElement("td");
        tdLoc.textContent = g.location;
        tr.appendChild(tdLoc);

        var tdAct = document.createElement("td");
        tdAct.textContent = g.action;
        tr.appendChild(tdAct);

        var tdF = document.createElement("td");
        tdF.textContent = g.fields.join(", ");
        tr.appendChild(tdF);

        var tdC = document.createElement("td");
        tdC.textContent = String(g.count);
        tr.appendChild(tdC);

        var tdR = document.createElement("td");
        tdR.textContent = g.reason;
        tr.appendChild(tdR);

        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      groups.appendChild(tbl);
    });
  }

  function renderRunResult(run) {
    el("result-section").classList.remove("hidden");
    el("run-status-badge").textContent = "Status: " + run.status;

    var stepsUl = el("steps-list");
    clearNode(stepsUl);
    (run.steps || []).forEach(function (st) {
      var li = document.createElement("li");
      li.textContent = "[" + st.status.toUpperCase() + "] " + st.detail + " (records: " + st.records_affected + ")";
      stepsUl.appendChild(li);
    });

    var vGrid = el("verification-grid");
    clearNode(vGrid);
    var ver = run.verification || {};
    var checks = [
      ["FK & Integrity", ver.integrity && ver.integrity.passed],
      ["Collateral Check", ver.collateral && ver.collateral.passed],
      ["Raw Residue Scan", ver.residue && ver.residue.raw_residue && ver.residue.raw_residue.passed],
      ["Digest Scan", ver.residue && ver.residue.digest_scan && ver.residue.digest_scan.passed],
      ["Structural Check", ver.structural && ver.structural.passed]
    ];
    checks.forEach(function (pair) {
      var card = document.createElement("div");
      card.className = "verify-card";
      var t = document.createElement("strong");
      t.textContent = pair[0] + ": ";
      var s = document.createElement("span");
      s.textContent = pair[1] ? "\u2714 Passed" : "\u2716 Failed";
      card.appendChild(t);
      card.appendChild(s);
      vGrid.appendChild(card);
    });

    var evPanel = el("evidence-panel");
    clearNode(evPanel);
    if (currentPlan && currentPlan.items) {
      var tbl = document.createElement("table");
      var thead = document.createElement("thead");
      var hr = document.createElement("tr");
      ["Location", "Category", "Before (Masked Sample)", "After Status"].forEach(function (h) {
        var th = document.createElement("th");
        th.textContent = h;
        hr.appendChild(th);
      });
      thead.appendChild(hr);
      tbl.appendChild(thead);
      var tbody = document.createElement("tbody");
      currentPlan.items.slice(0, 12).forEach(function (it) {
        var tr = document.createElement("tr");
        var td1 = document.createElement("td");
        td1.textContent = it.location;
        var td2 = document.createElement("td");
        td2.textContent = it.category;
        var td3 = document.createElement("td");
        td3.textContent = it.masked_sample || "-";
        var td4 = document.createElement("td");
        td4.textContent = it.category === "deleted" ? "Removed" : (it.category === "anonymised" ? "Cleared/Redacted" : it.category);
        tr.appendChild(td1);
        tr.appendChild(td2);
        tr.appendChild(td3);
        tr.appendChild(td4);
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      evPanel.appendChild(tbl);
    }

    if (run.certificate_id) {
      currentCertId = run.certificate_id;
      el("cert-actions").classList.remove("hidden");
      el("cert-html-link").href = "/erasure/certificate/" + run.certificate_id;
      el("cert-json-link").href = "/api/governance/erasure/certificates/" + run.certificate_id;
      el("verify-cert-result").classList.add("hidden");
    } else {
      currentCertId = null;
      el("cert-actions").classList.add("hidden");
    }
  }

  function openModal() {
    if (!currentPlan) return;
    lastFocusedBeforeModal = document.activeElement;
    el("expected-phrase").textContent = "ERASE " + currentPlan.user_id;
    el("confirm-phrase").value = "";
    el("confirm-password").value = "";
    el("confirm-modal").classList.remove("hidden");
    el("confirm-phrase").focus();
  }

  function closeModal() {
    el("confirm-modal").classList.add("hidden");
    if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
      lastFocusedBeforeModal.focus();
    }
  }

  el("confirm-modal").addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      closeModal();
      return;
    }
    if (ev.key === "Tab") {
      var focusables = el("confirm-modal").querySelectorAll("input, button");
      var first = focusables[0];
      var last = focusables[focusables.length - 1];
      if (ev.shiftKey && document.activeElement === first) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && document.activeElement === last) {
        ev.preventDefault();
        first.focus();
      }
    }
  });

  el("login-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    hideBanner();
    var r = await api("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: el("username").value.trim(),
        password: el("password").value
      })
    });
    if (r.status !== 200) {
      showBanner(r.data.error || "Sign in failed", "error");
      return;
    }
    await checkSession();
  });

  el("logout-btn").addEventListener("click", async function () {
    await api("/auth/logout", { method: "POST" });
    await checkSession();
  });

  el("preview-btn").addEventListener("click", async function () {
    hideBanner();
    var uid = el("subject-id").value.trim();
    var modeEl = document.querySelector('input[name="mode"]:checked');
    var mode = modeEl ? modeEl.value : "erase";
    el("preview-btn").disabled = true;
    el("plan-loading").classList.remove("hidden");
    try {
      var r = await api("/api/governance/erasure/plan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_id: uid, mode: mode })
      });
      if (r.status !== 200) {
        showBanner(r.data.message || r.data.error || "Failed to create plan", "error");
        return;
      }
      renderPlan(r.data);
      showBanner("Plan #" + r.data.plan_id + " created (dry run, no data changed).", "ok");
    } finally {
      el("preview-btn").disabled = false;
      el("plan-loading").classList.add("hidden");
    }
  });

  el("open-execute-btn").addEventListener("click", openModal);
  el("confirm-cancel-btn").addEventListener("click", closeModal);

  el("execute-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (!currentPlan) return;
    hideBanner();
    el("confirm-submit-btn").disabled = true;
    try {
      var r = await api("/api/governance/erasure/execute", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          plan_id: currentPlan.plan_id,
          confirm: el("confirm-phrase").value,
          password: el("confirm-password").value
        })
      });
      closeModal();
      if (r.status !== 200) {
        showBanner(r.data.message || r.data.error || "Execution failed", "error");
        return;
      }
      renderRunResult(r.data);
      showBanner("Erasure run #" + r.data.id + " finished with status: " + r.data.status, "ok");
    } finally {
      el("confirm-submit-btn").disabled = false;
    }
  });

  el("verify-cert-btn").addEventListener("click", async function () {
    if (!currentCertId) return;
    var r = await api("/api/governance/erasure/certificates/" + currentCertId + "/verify", {
      method: "POST"
    });
    var box = el("verify-cert-result");
    box.textContent = JSON.stringify(r.data, null, 2);
    box.classList.remove("hidden");
  });

  loadLimitations();
  checkSession();
})();
