"use strict";

(function () {
  var currentIncidentId = null;
  var currentExpPage = 1;
  var lastReportText = "";

  function el(id) { return document.getElementById(id); }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function showBanner(msg, kind) {
    var b = el("status-banner");
    b.textContent = msg;
    b.className = "banner " + (kind || "");
    b.classList.remove("hidden");
  }
  function hideBanner() { el("status-banner").classList.add("hidden"); }

  async function api(url, opts) {
    var res = await fetch(url, opts || {});
    var data = await res.json();
    return { status: res.status, data: data };
  }

  async function loadLimitations() {
    var r = await api("/api/governance/limitations");
    if (r.status === 200) {
      if (r.data.guidance) el("disclaimer-box").textContent = r.data.guidance;
      var ul = el("limitations-list");
      clear(ul);
      (r.data.limitations || []).forEach(function (l) {
        var li = document.createElement("li");
        var s = document.createElement("strong");
        s.textContent = l.title + ": ";
        li.appendChild(s);
        li.appendChild(document.createTextNode(l.description));
        ul.appendChild(li);
      });
    }
  }

  async function loadRules() {
    var r = await api("/api/governance/breach/rules");
    if (r.status === 200) {
      var ul = el("rules-list");
      clear(ul);
      if (r.data.baseline_snapshot) {
        var metaLi = document.createElement("li");
        var metaStrong = document.createElement("strong");
        metaStrong.textContent = "Baseline Snapshot: ";
        metaLi.appendChild(metaStrong);
        metaLi.appendChild(document.createTextNode(
          "Frozen from " + r.data.baseline_snapshot.line_count + " lines of logs/access.log at startup."
        ));
        ul.appendChild(metaLi);
      }
      (r.data.rules || []).forEach(function (rule) {
        var li = document.createElement("li");
        var s = document.createElement("strong");
        s.textContent = rule.id + " (" + rule.name + "): ";
        li.appendChild(s);
        li.appendChild(document.createTextNode(rule.justification));
        ul.appendChild(li);
      });
    }
  }

  async function loadIncidents() {
    var st = el("filter-status").value;
    var sev = el("filter-severity").value;
    var url = "/api/governance/breach/incidents?page=1";
    if (st) url += "&status=" + encodeURIComponent(st);
    if (sev) url += "&severity=" + encodeURIComponent(sev);
    var r = await api(url);
    if (r.status !== 200) return;

    var tbody = el("incidents-body");
    clear(tbody);
    var rows = r.data.incidents || [];
    el("incidents-empty").classList.toggle("hidden", rows.length > 0);
    rows.forEach(function (inc) {
      var tr = document.createElement("tr");
      [inc.id, inc.severity, inc.status, inc.actor_key, (inc.rules || []).join(", "), inc.exposed_people_count, inc.last_seen].forEach(function (v) {
        var td = document.createElement("td");
        td.textContent = String(v);
        tr.appendChild(td);
      });
      var tdAct = document.createElement("td");
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn";
      btn.textContent = "Inspect";
      btn.addEventListener("click", function () { openIncident(inc.id); });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  async function openIncident(incId) {
    currentIncidentId = incId;
    currentExpPage = 1;
    el("detail-section").classList.remove("hidden");
    el("alerts-preview-box").classList.add("hidden");
    el("report-box").classList.add("hidden");

    var r = await api("/api/governance/breach/incidents/" + incId);
    if (r.status !== 200) return;
    var inc = r.data;
    el("detail-title").textContent = "2. Incident #" + inc.id + " (" + inc.status + ", " + inc.severity + ")";
    el("evidence-badge").textContent = inc.evidence_intact ? "Evidence Intact" : "Evidence Tampered";

    var actDiv = el("detail-status-actions");
    clear(actDiv);
    var nextMap = {
      detected: ["investigating", "confirmed", "false_positive"],
      investigating: ["confirmed", "contained", "closed", "false_positive"],
      confirmed: ["contained", "closed", "false_positive"],
      contained: ["closed"]
    };
    (nextMap[inc.status] || []).forEach(function (nxt) {
      var b = document.createElement("button");
      b.type = "button";
      b.className = "btn";
      b.textContent = "Mark " + nxt;
      b.addEventListener("click", async function () {
        var sr = await api("/api/governance/breach/incidents/" + incId + "/status", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: nxt })
        });
        if (sr.status !== 200) { showBanner(sr.data.message || sr.data.error, "error"); return; }
        showBanner("Status updated to " + nxt, "ok");
        await loadIncidents();
        await openIncident(incId);
      });
      actDiv.appendChild(b);
    });

    var expUl = el("explanations-list");
    clear(expUl);
    (inc.explanations || []).forEach(function (ex) {
      var li = document.createElement("li");
      li.textContent = "[" + ex.rule + "] " + ex.detail;
      expUl.appendChild(li);
    });

    var tlUl = el("timeline-list");
    clear(tlUl);
    (inc.events || []).forEach(function (ev) {
      var li = document.createElement("li");
      li.textContent = ev.ts + " | " + ev.method + " " + ev.path + " -> HTTP " + ev.status + " (rows: " + ev.rows_returned + ")";
      tlUl.appendChild(li);
    });

    var nUl = el("notes-list");
    clear(nUl);
    (inc.notes || []).forEach(function (n) {
      var li = document.createElement("li");
      li.textContent = n.ts + " (" + n.author + "): " + n.text;
      nUl.appendChild(li);
    });

    await loadExposure(incId, 1);
  }

  async function loadExposure(incId, page) {
    currentExpPage = page;
    var r = await api("/api/governance/breach/incidents/" + incId + "/exposure?page=" + page);
    if (r.status !== 200) return;
    var tbody = el("exposure-body");
    clear(tbody);
    el("exp-page-label").textContent = "Page " + r.data.page + " (total exposed: " + r.data.total_exposed + ")";
    (r.data.exposed || []).forEach(function (row) {
      var tr = document.createElement("tr");
      var td1 = document.createElement("td"); td1.textContent = row.user_id;
      var td2 = document.createElement("td"); td2.textContent = (row.fields || []).join(", ");
      var td3 = document.createElement("td"); td3.textContent = row.erased ? "erased subject" : "active";
      tr.appendChild(td1); tr.appendChild(td2); tr.appendChild(td3);
      tbody.appendChild(tr);
    });
  }

  async function loadMyAlerts() {
    var r = await api("/api/governance/breach/my-alerts");
    if (r.status !== 200) return;
    var list = el("my-alerts-list");
    clear(list);
    var rows = r.data.alerts || [];
    el("my-alerts-empty").classList.toggle("hidden", rows.length > 0);
    rows.forEach(function (a) {
      var pre = document.createElement("pre");
      pre.className = "result-box";
      pre.textContent = "[SIMULATED] " + a.subject + "\n\n" + a.body;
      list.appendChild(pre);
    });
  }

  async function checkSession() {
    var r = await api("/auth/me");
    if (r.status === 200 && r.data.authenticated) {
      el("login-section").classList.add("hidden");
      el("user-bar").classList.remove("hidden");
      el("user-identity").textContent = r.data.actor + " (" + r.data.role + ")";
      if (r.data.role === "customer") {
        el("customer-view").classList.remove("hidden");
        el("gov-view").classList.add("hidden");
        await loadMyAlerts();
      } else if (r.data.role === "dpo" || r.data.role === "admin") {
        el("gov-view").classList.remove("hidden");
        el("customer-view").classList.add("hidden");
        await loadRules();
        await loadIncidents();
      }
    } else {
      el("login-section").classList.remove("hidden");
      el("gov-view").classList.add("hidden");
      el("customer-view").classList.add("hidden");
      el("user-bar").classList.add("hidden");
    }
  }

  el("login-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    hideBanner();
    var r = await api("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: el("username").value.trim(), password: el("password").value })
    });
    if (r.status !== 200) { showBanner(r.data.error || "Sign in failed", "error"); return; }
    await checkSession();
  });

  el("logout-btn").addEventListener("click", async function () {
    await api("/auth/logout", { method: "POST" });
    await checkSession();
  });

  el("filter-status").addEventListener("change", loadIncidents);
  el("filter-severity").addEventListener("change", loadIncidents);
  el("scan-btn").addEventListener("click", async function () {
    var r = await api("/api/governance/breach/scan", { method: "POST" });
    showBanner("Scan complete: " + (r.data.events_scanned || 0) + " events scanned.", "ok");
    await loadIncidents();
  });

  el("exp-prev-btn").addEventListener("click", function () {
    if (currentIncidentId && currentExpPage > 1) loadExposure(currentIncidentId, currentExpPage - 1);
  });
  el("exp-next-btn").addEventListener("click", function () {
    if (currentIncidentId) loadExposure(currentIncidentId, currentExpPage + 1);
  });

  el("note-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (!currentIncidentId) return;
    var r = await api("/api/governance/breach/incidents/" + currentIncidentId + "/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: el("note-input").value })
    });
    if (r.status !== 200) { showBanner(r.data.message || r.data.error, "error"); return; }
    el("note-input").value = "";
    await openIncident(currentIncidentId);
  });

  el("preview-alerts-btn").addEventListener("click", async function () {
    if (!currentIncidentId) return;
    var r = await api("/api/governance/breach/incidents/" + currentIncidentId + "/alerts/preview");
    el("alerts-preview-box").textContent = JSON.stringify(r.data, null, 2);
    el("alerts-preview-box").classList.remove("hidden");
  });

  el("send-alerts-btn").addEventListener("click", async function () {
    if (!currentIncidentId) return;
    var r = await api("/api/governance/breach/incidents/" + currentIncidentId + "/alerts/send", { method: "POST" });
    showBanner(r.status === 200 ? "Queued " + r.data.queued + " SIMULATED alert(s)." : (r.data.message || r.data.error), r.status === 200 ? "ok" : "error");
  });

  el("load-report-btn").addEventListener("click", async function () {
    if (!currentIncidentId) return;
    var r = await api("/api/governance/breach/incidents/" + currentIncidentId + "/report");
    lastReportText = JSON.stringify(r.data, null, 2);
    el("report-box").textContent = lastReportText;
    el("report-box").classList.remove("hidden");
  });

  el("copy-report-btn").addEventListener("click", function () {
    if (lastReportText && navigator.clipboard) navigator.clipboard.writeText(lastReportText);
  });

  loadLimitations();
  checkSession();
})();
