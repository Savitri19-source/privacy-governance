"use strict";

(function () {
  var lastVersion = null;
  var pollTimer = null;
  var pollIntervalMs = 5000;
  var nextCursor = null;

  function el(id) { return document.getElementById(id); }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  function fmtLocalTime(isoUtc) {
    if (!isoUtc) return "-";
    var d = new Date(isoUtc);
    return isNaN(d.getTime()) ? isoUtc : d.toLocaleString();
  }

  function makeTimeSpan(isoUtc) {
    var span = document.createElement("span");
    span.textContent = fmtLocalTime(isoUtc);
    span.title = "UTC: " + (isoUtc || "");
    return span;
  }

  async function api(url, opts) {
    var res = await fetch(url, opts || {});
    if (res.status === 401) {
      el("dpo-view").classList.add("hidden");
      el("customer-view").classList.add("hidden");
      el("login-section").classList.remove("hidden");
      el("conn-banner").textContent = "Session expired. Please sign in again.";
      el("conn-banner").classList.remove("hidden");
      stopPolling();
    }
    var data = await res.json();
    return { status: res.status, data: data };
  }

  function renderSummary(sum) {
    if (sum.guidance) el("disclaimer-text").textContent = sum.guidance;
    var clk = sum.clock || {};
    var chip = el("clock-chip");
    if (clk.simulated) {
      var days = Math.round((clk.offset_seconds || 0) / 86400);
      chip.textContent = "DEMO CLOCK +" + days + " days - SIMULATED";
      chip.classList.remove("hidden");
    } else {
      chip.classList.add("hidden");
    }

    var attUl = el("attention-list");
    clear(attUl);
    var items = sum.attention_items || [];
    if (!items.length) {
      var li = document.createElement("li");
      li.textContent = "No immediate attention items.";
      attUl.appendChild(li);
    } else {
      items.forEach(function (it) {
        var li = document.createElement("li");
        var a = document.createElement("a");
        a.href = it.link;
        a.textContent = it.label;
        li.appendChild(a);
        attUl.appendChild(li);
      });
    }

    // Consent bars
    var cBars = el("consent-bars");
    clear(cBars);
    var totalPeople = (sum.consent && sum.consent.total_people) || 1;
    ((sum.consent && sum.consent.purposes) || []).forEach(function (p) {
      var row = document.createElement("div");
      row.className = "bar-row";
      var lbl = document.createElement("div");
      lbl.className = "small";
      lbl.textContent = p.label + ": " + p.granted + " granted, " + p.withdrawn + " withdrawn, " + p.never_set + " never-set";
      row.appendChild(lbl);

      var track = document.createElement("div");
      track.className = "bar-track";
      [
        ["bar-grant", p.granted],
        ["bar-withdraw", p.withdrawn],
        ["bar-never", p.never_set]
      ].forEach(function (pair) {
        var seg = document.createElement("div");
        seg.className = pair[0];
        seg.setAttribute("aria-label", pair[0] + " " + pair[1]);
        var pct = Math.max(0, Math.round((pair[1] / totalPeople) * 100));
        seg.style.flexGrow = String(pct);
        track.appendChild(seg);
      });
      row.appendChild(track);
      cBars.appendChild(row);
    });
    el("consent-updated").textContent = "Updated: " + new Date().toLocaleTimeString();
    el("consent-source").textContent = "Source: " + ((sum.provenance && sum.provenance.consent) || []).join(", ");

    // Erasure summary
    var er = sum.erasure || {};
    el("erasure-counts").textContent =
      "Plans: " + er.plans_total + " | Executed: " + er.executed +
      " | Failed/Partial: " + er.failed_or_partial + " | Certificates: " + er.certificates +
      " | Verification failures: " + er.verification_failures;
    var erBody = el("erasure-body");
    clear(erBody);
    (er.last_runs || []).forEach(function (r) {
      var tr = document.createElement("tr");
      [r.id, r.user_id, r.mode + " (" + r.trigger + ")", r.status].forEach(function (v) {
        var td = document.createElement("td");
        td.textContent = String(v);
        tr.appendChild(td);
      });
      var tdCert = document.createElement("td");
      if (r.certificate_id) {
        var a = document.createElement("a");
        a.href = "/erasure/certificate/" + r.certificate_id;
        a.textContent = "#" + r.certificate_id;
        tdCert.appendChild(a);
      } else {
        tdCert.textContent = "-";
      }
      tr.appendChild(tdCert);
      erBody.appendChild(tr);
    });
    el("erasure-updated").textContent = "Updated: " + new Date().toLocaleTimeString();
    el("erasure-source").textContent = "Source: " + ((sum.provenance && sum.provenance.erasure) || []).join(", ");

    // Retention summary
    var ret = sum.retention || {};
    var rUl = el("retention-stats");
    clear(rUl);
    [
      "Active scheduled: " + ret.scheduled_active,
      "Notices queued (SIMULATED): " + ret.notices_sent_simulated,
      "On hold: " + ret.on_hold,
      "Executed: " + ret.executed,
      "Next execute_at: " + (ret.next_execute_at || "none"),
      "Notice-before-erasure invariant violations: " + ret.invariant_violations
    ].forEach(function (txt) {
      var li = document.createElement("li");
      li.textContent = txt;
      rUl.appendChild(li);
    });
    el("retention-updated").textContent = "Updated: " + new Date().toLocaleTimeString();
    el("retention-source").textContent = "Source: " + ((sum.provenance && sum.provenance.retention) || []).join(", ");

    // Incidents summary
    var inc = sum.incidents || {};
    el("incidents-counts").textContent =
      "By severity: " + JSON.stringify(inc.by_severity || {}) +
      " | Evidence failures: " + inc.evidence_failures +
      " | Baseline snapshot lines: " + inc.baseline_snapshot_lines;
    var iUl = el("incidents-list");
    clear(iUl);
    (inc.latest || []).forEach(function (x) {
      var li = document.createElement("li");
      li.textContent = "#" + x.id + " [" + x.severity + "/" + x.status + "] " + x.actor_key + " (exposed: " + x.exposed_people_count + ")" + (x.simulated ? " [SIMULATED]" : "");
      iUl.appendChild(li);
    });
    el("incidents-updated").textContent = "Updated: " + new Date().toLocaleTimeString();
    el("incidents-source").textContent = "Source: " + ((sum.provenance && sum.provenance.incidents) || []).join(", ");
  }

  async function loadTimeline(append) {
    var url = "/api/governance/dashboard/timeline?limit=20";
    var tp = el("tl-type").value;
    var uid = el("tl-uid").value.trim();
    if (tp) url += "&type=" + encodeURIComponent(tp);
    if (uid) url += "&user_id=" + encodeURIComponent(uid);
    if (append && nextCursor) url += "&before=" + encodeURIComponent(nextCursor);

    var r = await api(url);
    if (r.status !== 200) return;
    var ul = el("timeline-list");
    if (!append) clear(ul);

    (r.data.items || []).forEach(function (it) {
      var li = document.createElement("li");
      li.appendChild(makeTimeSpan(it.ts));
      var txt = " | [" + it.type + "] " + it.summary + " (source: " + it.source + "#" + it.source_id;
      if (it.audit_seq) txt += ", audit_seq=" + it.audit_seq;
      txt += ")";
      if (it.simulated) txt += " [SIMULATED]";
      li.appendChild(document.createTextNode(txt));
      ul.appendChild(li);
    });

    nextCursor = r.data.next_cursor;
    el("tl-more-btn").classList.toggle("hidden", !r.data.has_more);
  }

  async function loadAudit() {
    var r = await api("/api/governance/dashboard/audit");
    if (r.status !== 200) return;
    var d = r.data;
    el("audit-summary").textContent =
      "Status: " + (d.valid ? "VALID" : "INVALID") + " | Entries checked: " + d.entries_checked + " | Checked: " + fmtLocalTime(d.checked_at);
    el("audit-head-hash").textContent = d.head_hash || "";
    el("audit-limitation").textContent = d.limitation || "";
    var failBanner = el("audit-fail-banner");
    if (!d.valid) {
      failBanner.textContent = "AUDIT CHAIN VERIFICATION FAILED at seq " + d.first_break;
      failBanner.classList.remove("hidden");
    } else {
      failBanner.classList.add("hidden");
    }
  }

  async function loadStaticPanels() {
    var lr = await api("/api/governance/dashboard/limitations");
    if (lr.status === 200) {
      var div = el("limitations-groups");
      clear(div);
      var groups = lr.data.groups || {};
      Object.keys(groups).forEach(function (area) {
        var list = groups[area] || [];
        if (!list.length) return;
        var h3 = document.createElement("h3");
        h3.textContent = area.toUpperCase();
        div.appendChild(h3);
        var ul = document.createElement("ul");
        list.forEach(function (l) {
          var li = document.createElement("li");
          li.textContent = l.title + ": " + l.description;
          ul.appendChild(li);
        });
        div.appendChild(ul);
      });
    }

    var rr = await api("/api/governance/dashboard/rationale");
    if (rr.status === 200) {
      var rdiv = el("rationale-list");
      clear(rdiv);
      (rr.data.rationale || []).forEach(function (item) {
        var det = document.createElement("details");
        var sum = document.createElement("summary");
        sum.textContent = item.area + ": " + item.choice;
        var p1 = document.createElement("p");
        p1.textContent = "Why: " + item.why;
        var p2 = document.createElement("p");
        p2.className = "muted small";
        p2.textContent = "Alternative rejected: " + item.alternative_rejected;
        det.appendChild(sum);
        det.appendChild(p1);
        det.appendChild(p2);
        rdiv.appendChild(det);
      });
    }
  }

  async function loadMyPrivacy() {
    var r = await api("/api/governance/dashboard/my-privacy");
    if (r.status !== 200) return;
    var d = r.data;
    el("my-privacy-meta").textContent = "Signed in as pseudonymous ID: " + d.user_id;

    var cUl = el("my-consent-list");
    clear(cUl);
    ((d.consent && d.consent.purposes) || []).forEach(function (p) {
      var li = document.createElement("li");
      li.textContent = p.label + " (" + p.basis + "): " + p.status;
      cUl.appendChild(li);
    });

    var ret = d.retention || {};
    el("my-retention-text").textContent =
      "Last activity: " + ret.last_activity_at + " | Scheduled expiry: " + ret.expires_at +
      (ret.held ? " | " + ret.hold_message : "");
    var nUl = el("my-notices-list");
    clear(nUl);
    (ret.notices || []).forEach(function (n) {
      var li = document.createElement("li");
      li.textContent = "[SIMULATED] " + n.subject;
      nUl.appendChild(li);
    });

    var aUl = el("my-alerts-list");
    clear(aUl);
    (d.alerts || []).forEach(function (a) {
      var li = document.createElement("li");
      li.textContent = "[SIMULATED] " + a.subject;
      aUl.appendChild(li);
    });

    var eUl = el("my-erasure-list");
    clear(eUl);
    (d.erasure_runs || []).forEach(function (er) {
      var li = document.createElement("li");
      li.textContent = "Run #" + er.id + " (" + er.status + ")";
      eUl.appendChild(li);
    });
  }

  async function pollVersion() {
    if (document.hidden) return;
    try {
      var r = await api("/api/governance/dashboard/version");
      if (r.status !== 200) throw new Error("poll failed");
      el("conn-banner").classList.add("hidden");
      pollIntervalMs = 5000;
      var v = r.data;
      if (!lastVersion || JSON.stringify(v) !== JSON.stringify(lastVersion)) {
        lastVersion = v;
        var sr = await api("/api/governance/dashboard/summary");
        if (sr.status === 200) renderSummary(sr.data);
        await loadTimeline(false);
        await loadAudit();
      }
    } catch (_err) {
      el("conn-banner").textContent = "Connection problem: retrying live updates...";
      el("conn-banner").classList.remove("hidden");
      pollIntervalMs = Math.min(30000, pollIntervalMs * 2);
    }
  }

  function startPolling() {
    stopPolling();
    pollTimer = setInterval(pollVersion, pollIntervalMs);
  }
  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && !el("dpo-view").classList.contains("hidden")) {
      pollVersion();
    }
  });

  async function checkSession() {
    var r = await api("/auth/me");
    if (r.status === 200 && r.data.authenticated) {
      el("login-section").classList.add("hidden");
      el("user-bar").classList.remove("hidden");
      el("user-identity").textContent = r.data.actor + " (" + r.data.role + ")";
      if (r.data.role === "customer") {
        if (window.location.hash !== "#my-privacy") window.location.hash = "#my-privacy";
        el("customer-view").classList.remove("hidden");
        el("dpo-view").classList.add("hidden");
        await loadMyPrivacy();
      } else if (r.data.role === "dpo" || r.data.role === "admin") {
        el("dpo-view").classList.remove("hidden");
        el("customer-view").classList.add("hidden");
        await loadStaticPanels();
        await pollVersion();
        startPolling();
      }
    } else {
      el("login-section").classList.remove("hidden");
      el("dpo-view").classList.add("hidden");
      el("customer-view").classList.add("hidden");
      el("user-bar").classList.add("hidden");
      stopPolling();
    }
  }

  el("login-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    el("conn-banner").classList.add("hidden");
    var r = await api("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: el("username").value.trim(), password: el("password").value })
    });
    if (r.status !== 200) {
      el("conn-banner").textContent = r.data.error || "Sign in failed";
      el("conn-banner").classList.remove("hidden");
      return;
    }
    await checkSession();
  });

  el("logout-btn").addEventListener("click", async function () {
    await api("/auth/logout", { method: "POST" });
    await checkSession();
  });

  el("refresh-now-btn").addEventListener("click", function () {
    lastVersion = null;
    pollVersion();
  });

  el("person-lookup-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var uid = el("lookup-uid").value.trim();
    var r = await api("/api/governance/dashboard/consent?user_id=" + encodeURIComponent(uid));
    el("person-lookup-result").textContent = JSON.stringify(r.data, null, 2);
    el("person-lookup-result").classList.remove("hidden");
  });

  el("tl-filter-btn").addEventListener("click", function () { loadTimeline(false); });
  el("tl-more-btn").addEventListener("click", function () { loadTimeline(true); });
  el("verify-audit-btn").addEventListener("click", loadAudit);
  el("copy-hash-btn").addEventListener("click", function () {
    var txt = el("audit-head-hash").textContent;
    if (txt && navigator.clipboard) navigator.clipboard.writeText(txt);
  });

  checkSession();
})();
