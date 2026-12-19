"use strict";

(function () {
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

  async function refreshAll() {
    var sum = await api("/api/governance/retention/summary");
    if (sum.status === 200) {
      var d = sum.data;
      var clk = d.clock || {};
      el("clock-info").textContent = "Effective time: " + clk.effective_now + " (offset: " + clk.offset_seconds + "s)";
      el("clock-badge").textContent = clk.simulated ? "SIMULATED CLOCK" : "REAL CLOCK";
      var sch = d.scheduler || {};
      el("scheduler-strip").textContent =
        "Scheduler: " + (sch.enabled ? "enabled" : "disabled") +
        " | Interval: " + sch.interval_seconds + "s | Last tick: " + (sch.last_tick_at || "never") +
        " | OK: " + String(sch.last_tick_ok);
    }

    var pol = await api("/api/governance/retention/policy");
    if (pol.status === 200 && pol.data.current) {
      var p = pol.data.current;
      el("policy-meta").textContent = "Current version: v" + p.version + " | Created by: " + p.created_by;
      el("pol-inactivity").value = p.inactivity_days;
      el("pol-notice").value = p.notice_days;
      el("pol-mode").value = p.action_mode;
      el("pol-max").value = p.max_per_tick;
      el("pol-enabled").checked = Boolean(p.enabled);
      el("pol-scope-type").value = p.scope.type;
      el("pol-scope-users").value = (p.scope.user_ids || []).join(",");
    }

    var scheds = await api("/api/governance/retention/schedules");
    if (scheds.status === 200) {
      var tbody = el("schedules-body");
      clear(tbody);
      var rows = scheds.data.schedules || [];
      el("schedules-empty").classList.toggle("hidden", rows.length > 0);
      rows.forEach(function (s) {
        var tr = document.createElement("tr");
        [s.id, s.user_id, s.status, s.last_activity_at.slice(0, 10), s.expires_at.slice(0, 10), s.execute_at.slice(0, 10), s.mode].forEach(function (v) {
          var td = document.createElement("td");
          td.textContent = String(v);
          tr.appendChild(td);
        });
        var tdLink = document.createElement("td");
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn";
        btn.textContent = "Events";
        btn.addEventListener("click", function () { loadScheduleEvents(s.id); });
        tdLink.appendChild(btn);
        if (s.certificate_id) {
          var a = document.createElement("a");
          a.href = "/erasure/certificate/" + s.certificate_id;
          a.textContent = " Cert #" + s.certificate_id;
          a.target = "_blank";
          tdLink.appendChild(a);
        }
        tr.appendChild(tdLink);
        tbody.appendChild(tr);
      });
    }

    var outbox = await api("/api/governance/notifications");
    if (outbox.status === 200) {
      var list = el("outbox-list");
      clear(list);
      var nrows = outbox.data.notifications || [];
      el("outbox-empty").classList.toggle("hidden", nrows.length > 0);
      nrows.slice(0, 15).forEach(function (n) {
        var div = document.createElement("div");
        div.className = "outbox-item";
        var hdr = document.createElement("strong");
        hdr.textContent = "[SIMULATED] " + n.channel.toUpperCase() + " to " + n.to_masked + " (" + n.user_id + ") — " + n.subject;
        var body = document.createElement("pre");
        body.textContent = n.body;
        div.appendChild(hdr);
        div.appendChild(body);
        list.appendChild(div);
      });
    }

    var holds = await api("/api/governance/retention/holds");
    if (holds.status === 200) {
      var hlist = el("holds-list");
      clear(hlist);
      (holds.data.holds || []).forEach(function (h) {
        var li = document.createElement("li");
        li.textContent = h.user_id + ": " + h.action + " (" + h.reason + ") by " + h.actor;
        hlist.appendChild(li);
      });
    }
  }

  async function loadScheduleEvents(sid) {
    var r = await api("/api/governance/retention/schedules/" + sid);
    if (r.status !== 200) return;
    var ul = el("schedule-events-list");
    clear(ul);
    (r.data.events || []).forEach(function (ev) {
      var li = document.createElement("li");
      li.textContent = ev.ts + " | " + ev.event_type + " | " + JSON.stringify(ev.detail);
      ul.appendChild(li);
    });
  }

  async function checkSession() {
    var r = await api("/auth/me");
    if (r.status === 200 && r.data.authenticated && (r.data.role === "dpo" || r.data.role === "admin")) {
      el("login-section").classList.add("hidden");
      el("workspace").classList.remove("hidden");
      el("user-bar").classList.remove("hidden");
      el("user-identity").textContent = r.data.actor + " (" + r.data.role + ")";
      await refreshAll();
    } else {
      el("login-section").classList.remove("hidden");
      el("workspace").classList.add("hidden");
      el("user-bar").classList.add("hidden");
    }
  }

  async function advanceClock(days) {
    hideBanner();
    var r = await api("/api/governance/clock", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ advance_days: days })
    });
    if (r.status !== 200) {
      showBanner(r.data.error || "Clock advance requires admin.", "error");
      return;
    }
    showBanner("Demo clock advanced by " + days + " days.", "ok");
    await refreshAll();
  }

  el("login-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    hideBanner();
    var r = await api("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: el("username").value.trim(), password: el("password").value })
    });
    if (r.status !== 200) { showBanner(r.data.error || "Login failed", "error"); return; }
    await checkSession();
  });

  el("logout-btn").addEventListener("click", async function () {
    await api("/auth/logout", { method: "POST" });
    await checkSession();
  });

  el("adv-30-btn").addEventListener("click", function () { advanceClock(30); });
  el("adv-90-btn").addEventListener("click", function () { advanceClock(90); });
  el("adv-custom-btn").addEventListener("click", function () {
    advanceClock(parseInt(el("custom-days").value, 10) || 1);
  });
  el("reset-clock-btn").addEventListener("click", async function () {
    var r = await api("/api/governance/clock", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reset: true })
    });
    if (r.status !== 200) { showBanner(r.data.error || "Reset failed", "error"); return; }
    showBanner("Demo clock reset.", "ok");
    await refreshAll();
  });

  el("policy-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    hideBanner();
    var stype = el("pol-scope-type").value;
    var scope = stype === "all"
      ? { type: "all" }
      : { type: "users", user_ids: el("pol-scope-users").value.split(",").map(function (x) { return x.trim(); }).filter(Boolean) };
    var r = await api("/api/governance/retention/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        inactivity_days: parseInt(el("pol-inactivity").value, 10),
        notice_days: parseInt(el("pol-notice").value, 10),
        action_mode: el("pol-mode").value,
        max_per_tick: parseInt(el("pol-max").value, 10),
        enabled: el("pol-enabled").checked,
        scope: scope,
        ack_impact: parseInt(el("pol-ack").value, 10)
      })
    });
    if (r.status === 409 && r.data.error === "impact_ack_required") {
      el("pol-ack").value = r.data.impact;
      showBanner("Impact acknowledgement required: " + r.data.impact + " user(s) affected. Ack field updated; submit again to confirm.", "");
      return;
    }
    if (r.status !== 200) { showBanner(r.data.message || r.data.error || "Failed", "error"); return; }
    showBanner("Saved new policy version.", "ok");
    await refreshAll();
  });

  el("preview-btn").addEventListener("click", async function () {
    var uid = el("preview-uid").value.trim();
    var r = await api("/api/governance/retention/preview?user_id=" + encodeURIComponent(uid));
    el("preview-result").textContent = JSON.stringify(r.data, null, 2);
    el("preview-result").classList.remove("hidden");
  });

  async function runTick(dryRun) {
    var r = await api("/api/governance/retention/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ dry_run: dryRun })
    });
    el("run-result").textContent = JSON.stringify(r.data, null, 2);
    el("run-result").classList.remove("hidden");
    if (r.status === 200 && !dryRun) await refreshAll();
  }
  el("dry-run-btn").addEventListener("click", function () { runTick(true); });
  el("run-now-btn").addEventListener("click", function () { runTick(false); });

  el("hold-form").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var r = await api("/api/governance/retention/hold", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: el("hold-uid").value.trim(), reason: el("hold-reason").value })
    });
    showBanner(r.status === 200 ? "Hold placed." : (r.data.message || r.data.error), r.status === 200 ? "ok" : "error");
    await refreshAll();
  });

  el("release-hold-btn").addEventListener("click", async function () {
    var r = await api("/api/governance/retention/release", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: el("hold-uid").value.trim(), reason: el("hold-reason").value || "released" })
    });
    showBanner(r.status === 200 ? "Hold released." : (r.data.message || r.data.error), r.status === 200 ? "ok" : "error");
    await refreshAll();
  });

  loadLimitations();
  checkSession();
})();
