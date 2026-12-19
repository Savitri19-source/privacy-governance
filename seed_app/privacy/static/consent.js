(function () {
  "use strict";

  var state = {
    userId: null,
    actor: null,
    role: null
  };

  var loginSection = document.getElementById("login-section");
  var dashboard = document.getElementById("dashboard");
  var userBar = document.getElementById("user-bar");
  var userIdentity = document.getElementById("user-identity");
  var banner = document.getElementById("status-banner");
  var consentCards = document.getElementById("consent-cards");
  var readonlyCards = document.getElementById("readonly-cards");
  var policyVersion = document.getElementById("policy-version");
  var historyBody = document.getElementById("history-body");
  var historyEmpty = document.getElementById("history-empty");
  var demoSmsBtn = document.getElementById("demo-sms-btn");
  var demoSmsResult = document.getElementById("demo-sms-result");
  var retentionStatusText = document.getElementById("retention-status-text");
  var retentionNoticesWrap = document.getElementById("retention-notices-wrap");
  var retentionNoticesList = document.getElementById("retention-notices-list");
  var keepAccountBtn = document.getElementById("keep-account-btn");
  var disclaimerText = document.getElementById("disclaimer-text");

  function showBanner(msg, kind) {
    banner.textContent = msg;
    banner.className = "banner " + (kind === "error" ? "banner-error" : "banner-ok");
  }

  function clearBanner() {
    banner.textContent = "";
    banner.className = "banner hidden";
  }

  function apiFetch(url, options) {
    var opts = options || {};
    opts.credentials = "same-origin";
    return fetch(url, opts).then(function (resp) {
      return resp.json().then(function (data) {
        if (data && data.guidance) {
          disclaimerText.textContent = data.guidance;
        }
        return { ok: resp.ok, status: resp.status, data: data };
      });
    });
  }

  function renderFieldList(fields) {
    var ul = document.createElement("ul");
    ul.className = "field-list";
    fields.forEach(function (f) {
      var li = document.createElement("li");
      li.textContent = f.layer + ": " + f.location + "." + f.field + " (" + f.necessity + ")";
      ul.appendChild(li);
    });
    return ul;
  }

  function renderPurposes(data) {
    consentCards.textContent = "";
    readonlyCards.textContent = "";
    policyVersion.textContent = "Policy: " + (data.policy_version || "");

    data.purposes.forEach(function (p) {
      var card = document.createElement("article");
      card.className = "card";

      var head = document.createElement("div");
      head.className = "section-head";
      var title = document.createElement("h3");
      title.textContent = p.label;
      head.appendChild(title);

      var badge = document.createElement("span");
      if (p.consent_based) {
        badge.className = "badge badge-" + p.status;
        badge.textContent = p.status;
      } else {
        badge.className = "badge";
        badge.textContent = p.basis;
      }
      head.appendChild(badge);
      card.appendChild(head);

      var desc = document.createElement("p");
      desc.textContent = p.description;
      card.appendChild(desc);

      card.appendChild(renderFieldList(p.fields || []));

      if (p.consent_based) {
        var btnRow = document.createElement("div");
        btnRow.className = "btn-row";

        var grantBtn = document.createElement("button");
        grantBtn.type = "button";
        grantBtn.className = "btn-equal";
        grantBtn.textContent = "Grant";
        grantBtn.addEventListener("click", function () {
          submitConsent("grant", p.purpose_id);
        });

        var withdrawBtn = document.createElement("button");
        withdrawBtn.type = "button";
        withdrawBtn.className = "btn-equal";
        withdrawBtn.textContent = "Withdraw";
        withdrawBtn.addEventListener("click", function () {
          submitConsent("withdraw", p.purpose_id);
        });

        btnRow.appendChild(grantBtn);
        btnRow.appendChild(withdrawBtn);
        card.appendChild(btnRow);
        consentCards.appendChild(card);
      } else {
        readonlyCards.appendChild(card);
      }
    });
  }

  function renderHistory(events) {
    historyBody.textContent = "";
    if (!events || events.length === 0) {
      historyEmpty.classList.remove("hidden");
      return;
    }
    historyEmpty.classList.add("hidden");
    events.forEach(function (ev) {
      var tr = document.createElement("tr");
      var cells = [
        ev.ts,
        ev.purpose_id,
        ev.action,
        ev.channel,
        String(ev.audit_seq),
        (ev.entry_hash || "").slice(0, 14) + "..."
      ];
      cells.forEach(function (val) {
        var td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      });
      historyBody.appendChild(tr);
    });
  }

  function loadUserData() {
    if (!state.userId) {
      showBanner("Logged in as " + state.actor + " (no user_id bound).", "error");
      return;
    }
    showBanner("Loading consent preferences...", "ok");
    Promise.all([
      apiFetch("/api/governance/consent/users/" + encodeURIComponent(state.userId)),
      apiFetch("/api/governance/consent/history?user_id=" + encodeURIComponent(state.userId) + "&limit=50")
    ]).then(function (results) {
      var userRes = results[0];
      var histRes = results[1];
      if (!userRes.ok) {
        showBanner(userRes.data.error || "Failed to load consent preferences.", "error");
        return;
      }
      renderPurposes(userRes.data);
      if (histRes.ok) {
        renderHistory(histRes.data.events);
      }
      clearBanner();
    }).catch(function () {
      showBanner("Network error while loading preferences.", "error");
    });
  }

  function submitConsent(action, purposeId) {
    clearBanner();
    apiFetch("/api/governance/consent/" + action, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-PG-Channel": "customer_ui"
      },
      body: JSON.stringify({ purpose_id: purposeId, user_id: state.userId })
    }).then(function (res) {
      if (!res.ok) {
        showBanner(res.data.message || res.data.error || "Action failed.", "error");
        return;
      }
      var verb = res.data.changed ? "Updated" : "Already";
      showBanner(verb + " " + purposeId + " -> " + res.data.status + ".", "ok");
      loadUserData();
    }).catch(function () {
      showBanner("Network error while updating consent.", "error");
    });
  }

  function loadRetentionStatus() {
    if (!state.userId) return;
    var url = state.role === "customer"
      ? "/api/governance/retention/me"
      : "/api/governance/retention/me?user_id=" + encodeURIComponent(state.userId);
    apiFetch(url).then(function (res) {
      if (!res.ok) {
        retentionStatusText.textContent = "Retention status unavailable.";
        return;
      }
      var d = res.data;
      var msg = "Last activity: " + d.last_activity_at + " | Scheduled expiry: " + d.expires_at;
      if (d.held) {
        msg += " | " + (d.hold_message || "Your account is currently paused from automatic deletion.");
      } else if (d.schedule_status) {
        msg += " | Status: " + d.schedule_status + (d.execute_at ? " (scheduled for " + d.execute_at + ")" : "");
      }
      retentionStatusText.textContent = msg;
      retentionNoticesList.textContent = "";
      if (d.notices && d.notices.length > 0) {
        retentionNoticesWrap.classList.remove("hidden");
        d.notices.forEach(function (n) {
          var li = document.createElement("li");
          li.textContent = "[SIMULATED - " + n.channel + "] " + n.subject + " (" + n.created_at.slice(0, 10) + ")";
          retentionNoticesList.appendChild(li);
        });
      } else {
        retentionNoticesWrap.classList.add("hidden");
      }
    });
  }

  function setLoggedIn(me) {
    state.actor = me.actor;
    state.role = me.role;
    state.userId = me.user_id || (me.role === "customer" ? null : "user_402");
    userIdentity.textContent = state.actor + " (" + state.role + ")";
    loginSection.classList.add("hidden");
    dashboard.classList.remove("hidden");
    userBar.classList.remove("hidden");
    loadUserData();
    loadRetentionStatus();
  }

  function setLoggedOut() {
    state.actor = null;
    state.role = null;
    state.userId = null;
    loginSection.classList.remove("hidden");
    dashboard.classList.add("hidden");
    userBar.classList.add("hidden");
    demoSmsResult.classList.add("hidden");
  }

  document.getElementById("login-form").addEventListener("submit", function (e) {
    e.preventDefault();
    clearBanner();
    var username = document.getElementById("username").value.trim();
    var password = document.getElementById("password").value;
    apiFetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: username, password: password })
    }).then(function (res) {
      if (!res.ok) {
        showBanner(res.data.error || "Sign in failed.", "error");
        return;
      }
      setLoggedIn({
        actor: res.data.account.username,
        role: res.data.account.role,
        user_id: res.data.account.user_id
      });
    }).catch(function () {
      showBanner("Network error during sign in.", "error");
    });
  });

  document.getElementById("logout-btn").addEventListener("click", function () {
    apiFetch("/auth/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    }).then(function () {
      clearBanner();
      setLoggedOut();
    });
  });

  demoSmsBtn.addEventListener("click", function () {
    if (!state.userId) return;
    demoSmsResult.classList.remove("hidden");
    demoSmsResult.textContent = "Sending simulated request...";
    apiFetch("/api/marketing/send/" + encodeURIComponent(state.userId), {
      method: "POST"
    }).then(function (res) {
      demoSmsResult.textContent = "HTTP " + res.status + "\n" + JSON.stringify(res.data, null, 2);
    }).catch(function () {
      demoSmsResult.textContent = "Network error.";
    });
  });

  keepAccountBtn.addEventListener("click", function () {
    clearBanner();
    apiFetch("/api/governance/retention/keep", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    }).then(function (res) {
      if (!res.ok) {
        showBanner(res.data.message || res.data.error || "Could not keep account.", "error");
        return;
      }
      showBanner(res.data.changed ? "Account marked active; any scheduled retention was cancelled." : "Account already marked active today.", "ok");
      loadRetentionStatus();
    }).catch(function () {
      showBanner("Network error while keeping account.", "error");
    });
  });

  apiFetch("/auth/me").then(function (res) {
    if (res.ok && res.data.authenticated) {
      setLoggedIn(res.data);
    }
  });
})();
