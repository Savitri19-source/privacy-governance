(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var state = {
    graph: null,
    findings: [],
    actor: null,
    role: null
  };

  var loginSection = document.getElementById("login-section");
  var workspace = document.getElementById("workspace");
  var userBar = document.getElementById("user-bar");
  var userIdentity = document.getElementById("user-identity");
  var banner = document.getElementById("status-banner");
  var subjectInput = document.getElementById("subject-id");
  var runBtn = document.getElementById("run-btn");
  var runSelect = document.getElementById("run-select");
  var summaryStrip = document.getElementById("summary-strip");
  var statConfirmed = document.getElementById("stat-confirmed");
  var statPossible = document.getElementById("stat-possible");
  var statLayers = document.getElementById("stat-layers");
  var statErrors = document.getElementById("stat-errors");
  var graphEmpty = document.getElementById("graph-empty");
  var svg = document.getElementById("lineage-svg");
  var nodePanel = document.getElementById("node-panel");
  var panelTitle = document.getElementById("panel-title");
  var panelMeta = document.getElementById("panel-meta");
  var panelFindings = document.getElementById("panel-findings");
  var nodesTbody = document.getElementById("nodes-tbody");
  var disclaimerText = document.getElementById("disclaimer-text");
  var limitationsList = document.getElementById("limitations-list");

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

  function loadLimitations() {
    apiFetch("/api/governance/limitations").then(function (res) {
      if (!res.ok || !res.data.limitations) return;
      limitationsList.textContent = "";
      res.data.limitations.forEach(function (lim) {
        var li = document.createElement("li");
        li.textContent = lim.title + ": " + lim.description;
        limitationsList.appendChild(li);
      });
    });
  }

  function columnForNode(n) {
    if (n.kind === "governance") return 4;
    if (n.id === "users" || n.id === "orders" || n.id === "tickets") return 0;
    if (n.id === "marketing_list") return 1;
    if (n.id.indexOf("logs/") === 0 || n.id.indexOf("backups/") !== -1) return 3;
    return 2;
  }

  function statusStyle(status) {
    if (status === "observed") return { fill: "#dafbe1", stroke: "#1a7f37", icon: "● " };
    if (status === "unregistered") return { fill: "#fff8c5", stroke: "#9a6700", icon: "▲ " };
    if (status === "scan_error") return { fill: "#ffebe9", stroke: "#cf222e", icon: "✖ " };
    return { fill: "#f6f8fa", stroke: "#8c959f", icon: "○ " };
  }

  function showNodeFindings(node) {
    nodePanel.classList.remove("hidden");
    panelTitle.textContent = node.label;
    panelMeta.textContent =
      "Layer: " + node.layer +
      " | Status: " + node.status +
      " | Confirmed: " + node.record_count +
      " | Possible: " + node.possible_count;
    panelFindings.textContent = "";

    if (node.retained_as_evidence) {
      var evNote = document.createElement("p");
      evNote.className = "muted";
      evNote.textContent = "Governance evidence tables are retained for audit integrity and excluded from subject record counts.";
      panelFindings.appendChild(evNote);
      return;
    }

    var matching = state.findings.filter(function (f) {
      return f.location === node.location || (node.location.indexOf("*") !== -1 && f.layer === node.layer && f.location.indexOf(node.location.split("*")[0]) === 0);
    });

    if (matching.length === 0) {
      var none = document.createElement("p");
      none.className = "muted";
      none.textContent = "No findings for this node.";
      panelFindings.appendChild(none);
      return;
    }

    matching.forEach(function (f) {
      var box = document.createElement("div");
      box.className = "finding-item";

      var lines = [
        "Confidence: " + f.confidence + " | Kind: " + f.kind,
        "Locator: " + JSON.stringify(f.locator),
        "Identifiers: " + (f.identifiers_found || []).join(", "),
        "Fields: " + (f.fields || []).join(", "),
        "Sample: " + f.masked_sample,
        "Purposes: " + ((f.purposes && f.purposes.length) ? f.purposes.join(", ") : "none (" + f.status + ")")
      ];
      if (f.sensitivity_hint) {
        lines.push("Sensitivity hint (heuristic): " + f.sensitivity_hint);
      }
      lines.forEach(function (line) {
        var div = document.createElement("div");
        div.textContent = line;
        box.appendChild(div);
      });
      panelFindings.appendChild(box);
    });
  }

  function renderGraph(graph) {
    while (svg.firstChild) {
      svg.removeChild(svg.firstChild);
    }
    graphEmpty.classList.add("hidden");

    var cols = [[], [], [], [], []];
    graph.nodes.forEach(function (n) {
      cols[columnForNode(n)].push(n);
    });

    var colX = [20, 210, 400, 620, 790];
    var nodeW = 165;
    var nodeH = 68;
    var gapY = 22;
    var maxRows = Math.max.apply(null, cols.map(function (c) { return c.length; }).concat([1]));
    var svgH = Math.max(360, maxRows * (nodeH + gapY) + 40);
    svg.setAttribute("height", String(svgH));
    svg.setAttribute("width", "980");

    var pos = {};
    cols.forEach(function (colNodes, ci) {
      colNodes.forEach(function (n, ri) {
        pos[n.id] = { x: colX[ci], y: 24 + ri * (nodeH + gapY) };
      });
    });

    // Draw edges first
    graph.edges.forEach(function (e) {
      var p1 = pos[e.from];
      var p2 = pos[e.to];
      if (!p1 || !p2) return;
      var x1 = p1.x + nodeW;
      var y1 = p1.y + nodeH / 2;
      var x2 = p2.x;
      var y2 = p2.y + nodeH / 2;

      var line = document.createElementNS(SVG_NS, "line");
      line.setAttribute("x1", String(x1));
      line.setAttribute("y1", String(y1));
      line.setAttribute("x2", String(x2));
      line.setAttribute("y2", String(y2));
      line.setAttribute("stroke", e.basis === "observed" ? "#1a7f37" : "#8c959f");
      line.setAttribute("stroke-width", e.basis === "observed" ? "2" : "1.5");
      if (e.basis !== "observed") {
        line.setAttribute("stroke-dasharray", "5,4");
      }
      svg.appendChild(line);

      var lbl = document.createElementNS(SVG_NS, "text");
      lbl.setAttribute("x", String((x1 + x2) / 2));
      lbl.setAttribute("y", String((y1 + y2) / 2 - 4));
      lbl.setAttribute("font-size", "10");
      lbl.setAttribute("fill", "#57606a");
      lbl.setAttribute("text-anchor", "middle");
      lbl.textContent = e.type;
      svg.appendChild(lbl);
    });

    // Draw nodes
    graph.nodes.forEach(function (n) {
      var p = pos[n.id];
      var st = statusStyle(n.status);
      var g = document.createElementNS(SVG_NS, "g");
      g.setAttribute("tabindex", "0");
      g.setAttribute("role", "button");
      g.setAttribute("aria-label", n.label + " " + n.status + " confirmed " + n.record_count);
      g.style.cursor = "pointer";

      var rect = document.createElementNS(SVG_NS, "rect");
      rect.setAttribute("x", String(p.x));
      rect.setAttribute("y", String(p.y));
      rect.setAttribute("width", String(nodeW));
      rect.setAttribute("height", String(nodeH));
      rect.setAttribute("rx", "6");
      rect.setAttribute("fill", st.fill);
      rect.setAttribute("stroke", st.stroke);
      rect.setAttribute("stroke-width", "1.5");
      g.appendChild(rect);

      var title = document.createElementNS(SVG_NS, "text");
      title.setAttribute("x", String(p.x + 8));
      title.setAttribute("y", String(p.y + 20));
      title.setAttribute("font-size", "11");
      title.setAttribute("font-weight", "bold");
      title.setAttribute("fill", "#1b1f23");
      var shortLabel = n.label.length > 22 ? n.label.slice(0, 20) + ".." : n.label;
      title.textContent = st.icon + shortLabel;
      g.appendChild(title);

      var meta = document.createElementNS(SVG_NS, "text");
      meta.setAttribute("x", String(p.x + 8));
      meta.setAttribute("y", String(p.y + 38));
      meta.setAttribute("font-size", "10");
      meta.setAttribute("fill", "#57606a");
      meta.textContent = n.layer + " | " + n.status;
      g.appendChild(meta);

      var cnt = document.createElementNS(SVG_NS, "text");
      cnt.setAttribute("x", String(p.x + 8));
      cnt.setAttribute("y", String(p.y + 54));
      cnt.setAttribute("font-size", "10");
      cnt.setAttribute("fill", "#1b1f23");
      cnt.textContent = n.retained_as_evidence
        ? "retained_as_evidence"
        : "confirmed: " + n.record_count + " | possible: " + n.possible_count;
      g.appendChild(cnt);

      g.addEventListener("click", function () { showNodeFindings(n); });
      g.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          showNodeFindings(n);
        }
      });
      svg.appendChild(g);
    });
  }

  function renderTable(graph) {
    nodesTbody.textContent = "";
    graph.nodes.forEach(function (n) {
      var tr = document.createElement("tr");
      var cells = [
        n.label,
        n.layer,
        n.status + (n.retained_as_evidence ? " (retained_as_evidence)" : ""),
        String(n.record_count),
        String(n.possible_count),
        (n.fields_found || []).join(", ")
      ];
      cells.forEach(function (val) {
        var td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      });
      nodesTbody.appendChild(tr);
    });
  }

  function renderSummary(graph) {
    summaryStrip.classList.remove("hidden");
    statConfirmed.textContent = String(graph.stats.total_confirmed_records);
    statPossible.textContent = String(graph.stats.total_possible_records);
    statLayers.textContent = (graph.stats.layers_covered || []).join(", ") || "none";
    statErrors.textContent = String(graph.stats.scan_errors_count || 0);
  }

  function loadRunAndLineage(userId, runId) {
    var qs = runId ? ("?run_id=" + encodeURIComponent(runId)) : "";
    apiFetch("/api/governance/lineage/" + encodeURIComponent(userId) + qs).then(function (res) {
      if (!res.ok) {
        graphEmpty.classList.remove("hidden");
        return;
      }
      state.graph = res.data;
      return apiFetch("/api/governance/discovery/runs/" + encodeURIComponent(res.data.run_id)).then(function (det) {
        state.findings = (det.ok && det.data.findings) ? det.data.findings : [];
        renderSummary(state.graph);
        renderGraph(state.graph);
        renderTable(state.graph);
      });
    });
  }

  function loadRunHistory(userId) {
    apiFetch("/api/governance/discovery/runs?user_id=" + encodeURIComponent(userId) + "&limit=20").then(function (res) {
      runSelect.textContent = "";
      if (!res.ok || !res.data.runs || res.data.runs.length === 0) {
        var opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No runs yet";
        runSelect.appendChild(opt);
        return;
      }
      res.data.runs.forEach(function (r) {
        var opt = document.createElement("option");
        opt.value = String(r.id);
        opt.textContent = "Run #" + r.id + " (" + r.ts + ") - " + r.confirmed_records + " confirmed";
        runSelect.appendChild(opt);
      });
      loadRunAndLineage(userId, res.data.runs[0].id);
    });
  }

  runBtn.addEventListener("click", function () {
    var uid = subjectInput.value.trim();
    if (!uid) return;
    clearBanner();
    showBanner("Running read-only discovery for " + uid + "...", "ok");
    apiFetch("/api/governance/discovery/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: uid })
    }).then(function (res) {
      if (!res.ok) {
        showBanner(res.data.message || res.data.error || "Discovery failed.", "error");
        return;
      }
      showBanner("Discovery run #" + res.data.run.id + " completed (" + res.data.run.status + ").", "ok");
      loadRunHistory(uid);
    }).catch(function () {
      showBanner("Network error during discovery.", "error");
    });
  });

  runSelect.addEventListener("change", function () {
    var uid = subjectInput.value.trim();
    if (runSelect.value) {
      loadRunAndLineage(uid, runSelect.value);
    }
  });

  function setLoggedIn(me) {
    state.actor = me.actor;
    state.role = me.role;
    userIdentity.textContent = me.actor + " (" + me.role + ")";
    loginSection.classList.add("hidden");
    workspace.classList.remove("hidden");
    userBar.classList.remove("hidden");
    loadRunHistory(subjectInput.value.trim());
  }

  document.getElementById("login-form").addEventListener("submit", function (e) {
    e.preventDefault();
    clearBanner();
    apiFetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: document.getElementById("username").value.trim(),
        password: document.getElementById("password").value
      })
    }).then(function (res) {
      if (!res.ok) {
        showBanner(res.data.error || "Sign in failed.", "error");
        return;
      }
      setLoggedIn({
        actor: res.data.account.username,
        role: res.data.account.role
      });
    });
  });

  document.getElementById("logout-btn").addEventListener("click", function () {
    apiFetch("/auth/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({})
    }).then(function () {
      workspace.classList.add("hidden");
      userBar.classList.add("hidden");
      loginSection.classList.remove("hidden");
    });
  });

  loadLimitations();
  apiFetch("/auth/me").then(function (res) {
    if (res.ok && res.data.authenticated) {
      setLoggedIn(res.data);
    }
  });
})();
