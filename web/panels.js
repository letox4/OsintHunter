/* OsintHunter v2.0 - Calm Anti-Cockpit Navigation & Panels */
(function () {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function getToken() {
    const m = document.querySelector('meta[name="osint-token"]');
    return m ? (m.getAttribute("content") || "") : "";
  }

  function csrfHeaders(extra = {}) {
    return { "x-osint-token": getToken(), ...extra };
  }

  async function api(url, opts = {}) {
    const isForm = opts.body instanceof FormData;
    const baseH = !isForm && opts.body && typeof opts.body === "string" ? { "Content-Type": "application/json" } : {};
    const headers = csrfHeaders({ ...baseH, ...(opts.headers || {}) });
    const res = await fetch(url, { ...opts, headers });
    if (!res.ok) {
      let msg = await res.text().catch(() => String(res.status));
      try { msg = JSON.parse(msg).detail || msg; } catch {}
      throw new Error(msg);
    }
    const ct = res.headers.get("content-type") || "";
    return ct.includes("application/json") ? res.json() : res.text();
  }

  function currentCaseId() {
    const sel = $("#caseSelect");
    return sel ? Number(sel.value) || null : null;
  }

  function noCaseHtml(title) {
    return `<div class="calm-wrap"><div class="card" style="text-align:center;padding:32px">
      <h3 style="margin:0 0 6px;color:var(--accent-hi)">${esc(title)}</h3>
      <p class="muted">Aún no tienes un caso abierto. Crea o selecciona uno arriba para empezar.</p>
      <div style="margin-top:8px"><button type="button" class="primary" onclick="document.getElementById('newCaseBtn')?.click()">+ Crear caso nuevo</button></div>
    </div></div>`;
  }

  let currentRailGroup = "graph";
  let currentView = "graph";
  let globalSubTab = "cases";
  let aiHistory = [];

  // Mapa de vistas a su botón principal en los 6 espacios del rail
  const VIEW_TO_RAIL = {
    graph: "graph",
    list: "list",
    compare: "list",
    notes: "list",
    map: "map",
    timeline: "map",
    global: "global",
    lab: "lab",
    watch: "lab",
    ai: "ai",
  };

  function renderSubNav(view) {
    const sub = $("#subNavBar");
    if (!sub) return;
    if (view === "list" || view === "compare" || view === "notes") {
      sub.classList.remove("hidden");
      sub.innerHTML = `<div class="sub-pills">
        <button class="sub-pill ${view === "list" ? "active" : ""}" data-subview="list">📋 Tabla de entidades</button>
        <button class="sub-pill ${view === "compare" ? "active" : ""}" data-subview="compare">⚖ Comparar 2 nodos</button>
        <button class="sub-pill ${view === "notes" ? "active" : ""}" data-subview="notes">📝 Notas del caso</button>
      </div>`;
    } else if (view === "map" || view === "timeline") {
      sub.classList.remove("hidden");
      sub.innerHTML = `<div class="sub-pills">
        <button class="sub-pill ${view === "map" ? "active" : ""}" data-subview="map">🗺 Mapa geográfico</button>
        <button class="sub-pill ${view === "timeline" ? "active" : ""}" data-subview="timeline">⏱ Cronología y Horario</button>
      </div>`;
    } else {
      sub.classList.add("hidden");
      sub.innerHTML = "";
    }
    $$("[data-subview]", sub).forEach((b) => b.addEventListener("click", () => switchView(b.dataset.subview)));
  }

  function switchView(view) {
    if (view === "watch") {
      // Unificado limpiamente dentro de Lab -> OPSEC & Vigía
      currentView = "lab";
      currentRailGroup = "lab";
      $$("#navRail .rail-btn[data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === "lab"));
      renderSubNav("lab");
      hideAllViewsExcept("#labView");
      $("#graphBar")?.classList.add("hidden");
      window.OSINT?.renderLab?.("opsec");
      return;
    }

    currentView = view;
    currentRailGroup = VIEW_TO_RAIL[view] || view;
    $$("#navRail .rail-btn[data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === currentRailGroup));

    const map = {
      graph: "#graphView",
      list: "#listView",
      map: "#mapView",
      timeline: "#timelineView",
      compare: "#compareView",
      global: "#globalView",
      ai: "#aiView",
      lab: "#labView",
      notes: "#notesView",
    };
    hideAllViewsExcept(map[view] || "#graphView");
    $("#graphBar")?.classList.toggle("hidden", view !== "graph");
    renderSubNav(view);

    if (view === "timeline") loadHeatmap();
    if (view === "compare") renderCompare();
    if (view === "global") renderGlobal();
    if (view === "ai") renderAi();
    if (view === "lab") window.OSINT?.renderLab?.();
    window.OSINT?.resizeCanvas?.(view);
  }

  function hideAllViewsExcept(selector) {
    ["#graphView", "#listView", "#mapView", "#timelineView", "#compareView", "#globalView", "#aiView", "#watchView", "#labView", "#notesView"].forEach((sel) => {
      $(sel)?.classList.toggle("hidden", sel !== selector);
    });
  }

  function toggleLeft() {
    $(".layout")?.classList.toggle("collapsed-left");
    window.OSINT?.resizeCanvas?.(currentView);
  }
  function toggleRight() {
    $(".layout")?.classList.toggle("collapsed-right");
    window.OSINT?.resizeCanvas?.(currentView);
  }

  function initMenus() {
    document.addEventListener("click", (e) => {
      const trig = e.target.closest(".menu-trigger");
      if (trig) {
        const drop = trig.closest(".menu-drop");
        const wasOpen = drop.classList.contains("open");
        $$(".menu-drop.open").forEach((d) => d.classList.remove("open"));
        if (!wasOpen) drop.classList.add("open");
        return;
      }
      if (!e.target.closest(".menu-list") || e.target.closest(".menu-item")) {
        $$(".menu-drop.open").forEach((d) => d.classList.remove("open"));
      }
    });
  }

  // Pill único y silencioso de estado del sistema
  async function refreshLeds() {
    try {
      const st = await api("/api/system/status");
      const w = await api("/api/watchlists");
      const watchOn = (w.watchlists || []).some((x) => x.enabled);
      const pill = $("#sysStatusPill");
      const txt = $("#sysLedText");
      if (!pill || !txt) return;
      const parts = [];
      if (st.ollama) parts.push("IA lista");
      if (st.tor) parts.push("Tor");
      if (watchOn) parts.push("Vigía");
      pill.classList.toggle("on", parts.length > 0 || !!st.curl_cffi);
      txt.textContent = parts.length ? parts.join(" · ") : "Local";
      pill.title = `curl_cffi: ${st.curl_cffi ? "activo" : "no"} · OCR: ${st.rapidocr ? "activo" : "no"} · Ollama: ${st.ollama ? "activo" : "apagado"} · Tor: ${st.tor ? "activo" : "apagado"} · Vigía: ${watchOn ? "activa" : "inactiva"}`;
    } catch (_) {}
  }

  // Heatmap en Cronología
  async function loadHeatmap() {
    const cid = currentCaseId();
    const box = $("#heatmapBox");
    if (!cid || !box) {
      if (box) box.innerHTML = "";
      return;
    }
    try {
      const hm = await api(`/api/cases/${cid}/intel/heatmap`);
      if (!hm.total_events) {
        box.innerHTML = "";
        return;
      }
      const days = ["Lun", "Mar", "Mié", "Jue", "Vie", "Sáb", "Dom"];
      const off = typeof hm.estimated_utc_offset === "number" ? `UTC${hm.estimated_utc_offset >= 0 ? "+" : ""}${hm.estimated_utc_offset}` : "—";
      let html = `<div class="card"><div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px">
        <b>Patrón horario de actividad (7×24 UTC)</b>
        <span class="muted small">${hm.total_events} eventos · Sueño est.: <code>${esc(hm.sleep_window_utc)}</code> · Zona probable: <b>${esc(off)}</b></span>
      </div><div class="heatmap-grid">`;
      (hm.matrix || []).forEach((row, dIdx) => {
        html += `<div class="muted">${days[dIdx]}</div>`;
        row.forEach((cnt, hIdx) => {
          const alpha = cnt > 0 ? Math.min(0.95, 0.22 + cnt * 0.18) : 0.05;
          html += `<div class="hm-cell" style="background:rgba(255,122,26,${alpha})" title="${days[dIdx]} ${String(hIdx).padStart(2, "0")}:00 UTC — ${cnt} eventos"></div>`;
        });
      });
      html += "</div></div>";
      box.innerHTML = html;
    } catch (_) {
      box.innerHTML = "";
    }
  }

  // Comparador lado a lado (CORREGIDO: ruta real /api/cases/{cid} + tabla limpia + XSS-safe)
  async function renderCompare() {
    const cid = currentCaseId();
    const box = $("#compareView");
    if (!box) return;
    if (!cid) {
      box.innerHTML = noCaseHtml("Comparador lado a lado");
      return;
    }
    try {
      const g = await api(`/api/cases/${cid}`);
      const ents = g.entities || [];
      if (ents.length < 2) {
        box.innerHTML = `<div class="calm-wrap"><div class="card"><p class="muted">Necesitas al menos 2 entidades en el caso para compararlas frente a frente.</p></div></div>`;
        return;
      }
      const opts = ents.map((e) => `<option value="${esc(e.id)}">[${esc(e.type)}] ${esc(e.label)}</option>`).join("");
      box.innerHTML = `<div class="calm-wrap">
        <div class="card">
          <div class="card-title">Comparar dos cuentas o entidades frente a frente</div>
          <div class="row">
            <select id="cmpA">${opts}</select>
            <select id="cmpB">${opts}</select>
            <button id="cmpRunBtn" class="primary" style="flex:0 0 auto">Comparar</button>
          </div>
          <div id="cmpResult"></div>
        </div>
      </div>`;
      if (ents.length >= 2) $("#cmpB").selectedIndex = 1;
      $("#cmpRunBtn")?.addEventListener("click", async () => {
        const a = $("#cmpA").value;
        const b = $("#cmpB").value;
        if (a === b) return toast?.("Elige dos entidades distintas", true);
        const res = await api(`/api/cases/${cid}/compare`, { method: "POST", body: JSON.stringify({ a, b }) });
        const fmtCard = (ent) => {
          const at = ent?.attrs || {};
          const av = at._avatar ? `<img src="${esc(at._avatar)}" style="width:48px;height:48px;border-radius:8px;object-fit:cover;border:1px solid var(--border)">` : "";
          const rows = Object.entries(at)
            .filter(([k]) => !k.startsWith("_"))
            .slice(0, 14)
            .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`)
            .join("");
          return `<div class="card">
            <div style="display:flex;gap:10px;align-items:center">${av}<div><b>${esc(ent?.label || "")}</b><div class="muted small">${esc(ent?.value || "")}</div></div></div>
            <table class="attrs">${rows || '<tr><td colspan="2" class="muted">Sin atributos públicos</td></tr>'}</table>
          </div>`;
        };
        $("#cmpResult").innerHTML = `
          <div class="ok-banner" style="margin-top:10px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px">
            <span>Similitud de bio: <b>${res.bio_similarity ?? 0}%</b></span>
            <span>Similitud de foto: <b>${res.photo_similarity ?? "—"}%</b></span>
            <span>Distancia geográfica: <b>${res.distance_km != null ? res.distance_km + " km" : "—"}</b></span>
            <span>Conexiones en común: <b>${(res.common_neighbors || []).length}</b></span>
          </div>
          <div class="compare-grid">${fmtCard(res.a)}${fmtCard(res.b)}</div>`;
      });
    } catch (e) {
      box.innerHTML = `<div class="calm-wrap"><div class="alert-banner">${esc(e.message)}</div></div>`;
    }
  }

  // Búsqueda Global + Imagen + Datasets (1 sola herramienta a la vez con sub-pills limpias)
  function renderGlobal() {
    const box = $("#globalView");
    if (!box) return;
    box.innerHTML = `<div class="calm-wrap">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
        <div class="sub-pills" id="globalPills">
          <button class="sub-pill ${globalSubTab === "cases" ? "active" : ""}" data-gtab="cases">🔎 En todos tus casos</button>
          <button class="sub-pill ${globalSubTab === "img" ? "active" : ""}" data-gtab="img">🖼 Búsqueda inversa de imagen</button>
          <button class="sub-pill ${globalSubTab === "duck" ? "active" : ""}" data-gtab="duck">🗄 Datasets locales (DuckDB)</button>
        </div>
      </div>
      <div id="globalPane"></div>
    </div>`;

    $$("#globalPills .sub-pill").forEach((b) =>
      b.addEventListener("click", () => {
        globalSubTab = b.dataset.gtab;
        renderGlobal();
      })
    );

    const pane = $("#globalPane");
    if (globalSubTab === "cases") {
      pane.innerHTML = `
        <div class="card">
          <div class="card-title">Buscar en todas tus investigaciones guardadas</div>
          <div class="row">
            <input id="globalQ" placeholder="Escribe email, usuario, RUT, teléfono, nombre o dominio…">
            <button id="globalSearchBtn" class="primary" style="flex:0 0 auto">Buscar</button>
          </div>
          <div id="globalResults" style="margin-top:8px"></div>
        </div>`;
      const runQ = async () => {
        const q = $("#globalQ").value.trim();
        if (!q) return;
        const res = await api(`/api/search/global?q=${encodeURIComponent(q)}`);
        const out = $("#globalResults");
        out.innerHTML = (res.results || []).length
          ? res.results.map((r) => `
            <div class="cand">
              <div><span class="chip">${esc(r.case_name)}</span> <b>[${esc(r.type)}]</b> ${esc(r.label)}</div>
              <button class="ghost small" data-opencase="${r.case_id}">Abrir caso ↗</button>
            </div>`).join("")
          : '<p class="muted small">Sin coincidencias en tus casos.</p>';
        $$("[data-opencase]", out).forEach((b) =>
          b.addEventListener("click", async () => {
            await window.OSINT?.openCase?.(Number(b.dataset.opencase));
            switchView("graph");
          })
        );
      };
      $("#globalSearchBtn")?.addEventListener("click", runQ);
      $("#globalQ")?.addEventListener("keydown", (e) => { if (e.key === "Enter") runQ(); });
    } else if (globalSubTab === "img") {
      pane.innerHTML = `
        <div class="card">
          <div class="card-title">Búsqueda Inversa de Imagen (Casos locales + 8 motores web)</div>
          <p class="muted small">Sube o pega (<b>Ctrl+V</b>) cualquier foto. Primero comprueba tus casos locales en privado; si pulsas <b>Buscar en internet</b>, crea un enlace temporal (se autodestruye) y carga tu foto directo en Google Lens, Yandex, Bing, TinEye, SauceNAO, IQDB, KarmaDecay y Baidu.</p>
          <div class="row" style="align-items:center">
            <input type="file" id="globalImgInput" accept="image/*">
            <button id="globalImgWebBtn" class="primary small hidden" style="flex:0 0 auto">🌐 Buscar en internet</button>
            <button id="globalImgCopyBtn" class="ghost small hidden" style="flex:0 0 auto">📋 Copiar imagen</button>
          </div>
          <div id="globalImgPreview" style="margin-top:6px"></div>
          <div id="globalImgEngines" style="margin-top:8px;display:flex;flex-wrap:wrap;gap:6px"></div>
          <div id="globalImgWebResults" style="margin-top:8px"></div>
          <div id="globalImgResults" style="margin-top:8px"></div>
        </div>`;
      let lastLocalImgFile = null;
      async function handleGlobalImageFile(f) {
        if (!f) return;
        lastLocalImgFile = f;
        $("#globalImgCopyBtn")?.classList.remove("hidden");
        $("#globalImgWebBtn")?.classList.remove("hidden");
        const urlObj = URL.createObjectURL(f);
        $("#globalImgPreview").innerHTML = `<img src="${urlObj}" style="max-height:120px;border-radius:8px;border:1px solid var(--border)">`;
        $("#globalImgEngines").innerHTML = "";
        $("#globalImgWebResults").innerHTML = "";
        const fd = new FormData();
        fd.append("file", f, f.name || "image.png");
        const r = await api("/api/search/image", { method: "POST", body: fd });
        $("#globalImgResults").innerHTML = (r.matches || []).length
          ? `<div class="small muted">Coincidencias en tus casos locales:</div>` + r.matches.map((m) => `
              <div class="cand"><div><b>${m.similarity}%</b> (${esc(m.match_type)}) · <span class="chip">${esc(m.case_name)}</span> ${esc(m.type)}: <b>${esc(m.label)}</b></div></div>`).join("")
          : '<p class="muted small">Sin coincidencias en tus casos locales. Pulsa <b>🌐 Buscar en internet</b> arriba para abrirla en los 8 motores.</p>';
      }
      window._handleGlobalImageFile = handleGlobalImageFile;
      $("#globalImgInput")?.addEventListener("change", (e) => handleGlobalImageFile(e.target.files?.[0]));
      $("#globalImgWebBtn")?.addEventListener("click", async () => {
        if (!lastLocalImgFile) return;
        const btn = $("#globalImgWebBtn");
        const engBox = $("#globalImgEngines");
        const webOut = $("#globalImgWebResults");
        btn.disabled = true;
        btn.textContent = "⏳ Subiendo…";
        engBox.innerHTML = `<div class="small muted" style="width:100%">⏳ Generando enlaces directos a los 8 motores…</div>`;
        webOut.innerHTML = "";
        try {
          const fd = new FormData();
          fd.append("file", lastLocalImgFile, lastLocalImgFile.name || "image.png");
          const data = await api("/api/search/image/web", { method: "POST", body: fd });
          if (data.engine_links?.length) {
            engBox.innerHTML = `<div class="small muted" style="width:100%">Haz clic para ver los resultados con tu foto ya cargada:</div>`
              + data.engine_links.map((e) => `<a class="ghost small" style="padding:5px 10px;border:1px solid var(--border);border-radius:6px" href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.name)} ↗</a>`).join("");
          } else {
            engBox.innerHTML = '<p class="muted small">No se pudo generar URL temporal. Usa «Copiar imagen» y Ctrl+V.</p>';
          }
          if (data.direct_results?.length) {
            webOut.innerHTML = `<div class="small muted" style="margin-bottom:4px">Coincidencias directas (IQDB / SauceNAO):</div>`
              + data.direct_results.map((x) => `<div class="cand"><div><b>${x.similarity}%</b> · <b>${esc(x.engine)}</b> — <a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.title)}</a></div></div>`).join("");
          }
        } catch (err) {
          engBox.innerHTML = `<div class="alert-banner">${esc(err.message)}</div>`;
        } finally {
          btn.disabled = false;
          btn.textContent = "🌐 Buscar en internet";
        }
      });
      $("#globalImgCopyBtn")?.addEventListener("click", () => lastLocalImgFile && copyImageBlobToClipboard(lastLocalImgFile));
    } else {
      pane.innerHTML = `
        <div class="card">
          <div class="card-title">Buscador ultrarrápido de Datasets Locales (DuckDB)</div>
          <p class="muted small">Coloca archivos <code>.csv</code>, <code>.parquet</code>, <code>.json</code> o <code>.jsonl</code> en tu carpeta <code>data/datasets/</code> para consultar gigabytes en milisegundos.</p>
          <div class="row">
            <input id="duckQ" placeholder="Término a buscar en tus datasets locales…">
            <button id="duckBtn" class="primary" style="flex:0 0 auto">Consultar DuckDB</button>
          </div>
          <div id="duckOut" style="margin-top:8px"></div>
        </div>`;
      const runDuck = async () => {
        const q = $("#duckQ").value.trim();
        if (!q) return;
        const res = await api("/api/datasets/query", { method: "POST", body: JSON.stringify({ q }) });
        $("#duckOut").innerHTML = (res.results || []).length
          ? res.results.map((r) => `<div class="card small"><b>${esc(r.file)}</b><pre class="diff-pre" style="margin:4px 0 0">${esc(JSON.stringify(r.row, null, 2))}</pre></div>`).join("")
          : '<p class="muted small">Sin coincidencias (o aún no hay archivos en data/datasets/).</p>';
      };
      $("#duckBtn")?.addEventListener("click", runDuck);
      $("#duckQ")?.addEventListener("keydown", (e) => { if (e.key === "Enter") runDuck(); });
    }
  }

  // Asistente IA Local (XSS-safe + botón Ejecutar sugerencia)
  function renderAi() {
    const cid = currentCaseId();
    const box = $("#aiView");
    if (!box) return;
    if (!cid) {
      box.innerHTML = noCaseHtml("Copiloto y Chat IA Local");
      return;
    }
    box.innerHTML = `<div class="calm-wrap">
      <div class="card">
        <div class="card-title">
          <span>Copiloto de Investigación y Chat con el Caso</span>
          <div class="row" style="flex:0 0 auto">
            <button id="aiSuggestBtn" class="ghost small">✨ Sugerir siguientes pasos</button>
            <button id="aiNerBtn" class="ghost small">🔍 Extraer correos/entidades ocultas</button>
          </div>
        </div>
        <div id="aiSuggestOut"></div>
        <div id="aiChatOut" style="display:flex;flex-direction:column;gap:8px;max-height:48vh;overflow:auto;margin:6px 0">
          ${aiHistory.map((m) => `<div class="card small" style="border-left:3px solid ${m.role === "user" ? "var(--border2)" : "var(--accent)"}"><b>${m.role === "user" ? "Tú" : "Analista IA"}:</b><div>${esc(m.content)}</div></div>`).join("") || '<p class="muted small">Pregúntale cualquier cosa sobre las entidades, conexiones, contradicciones o pistas pendientes de este caso.</p>'}
        </div>
        <div class="row">
          <input id="aiChatIn" placeholder="Ej: ¿Qué cuentas tienen mayor probabilidad de ser la misma persona y por qué?">
          <button id="aiChatSend" class="primary" style="flex:0 0 auto">Preguntar</button>
        </div>
      </div>
    </div>`;

    $("#aiSuggestBtn")?.addEventListener("click", async () => {
      const out = $("#aiSuggestOut");
      out.innerHTML = '<p class="muted small">⏳ Analizando el grafo para proponer pivotes…</p>';
      try {
        const res = await api(`/api/cases/${cid}/ai/suggest`, { method: "POST" });
        out.innerHTML = (res.suggestions || []).map((s) => `
          <div class="cand">
            <div><b>${esc(s.title)}</b> — <span class="muted small">${esc(s.reason)}</span></div>
            ${s.entity_id ? `<button class="primary small" data-runent="${esc(s.entity_id)}" data-runmod="${esc(s.module || "")}">▶ Ejecutar</button>` : ""}
          </div>`).join("") || '<p class="muted small">No hay sugerencias pendientes.</p>';
        $$("[data-runent]", out).forEach((b) =>
          b.addEventListener("click", async () => {
            const mods = b.dataset.runmod ? [b.dataset.runmod] : null;
            await window.OSINT?.startScan?.(b.dataset.runent, mods, 0);
            switchView("graph");
          })
        );
      } catch (e) {
        out.innerHTML = `<div class="alert-banner">${esc(e.message)}</div>`;
      }
    });

    $("#aiNerBtn")?.addEventListener("click", async () => {
      const res = await api(`/api/cases/${cid}/ai/ner`, { method: "POST", body: JSON.stringify({ apply: true }) });
      const n = (res.obfuscated_emails || []).length;
      $("#aiSuggestOut").innerHTML = `<div class="ok-banner">Escaneo NER completado: <b>${n}</b> correos ofuscados desofuscados y añadidos al grafo.</div>`;
      if (n > 0) window.OSINT?.openCase?.(cid);
    });

    const sendChat = async () => {
      const inp = $("#aiChatIn");
      const msg = inp?.value.trim();
      if (!msg) return;
      inp.value = "";
      aiHistory.push({ role: "user", content: msg });
      renderAi();
      try {
        const res = await api(`/api/cases/${cid}/ai/chat`, {
          method: "POST",
          body: JSON.stringify({ message: msg, history: aiHistory.slice(-6) }),
        });
        aiHistory.push({ role: "assistant", content: res.reply || res.error || "Sin respuesta (¿está Ollama encendido?)" });
      } catch (e) {
        aiHistory.push({ role: "assistant", content: "Error: " + e.message });
      }
      renderAi();
    };
    $("#aiChatSend")?.addEventListener("click", sendChat);
    $("#aiChatIn")?.addEventListener("keydown", (e) => { if (e.key === "Enter") sendChat(); });
  }

  function initSettingsTabs() {
    $$("#settingsTabs .dlg-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.dataset.stab;
        $$("#settingsTabs .dlg-tab").forEach((b) => b.classList.toggle("active", b.dataset.stab === tab));
        $$("#settingsDlg .stab-pane").forEach((p) => p.classList.toggle("hidden", p.dataset.stab !== tab));
      });
    });
  }

  // Conectar botones de inteligencia del grafo, cabeceras email, fusión, transcripción y exportes
  function initActionsAndDropzone() {
    const dz = $("#universalDropzone");
    const inp = $("#imageInput");
    if (dz && inp) {
      dz.addEventListener("click", () => inp.click());
      dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
      dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
      dz.addEventListener("drop", async (e) => {
        e.preventDefault();
        dz.classList.remove("dragover");
        const f = e.dataTransfer?.files?.[0];
        const cid = currentCaseId();
        if (!f) return;
        if (!cid) return toast?.("Crea o abre un caso primero", true);
        const fd = new FormData();
        fd.append("file", f);
        await api(`/api/cases/${cid}/upload`, { method: "POST", body: fd });
        toast?.(`Archivo «${f.name}» procesado e incorporado al caso`);
        window.OSINT?.openCase?.(cid);
      });
    }

    $("#presetSelect")?.addEventListener("change", (e) => {
      const txt = e.target.options[e.target.selectedIndex]?.text.replace(/^Alcance:\s*/i, "") || "Estándar";
      const badge = $("#presetBadge");
      if (badge) badge.textContent = txt;
    });

    $$(".export-fmt").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cid = currentCaseId();
        if (cid) window.open(`/api/cases/${cid}/export/${btn.dataset.fmt}`, "_blank");
      });
    });

    // Acciones del menú Grafo que faltaban por conectar
    $("#communitiesBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return;
      const d = await api(`/api/cases/${cid}/intel/graph`);
      toast?.(`${(d.communities || []).length} comunidades detectadas en ${d.nodes} nodos`);
    });
    $("#centralityBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return;
      const d = await api(`/api/cases/${cid}/intel/graph`);
      const top = (d.bridges || []).slice(0, 3).map((b) => b.label).join(", ");
      toast?.(top ? `Nodos puente clave: ${top}` : "Grafo pequeño sin puentes destacados");
    });
    $("#shortestPathBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return;
      const g = await api(`/api/cases/${cid}`);
      const ents = g.entities || [];
      if (ents.length < 2) return toast?.("Se necesitan al menos 2 nodos", true);
      const src = prompt("ID o valor exacto del nodo origen (ej: " + ents[0].id + "):", ents[0].id);
      const dst = prompt("ID del nodo destino (ej: " + ents[ents.length - 1].id + "):", ents[ents.length - 1].id);
      if (!src || !dst) return;
      const res = await api(`/api/cases/${cid}/intel/path?src=${encodeURIComponent(src)}&dst=${encodeURIComponent(dst)}`);
      toast?.(res.found ? "Camino: " + res.path.map((p) => p.label).join(" → ") : "No hay conexión entre esos dos nodos", !res.found);
    });
    $("#canariesBtn")?.addEventListener("click", async () => {
      toast?.("Comprobando salud de fuentes…");
      const res = await api("/api/health/canaries", { method: "POST" });
      toast?.(`Salud comprobada · sitios rotos descartados: ${(res.broken || []).length}`);
    });
    $("#mergeCaseBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return;
      const src = Number(prompt("Ingresa el ID numérico del caso que quieres fusionar dentro del actual:"));
      if (!src || src === cid) return;
      await api(`/api/cases/${cid}/merge`, { method: "POST", body: JSON.stringify({ source_case_id: src }) });
      toast?.("Casos fusionados");
      window.OSINT?.openCase?.(cid);
    });
    $("#emailHeadersBtn")?.addEventListener("click", async () => {
      const cid = currentCaseId();
      if (!cid) return toast?.("Abre o crea un caso primero", true);
      const raw = prompt("Pega aquí las cabeceras completas del correo (Received, From, SPF/DKIM…):");
      if (!raw || !raw.trim()) return;
      const r = await api(`/api/cases/${cid}/email-headers`, { method: "POST", body: JSON.stringify({ raw }) });
      toast?.(`Cabeceras analizadas (${(r.received_ips || []).length} IPs extraídas)`);
      window.OSINT?.openCase?.(cid);
    });
    $("#transcribeBtn")?.addEventListener("click", () => $("#transcribeInput")?.click());
    $("#transcribeInput")?.addEventListener("change", async (e) => {
      const f = e.target.files?.[0];
      const cid = currentCaseId();
      if (!f || !cid) return;
      toast?.("Transcribiendo audio/video con Whisper local…");
      const fd = new FormData();
      fd.append("file", f);
      const r = await api(`/api/cases/${cid}/transcribe`, { method: "POST", body: fd });
      toast?.(r.ok ? "Transcripción añadida al caso" : (r.error || "No se pudo transcribir"), !r.ok);
      if (r.ok) window.OSINT?.openCase?.(cid);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    $$("#navRail .rail-btn[data-view]").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    $("#toggleLeftBtn")?.addEventListener("click", toggleLeft);
    $("#toggleRightBtn")?.addEventListener("click", toggleRight);
    $("#sysStatusPill")?.addEventListener("click", () => $("#settingsBtn")?.click());

    document.addEventListener("keydown", (e) => {
      if (e.target.matches("input,textarea,select,[contenteditable]")) return;
      if (e.key === "[") toggleLeft();
      if (e.key === "]") toggleRight();
    });

    document.addEventListener("paste", async (e) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      let imgFile = null;
      for (const it of items) {
        if (it.type && it.type.startsWith("image/")) {
          imgFile = it.getAsFile();
          break;
        }
      }
      if (!imgFile) return;
      e.preventDefault();
      const inGlobal = !$("#globalView")?.classList.contains("hidden");
      if (inGlobal) {
        if (globalSubTab !== "img") {
          globalSubTab = "img";
          renderGlobal();
        }
        if (typeof window._handleGlobalImageFile === "function") {
          await window._handleGlobalImageFile(imgFile);
        }
        toast?.("Imagen pegada: pulsa «Buscar en internet» para abrirla en los 8 motores");
        return;
      }
      const cid = currentCaseId();
      if (!cid) return toast?.("Crea o abre un caso primero para pegar una imagen", true);
      const fd = new FormData();
      fd.append("file", imgFile, imgFile.name || `clipboard_${Date.now()}.png`);
      try {
        await api(`/api/cases/${cid}/upload`, { method: "POST", body: fd });
        toast?.("Imagen pegada (EXIF + OCR + multi-hash)");
        window.OSINT?.openCase?.(cid);
      } catch (err) {
        toast?.("Error al procesar imagen: " + err.message, true);
      }
    });

    initMenus();
    initSettingsTabs();
    initActionsAndDropzone();
    refreshLeds();

    document.addEventListener("click", async (e) => {
      const copyBtn = e.target.closest("#copyImgBtn");
      if (copyBtn && copyBtn.dataset.imgurl) {
        try {
          const resp = await fetch(copyBtn.dataset.imgurl);
          await copyImageBlobToClipboard(await resp.blob());
        } catch (err) {
          toast?.("No se pudo copiar la imagen: " + err.message, true);
        }
        return;
      }
      const addBtn = e.target.closest("#revHitsAddBtn");
      if (addBtn) {
        const cid = currentCaseId();
        const eid = addBtn.dataset.eid;
        const urls = ($("#revHitsInput")?.value || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        if (!cid || !eid || !urls.length) return;
        const res = await api(`/api/cases/${cid}/image-hits`, { method: "POST", body: JSON.stringify({ entity_id: eid, urls }) });
        toast?.(`${res.added || 0} URLs añadidas al grafo`);
        window.OSINT?.openCase?.(cid);
      }
    });
  });

  async function copyImageBlobToClipboard(blob) {
    try {
      const img = await createImageBitmap(blob);
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      canvas.getContext("2d").drawImage(img, 0, 0);
      const pngBlob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
      await navigator.clipboard.write([new ClipboardItem({ "image/png": pngBlob })]);
      toast?.("Imagen copiada: pégala con Ctrl+V");
    } catch (_) {
      toast?.("No se pudo copiar al portapapeles (haz clic dentro de la ventana e inténtalo de nuevo)", true);
    }
  }

  window.OSINT = Object.assign(window.OSINT || {}, {
    switchView,
    toggleLeft,
    toggleRight,
    refreshLeds,
  });
})();
