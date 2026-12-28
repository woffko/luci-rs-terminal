/* luci-rs-terminal frontend client — strict CSP (no eval, no inline JS, no innerHTML). */
"use strict";

(function () {
  const TAG_DATA = 0x00;
  const TAG_RESIZE = 0x01;
  const TAG_FLOW_CONTROL = 0x02;
  const TAG_STATUS = 0x03;
  const TAG_CONTROL = 0x04;

  const FLOW_RESUME = 0x00;
  const FLOW_PAUSE = 0x01;

  const MIN_COLS = 10;
  const MAX_COLS = 500;
  const MIN_ROWS = 5;
  const MAX_ROWS = 200;
  const MAX_DATA_CHUNK = 32768;

  // Backpressure watermarks for xterm.js write queue (bytes)
  const FLOW_HIGH_WATER = 128 * 1024;
  const FLOW_LOW_WATER = 32 * 1024;

  // luci-rs mode: how long to wait for the CSRF token that the shell posts at
  // the load event, and for the answer to a question put to the operator (an
  // approval is valid for 120 s in the broker).
  const CSRF_WAIT_MS = 5000;
  const SHELL_ANSWER_MS = 125000;
  const THEME_MODES = ["auto", "light", "dark"];
  const THEME_SURFACES = ["neutral", "sand", "tokyo-night", "catppuccin-mocha"];
  // A newer luci-rs also sends the colours themselves, for every surface.
  const THEME_COLORS = {
    canvas: "--bg-canvas",
    surface: "--bg-surface",
    elevated: "--bg-elevated",
    subtle: "--bg-subtle",
    input: "--bg-input",
    border: "--border-subtle",
    border_strong: "--border-strong",
    text: "--text-primary",
    text_secondary: "--text-secondary",
    text_muted: "--text-muted",
    accent: "--primary-color-high",
    on_accent: "--on-primary-color",
  };

  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: false });

  const dom = {
    profileButtons: Array.from(document.querySelectorAll("#profile-group [data-profile]")),
    statusBadge: document.getElementById("status-badge"),
    idleReadout: document.getElementById("idle-readout"),
    flowBadge: document.getElementById("flow-badge"),
    btnFontDec: document.getElementById("btn-font-dec"),
    btnFontInc: document.getElementById("btn-font-inc"),
    btnClear: document.getElementById("btn-clear"),
    btnConnect: document.getElementById("btn-connect"),
    btnKill: document.getElementById("btn-kill"),
    btnLogout: document.getElementById("btn-logout"),
    rootBanner: document.getElementById("root-banner"),
    rootBannerMeta: document.getElementById("root-banner-meta"),
    btnBannerKill: document.getElementById("btn-banner-kill"),
    vmBanner: document.getElementById("vm-banner"),
    noticeBar: document.getElementById("notice-bar"),
    termContainer: document.getElementById("terminal-container"),
    authOverlay: document.getElementById("auth-overlay"),
    authForm: document.getElementById("auth-form"),
    authUsername: document.getElementById("auth-username"),
    authPassword: document.getElementById("auth-password"),
    authError: document.getElementById("auth-error"),
    authSubmit: document.getElementById("auth-submit"),
    stepupOverlay: document.getElementById("stepup-overlay"),
    stepupForm: document.getElementById("stepup-form"),
    stepupPassword: document.getElementById("stepup-password"),
    stepupError: document.getElementById("stepup-error"),
    stepupSubmit: document.getElementById("stepup-submit"),
    stepupCancel: document.getElementById("stepup-cancel"),
  };

  // Detect whether we are hosted inside luci-rs (/app/luci-rs-terminal/...)
  // or served directly in standalone / stock LuCI fallback mode.
  const isLuciRsMode =
    window.location.pathname.startsWith("/app/luci-rs-terminal") ||
    new URLSearchParams(window.location.search).get("mode") === "luci-rs";

  // Standalone mode: the directory the page was loaded from, "/" on the TLS
  // listener and "/luci-rs-terminal/" behind the reverse proxy of stock LuCI.
  const standaloneBase = window.location.pathname.replace(/[^/]*$/, "");

  const state = {
    mode: isLuciRsMode ? "luci-rs" : "standalone",
    selectedProfile: "diagnostics",
    activeProfile: null,
    allowedProfiles: null,
    csrfToken: null,
    ws: null,
    terminalId: null,
    fontSize: 13,
    pendingWriteBytes: 0,
    flowPaused: false,
    idleTimeoutSecs: 0,
    stdinOnlyIdle: false,
    lastActivityMs: 0,
    idleTimerHandle: null,
    resizeDebounce: null,
    pendingStepUpResolve: null,
    connectSeq: 0,
    connecting: false,
    csrfWaiter: null,
    shellQuestion: null,
    idleNotice: false,
  };

  const term = new window.Terminal({
    cursorBlink: true,
    fontSize: state.fontSize,
    fontFamily:
      '"JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
    scrollback: 5000,
    allowProposedApi: false,
    theme: {
      background: "#11151d",
      foreground: "#e6edf7",
      cursor: "#38bdf8",
      selectionBackground: "rgba(56, 189, 248, 0.30)",
    },
  });

  const fitAddon = new window.FitAddon.FitAddon();
  term.loadAddon(fitAddon);
  term.open(dom.termContainer);
  fitAddon.fit();

  function clamp(val, lo, hi) {
    return Math.max(lo, Math.min(hi, val));
  }

  function currentDims() {
    return {
      cols: clamp(term.cols || 80, MIN_COLS, MAX_COLS),
      rows: clamp(term.rows || 24, MIN_ROWS, MAX_ROWS),
    };
  }

  function setStatus(label, cssClass) {
    dom.statusBadge.textContent = label;
    dom.statusBadge.className = "status-badge " + cssClass;
  }

  function showNotice(text) {
    state.idleNotice = false;
    if (!text) {
      dom.noticeBar.hidden = true;
      dom.noticeBar.textContent = "";
      return;
    }
    dom.noticeBar.textContent = text;
    dom.noticeBar.hidden = false;
  }

  function updateProfileUI() {
    dom.profileButtons.forEach((btn) => {
      const p = btn.dataset.profile;
      btn.classList.toggle("is-active", p === state.selectedProfile);
      const allowed = !state.allowedProfiles || state.allowedProfiles.includes(p);
      btn.disabled = !allowed || state.ws !== null || state.connecting;
    });

    const connected = state.ws !== null && state.ws.readyState === WebSocket.OPEN;
    dom.rootBanner.hidden = !(connected && state.activeProfile === "root");
    dom.vmBanner.hidden = !(connected && state.activeProfile === "vm");
    dom.btnKill.hidden = !connected;
    dom.btnConnect.textContent = connected ? "Reconnect" : "Connect";
    dom.btnConnect.disabled = state.connecting;
    dom.btnLogout.hidden = state.mode !== "standalone" || !state.csrfToken;
  }

  function encodeFrame(tag, payloadBytes) {
    const out = new Uint8Array(1 + payloadBytes.length);
    out[0] = tag;
    out.set(payloadBytes, 1);
    return out;
  }

  function encodeJsonFrame(tag, obj) {
    return encodeFrame(tag, encoder.encode(JSON.stringify(obj)));
  }

  function sendRawFrame(bytes) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(bytes);
    }
  }

  function sendFlowState(pause) {
    if (state.flowPaused === pause) return;
    state.flowPaused = pause;
    dom.flowBadge.hidden = !pause;
    sendRawFrame(new Uint8Array([TAG_FLOW_CONTROL, pause ? FLOW_PAUSE : FLOW_RESUME]));
  }

  function sendResize() {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    const dims = currentDims();
    sendRawFrame(encodeJsonFrame(TAG_RESIZE, dims));
  }

  function resetIdleClock() {
    state.lastActivityMs = Date.now();
    if (state.idleNotice) showNotice("");
  }

  function stopIdleTicker() {
    if (state.idleTimerHandle !== null) {
      clearInterval(state.idleTimerHandle);
      state.idleTimerHandle = null;
    }
    dom.idleReadout.hidden = true;
    dom.idleReadout.textContent = "";
  }

  function startIdleTicker(idleTimeoutSecs, stdinOnlyIdle) {
    stopIdleTicker();
    state.idleTimeoutSecs = idleTimeoutSecs;
    state.stdinOnlyIdle = stdinOnlyIdle;
    resetIdleClock();
    if (!idleTimeoutSecs) return;

    const render = () => {
      const elapsed = Math.floor((Date.now() - state.lastActivityMs) / 1000);
      const rem = Math.max(0, state.idleTimeoutSecs - elapsed);
      const mins = Math.floor(rem / 60);
      const secs = String(rem % 60).padStart(2, "0");
      dom.idleReadout.textContent = "Idle " + mins + ":" + secs;
      dom.idleReadout.hidden = false;
    };
    render();
    state.idleTimerHandle = setInterval(render, 1000);
  }

  // A killed program cannot switch off what it had switched on: the alternate
  // screen, mouse reports, application cursor keys, bracketed paste.
  function resetTerminalModes() {
    const leaveAlternate = term.buffer.active.type === "alternate" ? "\x1b[?1049l" : "";
    term.write(leaveAlternate + "\x1b[?1000l\x1b[?1006l\x1b[!p\x1b[0m");
  }

  function closeExistingSocket() {
    if (state.ws) {
      try {
        state.ws.close(1000, "client reconnect");
      } catch (_) {
        // Ignore already-closed sockets
      }
      state.ws = null;
    }
    state.activeProfile = null;
    state.terminalId = null;
    state.pendingWriteBytes = 0;
    state.flowPaused = false;
    dom.flowBadge.hidden = true;
    stopIdleTicker();
    updateProfileUI();
  }

  function killActiveSession() {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    sendRawFrame(encodeJsonFrame(TAG_CONTROL, { op: "kill_session" }));
  }

  async function requestStepUpDialog(profile) {
    dom.stepupError.hidden = true;
    dom.stepupPassword.value = "";
    document.getElementById("stepup-subtitle").textContent =
      profile === "root"
        ? "Re-enter your password to open a ROOT MAINTENANCE SESSION."
        : "Re-enter your password to launch an isolated KVM MicroVM session.";
    dom.stepupOverlay.hidden = false;
    dom.stepupPassword.focus();

    return new Promise((resolve) => {
      state.pendingStepUpResolve = resolve;
    });
  }

  // `label` goes into the status badge, `text` into the notice bar.
  function failure(label, text) {
    const err = new Error(text);
    err.label = label;
    return err;
  }

  function ticketError(status, error) {
    const text = typeof error === "string" && error ? error : "HTTP status " + status;
    return failure(status === 401 || status === 403 ? "Denied" : "Error", text);
  }

  async function fetchWsTicket(profile) {
    if (state.mode === "standalone") {
      const res = await fetch(standaloneBase + "api/standalone/ws-ticket", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Luci-Rs-Csrf": state.csrfToken || "",
        },
        body: JSON.stringify({ profile }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 401) {
        dom.authOverlay.hidden = false;
        throw failure("Denied", "Please sign in first.");
      }
      if (res.status === 428 && data.step_up_required) {
        const ok = await requestStepUpDialog(profile);
        if (!ok) throw failure("Disconnected", "Cancelled. No session was opened.");
        return fetchWsTicket(profile);
      }
      if (!res.ok || !data.ticket) {
        throw ticketError(res.status, data.error);
      }
      return data.ticket;
    }

    return fetchPluginTicket(profile);
  }

  // --- luci-rs mode: ticket, password and confirmation through the shell ---

  function waitForCsrf() {
    if (state.csrfToken) return Promise.resolve();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        state.csrfWaiter = null;
        reject(failure("Error", "luci-rs did not hand over the session. Open the terminal from the luci-rs menu."));
      }, CSRF_WAIT_MS);
      state.csrfWaiter = () => {
        clearTimeout(timer);
        state.csrfWaiter = null;
        resolve();
      };
    });
  }

  // Puts one question to the shell; resolves when the operator agreed.
  function askShell(type, fields, answerType) {
    return new Promise((resolve, reject) => {
      const finish = (ok, text) => {
        clearTimeout(timer);
        state.shellQuestion = null;
        if (ok) resolve();
        else reject(failure("Disconnected", text));
      };
      const timer = setTimeout(
        () => finish(false, "No answer from luci-rs. Press Connect to try again."),
        SHELL_ANSWER_MS
      );
      state.shellQuestion = {
        answerType,
        profile: fields.profile,
        confirmId: fields.confirm_id || null,
        finish,
      };
      window.parent.postMessage({ type, ...fields }, window.location.origin);
    });
  }

  async function fetchPluginTicket(profile) {
    await waitForCsrf();
    let confirmId = null;
    // Password, confirmation, ticket. One more password round is possible when
    // the first one ran out while the confirmation was open.
    for (let round = 0; round < 5; round += 1) {
      const res = await fetch("/api/plugins/luci-rs-terminal/ws-ticket", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": state.csrfToken,
        },
        body: JSON.stringify({ requested_profile: profile, confirm_id: confirmId }),
      });
      const body = (await res.json().catch(() => null)) || {};
      const result = body.result && typeof body.result === "object" ? body.result : {};
      if (res.ok && typeof result.ticket === "string" && result.ticket) {
        return result.ticket;
      }
      if (res.status === 428 && result.step_up_required) {
        setStatus("Waiting for password", "status-connecting");
        await askShell(
          "luci-rs:plugin:step-up-required",
          { profile },
          "luci-rs:plugin:step-up-verified"
        );
      } else if (res.status === 428 && body.requires_confirm && typeof body.confirm_id === "string") {
        setStatus("Waiting for confirmation", "status-connecting");
        await askShell(
          "luci-rs:plugin:confirm-required",
          { profile, confirm_id: body.confirm_id },
          "luci-rs:plugin:confirmed"
        );
        confirmId = body.confirm_id;
      } else {
        // The shell shows the log-in form if the web session is over.
        if (res.status === 401 || (res.status === 403 && body.error === "invalid CSRF token")) {
          window.parent.postMessage({ type: "luci-rs:plugin:session-ended" }, window.location.origin);
        }
        throw ticketError(res.status, body.error);
      }
      setStatus("Connecting...", "status-connecting");
    }
    throw failure("Denied", "The terminal was not authorized. Press Connect to try again.");
  }

  async function connect() {
    const seq = ++state.connectSeq;
    closeExistingSocket();
    showNotice("");
    state.connecting = true;
    setStatus("Connecting...", "status-connecting");
    updateProfileUI();

    let ticket;
    try {
      ticket = await fetchWsTicket(state.selectedProfile);
    } catch (err) {
      if (seq !== state.connectSeq) return;
      state.connecting = false;
      const label = err.label || "Error"; // no label: fetch itself has failed
      setStatus(label, label === "Disconnected" ? "status-idle" : "status-error");
      showNotice(err.label ? err.message : "The server could not be reached (" + err.message + ").");
      updateProfileUI();
      return;
    }
    if (seq !== state.connectSeq) return;
    state.connecting = false;

    const wsScheme = window.location.protocol === "https:" ? "wss://" : "ws://";
    const wsPath =
      state.mode === "luci-rs" ? "/ws/app/luci-rs-terminal" : standaloneBase + "ws/terminal";
    const ws = new WebSocket(wsScheme + window.location.host + wsPath);
    ws.binaryType = "arraybuffer";
    state.ws = ws;
    let opened = false; // the upgrade was accepted
    let failed = false; // the daemon sent an error frame
    let explained = false; // the notice bar already says why the session ended
    updateProfileUI();

    ws.addEventListener("open", () => {
      if (state.ws !== ws) return;
      opened = true;
      resetTerminalModes();
      fitAddon.fit();
      const dims = currentDims();
      ws.send(
        encodeJsonFrame(TAG_CONTROL, {
          op: "open_session",
          ticket,
          cols: dims.cols,
          rows: dims.rows,
        })
      );
    });

    ws.addEventListener("message", (ev) => {
      if (state.ws !== ws || !(ev.data instanceof ArrayBuffer)) return;
      const bytes = new Uint8Array(ev.data);
      if (bytes.length === 0) return;

      const tag = bytes[0];
      const payload = bytes.subarray(1);

      if (tag === TAG_DATA) {
        if (!state.stdinOnlyIdle) {
          resetIdleClock();
        }
        const chunk = new Uint8Array(payload);
        state.pendingWriteBytes += chunk.length;
        if (state.pendingWriteBytes >= FLOW_HIGH_WATER) {
          sendFlowState(true);
        }
        term.write(chunk, () => {
          state.pendingWriteBytes = Math.max(0, state.pendingWriteBytes - chunk.length);
          if (state.flowPaused && state.pendingWriteBytes <= FLOW_LOW_WATER) {
            sendFlowState(false);
          }
        });
        return;
      }

      if (tag === TAG_CONTROL) {
        let msg;
        try {
          msg = JSON.parse(decoder.decode(payload));
        } catch (_) {
          return;
        }
        if (msg.op === "session_opened") {
          state.terminalId = msg.terminal_id;
          state.activeProfile = msg.profile;
          setStatus("Connected (" + msg.profile + ")", "status-connected");
          updateProfileUI();
          term.focus();
        } else if (msg.op === "error") {
          failed = true;
          explained = true;
          setStatus("Error", "status-error");
          showNotice((msg.code || "error") + ": " + (msg.message || "session rejected"));
        }
        return;
      }

      if (tag === TAG_STATUS) {
        let evObj;
        try {
          evObj = JSON.parse(decoder.decode(payload));
        } catch (_) {
          return;
        }
        if (evObj.event === "ready") {
          state.terminalId = evObj.terminal_id;
          state.activeProfile = evObj.profile;
          startIdleTicker(evObj.idle_timeout_secs, Boolean(evObj.stdin_only_idle));
          setStatus("Connected (" + evObj.profile + ")", "status-connected");
          updateProfileUI();
          term.focus();
        } else if (evObj.event === "idle_warning") {
          showNotice(
            "Session will close due to inactivity in " + evObj.remaining_secs + "s."
          );
          state.idleNotice = true;
        } else if (evObj.event === "closing") {
          const reason = evObj.reason || "closed";
          explained = true;
          term.writeln("\r\n[session closed: " + reason + "]");
          showNotice("Session closed (" + reason + ").");
        } else if (evObj.event === "error") {
          explained = true;
          showNotice((evObj.code || "error") + ": " + (evObj.message || ""));
        }
      }
    });

    // An "error" event is always followed by "close", which tells more.
    ws.addEventListener("close", (ev) => {
      if (state.ws !== ws) return; // a newer connection has taken over
      state.ws = null;
      state.activeProfile = null;
      state.terminalId = null;
      stopIdleTicker();
      if (!opened) {
        setStatus("Connection Error", "status-error");
        showNotice(
          "The connection to the terminal could not be opened. " +
            "The terminal service may not be running, or too many sessions are open."
        );
      } else if (failed) {
        setStatus("Error", "status-error");
      } else {
        setStatus("Disconnected", "status-idle");
        if (!explained) {
          showNotice(ev.reason ? "Connection closed: " + ev.reason + "." : "The connection to the terminal was lost.");
        }
      }
      updateProfileUI();
    });
  }

  // Terminal stdin -> 0x00 framed binary chunks
  term.onData((data) => {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    resetIdleClock();
    const raw = encoder.encode(data);
    for (let offset = 0; offset < raw.length; offset += MAX_DATA_CHUNK) {
      const slice = raw.subarray(offset, offset + MAX_DATA_CHUNK);
      sendRawFrame(encodeFrame(TAG_DATA, slice));
    }
  });

  // Resize observer with debounce
  const ro = new ResizeObserver(() => {
    clearTimeout(state.resizeDebounce);
    state.resizeDebounce = setTimeout(() => {
      fitAddon.fit();
      sendResize();
    }, 60);
  });
  ro.observe(dom.termContainer);

  // Profile pills
  dom.profileButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.disabled) return;
      state.selectedProfile = btn.dataset.profile;
      updateProfileUI();
    });
  });

  dom.btnConnect.addEventListener("click", () => {
    connect();
  });
  dom.btnKill.addEventListener("click", killActiveSession);
  dom.btnBannerKill.addEventListener("click", killActiveSession);
  dom.btnClear.addEventListener("click", () => term.clear());

  dom.btnFontDec.addEventListener("click", () => {
    state.fontSize = clamp(state.fontSize - 1, 10, 24);
    term.options.fontSize = state.fontSize;
    fitAddon.fit();
    sendResize();
  });
  dom.btnFontInc.addEventListener("click", () => {
    state.fontSize = clamp(state.fontSize + 1, 10, 24);
    term.options.fontSize = state.fontSize;
    fitAddon.fit();
    sendResize();
  });

  // Standalone login form
  dom.authForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (dom.authSubmit.disabled) return; // a second click or Enter
    dom.authSubmit.disabled = true;
    dom.authError.hidden = true;
    const username = dom.authUsername.value.trim();
    const password = dom.authPassword.value;
    try {
      const res = await fetch(standaloneBase + "api/standalone/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        dom.authError.textContent = data.error || "Login failed.";
        dom.authError.hidden = false;
        return;
      }
      state.csrfToken = data.csrf;
      state.allowedProfiles = Array.isArray(data.allowed_profiles)
        ? data.allowed_profiles
        : ["diagnostics"];
      if (!state.allowedProfiles.includes(state.selectedProfile) && state.allowedProfiles.length) {
        state.selectedProfile = state.allowedProfiles[0];
      }
      dom.authPassword.value = "";
      dom.authOverlay.hidden = true;
      updateProfileUI();
      connect();
    } catch (_) {
      dom.authError.textContent = "Network error communicating with daemon.";
      dom.authError.hidden = false;
    } finally {
      dom.authSubmit.disabled = false;
    }
  });

  // Standalone step-up form
  function finishStepUp(ok) {
    dom.stepupOverlay.hidden = true;
    dom.stepupPassword.value = "";
    const resolve = state.pendingStepUpResolve;
    state.pendingStepUpResolve = null;
    if (resolve) resolve(ok);
  }

  dom.stepupCancel.addEventListener("click", () => finishStepUp(false));

  dom.stepupForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (dom.stepupSubmit.disabled) return;
    dom.stepupSubmit.disabled = true;
    dom.stepupError.hidden = true;
    const password = dom.stepupPassword.value;
    try {
      const res = await fetch(standaloneBase + "api/standalone/step-up", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Luci-Rs-Csrf": state.csrfToken || "",
        },
        body: JSON.stringify({ password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        dom.stepupError.textContent = data.error || "Step-up failed.";
        dom.stepupError.hidden = false;
        return;
      }
      finishStepUp(true);
    } catch (_) {
      dom.stepupError.textContent = "Network error during step-up.";
      dom.stepupError.hidden = false;
    } finally {
      dom.stepupSubmit.disabled = false;
    }
  });

  dom.btnLogout.addEventListener("click", async () => {
    state.connectSeq += 1; // drops a connect that is still under way
    state.connecting = false;
    finishStepUp(false);
    closeExistingSocket();
    showNotice("");
    setStatus("Disconnected", "status-idle");
    // Not before the output that is still in the queue has been written.
    term.write("", () => term.reset());
    if (state.csrfToken) {
      await fetch(standaloneBase + "api/standalone/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-Luci-Rs-Csrf": state.csrfToken },
      }).catch(() => {});
    }
    state.csrfToken = null;
    state.allowedProfiles = null;
    updateProfileUI();
    dom.authOverlay.hidden = false;
  });

  // Messages from the luci-rs shell (luci-rs mode only)
  window.addEventListener("message", (ev) => {
    if (state.mode !== "luci-rs") return;
    if (ev.origin !== window.location.origin || ev.source !== window.parent) return;
    const msg = ev.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "luci-rs:theme") {
      const root = document.documentElement;
      root.setAttribute("data-theme", THEME_MODES.includes(msg.mode) ? msg.mode : "auto");
      root.setAttribute(
        "data-surface",
        THEME_SURFACES.includes(msg.surface) ? msg.surface : "neutral"
      );
      const colors = msg.colors && typeof msg.colors === "object" ? msg.colors : null;
      for (const [name, property] of Object.entries(THEME_COLORS)) {
        const color = colors && Object.hasOwn(colors, name) ? colors[name] : null;
        if (typeof color === "string" && CSS.supports("color", color)) {
          root.style.setProperty(property, color);
        } else {
          root.style.removeProperty(property);
        }
      }
      root.style.colorScheme = colors ? (msg.dark === true ? "dark" : "light") : "";
      return;
    }
    if (msg.type === "luci-rs:csrf") {
      if (typeof msg.csrf !== "string" || !msg.csrf) return;
      state.csrfToken = msg.csrf;
      if (state.csrfWaiter) state.csrfWaiter();
      return;
    }
    const question = state.shellQuestion;
    if (!question || msg.profile !== question.profile) return;
    if (msg.type === "luci-rs:plugin:cancelled") {
      question.finish(false, "Cancelled. No session was opened.");
    } else if (
      msg.type === question.answerType &&
      (question.confirmId === null || msg.confirm_id === question.confirmId)
    ) {
      question.finish(true);
    }
  });

  updateProfileUI();
  if (state.mode === "standalone") {
    dom.authOverlay.hidden = false;
    dom.authUsername.focus();
  } else {
    term.writeln("Select an isolation profile and click Connect.");
  }
})();
