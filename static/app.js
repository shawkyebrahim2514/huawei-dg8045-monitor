(() => {
  "use strict";

  const state = {
    data: null,
    historyHours: 24,
    deviceFilter: "all",
    deviceSearch: "",
    logFilter: "important",
    logSearch: "",
    wifiFilterDraft: { enabled: false, policy: 0, macs: [] },
    wifiFilterDirty: false,
    busy: false,
    diagBusy: false,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtDuration(sec) {
    if (!sec || sec < 0) return "0m";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  function fmtBytesGB(bytes) {
    const gb = (Number(bytes) || 0) / (1024 ** 3);
    return gb >= 10 ? `${gb.toFixed(1)} GB` : `${gb.toFixed(2)} GB`;
  }

  function fmtRelative(ts) {
    if (!ts) return "Never synced";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
    if (diff < 5) return "Synced just now";
    if (diff < 60) return `Synced ${diff}s ago`;
    if (diff < 3600) return `Synced ${Math.floor(diff / 60)}m ago`;
    return `Synced ${Math.floor(diff / 3600)}h ago`;
  }

  function fmtTimeShort(ts) {
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }

  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $("#toastStack").appendChild(el);
    setTimeout(() => el.remove(), 3800);
  }

  async function apiGet(url) {
    const res = await fetch(url, { cache: "no-store" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function apiPost(url, body = {}) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.payload = data;
      throw err;
    }
    return data;
  }

  const DRIFT_TIPS = {
    wan_trigger: "Controls whether your VDSL PPPoE internet stays permanently connected (AlwaysOn) or disconnects after idle time (OnDemand), which causes ERROR_IDLE_DISCONNECT drops.",
    wan_ipv6: "Your ISP line is IPv4-only. Keeping WAN IPv6 disabled stops the router from staying stuck in 'Connecting' and prevents dual-stack browser delays.",
    lan_dhcp6: "DHCPv6 hands out IPv6 addresses to devices on your home network. Disabled so devices don't get dead local IPv6 addresses with no internet route.",
    lan_radvd: "Router Advertisement (SLAAC) broadcasts IPv6 routes on LAN. Disabled to match your IPv4-only WAN and avoid Happy Eyeballs connection stalls.",
    lan_dns: "Custom DNS (Cloudflare 1.1.1.1 + Google 8.8.8.8) resolves website names faster and more reliably than default ISP DNS during peak evening hours.",
    dhcp_lease: "How long a device keeps its local IP before renewing. 7 days (604800s) keeps home devices steady with minimal DHCP chatter.",
    wifi_channel: "On 2.4 GHz, channels 1, 6, and 11 are the only non-overlapping channels. Locking one prevents Auto-channel from picking overlapping channels (like 7) or hopping mid-day.",
    wifi_bw: "20 MHz width minimizes interference and dropped packets on 2.4 GHz while easily handling your 41 Mbps VDSL line.",
    wifi_mode: "Keep b/g/n on this DG8045 TEDATA firmware — selecting g/n triggers a firmware bug that disables 802.11n and caps all devices at legacy 802.11g (54 Mbps).",
    wps: "Wi-Fi Protected Setup (WPS) is a known security weakness (PIN brute-force). Keeping it Disabled is best practice.",
    firewall: "Built-in SPI firewall with SYN flooding, ICMP flooding, and ARP attack protection enabled to drop unsolicited internet traffic.",
    dmz: "DMZ exposes a local device directly to the public internet without firewall protection. Should remain Disabled unless specifically required.",
  };

  // -------------------- Floating Tooltip Engine --------------------

  let activeTipEl = null;

  function showTooltip(el) {
    const pop = $("#tooltipPopover");
    const title = el.dataset.tipTitle || "";
    const text = el.dataset.tip || "";
    if (!text) return;
    activeTipEl = el;
    pop.innerHTML = `${title ? `<div class="tooltip-popover-title">${esc(title)}</div>` : ""}<div>${esc(text)}</div>`;
    pop.classList.add("visible");

    const rect = el.getBoundingClientRect();
    const popRect = pop.getBoundingClientRect();
    const pad = 12;

    let left = rect.left + rect.width / 2 - popRect.width / 2;
    left = Math.max(pad, Math.min(window.innerWidth - popRect.width - pad, left));

    let top = rect.top - popRect.height - 10;
    if (top < pad) {
      top = rect.bottom + 10;
    }
    if (top + popRect.height > window.innerHeight - pad) {
      top = Math.max(pad, window.innerHeight - popRect.height - pad);
    }

    pop.style.left = `${Math.round(left)}px`;
    pop.style.top = `${Math.round(top)}px`;
  }

  function hideTooltip() {
    activeTipEl = null;
    $("#tooltipPopover")?.classList.remove("visible");
  }

  function initTooltips() {
    document.addEventListener("mouseover", (e) => {
      const tip = e.target.closest(".tip");
      if (tip) showTooltip(tip);
    });
    document.addEventListener("mouseout", (e) => {
      if (e.target.closest(".tip")) hideTooltip();
    });
    document.addEventListener("focusin", (e) => {
      const tip = e.target.closest(".tip");
      if (tip) showTooltip(tip);
    });
    document.addEventListener("focusout", (e) => {
      if (e.target.closest(".tip")) hideTooltip();
    });
    document.addEventListener("click", (e) => {
      const tip = e.target.closest(".tip");
      if (tip) {
        e.preventDefault();
        e.stopPropagation();
        if (activeTipEl === tip) hideTooltip();
        else showTooltip(tip);
      } else if (activeTipEl) {
        hideTooltip();
      }
    });
    window.addEventListener("scroll", hideTooltip, true);
  }

  // -------------------- Modal --------------------

  function openModal(title, html, onMount) {
    $("#modalTitle").textContent = title;
    $("#modalBody").innerHTML = html;
    $("#modalBackdrop").classList.remove("hidden");
    if (onMount) onMount($("#modalBody"));
  }

  function closeModal() {
    $("#modalBackdrop").classList.add("hidden");
    $("#modalBody").innerHTML = "";
  }

  // -------------------- Tabs & Navigation --------------------

  function switchTab(tabName) {
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
  }

  // -------------------- SVG Chart --------------------

  function renderChart(history) {
    const box = $("#throughputChartBox");
    const valid = (history || []).filter((h) => h.ok === 1);
    if (valid.length < 2) {
      box.innerHTML = `<div class="chart-empty">Collecting history… Click <strong>Refresh Now</strong> or wait for the next auto-poll to plot trends.</div>`;
      return;
    }

    const W = 680;
    const H = 210;
    const padL = 42;
    const padR = 40;
    const padT = 16;
    const padB = 26;
    const innerW = W - padL - padR;
    const innerH = H - padT - padB;

    const maxMbps = Math.max(2, ...valid.map((p) => Math.max(p.rx_mbps || 0, p.tx_mbps || 0))) * 1.15;
    const maxDisc = Math.max(5, ...valid.map((p) => p.wifi_discard_pct || 0)) * 1.15;

    const xAt = (i) => padL + (i / (valid.length - 1)) * innerW;
    const yMbps = (v) => padT + innerH - (Math.max(0, v) / maxMbps) * innerH;
    const yDisc = (v) => padT + innerH - (Math.max(0, v) / maxDisc) * innerH;

    const mkPath = (pts) => pts.map((p, i) => `${i === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");

    const rxPts = valid.map((p, i) => [xAt(i), yMbps(p.rx_mbps || 0)]);
    const txPts = valid.map((p, i) => [xAt(i), yMbps(p.tx_mbps || 0)]);
    const dcPts = valid.map((p, i) => [xAt(i), yDisc(p.wifi_discard_pct || 0)]);

    const rxArea = `${mkPath(rxPts)} L${xAt(valid.length - 1).toFixed(1)},${(padT + innerH).toFixed(1)} L${padL},${(padT + innerH).toFixed(1)} Z`;

    const gridLines = [0, 0.25, 0.5, 0.75, 1].map((t) => {
      const y = padT + innerH * (1 - t);
      const lblL = (maxMbps * t).toFixed(1);
      const lblR = `${(maxDisc * t).toFixed(0)}%`;
      return `
        <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(148,163,184,0.12)" stroke-dasharray="3 4"/>
        <text x="${padL - 6}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#64748b" font-size="10">${lblL}</text>
        <text x="${W - padR + 6}" y="${(y + 4).toFixed(1)}" text-anchor="start" fill="#92400e" font-size="10">${lblR}</text>
      `;
    }).join("");

    const labelIdxs = [0, Math.floor((valid.length - 1) / 2), valid.length - 1];
    const xLabels = [...new Set(labelIdxs)].map((idx) => {
      const x = xAt(idx);
      return `<text x="${x.toFixed(1)}" y="${H - 7}" text-anchor="middle" fill="#64748b" font-size="10">${fmtTimeShort(valid[idx].ts)}</text>`;
    }).join("");

    const hoverDots = valid.map((p, i) => {
      const x = xAt(i);
      const y = yMbps(p.rx_mbps || 0);
      const title = `${fmtTimeShort(p.ts)} | ↓ ${(p.rx_mbps || 0).toFixed(2)} Mbps | ↑ ${(p.tx_mbps || 0).toFixed(2)} Mbps | Wi-Fi Discards ${(p.wifi_discard_pct || 0).toFixed(2)}%`;
      return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4" fill="transparent" stroke="transparent"><title>${esc(title)}</title></circle>`;
    }).join("");

    box.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
        <defs>
          <linearGradient id="rxGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.32"/>
            <stop offset="100%" stop-color="#38bdf8" stop-opacity="0.01"/>
          </linearGradient>
        </defs>
        ${gridLines}
        <path d="${rxArea}" fill="url(#rxGrad)"/>
        <path d="${mkPath(rxPts)}" fill="none" stroke="#38bdf8" stroke-width="2.2" stroke-linejoin="round"/>
        <path d="${mkPath(txPts)}" fill="none" stroke="#818cf8" stroke-width="1.8" stroke-linejoin="round"/>
        <path d="${mkPath(dcPts)}" fill="none" stroke="#f59e0b" stroke-width="1.6" stroke-dasharray="5 3" stroke-linejoin="round"/>
        ${xLabels}
        ${hoverDots}
      </svg>
    `;
  }

  // -------------------- Renderers --------------------

  function renderTopbar(d) {
    const { meta, wan, router } = d;
    $("#sidebarModel").textContent = `${router.model || "DG8045"} • ${router.hardware_version || "VER.A"}`;
    $("#sidebarFw").textContent = router.software_version || "—";
    $("#sidebarGw").textContent = (meta.router_url || "").replace(/^https?:\/\//, "");

    const pill = $("#wanStatusPill");
    const statusText = $("#wanStatusText");
    pill.classList.remove("offline", "degraded");
    if (!meta.configured) {
      pill.classList.add("degraded");
      statusText.textContent = "Setup Required";
    } else if (meta.last_attempt_ok === false || wan.status === "Unreachable") {
      pill.classList.add("offline");
      statusText.textContent = "Router Unreachable";
    } else if (wan.status === "Connected") {
      statusText.textContent = "WAN Connected";
    } else {
      pill.classList.add("degraded");
      statusText.textContent = wan.status || "Connecting";
    }

    $("#extIpText").textContent = wan.external_ip || "—";
    $("#syncText").textContent = wan.down_sync_mbps
      ? `${wan.down_sync_mbps.toFixed(1)} ↓ / ${wan.up_sync_mbps.toFixed(1)} ↑ Mbps`
      : "—";

    $("#lastSyncText").textContent = fmtRelative(meta.last_sync_ts);
    $("#pollIntervalSelect").value = String(meta.poll_interval_sec ?? 180);

    const errBanner = $("#errorBanner");
    if (meta.last_error) {
      errBanner.textContent = `Last poll error: ${meta.last_error}`;
      errBanner.classList.remove("hidden");
    } else {
      errBanner.classList.add("hidden");
    }

    const reloadBtn = $("#reloadBtn");
    const reloadLbl = $("#reloadBtnLabel");
    if (meta.polling_now || state.busy) {
      reloadBtn.classList.add("spinning");
      reloadBtn.disabled = true;
      reloadLbl.textContent = "Syncing…";
    } else {
      reloadBtn.classList.remove("spinning");
      reloadBtn.disabled = false;
      reloadLbl.textContent = "Refresh Now";
    }
  }

  function renderOverview(d) {
    const { router, wan, wifi, lan, devices, drift, history, events, logs } = d;

    // KPI 1: Uptime
    $("#kpiDeviceUptime").textContent = fmtDuration(router.device_uptime);
    $("#kpiWanUptime").textContent = fmtDuration(wan.uptime);
    const upBadge = $("#uptimeBadge");
    const dropLogs = (logs || []).filter((l) => l.tag === "drops");
    if (wan.status !== "Connected") {
      upBadge.className = "badge rose";
      upBadge.textContent = wan.status || "Down";
    } else if (router.device_uptime > 0 && router.device_uptime - wan.uptime > 600) {
      upBadge.className = "badge amber";
      upBadge.textContent = "WAN Reconnected";
    } else {
      upBadge.className = "badge emerald";
      upBadge.textContent = "Stable";
    }

    // Badge on sidebar Logs
    const navDrops = $("#navDropsBadge");
    if (dropLogs.length > 0) {
      navDrops.textContent = dropLogs.length;
      navDrops.classList.remove("hidden");
    } else {
      navDrops.classList.add("hidden");
    }

    // KPI 2: Throughput
    $("#kpiRxMbps").textContent = (wan.rx_mbps || 0).toFixed(2);
    $("#kpiTxMbps").textContent = (wan.tx_mbps || 0).toFixed(2);
    $("#kpiTotalTransfer").textContent = `↓ ${fmtBytesGB(wan.rx_bytes)} / ↑ ${fmtBytesGB(wan.tx_bytes)}`;

    // KPI 3: Wi-Fi
    $("#kpiWifiSsid").textContent = wifi.ssid || "—";
    $("#kpiWifiMeta").textContent = `Ch ${wifi.channel_live || wifi.channel_config || "?"} • ${wifi.bandwidth || "?"} MHz • ${wifi.mode || "?"} • ${wifi.power}%`;
    const discBadge = $("#kpiDiscardBadge");
    const dp = Number(wifi.discard_pct || 0);
    discBadge.textContent = `${dp.toFixed(1)}% discard`;
    discBadge.className = `badge ${dp > 8 ? "rose" : dp > 3 ? "amber" : "emerald"}`;

    // KPI 4: Router Load
    const onlineCount = (devices || []).filter((x) => x.active).length;
    $("#navDevicesCount").textContent = onlineCount;
    $("#kpiClientsBadge").textContent = `${onlineCount} online`;
    const cpu = router.cpu_used_pct ?? 0;
    const mem = router.mem?.used_pct ?? 0;
    $("#kpiCpuVal").textContent = router.cpu_used_pct != null ? `${cpu}%` : "—";
    $("#kpiCpuBar").style.width = `${Math.min(100, cpu)}%`;
    $("#kpiMemVal").textContent = router.mem?.used_pct != null ? `${mem}% (${Math.round((router.mem.used_kb || 0) / 1024)} MB)` : "—";
    $("#kpiMemBar").style.width = `${Math.min(100, mem)}%`;

    // Chart
    renderChart(history);

    // Stability Strip
    const strip = $("#stabilityStrip");
    const slice = (history || []).slice(-60);
    if (!slice.length) {
      strip.innerHTML = `<div class="muted small" style="margin:auto">No samples yet</div>`;
    } else {
      strip.innerHTML = slice.map((h) => {
        const cls = !h.ok || h.wan_status !== "Connected" ? "down" : (h.drift_count || 0) > 0 ? "warn" : "";
        const tip = `${fmtTimeShort(h.ts)} • ${h.wan_status || "Unknown"} • Clients: ${h.active_clients ?? 0}`;
        return `<div class="strip-cell ${cls}" title="${esc(tip)}"></div>`;
      }).join("");
    }

    // Watchdog Events
    const evList = $("#watchdogEventsList");
    if (!events || !events.length) {
      evList.innerHTML = `<div class="muted small" style="padding:8px 2px">No drops, reboots, or drift events recorded yet.</div>`;
    } else {
      evList.innerHTML = events.slice(0, 12).map((ev) => `
        <div class="event-row ${esc(ev.severity)}">
          <div>
            <strong>${esc(ev.title)}</strong>
            <div class="muted small">${esc(ev.detail || "")}</div>
          </div>
          <span class="mono muted small">${fmtTimeShort(ev.ts)}</span>
        </div>
      `).join("");
    }

    // Config Drift Guard
    const driftGrid = $("#driftGrid");
    const badFixable = (drift || []).filter((c) => !c.ok && c.fixable);
    $("#fixDriftBtn").classList.toggle("hidden", badFixable.length === 0);
    driftGrid.innerHTML = (drift || []).map((c) => {
      const tipText = DRIFT_TIPS[c.key] || `Expected: ${c.expected}`;
      return `
      <div class="drift-item ${c.ok ? "" : "bad"}">
        <div class="drift-top">
          <span class="label-with-tip">${esc(c.label)} <button type="button" class="tip" data-tip-title="${esc(c.label)}" data-tip="${esc(tipText)}">?</button></span>
          <span class="badge ${c.ok ? "emerald" : "amber"}">${c.ok ? "OK" : "Drifted"}</span>
        </div>
        <div class="drift-actual mono">${esc(c.actual)}</div>
        ${c.ok ? "" : `<div class="small" style="color:#fcd34d">Expected: ${esc(c.expected)}</div>`}
      </div>
    `;
    }).join("");

    // LAN Ports
    $("#lanPoolMeta").textContent = `DHCP ${lan.min_ip} – ${lan.max_ip} • DNS ${lan.dns1 || "Auto"} / ${lan.dns2 || ""}`;
    $("#lanPortsGrid").innerHTML = (lan.ports || []).map((p) => {
      const up = p.status === "Up";
      return `
        <div class="port-box ${up ? "up" : ""}">
          <div class="port-name">${esc(p.name)}</div>
          <div class="port-state">${up ? esc(p.rate + " Mbps") : "No Link"}</div>
        </div>
      `;
    }).join("");
  }

  function renderSignalBars(rssi) {
    if (rssi == null) return `<span class="muted">—</span>`;
    const lvl = rssi >= -50 ? 4 : rssi >= -62 ? 3 : rssi >= -72 ? 2 : 1;
    const cls = lvl >= 3 ? "good" : lvl === 2 ? "mid" : "weak";
    const spans = [1, 2, 3, 4].map((n) => `<span class="${n <= lvl ? "lit" : ""}"></span>`).join("");
    return `<span class="signal-bars ${cls}">${spans}</span><span class="mono small">${rssi} dBm</span>`;
  }

  function renderDevices(d) {
    const q = state.deviceSearch.trim().toLowerCase();
    const list = (d.devices || []).filter((dev) => {
      if (state.deviceFilter === "online" && !dev.active) return false;
      if (state.deviceFilter === "reserved" && !dev.reserved) return false;
      if (state.deviceFilter === "blocked" && !dev.wifi_blocked) return false;
      if (q) {
        const hay = `${dev.label} ${dev.hostname} ${dev.ip} ${dev.mac} ${dev.vendor}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const tbody = $("#devicesTbody");
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="muted" style="text-align:center;padding:24px">No matching devices found.</td></tr>`;
    } else {
      tbody.innerHTML = list.map((dev) => {
        const displayName = dev.label || dev.hostname;
        const subName = dev.label ? `${dev.hostname} • ${dev.vendor || dev.interface}` : (dev.vendor || dev.interface);
        const statusBadges = [
          dev.active ? `<span class="badge emerald">Online</span>` : `<span class="badge slate">Offline</span>`,
          dev.wifi_blocked ? `<span class="badge rose">Wi-Fi Blocked</span>` : "",
          dev.schedules?.length ? `<span class="badge amber">${dev.schedules.length} Schedule</span>` : "",
        ].filter(Boolean).join(" ");

        return `
          <tr>
            <td>
              <div class="dev-name-cell">
                <span class="online-dot ${dev.active ? "on" : ""}"></span>
                <div>
                  <div class="dev-title">${esc(displayName)}</div>
                  <div class="dev-sub">${esc(subName)}</div>
                </div>
              </div>
            </td>
            <td>
              <div class="mono">${esc(dev.ip || dev.reserved_ip || "—")}</div>
              ${dev.reserved ? `<span class="badge sky">Pinned IP</span>` : `<span class="muted small">Dynamic</span>`}
            </td>
            <td>
              <span class="mono clickable" data-copy="${esc(dev.mac)}" title="Click to copy MAC">${esc(dev.mac)}</span>
            </td>
            <td>
              <div>${renderSignalBars(dev.rssi)}</div>
              <div class="muted small">${esc(dev.rate || "—")}${dev.stay_time ? ` • ${fmtDuration(dev.stay_time)}` : ""}${dev.tx_fail_pkt ? ` • ${dev.tx_fail_pkt} fail` : ""}</div>
            </td>
            <td>${statusBadges}</td>
            <td class="right">
              <div class="row-actions">
                <button class="btn btn-ghost btn-sm" data-act="rename" data-mac="${esc(dev.mac)}" data-cur="${esc(dev.label || dev.hostname)}">Rename</button>
                ${
                  dev.reserved
                    ? `<button class="btn btn-ghost btn-sm" data-act="unpin" data-id="${esc(dev.reservation_id)}" data-mac="${esc(dev.mac)}">Unpin IP</button>`
                    : `<button class="btn btn-secondary btn-sm" data-act="pin" data-mac="${esc(dev.mac)}" data-ip="${esc(dev.ip)}">Pin IP</button>`
                }
                <button class="btn ${dev.wifi_blocked ? "btn-amber" : "btn-danger"} btn-sm" data-act="wifiblock" data-mac="${esc(dev.mac)}" data-name="${esc(displayName)}" data-block="${dev.wifi_blocked ? "0" : "1"}">
                  ${dev.wifi_blocked ? "Unblock" : "Block Wi-Fi"}
                </button>
              </div>
            </td>
          </tr>
        `;
      }).join("");
    }

    // Active Static IP Reservations panel
    const resGrid = $("#reservationsGrid");
    const devByMac = Object.fromEntries((d.devices || []).map((x) => [x.mac, x]));
    const reservations = d.lan?.reservations || [];
    if (!reservations.length) {
      resGrid.innerHTML = `<div class="muted small">No static IP reservations configured yet.</div>`;
    } else {
      resGrid.innerHTML = reservations.map((r) => {
        const mac = (r.Chaddr || "").toUpperCase();
        const dev = devByMac[mac];
        const name = dev ? (dev.label || dev.hostname) : "Reserved Device";
        return `
          <div class="res-card">
            <div>
              <div style="font-weight:600">${esc(name)}</div>
              <div class="mono accent-cyan">${esc(r.Yiaddr)}</div>
              <div class="mono muted small">${esc(mac)}</div>
            </div>
            <button class="btn btn-danger btn-sm" data-act="unpin" data-id="${esc(r.ID)}" data-mac="${esc(mac)}">Remove</button>
          </div>
        `;
      }).join("");
    }
  }

  function renderControls(d) {
    // Sync Wi-Fi MAC Filter draft unless user is editing
    const mf = d.wifi?.mac_filter || { enabled: false, policy: 0, macs: [] };
    if (!state.wifiFilterDirty) {
      state.wifiFilterDraft = {
        enabled: !!mf.enabled,
        policy: Number(mf.policy || 0),
        macs: [...(mf.macs || [])],
      };
    }
    const modeStr = !state.wifiFilterDraft.enabled
      ? "disabled"
      : state.wifiFilterDraft.policy === 1
      ? "allowlist"
      : "blocklist";

    const badge = $("#wifiFilterStatusBadge");
    badge.textContent = modeStr === "disabled" ? "Disabled" : modeStr === "allowlist" ? "Allowlist Active" : "Blocklist Active";
    badge.className = `badge ${modeStr === "disabled" ? "slate" : "amber"}`;

    $$("#wifiFilterModeSeg .seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === modeStr));

    const chipBox = $("#wifiFilterMacList");
    if (!state.wifiFilterDraft.macs.length) {
      chipBox.innerHTML = `<span class="muted small">No MAC addresses in list.</span>`;
    } else {
      chipBox.innerHTML = state.wifiFilterDraft.macs.map((mac) => `
        <span class="mac-chip mono">
          ${esc(mac)}
          <button type="button" data-rm-filter-mac="${esc(mac)}" title="Remove">&times;</button>
        </span>
      `).join("");
    }

    // 2.4 GHz Radio Quick-Tune
    if (d.wifi) {
      $("#radioChannel").value = String(d.wifi.channel_config ?? 1);
      $("#radioBandwidth").value = d.wifi.bandwidth === "20/40" ? "20_40" : (d.wifi.bandwidth || "20");
      $("#radioMode").value = d.wifi.mode || "g/n";
      $("#radioPower").value = String(d.wifi.power || 100);
    }

    // Parental Control Schedules
    const schedList = $("#schedulesList");
    const schedules = d.parental?.mac_schedules || [];
    if (!schedules.length) {
      schedList.innerHTML = `<div class="muted small">No internet access schedules configured.</div>`;
    } else {
      schedList.innerHTML = schedules.map((s) => {
        const devs = (s.Devices || []).map((m) => (typeof m === "object" ? m.MACAddress : m)).join(", ");
        return `
          <div class="rule-item">
            <div>
              <strong>${esc(s.RuleName || "Rule")}</strong>
              <span class="badge sky" style="margin-left:6px">${esc(s.DailyFrom || "00:00")} – ${esc(s.DailyTo || "23:59")}</span>
              <div class="mono muted small">${esc(devs || "No devices")}</div>
            </div>
            <button class="btn btn-danger btn-sm" data-del-sched="${esc(s.ID)}">Delete</button>
          </div>
        `;
      }).join("");
    }

    // URL Filters
    const urlList = $("#urlFilterList");
    const urls = d.parental?.url_filters || [];
    if (!urls.length) {
      urlList.innerHTML = `<div class="muted small">No blocked domains configured.</div>`;
    } else {
      urlList.innerHTML = urls.map((u) => `
        <div class="rule-item">
          <div class="mono">${esc(decodeURIComponent(u.URL || ""))}</div>
          <button class="btn btn-danger btn-sm" data-del-url="${esc(u.ID)}">Remove</button>
        </div>
      `).join("");
    }
  }

  function renderLogs(d) {
    const q = state.logSearch.trim().toLowerCase();
    const list = (d.logs || []).filter((entry) => {
      if (state.logFilter === "important" && !entry.important) return false;
      if (state.logFilter === "drops" && entry.tag !== "drops") return false;
      if (state.logFilter === "devices" && entry.tag !== "devices") return false;
      if (state.logFilter === "cwmp" && entry.tag !== "cwmp") return false;
      if (state.logFilter === "security" && entry.tag !== "security") return false;
      if (q && !`${entry.time} ${entry.category} ${entry.message}`.toLowerCase().includes(q)) return false;
      return true;
    });

    const box = $("#logsList");
    if (!list.length) {
      box.innerHTML = `<div class="muted" style="text-align:center;padding:24px">No log entries match this filter.</div>`;
      return;
    }

    box.innerHTML = list.slice(0, 250).map((entry) => {
      const cls = entry.is_reboot_clock ? "reboot" : entry.tag === "drops" ? "drop" : "";
      const tagColor =
        entry.tag === "drops" ? "rose" :
        entry.tag === "cwmp" ? "amber" :
        entry.tag === "devices" ? "sky" :
        entry.tag === "security" ? "slate" : "emerald";
      return `
        <div class="log-row ${cls}">
          <span class="mono muted">${esc(entry.time)}</span>
          <span class="badge ${tagColor}">${esc(entry.tag.toUpperCase())}</span>
          <span class="log-msg">${esc(entry.message)}</span>
        </div>
      `;
    }).join("");
  }

  function renderSettings(d) {
    if (!$("#setRouterUrl").matches(":focus")) $("#setRouterUrl").value = d.meta.router_url || "https://192.168.1.1";
    if (!$("#setUsername").matches(":focus")) $("#setUsername").value = d.meta.username || "admin";
    $("#setPollInterval").value = String(d.meta.poll_interval_sec ?? 180);
  }

  function renderDiagnostics(d) {
    const diag = d.diagnostics;
    const btn = $("#runDiagBtn");
    const lbl = $("#runDiagLabel");
    if (state.diagBusy || d.meta?.diag_running) {
      btn.classList.add("spinning");
      btn.disabled = true;
      lbl.textContent = "Testing (~6s)…";
    } else {
      btn.classList.remove("spinning");
      btn.disabled = false;
      lbl.textContent = "Run Health Test";
    }

    const navBadge = $("#navDiagBadge");
    if (!diag) {
      navBadge.classList.add("hidden");
      return;
    }

    const gMap = {
      healthy: { cls: "emerald", txt: "All Healthy", short: "OK" },
      warning: { cls: "amber", txt: "Minor Warnings", short: "!" },
      critical: { cls: "rose", txt: "Issues Detected", short: "!!" },
    };
    const g = gMap[diag.grade] || gMap.warning;
    const gradeBadge = $("#diagGradeBadge");
    gradeBadge.className = `badge ${g.cls}`;
    gradeBadge.textContent = g.txt;

    navBadge.textContent = g.short;
    navBadge.className = `nav-badge ${diag.grade === "critical" ? "warn" : ""}`;

    $("#diagLastRunText").textContent = `Last tested ${fmtRelative(diag.ts).replace("Synced ", "")} • ${new Date(diag.ts * 1000).toLocaleTimeString()}`;

    // Findings
    $("#diagFindingsList").innerHTML = (diag.findings || []).map((f) => `
      <div class="finding-row ${esc(f.severity)}">
        <span class="badge ${f.severity === "ok" ? "emerald" : f.severity === "warning" ? "amber" : "rose"}">${f.severity === "ok" ? "PASS" : f.severity === "warning" ? "WARN" : "FAIL"}</span>
        <span>${esc(f.text)}</span>
      </div>
    `).join("");

    // Router Ping
    const rp = diag.router_ping || {};
    $("#diagRouterAvg").textContent = rp.avg_ms != null ? `${rp.avg_ms} ms` : "Timeout";
    $("#diagRouterMeta").textContent = rp.avg_ms != null ? `Min ${rp.min_ms} • Max ${rp.max_ms} • Jitter ${rp.jitter_ms} ms` : "No reply";
    const rLoss = $("#diagRouterLoss");
    rLoss.textContent = `${rp.loss_pct ?? 100}% loss`;
    rLoss.className = `badge ${(rp.loss_pct || 0) > 0 || (rp.avg_ms || 999) > 25 ? "rose" : (rp.avg_ms || 0) > 8 ? "amber" : "emerald"}`;

    // Internet Ping
    const ip = diag.internet_ping || {};
    $("#diagInetAvg").textContent = ip.avg_ms != null ? `${ip.avg_ms} ms` : "Timeout";
    $("#diagInetMeta").textContent = ip.avg_ms != null ? `Min ${ip.min_ms} • Max ${ip.max_ms} • Jitter ${ip.jitter_ms} ms` : "No reply";
    const iLoss = $("#diagInetLoss");
    iLoss.textContent = `${ip.loss_pct ?? 100}% loss`;
    iLoss.className = `badge ${(ip.loss_pct || 0) > 0 || (ip.avg_ms || 999) > 120 ? "rose" : (ip.avg_ms || 0) > 75 ? "amber" : "emerald"}`;

    // Wi-Fi Link
    const wl = diag.wifi_link || {};
    const isLegacy = (wl.radio_type || "").includes("802.11g") || (wl.radio_type || "").includes("802.11b");
    const wr = $("#diagWifiRadio");
    wr.textContent = wl.radio_type || "—";
    wr.className = `badge ${isLegacy ? "rose" : "emerald"}`;
    $("#diagWifiRate").textContent = wl.rx_mbps != null ? `${wl.rx_mbps} ↓ / ${wl.tx_mbps} ↑ Mbps` : "—";
    $("#diagWifiSub").textContent = `Ch ${wl.channel ?? "?"} • Signal ${wl.signal_pct ?? "?"}% • RSSI ${wl.rssi ?? "?"} dBm`;

    // DNS
    const dns = diag.dns || {};
    const ds = $("#diagDnsStatus");
    ds.textContent = dns.using_custom_dns ? "Custom DNS" : "Router/ISP DNS";
    ds.className = `badge ${dns.using_custom_dns ? "emerald" : "amber"}`;
    $("#diagDnsAvg").textContent = dns.avg_ms != null ? `${dns.avg_ms} ms` : "Failed";
    $("#diagDnsServers").textContent = (dns.active_servers || []).join(", ") || "None detected";

    // Channel Congestion Grid
    const scan = diag.channel_scan || {};
    const curCh = wl.channel || d.wifi?.channel_live;
    const bestCh = scan.best_channel;
    $("#diagScanSummary").textContent = `Found ${scan.total_24ghz_neighbors ?? 0} nearby 2.4 GHz networks • Cleanest non-overlapping channel: Ch ${bestCh ?? "?"}`;

    const bestBtn = $("#applyBestChBtn");
    if (bestCh && curCh && bestCh !== curCh) {
      bestBtn.textContent = `Switch Router to Ch ${bestCh}`;
      bestBtn.dataset.ch = String(bestCh);
      bestBtn.classList.remove("hidden");
    } else {
      bestBtn.classList.add("hidden");
    }

    $("#diagChannelsGrid").innerHTML = (scan.channels || []).map((c) => {
      const isCur = c.channel === curCh;
      const barCls = c.congestion_pct >= 75 ? "rose" : c.congestion_pct >= 45 ? "amber" : "emerald";
      return `
        <div class="ch-card ${c.recommended ? "recommended" : ""} ${isCur ? "current" : ""}">
          <div class="ch-head">
            <strong>Channel ${c.channel}</strong>
            <div>
              ${isCur ? `<span class="badge sky">Current</span>` : ""}
              ${c.recommended ? `<span class="badge emerald">Best</span>` : ""}
            </div>
          </div>
          <div class="gauge-head">
            <span>Congestion Score</span>
            <span class="mono">${c.congestion_pct}% (${c.score})</span>
          </div>
          <div class="bar"><div class="bar-fill ${barCls}" style="width:${c.congestion_pct}%"></div></div>
          <div class="small muted">
            Direct: <strong>${c.direct_count}</strong> • Overlapping: <strong>${c.overlap_count}</strong>
            ${c.loudest_ssid ? `<br/>Loudest: ${esc(c.loudest_ssid)} (${c.loudest_signal}%)` : "<br/>No direct co-channel APs"}
          </div>
          ${
            !isCur
              ? `<button class="btn btn-ghost btn-sm" data-switch-ch="${c.channel}">Use Channel ${c.channel}</button>`
              : ""
          }
        </div>
      `;
    }).join("");

    // Neighbor table
    const nBody = $("#diagNeighborsTbody");
    const neighbors = scan.neighbors || [];
    if (!neighbors.length) {
      nBody.innerHTML = `<tr><td colspan="6" class="muted" style="text-align:center;padding:18px">No neighboring 2.4 GHz networks detected.</td></tr>`;
    } else {
      nBody.innerHTML = neighbors.map((n) => `
        <tr>
          <td><strong>${esc(n.ssid)}</strong></td>
          <td><span class="badge ${n.channel === curCh ? "amber" : "slate"}">Ch ${n.channel}</span></td>
          <td class="mono">${n.signal_pct}%</td>
          <td class="small muted">${esc(n.radio_type || "—")}</td>
          <td class="mono small">${n.utilization_pct != null ? `${n.utilization_pct}% busy` : "—"}</td>
          <td class="mono small muted">${esc(n.bssid)}</td>
        </tr>
      `).join("");
    }
  }

  function renderAll() {
    if (!state.data) return;
    renderTopbar(state.data);
    renderOverview(state.data);
    renderDevices(state.data);
    renderControls(state.data);
    renderDiagnostics(state.data);
    renderLogs(state.data);
    renderSettings(state.data);
  }

  async function fetchState() {
    try {
      const data = await apiGet(`/api/state?hours=${state.historyHours}`);
      state.data = data;
      renderAll();
    } catch (err) {
      console.error("Failed to fetch state:", err);
    }
  }

  async function triggerManualPoll() {
    if (state.busy) return;
    state.busy = true;
    renderAll();
    try {
      await apiPost("/api/poll");
      state.wifiFilterDirty = false;
      toast("Router synced successfully");
      await fetchState();
    } catch (err) {
      toast(err.message, "err");
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  // -------------------- Device Modals & Actions --------------------

  function suggestFreeIp(currentIp) {
    const reserved = new Set(state.data?.lan?.reserved_ips || []);
    if (currentIp && !reserved.has(currentIp)) return currentIp;
    const base = (state.data?.lan?.min_ip || "192.168.1.2").split(".").slice(0, 3).join(".");
    for (let i = 2; i <= 65; i++) {
      const cand = `${base}.${i}`;
      if (!reserved.has(cand)) return cand;
    }
    return currentIp || `${base}.20`;
  }

  function openPinIpModal(mac = "", currentIp = "") {
    const suggested = suggestFreeIp(currentIp);
    openModal(
      "Pin Static IP Address",
      `
        <label class="field">
          <span>Device MAC Address</span>
          <input type="text" class="input mono" id="pinMac" value="${esc(mac)}" placeholder="AA:BB:CC:DD:EE:FF" />
        </label>
        <label class="field">
          <span>Reserved IP Address (Pool: ${esc(state.data?.lan?.min_ip)} – ${esc(state.data?.lan?.max_ip)})</span>
          <input type="text" class="input mono" id="pinIp" value="${esc(suggested)}" placeholder="192.168.1.20" />
        </label>
        <div class="modal-actions">
          <button class="btn btn-ghost" id="mCancel">Cancel</button>
          <button class="btn btn-primary" id="mConfirm">Save Reservation</button>
        </div>
      `,
      (body) => {
        body.querySelector("#mCancel").onclick = closeModal;
        body.querySelector("#mConfirm").onclick = async () => {
          const m = body.querySelector("#pinMac").value.trim().toUpperCase();
          const ip = body.querySelector("#pinIp").value.trim();
          if (!m || !ip) return toast("MAC and IP are required", "err");
          closeModal();
          await runControl("/api/controls/static-ip/add", { mac: m, ip }, `Pinned ${m} → ${ip}`);
        };
      }
    );
  }

  function openRenameModal(mac, currentName) {
    openModal(
      "Rename Device",
      `
        <p class="muted small">Assign a friendly local label for <span class="mono">${esc(mac)}</span>.</p>
        <label class="field">
          <span>Display Label</span>
          <input type="text" class="input" id="renInput" value="${esc(currentName)}" placeholder="e.g. Living Room TV" />
        </label>
        <div class="modal-actions">
          <button class="btn btn-ghost" id="mCancel">Cancel</button>
          <button class="btn btn-primary" id="mConfirm">Save Label</button>
        </div>
      `,
      (body) => {
        body.querySelector("#mCancel").onclick = closeModal;
        body.querySelector("#mConfirm").onclick = async () => {
          const label = body.querySelector("#renInput").value.trim();
          closeModal();
          try {
            await apiPost("/api/controls/device-label", { mac, label });
            toast("Device label updated");
            await fetchState();
          } catch (err) {
            toast(err.message, "err");
          }
        };
      }
    );
  }

  function openScheduleModal() {
    const devOpts = (state.data?.devices || []).map(
      (dev) => `<option value="${esc(dev.mac)}">${esc(dev.label || dev.hostname)} (${esc(dev.mac)})</option>`
    ).join("");
    openModal(
      "New Internet Access Schedule",
      `
        <label class="field">
          <span>Rule Name</span>
          <input type="text" class="input" id="scName" placeholder="e.g. Kids Night Limit" />
        </label>
        <label class="field">
          <span>Target Device</span>
          <select class="input" id="scMac">${devOpts}</select>
        </label>
        <div class="form-grid">
          <label class="field">
            <span>Daily From</span>
            <input type="time" class="input mono" id="scFrom" value="08:00" />
          </label>
          <label class="field">
            <span>Daily To</span>
            <input type="time" class="input mono" id="scTo" value="23:00" />
          </label>
        </div>
        <div class="modal-actions">
          <button class="btn btn-ghost" id="mCancel">Cancel</button>
          <button class="btn btn-primary" id="mConfirm">Create Schedule</button>
        </div>
      `,
      (body) => {
        body.querySelector("#mCancel").onclick = closeModal;
        body.querySelector("#mConfirm").onclick = async () => {
          const rule_name = body.querySelector("#scName").value.trim() || "Schedule";
          const mac = body.querySelector("#scMac").value;
          const daily_from = body.querySelector("#scFrom").value || "08:00";
          const daily_to = body.querySelector("#scTo").value || "23:00";
          if (!mac) return toast("Select a device", "err");
          closeModal();
          await runControl(
            "/api/controls/mac-schedule/create",
            { rule_name, macs: [mac], daily_from, daily_to },
            `Created schedule "${rule_name}"`
          );
        };
      }
    );
  }

  async function runControl(endpoint, body, successMsg) {
    state.busy = true;
    renderAll();
    try {
      await apiPost(endpoint, body);
      state.wifiFilterDirty = false;
      toast(successMsg);
      await fetchState();
    } catch (err) {
      toast(err.message, "err");
    } finally {
      state.busy = false;
      renderAll();
    }
  }

  // -------------------- Event Bindings --------------------

  function bindEvents() {
    $$(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("#reloadBtn").addEventListener("click", triggerManualPoll);
    $("#modalCloseBtn").addEventListener("click", closeModal);
    $("#modalBackdrop").addEventListener("click", (e) => {
      if (e.target.id === "modalBackdrop") closeModal();
    });

    $("#extIpChip").addEventListener("click", () => {
      const ip = $("#extIpText").textContent;
      if (ip && ip !== "—") {
        navigator.clipboard?.writeText(ip);
        toast(`Copied ${ip}`);
      }
    });

    $("#pollIntervalSelect").addEventListener("change", async (e) => {
      const poll_interval_sec = Number(e.target.value);
      try {
        await apiPost("/api/settings", { poll_interval_sec });
        toast(poll_interval_sec === 0 ? "Auto-polling paused" : `Auto-poll set to every ${poll_interval_sec / 60} min`);
        await fetchState();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $$("#historyRangeSeg .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$("#historyRangeSeg .seg-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.historyHours = Number(btn.dataset.hours);
        fetchState();
      });
    });

    $("#fixDriftBtn").addEventListener("click", () => {
      openModal(
        "Repair Configuration Drift",
        `
          <p class="muted">Re-apply your tuned stability baseline (<strong>AlwaysOn</strong>, IPv6 off, DNS <strong>1.1.1.1 / 8.8.8.8</strong>, 7-day lease, Channel <strong>1</strong> / <strong>20 MHz</strong> / <strong>g/n</strong>)?</p>
          <p class="small muted">SSID and passwords will NOT be changed.</p>
          <div class="modal-actions">
            <button class="btn btn-ghost" id="mCancel">Cancel</button>
            <button class="btn btn-amber" id="mConfirm">Repair Now</button>
          </div>
        `,
        (body) => {
          body.querySelector("#mCancel").onclick = closeModal;
          body.querySelector("#mConfirm").onclick = async () => {
            closeModal();
            await runControl("/api/controls/repair-drift", {}, "Baseline settings restored!");
          };
        }
      );
    });

    // Devices filtering & actions
    $("#deviceSearch").addEventListener("input", (e) => {
      state.deviceSearch = e.target.value;
      renderDevices(state.data);
    });
    $$("#deviceFilterSeg .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$("#deviceFilterSeg .seg-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.deviceFilter = btn.dataset.filter;
        renderDevices(state.data);
      });
    });
    $("#addManualReserveBtn").addEventListener("click", () => openPinIpModal("", ""));

    $("#tab-devices").addEventListener("click", (e) => {
      const copyEl = e.target.closest("[data-copy]");
      if (copyEl) {
        navigator.clipboard?.writeText(copyEl.dataset.copy);
        toast(`Copied ${copyEl.dataset.copy}`);
        return;
      }
      const btn = e.target.closest("[data-act]");
      if (!btn) return;
      const act = btn.dataset.act;
      if (act === "rename") {
        openRenameModal(btn.dataset.mac, btn.dataset.cur);
      } else if (act === "pin") {
        openPinIpModal(btn.dataset.mac, btn.dataset.ip);
      } else if (act === "unpin") {
        runControl("/api/controls/static-ip/delete", { id: btn.dataset.id }, `Removed static IP for ${btn.dataset.mac}`);
      } else if (act === "wifiblock") {
        const block = btn.dataset.block === "1";
        const mac = btn.dataset.mac;
        const name = btn.dataset.name;
        openModal(
          block ? "Block Device from Wi-Fi" : "Unblock Device",
          `
            <p>${block ? `Block <strong>${esc(name)}</strong> (<span class="mono">${esc(mac)}</span>) from connecting to Wi-Fi?` : `Allow <strong>${esc(name)}</strong> (<span class="mono">${esc(mac)}</span>) back onto Wi-Fi?`}</p>
            ${block ? `<p class="small" style="color:#fda4af">Caution: make sure this is not the PC/laptop you are currently using, or you will disconnect yourself from Wi-Fi.</p>` : ""}
            <div class="modal-actions">
              <button class="btn btn-ghost" id="mCancel">Cancel</button>
              <button class="btn ${block ? "btn-danger" : "btn-primary"}" id="mConfirm">${block ? "Block Wi-Fi" : "Unblock"}</button>
            </div>
          `,
          (body) => {
            body.querySelector("#mCancel").onclick = closeModal;
            body.querySelector("#mConfirm").onclick = async () => {
              closeModal();
              await runControl("/api/controls/wifi-block", { mac, block }, block ? `Blocked ${name}` : `Unblocked ${name}`);
            };
          }
        );
      }
    });

    // Wi-Fi MAC Filter Mode editor
    $$("#wifiFilterModeSeg .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.wifiFilterDirty = true;
        const m = btn.dataset.mode;
        if (m === "disabled") {
          state.wifiFilterDraft.enabled = false;
        } else if (m === "blocklist") {
          state.wifiFilterDraft.enabled = true;
          state.wifiFilterDraft.policy = 0;
        } else {
          state.wifiFilterDraft.enabled = true;
          state.wifiFilterDraft.policy = 1;
        }
        renderControls(state.data);
      });
    });

    $("#wifiFilterMacList").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-rm-filter-mac]");
      if (!btn) return;
      state.wifiFilterDirty = true;
      state.wifiFilterDraft.macs = state.wifiFilterDraft.macs.filter((m) => m !== btn.dataset.rmFilterMac);
      renderControls(state.data);
    });

    $("#wifiFilterAddMacBtn").addEventListener("click", () => {
      const inp = $("#wifiFilterMacInput");
      const mac = inp.value.trim().toUpperCase();
      if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac)) {
        return toast("Enter a valid MAC (AA:BB:CC:DD:EE:FF)", "err");
      }
      state.wifiFilterDirty = true;
      if (!state.wifiFilterDraft.macs.includes(mac)) state.wifiFilterDraft.macs.push(mac);
      inp.value = "";
      renderControls(state.data);
    });

    $("#wifiFilterSaveBtn").addEventListener("click", () => {
      runControl(
        "/api/controls/wifi-filter-mode",
        state.wifiFilterDraft,
        "Saved Wi-Fi MAC filter settings"
      );
    });

    // 2.4 GHz Radio Quick-Tune
    $("#saveRadioBtn").addEventListener("click", () => {
      const payload = {
        channel: Number($("#radioChannel").value),
        bandwidth: $("#radioBandwidth").value,
        mode: $("#radioMode").value,
        power: Number($("#radioPower").value),
      };
      runControl("/api/controls/wifi-radio", payload, "Updated 2.4 GHz Wi-Fi radio settings");
    });

    // Schedules & URL Filters
    $("#newScheduleBtn").addEventListener("click", openScheduleModal);
    $("#schedulesList").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-del-sched]");
      if (!btn) return;
      runControl("/api/controls/mac-schedule/delete", { id: btn.dataset.delSched }, "Deleted schedule");
    });

    $("#addUrlFilterBtn").addEventListener("click", () => {
      const inp = $("#urlFilterInput");
      const url = inp.value.trim();
      if (!url) return toast("Enter a domain or URL to block", "err");
      inp.value = "";
      runControl("/api/controls/url-filter/add", { url }, `Blocked ${url}`);
    });
    $("#urlFilterList").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-del-url]");
      if (!btn) return;
      runControl("/api/controls/url-filter/delete", { id: btn.dataset.delUrl }, "Removed URL filter");
    });

    // Diagnostics Health Test
    $("#runDiagBtn").addEventListener("click", async () => {
      if (state.diagBusy) return;
      state.diagBusy = true;
      renderAll();
      try {
        await apiPost("/api/diagnostics/run", {});
        toast("Health test completed");
        await fetchState();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        state.diagBusy = false;
        renderAll();
      }
    });

    $("#applyBestChBtn").addEventListener("click", (e) => {
      const ch = Number(e.currentTarget.dataset.ch);
      if (!ch) return;
      runControl(
        "/api/controls/wifi-radio",
        { channel: ch, bandwidth: "20", mode: "b/g/n", power: 100 },
        `Switched 2.4 GHz Wi-Fi to Channel ${ch} (b/g/n, 20 MHz)`
      );
    });

    $("#diagChannelsGrid").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-switch-ch]");
      if (!btn) return;
      const ch = Number(btn.dataset.switchCh);
      runControl(
        "/api/controls/wifi-radio",
        { channel: ch, bandwidth: "20", mode: "b/g/n", power: 100 },
        `Switched 2.4 GHz Wi-Fi to Channel ${ch} (b/g/n, 20 MHz)`
      );
    });

    // Logs
    $("#logSearch").addEventListener("input", (e) => {
      state.logSearch = e.target.value;
      renderLogs(state.data);
    });
    $$("#logFilterSeg .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$("#logFilterSeg .seg-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.logFilter = btn.dataset.logfilter;
        renderLogs(state.data);
      });
    });

    // Settings
    $("#settingsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = {
        router_url: $("#setRouterUrl").value.trim(),
        username: $("#setUsername").value.trim(),
        poll_interval_sec: Number($("#setPollInterval").value),
        test_now: true,
      };
      const pw = $("#setPassword").value;
      if (pw) body.password = pw;
      state.busy = true;
      renderAll();
      try {
        const res = await apiPost("/api/settings", body);
        $("#setPassword").value = "";
        toast(res.ok ? "Settings saved & router connected!" : "Saved, but router test failed", res.ok ? "ok" : "err");
        await fetchState();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        state.busy = false;
        renderAll();
      }
    });
  }

  // -------------------- Boot --------------------

  initTooltips();
  bindEvents();
  fetchState();

  // Refresh cached UI state every 15s (does NOT hit router; router polls on its own schedule)
  setInterval(fetchState, 15000);

  // Tick relative "Synced Xs ago" label every second
  setInterval(() => {
    if (state.data?.meta?.last_sync_ts) {
      $("#lastSyncText").textContent = fmtRelative(state.data.meta.last_sync_ts);
    }
  }, 1000);
})();
