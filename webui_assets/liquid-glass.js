/* ==========================================================================
 * Liquid Glass Interactive Component Runtime for hfsync
 * - Custom GlassSelect (replaces all native <select> with floating glass popovers
 *   and gliding hover indicator pill, keyboard navigation & animated checkmarks)
 * - Custom GlassDropdownMenu (floating action & theme menus)
 * - Sliding GlassTabs with magnifying mid-flight pill morph
 * - Bulletproof HTTP + HTTPS copyToClipboard with GlassSwap button feedback
 * - Pointer-tracking Fresnel caustic glare & Stacked Toasts
 * ========================================================================== */

(function () {
  "use strict";

  const CHECK_SVG =
    '<svg class="lg-check-icon glass-draw" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 13l4 4L19 7"/></svg>';
  const CHEVRON_SVG =
    '<svg class="lg-select-chevron" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>';

  function escapeHtml(s) {
    return String(s ?? "").replace(/[&<>"']/g, (m) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[m]));
  }

  // --------------------------------------------------------------------------
  // Pointer-tracking caustic sheen on all .lg-surface elements
  // --------------------------------------------------------------------------
  document.addEventListener("pointermove", (e) => {
    const el = e.target.closest(".lg-surface");
    if (!el) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty("--mx", `${e.clientX - rect.left}px`);
    el.style.setProperty("--my", `${e.clientY - rect.top}px`);
  }, { passive: true });

  // --------------------------------------------------------------------------
  // Theme Engine (synced across / and /bitcomet via localStorage)
  // --------------------------------------------------------------------------
  const LG_THEMES = [
    { id: "aurora",   label: "Aurora Dark",  desc: "流光深色液态玻璃" },
    { id: "obsidian", label: "Obsidian",     desc: "极简暗夜 (#08090a)" },
    { id: "tahoe",    label: "Tahoe Blue",   desc: "macOS Tahoe 蔚蓝" },
    { id: "light",    label: "Light Frosted",desc: "浅色磨砂 (#fbfbfc)" },
  ];

  function getTheme() {
    const saved = localStorage.getItem("hfsync_theme") || "aurora";
    return LG_THEMES.some((t) => t.id === saved) ? saved : "aurora";
  }

  function setTheme(id) {
    const valid = LG_THEMES.some((t) => t.id === id) ? id : "aurora";
    document.documentElement.setAttribute("data-theme", valid);
    localStorage.setItem("hfsync_theme", valid);
    const lbl = document.getElementById("themeLabel");
    if (lbl) {
      const found = LG_THEMES.find((t) => t.id === valid);
      lbl.textContent = found ? found.label : valid;
    }
  }
  setTheme(getTheme());

  // --------------------------------------------------------------------------
  // Stacked Liquid Glass Toasts
  // --------------------------------------------------------------------------
  function ensureToastStack() {
    let stack = document.getElementById("lgToastStack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "lgToastStack";
      stack.className = "lg-toast-stack";
      document.body.appendChild(stack);
    }
    return stack;
  }

  function toast(msg, type = "ok") {
    const stack = ensureToastStack();
    const el = document.createElement("div");
    el.className = `lg-toast ${type}`;
    const icon = type === "ok"
      ? '<svg class="glass-draw" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--success)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M5 13l4 4L19 7"/></svg>'
      : '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--danger)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v4m0 4h.01"/></svg>';
    el.innerHTML = `${icon}<span>${escapeHtml(msg)}</span>`;
    stack.appendChild(el);
    while (stack.children.length > 4) {
      stack.firstElementChild.remove();
    }
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(8px) scale(0.95)";
      setTimeout(() => el.remove(), 260);
    }, 3400);
  }

  // --------------------------------------------------------------------------
  // Bulletproof Clipboard Copy (works on BOTH HTTP & HTTPS!) + GlassSwap feedback
  // --------------------------------------------------------------------------
  function fallbackCopy(text) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "0";
    ta.style.left = "-9999px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try { ta.setSelectionRange(0, text.length); } catch (_) {}
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  async function copyText(text, btnEl = null, successMsg = "已复制到剪贴板") {
    const str = String(text ?? "");
    if (!str) {
      toast("当前内容为空，无法复制", "err");
      return false;
    }
    let copied = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(str);
        copied = true;
      } else {
        copied = fallbackCopy(str);
      }
    } catch (_) {
      copied = fallbackCopy(str);
    }

    if (!copied) {
      toast("浏览器阻止了自动复制，请手动选中复制", "err");
      return false;
    }

    if (btnEl) {
      if (!btnEl.dataset.origHtml) btnEl.dataset.origHtml = btnEl.innerHTML;
      clearTimeout(Number(btnEl.dataset.copyTimer || 0));
      btnEl.classList.add("success-flash");
      btnEl.innerHTML = `<span class="glass-in" style="display:inline-flex;align-items:center;gap:5px;">${CHECK_SVG}已复制</span>`;
      const tid = setTimeout(() => {
        btnEl.classList.remove("success-flash");
        btnEl.innerHTML = `<span class="glass-in" style="display:inline-flex;align-items:center;gap:5px;">${btnEl.dataset.origHtml}</span>`;
      }, 1700);
      btnEl.dataset.copyTimer = String(tid);
    }
    if (successMsg) toast(successMsg, "ok");
    return true;
  }

  // --------------------------------------------------------------------------
  // Sliding Liquid Glass Tabs (/docs/tabs)
  // --------------------------------------------------------------------------
  function moveTabThumb(container, thumb, animateMorph = false) {
    if (!container || !thumb) return;
    const active = container.querySelector(".lg-tab.active");
    if (!active) return;
    const w = active.offsetWidth;
    if (w === 0) return;
    if (animateMorph) {
      container.setAttribute("data-glass-moving", "true");
      clearTimeout(Number(container.dataset.morphTimer || 0));
      container.dataset.morphTimer = String(setTimeout(() => {
        container.removeAttribute("data-glass-moving");
      }, 280));
    }
    thumb.style.width = `${w}px`;
    thumb.style.transform = `translateX(${active.offsetLeft - 5}px)`;
  }

  function initTabs(containerId, onChange) {
    const container = document.getElementById(containerId);
    if (!container) return;
    let thumb = container.querySelector(".lg-tabs-thumb");
    if (!thumb) {
      thumb = document.createElement("div");
      thumb.className = "lg-tabs-thumb";
      container.prepend(thumb);
    }
    container.querySelectorAll(".lg-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.classList.contains("active")) return;
        container.querySelectorAll(".lg-tab").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        moveTabThumb(container, thumb, true);
        if (onChange) onChange(btn);
      });
    });
    requestAnimationFrame(() => moveTabThumb(container, thumb, false));
    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(() => moveTabThumb(container, thumb, false));
      ro.observe(container);
      container.querySelectorAll(".lg-tab").forEach((b) => ro.observe(b));
    }
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => moveTabThumb(container, thumb, false));
    }
    window.addEventListener("resize", () => moveTabThumb(container, thumb, false));
    window.addEventListener("orientationchange", () => setTimeout(() => moveTabThumb(container, thumb, false), 150));
    return () => requestAnimationFrame(() => moveTabThumb(container, thumb, false));
  }

  // --------------------------------------------------------------------------
  // Shared Floating Glass Menu Popover Engine (for GlassSelect & GlassDropdownMenu)
  // --------------------------------------------------------------------------
  let activePopover = null;

  function closeActivePopover() {
    if (!activePopover) return;
    const { popover, trigger, cleanup } = activePopover;
    activePopover = null;
    if (trigger) trigger.setAttribute("aria-expanded", "false");
    if (cleanup) cleanup();
    popover.remove();
  }

  function openMenuPopover(trigger, items, { minWidth = 220, align = "left", onSelect }) {
    if (activePopover && activePopover.trigger === trigger) {
      closeActivePopover();
      return;
    }
    closeActivePopover();

    const popover = document.createElement("div");
    popover.className = "lg-menu-popover";
    popover.setAttribute("role", "listbox");

    const inner = document.createElement("div");
    inner.className = "lg-menu-inner";

    const hl = document.createElement("div");
    hl.className = "lg-menu-hl";
    inner.appendChild(hl);

    const itemEls = [];
    items.forEach((it) => {
      if (it.type === "separator") {
        const sep = document.createElement("div");
        sep.className = "lg-menu-sep";
        inner.appendChild(sep);
        return;
      }
      if (it.type === "label") {
        const lbl = document.createElement("div");
        lbl.className = "lg-menu-label";
        lbl.textContent = it.label;
        inner.appendChild(lbl);
        return;
      }
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `lg-menu-item${it.danger ? " danger" : ""}`;
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", it.selected ? "true" : "false");
      btn.innerHTML = `<span style="display:flex;flex-direction:column;gap:1px;min-width:0;flex:1;"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(it.label)}</span>${it.desc ? `<span style="font-size:11px;color:var(--muted-foreground);">${escapeHtml(it.desc)}</span>` : ""}</span>${it.selected ? CHECK_SVG : ""}`;

      const moveHlTo = () => {
        hl.style.opacity = "1";
        hl.style.height = `${btn.offsetHeight}px`;
        hl.style.transform = `translateY(${btn.offsetTop}px)`;
      };
      btn.addEventListener("pointerenter", moveHlTo);
      btn.addEventListener("focus", moveHlTo);
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        closeActivePopover();
        if (onSelect) onSelect(it);
      });
      inner.appendChild(btn);
      itemEls.push({ btn, item: it, moveHlTo });
    });

    popover.appendChild(inner);
    document.body.appendChild(popover);

    // Position smartly (flip upward if near bottom edge, always clamp to viewport)
    const tRect = trigger.getBoundingClientRect();
    const maxAllowedW = window.innerWidth - 24;
    const width = Math.min(maxAllowedW, Math.max(minWidth, tRect.width));
    popover.style.width = `${width}px`;
    const pRect = popover.getBoundingClientRect();
    const spaceBelow = window.innerHeight - tRect.bottom - 16;
    const spaceAbove = tRect.top - 16;
    let top = tRect.bottom + 8;
    let placement = "bottom";
    if (spaceBelow < pRect.height && spaceAbove > spaceBelow) {
      top = Math.max(12, tRect.top - pRect.height - 8);
      placement = "top";
    } else if (top + pRect.height > window.innerHeight - 12) {
      top = Math.max(12, window.innerHeight - pRect.height - 12);
    }
    let left = align === "right" ? tRect.right - width : tRect.left;
    left = Math.max(12, Math.min(window.innerWidth - width - 12, left));
    popover.style.top = `${top}px`;
    popover.style.left = `${left}px`;
    popover.setAttribute("data-placement", placement);
    trigger.setAttribute("aria-expanded", "true");

    // Highlight active item initially
    const selectedIdx = itemEls.findIndex((x) => x.item.selected);
    let focusIdx = selectedIdx >= 0 ? selectedIdx : 0;
    if (itemEls[focusIdx]) {
      requestAnimationFrame(() => itemEls[focusIdx].moveHlTo());
    }

    const onDocDown = (e) => {
      if (!popover.contains(e.target) && !trigger.contains(e.target)) {
        closeActivePopover();
      }
    };
    const onKey = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeActivePopover();
        trigger.focus();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        focusIdx = (focusIdx + 1) % itemEls.length;
        itemEls[focusIdx].btn.focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        focusIdx = (focusIdx - 1 + itemEls.length) % itemEls.length;
        itemEls[focusIdx].btn.focus();
      } else if (e.key === "Enter" && document.activeElement && popover.contains(document.activeElement)) {
        e.preventDefault();
        document.activeElement.click();
      }
    };
    const onScrollOrResize = (e) => {
      if (e && e.target && popover.contains(e.target)) return;
      closeActivePopover();
    };

    setTimeout(() => {
      document.addEventListener("pointerdown", onDocDown);
      document.addEventListener("keydown", onKey);
      window.addEventListener("resize", onScrollOrResize);
      window.addEventListener("scroll", onScrollOrResize, true);
    }, 0);

    activePopover = {
      popover,
      trigger,
      cleanup: () => {
        document.removeEventListener("pointerdown", onDocDown);
        document.removeEventListener("keydown", onKey);
        window.removeEventListener("resize", onScrollOrResize);
        window.removeEventListener("scroll", onScrollOrResize, true);
      },
    };
  }

  // --------------------------------------------------------------------------
  // GlassSelect: Auto-upgrades every <select class="lg-select-native">
  // --------------------------------------------------------------------------
  const selectRegistry = new Map();

  function syncGlassSelect(selectEl) {
    const el = typeof selectEl === "string" ? document.getElementById(selectEl) : selectEl;
    if (!el) return;
    const rec = selectRegistry.get(el);
    if (!rec) {
      enhanceSelect(el);
      return;
    }
    const selOpt = el.options[el.selectedIndex] || el.options[0];
    const nextText = selOpt ? selOpt.textContent : "请选择";
    if (rec.valueSpan.textContent !== nextText) {
      rec.valueSpan.classList.remove("glass-in");
      void rec.valueSpan.offsetWidth;
      rec.valueSpan.textContent = nextText;
      rec.valueSpan.classList.add("glass-in");
    }
  }

  function enhanceSelect(selectEl) {
    if (selectRegistry.has(selectEl)) {
      syncGlassSelect(selectEl);
      return;
    }
    selectEl.classList.add("lg-select-native");
    selectEl.tabIndex = -1;

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "lg-select-trigger";
    trigger.setAttribute("role", "combobox");
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");

    const valueSpan = document.createElement("span");
    valueSpan.className = "lg-select-value";
    trigger.appendChild(valueSpan);
    trigger.insertAdjacentHTML("beforeend", CHEVRON_SVG);

    selectEl.insertAdjacentElement("afterend", trigger);
    selectRegistry.set(selectEl, { trigger, valueSpan });
    syncGlassSelect(selectEl);

    trigger.addEventListener("click", (e) => {
      e.preventDefault();
      const items = Array.from(selectEl.options).map((opt) => ({
        value: opt.value,
        label: opt.textContent,
        selected: opt.value === selectEl.value,
      }));
      openMenuPopover(trigger, items, {
        minWidth: trigger.getBoundingClientRect().width,
        align: "left",
        onSelect: (chosen) => {
          selectEl.value = chosen.value;
          syncGlassSelect(selectEl);
          selectEl.dispatchEvent(new Event("change", { bubbles: true }));
        },
      });
    });

    selectEl.addEventListener("change", () => syncGlassSelect(selectEl));
  }

  function enhanceAllSelects() {
    document.querySelectorAll("select").forEach(enhanceSelect);
  }

  function setSelectValue(id, value) {
    const el = document.getElementById(id);
    if (!el) return;
    el.value = value ?? "";
    syncGlassSelect(el);
  }

  // Expose public LiquidGlass API
  window.LiquidGlass = {
    THEMES: LG_THEMES,
    getTheme,
    setTheme,
    toast,
    copyText,
    initTabs,
    moveTabThumb,
    openMenuPopover,
    closeActivePopover,
    enhanceAllSelects,
    syncSelect: syncGlassSelect,
    setSelectValue,
    escapeHtml,
    CHECK_SVG,
  };
})();
