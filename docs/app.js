/*
 * PACTOX Documentation Interactive Behavior
 * Dual-licensed under MIT OR Apache-2.0
 */

(() => {
  const ready = (fn) => {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn, { once: true });
    } else {
      fn();
    }
  };

  function initNav() {
    const header = document.getElementById("top-nav");
    const menu = document.getElementById("site-menu");
    const toggle = document.getElementById("menu-toggle");
    if (!header || !menu || !toggle) return;

    const supportsPopover = "showPopover" in HTMLElement.prototype;
    const wideMq = window.matchMedia("(min-width: 960px)");

    const closeMenu = () => {
      if (supportsPopover && menu.matches(":popover-open")) {
        try {
          menu.hidePopover();
        } catch {
          menu.classList.remove("is-fallback-open");
        }
      } else {
        menu.classList.remove("is-fallback-open");
      }
      toggle.setAttribute("aria-expanded", "false");
    };

    const syncPopoverAttr = () => {
      if (wideMq.matches) {
        closeMenu();
        menu.removeAttribute("popover");
      } else if (supportsPopover) {
        menu.setAttribute("popover", "auto");
      }
    };

    if (!supportsPopover) {
      toggle.addEventListener("click", () => {
        const isOpen = menu.classList.toggle("is-fallback-open");
        toggle.setAttribute("aria-expanded", String(isOpen));
      });
    } else {
      menu.addEventListener("toggle", (event) => {
        const isOpen = event.newState === "open";
        toggle.setAttribute("aria-expanded", String(isOpen));
      });
    }

    menu.addEventListener("click", (event) => {
      if (event.target instanceof Element && event.target.closest("a[href]")) {
        closeMenu();
      }
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeMenu();
    });

    if (typeof wideMq.addEventListener === "function") {
      wideMq.addEventListener("change", syncPopoverAttr);
    } else if (typeof wideMq.addListener === "function") {
      wideMq.addListener(syncPopoverAttr);
    }
    syncPopoverAttr();

    let lastY = window.scrollY;
    let accum = 0;
    let ticking = false;
    const onScroll = () => {
      ticking = false;
      const y = window.scrollY;
      const delta = y - lastY;
      lastY = y;

      const menuOpen =
        (supportsPopover && menu.matches(":popover-open")) ||
        menu.classList.contains("is-fallback-open");

      if (y < 96 || menuOpen || header.contains(document.activeElement)) {
        header.classList.remove("is-nav-hidden");
        accum = 0;
        return;
      }

      if (Math.sign(delta) !== Math.sign(accum)) accum = 0;
      accum += delta;

      if (accum > 10) header.classList.add("is-nav-hidden");
      else if (accum < -10) header.classList.remove("is-nav-hidden");
    };

    window.addEventListener(
      "scroll",
      () => {
        if (!ticking) {
          ticking = true;
          requestAnimationFrame(onScroll);
        }
      },
      { passive: true }
    );

    header.addEventListener("focusin", () => {
      header.classList.remove("is-nav-hidden");
    });
  }

  function legacyCopy(text) {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    area.remove();
    return ok;
  }

  function initCopyButtons() {
    const timers = new WeakMap();

    const copyFromButton = async (btn) => {
      const targetId = btn.getAttribute("commandfor");
      if (!targetId) return;
      const source = document.getElementById(targetId);
      if (!source) return;

      const raw = (source.textContent || "").replace(/^\$\s+/, "").trim();
      let ok = false;

      if (navigator.clipboard && window.isSecureContext) {
        try {
          await navigator.clipboard.writeText(raw);
          ok = true;
        } catch {
          ok = legacyCopy(raw);
        }
      } else {
        ok = legacyCopy(raw);
      }

      const wrap = btn.closest(".copy-control");
      const live = wrap ? wrap.querySelector(".copy-live") : null;
      const label = btn.querySelector("span");

      btn.removeAttribute("data-copied");
      btn.removeAttribute("data-failed");

      if (ok) {
        btn.setAttribute("data-copied", "");
        if (label) label.textContent = "Copied";
        if (live) {
          live.classList.remove("is-error");
          const msg = "Copied";
          live.textContent = live.textContent === msg ? `${msg}\u00A0` : msg;
        }
      } else {
        btn.setAttribute("data-failed", "");
        if (label) label.textContent = "Failed";
        if (live) {
          live.classList.add("is-error");
          const msg = "Copy failed";
          live.textContent = live.textContent === msg ? `${msg}\u00A0` : msg;
        }
      }

      const prev = timers.get(btn);
      if (prev) clearTimeout(prev);
      timers.set(
        btn,
        setTimeout(() => {
          btn.removeAttribute("data-copied");
          btn.removeAttribute("data-failed");
          if (label) label.textContent = "Copy";
          if (live) {
            live.textContent = "";
            live.classList.remove("is-error");
          }
        }, 2000)
      );
    };

    if ("CommandEvent" in window) {
      document.addEventListener(
        "command",
        (event) => {
          if (event.command === "--copy" && event.source instanceof HTMLButtonElement) {
            copyFromButton(event.source);
          }
        },
        true
      );
    } else {
      document.addEventListener("click", (event) => {
        const btn =
          event.target instanceof Element
            ? event.target.closest('button[command="--copy"]')
            : null;
        if (btn instanceof HTMLButtonElement) {
          copyFromButton(btn);
        }
      });
    }
  }

  function initMotionToggle() {
    const hero = document.getElementById("hero");
    const toggle = document.getElementById("motion-toggle");
    if (!hero || !toggle) return;

    const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (prefersReduced) {
      hero.classList.add("is-motion-paused");
      toggle.textContent = "Play motion";
    }

    toggle.addEventListener("click", () => {
      const paused = hero.classList.toggle("is-motion-paused");
      toggle.textContent = paused ? "Play motion" : "Pause motion";
    });
  }

  function initRadarCatalog() {
    const nodes = Array.from(document.querySelectorAll(".radar-node[data-rule-index]"));
    const rows = Array.from(document.querySelectorAll("#rules-table tbody tr[data-rule-index]"));
    const filterButtons = Array.from(document.querySelectorAll("button[data-rule-filter]"));
    const countEl = document.getElementById("rules-count");
    const track = document.querySelector(".radar-track");
    const catalogWrap = document.querySelector(".radar-catalog-wrap");

    const centerKicker = document.getElementById("radar-center-kicker");
    const centerMain = document.getElementById("radar-center-main");
    const spotId = document.getElementById("radar-rule-id");
    const spotFamily = document.getElementById("radar-rule-family");
    const spotSev = document.getElementById("radar-rule-sev");
    const spotDesc = document.getElementById("radar-rule-desc");
    const spotCmd = document.getElementById("radar-rule-cmd");

    if (!nodes.length || !rows.length) return;

    const total = nodes.length;
    let currentFilter = "all";
    let manualLock = false;
    let manualLockY = 0;
    let lastKey = "";

    const setSevBadge = (el, text, sevClass) => {
      if (!el) return;
      el.className = `sev-badge ${sevClass}`;
      el.textContent = text;
    };

    const scrollRowIntoCatalog = (row, { alignBottom = false } = {}) => {
      if (!catalogWrap || !row || row.hidden || row.classList.contains("is-pending")) return;
      if (catalogWrap.scrollHeight <= catalogWrap.clientHeight + 2) return;
      const target = alignBottom
        ? row.offsetTop - catalogWrap.clientHeight + row.offsetHeight + 12
        : row.offsetTop - catalogWrap.clientHeight / 2 + row.offsetHeight / 2;
      catalogWrap.scrollTop = Math.max(0, Math.min(catalogWrap.scrollHeight - catalogWrap.clientHeight, target));
    };

    const setRevealedUpTo = (maxIndex) => {
      rows.forEach((row, i) => {
        const reveal = i <= maxIndex;
        const wasPending = row.classList.contains("is-pending");
        row.classList.toggle("is-pending", !reveal);
        if (reveal && wasPending) {
          row.classList.add("is-revealed");
        } else if (!reveal) {
          row.classList.remove("is-revealed");
        }
      });
    };

    const revealAllRows = () => {
      rows.forEach((row) => {
        row.classList.remove("is-pending", "is-revealed");
      });
    };

    const activateRule = (index, { scrollCatalog = false, progressive = false } = {}) => {
      const node = nodes[index];
      if (!node) return;
      const mode = progressive ? "prog" : "all";
      const key = `rule:${mode}:${index}`;
      if (key === lastKey) return;
      lastKey = key;

      const ruleId = node.getAttribute("data-rule-id") || "";
      const family = node.getAttribute("data-family") || "";
      const sev = node.getAttribute("data-sev") || "";
      const sevClass = node.getAttribute("data-sev-class") || "sev-high";
      const desc = node.getAttribute("data-desc") || "";

      if (centerKicker) {
        centerKicker.textContent = `RULE ${String(index + 1).padStart(2, "0")} / ${total}`;
      }
      if (centerMain) {
        centerMain.textContent = ruleId;
        centerMain.className = `radar-center-main ${sevClass === "sev-crit" ? "is-crit" : sevClass === "sev-med" ? "is-warn" : sevClass === "sev-low" ? "is-pass" : "is-accent"}`;
      }
      if (spotId) spotId.textContent = ruleId;
      if (spotFamily) spotFamily.textContent = family;
      setSevBadge(spotSev, sev, sevClass);
      if (spotDesc) spotDesc.textContent = desc;
      if (spotCmd) spotCmd.textContent = `$ pactox explain ${ruleId}`;

      nodes.forEach((item, i) => {
        item.classList.toggle("is-active", i === index);
        item.classList.toggle("is-passed", progressive ? i < index : true);
        item.classList.toggle("is-crit", i === index && sevClass === "sev-crit");
      });

      if (progressive) {
        setRevealedUpTo(index);
      } else {
        revealAllRows();
      }

      rows.forEach((row, i) => {
        const isCurrent = i === index;
        row.classList.toggle("is-active", isCurrent);
        if (isCurrent && scrollCatalog) scrollRowIntoCatalog(row, { alignBottom: progressive });
      });
    };

    const showComplete = () => {
      if (lastKey === "done") return;
      lastKey = "done";

      if (centerKicker) centerKicker.textContent = `${total} / ${total} VERIFIED`;
      if (centerMain) {
        centerMain.textContent = `ALL ${total} GATES PASS`;
        centerMain.className = "radar-center-main is-pass";
      }
      if (spotId) spotId.textContent = `ALL ${total} RULES`;
      if (spotFamily) spotFamily.textContent = "6 families";
      setSevBadge(spotSev, "✓ Pass", "sev-low");
      if (spotDesc) {
        spotDesc.textContent =
          `All ${total} built-in contract, compatibility, token, security, conformance, and opt-in AI gates verified with 0 blocking findings.`;
      }
      if (spotCmd) spotCmd.textContent = "$ pactox explain PX-BRK-001";
      if (countEl && currentFilter === "all") {
        countEl.textContent = `All ${total} / ${total} rules verified`;
      }

      revealAllRows();
      nodes.forEach((item) => {
        item.classList.remove("is-active", "is-crit");
        item.classList.add("is-passed");
      });
      rows.forEach((row) => row.classList.remove("is-active"));
    };

    const applyFilter = (family) => {
      currentFilter = family;
      let visible = 0;
      let firstVisibleIndex = -1;

      rows.forEach((row, i) => {
        const match = family === "all" || row.getAttribute("data-family") === family;
        row.hidden = !match;
        if (match) {
          row.classList.remove("is-pending");
          if (firstVisibleIndex === -1) firstVisibleIndex = i;
          visible += 1;
        }
      });

      nodes.forEach((node) => {
        const match = family === "all" || node.getAttribute("data-family") === family;
        node.classList.toggle("is-dimmed", !match);
      });

      filterButtons.forEach((btn) => {
        btn.setAttribute("aria-pressed", String(btn.getAttribute("data-rule-filter") === family));
      });

      if (countEl) {
        countEl.textContent = `Showing ${visible} of ${rows.length} rules`;
      }

      if (family === "all") {
        manualLock = false;
        lastKey = "";
        syncToScroll();
      } else if (firstVisibleIndex !== -1) {
        manualLock = true;
        manualLockY = window.scrollY;
        lastKey = "";
        revealAllRows();
        activateRule(firstVisibleIndex, { scrollCatalog: true, progressive: false });
      }
    };

    const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const supportsTimeline = CSS.supports("animation-timeline: view()");

    let ticking = false;
    const syncToScroll = () => {
      ticking = false;
      if (!track || prefersReduced || !supportsTimeline || window.innerWidth < 900) {
        revealAllRows();
        return;
      }
      if (currentFilter !== "all") return;
      if (manualLock) {
        if (Math.abs(window.scrollY - manualLockY) > 120) {
          manualLock = false;
        } else {
          return;
        }
      }

      const rect = track.getBoundingClientRect();
      const travel = rect.height - window.innerHeight;
      if (travel <= 0) {
        revealAllRows();
        return;
      }

      const containProgress = -rect.top / travel;
      const sweep = Math.max(0, Math.min(1, (containProgress - 0.04) / (0.88 - 0.04)));

      if (containProgress >= 0.87 || sweep >= 0.99) {
        showComplete();
      } else if (containProgress < 0) {
        if (countEl) countEl.textContent = `Scroll to sweep ${total} rules`;
        activateRule(0, { scrollCatalog: false, progressive: true });
      } else if (sweep <= 0.005) {
        if (countEl) countEl.textContent = `Scanned 1 / ${total} rules`;
        activateRule(0, { scrollCatalog: true, progressive: true });
      } else {
        const idx = Math.min(total - 1, Math.floor(sweep * total));
        if (countEl) countEl.textContent = `Scanned ${idx + 1} / ${total} rules`;
        activateRule(idx, { scrollCatalog: true, progressive: true });
      }
    };

    nodes.forEach((node, index) => {
      const btn = node.querySelector(".radar-code");
      if (!btn) return;
      const pick = () => {
        manualLock = true;
        manualLockY = window.scrollY;
        lastKey = "";
        if (countEl && currentFilter === "all") {
          countEl.textContent = `Showing ${rows.length} of ${rows.length} rules`;
        }
        activateRule(index, { scrollCatalog: true, progressive: false });
      };
      btn.addEventListener("click", pick);
      btn.addEventListener("focus", pick);
    });

    rows.forEach((row, index) => {
      const btn = row.querySelector(".catalog-rule-btn");
      const pick = () => {
        manualLock = true;
        manualLockY = window.scrollY;
        lastKey = "";
        if (countEl && currentFilter === "all") {
          countEl.textContent = `Showing ${rows.length} of ${rows.length} rules`;
        }
        activateRule(index, { scrollCatalog: false, progressive: false });
      };
      if (btn) btn.addEventListener("click", pick);
      row.addEventListener("click", (event) => {
        if (event.target instanceof Element && !event.target.closest(".catalog-rule-btn")) {
          pick();
        }
      });
    });

    filterButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        applyFilter(btn.getAttribute("data-rule-filter") || "all");
      });
    });

    window.addEventListener(
      "scroll",
      () => {
        if (!ticking) {
          ticking = true;
          requestAnimationFrame(syncToScroll);
        }
      },
      { passive: true }
    );
    window.addEventListener("resize", syncToScroll, { passive: true });
    syncToScroll();
  }

  function initEngineIndex() {
    const links = Array.from(document.querySelectorAll(".engines-index a"));
    const cards = Array.from(document.querySelectorAll(".engine-card[id]"));
    if (!links.length || !cards.length || !("IntersectionObserver" in window)) return;

    const setActive = (id) => {
      for (const link of links) {
        const match = link.getAttribute("href") === `#${id}`;
        link.classList.toggle("is-active", match);
      }
    };

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length > 0 && visible[0].target.id) {
          setActive(visible[0].target.id);
        }
      },
      { rootMargin: "-25% 0px -55% 0px", threshold: 0.01 }
    );

    for (const card of cards) observer.observe(card);
  }

  ready(() => {
    initNav();
    initCopyButtons();
    initMotionToggle();
    initRadarCatalog();
    initEngineIndex();
  });
})();
