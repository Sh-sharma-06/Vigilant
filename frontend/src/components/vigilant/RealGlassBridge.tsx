"use client";

import { useEffect } from "react";

// Apply SVG refraction only to primary slabs & modal dialogs for 60fps smoothness
const REFRACT_SELECTOR = ".glass, .glass-deep:not(.evidence-drawer-smooth), .topbar-glass, [role='dialog']:not(.evidence-drawer-smooth), [role='listbox'], [role='menu'], [data-slot='select-content'], [data-slot='dropdown-menu-content'], .menu-liquid";

function applyInlineRefraction(root: ParentNode = document) {
  const nodes = root.querySelectorAll<HTMLElement>(REFRACT_SELECTOR);
  nodes.forEach((el) => {
    if (el.dataset.lgBound === "1") return;
    const role = el.getAttribute("role");
    const isModal = el.classList.contains("glass-deep") || role === "dialog" || role === "listbox" || role === "menu" || el.dataset.slot === "select-content" || el.dataset.slot === "dropdown-menu-content" || el.classList.contains("menu-liquid");
    el.style.backdropFilter = isModal
      ? "blur(4px) url(#lg-filter) saturate(1.45) brightness(1.04)"
      : "blur(2.5px) url(#lg-filter) saturate(1.45) brightness(1.06)";
    el.style.setProperty(
      "-webkit-backdrop-filter",
      isModal
        ? "blur(10px) saturate(1.5) brightness(1.04)"
        : "blur(5px) saturate(1.5) brightness(1.06)"
    );
    el.dataset.lgBound = "1";
  });
}

export function RealGlassBridge() {
  useEffect(() => {
    applyInlineRefraction(document);

    const observer = new MutationObserver((mutations) => {
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node instanceof HTMLElement) {
            if (node.matches(REFRACT_SELECTOR)) applyInlineRefraction(node.parentElement ?? document);
            else applyInlineRefraction(node);
          }
        }
      }
    });

    observer.observe(document.body, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, []);

  return null;
}
