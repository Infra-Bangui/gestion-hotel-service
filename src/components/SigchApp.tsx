"use client";

import { useEffect, useRef } from "react";
import { SHOW_DEMO_ACCOUNTS } from "@/lib/security";

const SHELL = `
<div id="login"></div>
<div id="app" class="hidden">
  <div id="side"></div>
  <div id="sideBack"></div>
  <div id="main">
    <div id="top"></div>
    <div id="view"></div>
  </div>
</div>
<div id="modalBack"><div class="modal" id="modal"></div></div>
<div id="toasts"></div>
`;

declare global {
  interface Window {
    __SIGCH_SHOW_DEMO__?: boolean | string;
    __SIGCH_SEED_DEMO__?: boolean | string;
    __sigchStarted?: boolean;
    __sigchStart?: () => void | Promise<void>;
  }
}

/**
 * Monte SIGCH 2.0 (SPA vanilla) dans un conteneur hors du reconciler React,
 * puis charge public/sigch-app.js (sync /api/db incluse).
 */
export default function SigchApp() {
  const host = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = host.current;
    if (!el) return;

    window.__SIGCH_SHOW_DEMO__ = SHOW_DEMO_ACCOUNTS;
    window.__SIGCH_SEED_DEMO__ = SHOW_DEMO_ACCOUNTS;
    window.__sigchStarted = false;
    el.innerHTML = SHELL;

    const start = () => {
      if (typeof window.__sigchStart === "function") {
        void window.__sigchStart();
      }
    };

    const existing = document.querySelector("script[data-sigch-app]");
    if (existing) {
      start();
      return;
    }

    const script = document.createElement("script");
    script.src = `/sigch-app.js?v=2.0.3`;
    script.async = false;
    script.dataset.sigchApp = "1";
    script.onload = () => start();
    document.body.appendChild(script);
  }, []);

  return (
    <div
      ref={host}
      id="sigch-root"
      style={{ minHeight: "100vh", height: "100vh" }}
      suppressHydrationWarning
    />
  );
}
