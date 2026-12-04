import { ConsoleSelect } from "./ConsoleSelect";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { ChevronDown, Menu, Settings, ShieldCheck, X } from "lucide-react";

export type ConsolePage = "inbox" | "activity" | "repositories" | "history" | "models" | "credentials";
type Appearance = "light" | "dark";
type Density = "comfortable" | "compact";

const groups: { title: string; pages: { id: ConsolePage; label: string }[] }[] = [
  { title: "Resources", pages: [{ id: "inbox", label: "Drift Inbox" }, { id: "repositories", label: "Repositories" }] },
  { title: "Monitoring", pages: [{ id: "activity", label: "Activity and model traces" }, { id: "history", label: "Remediation history" }] },
  { title: "Settings", pages: [{ id: "models", label: "AI models" }, { id: "credentials", label: "AWS & GitHub credentials" }] },
];

function preference<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const value = localStorage.getItem(key);
    return allowed.find(item => item === value) ?? fallback;
  } catch { return fallback; }
}

export function ConsoleShell({ page, onNavigate, region, findingCount, activityRunning, onLogout, busy, children }: {
  page: ConsolePage;
  onNavigate: (page: ConsolePage) => void;
  region?: string;
  findingCount: number;
  activityRunning: boolean;
  onLogout?: () => void;
  busy: boolean;
  children: ReactNode;
}) {
  const [appearance, setAppearance] = useState(() => preference("msp:appearance:v1", ["light", "dark"] as const, "light"));
  const [density, setDensity] = useState(() => preference("msp:density:v1", ["comfortable", "compact"] as const, "comfortable"));
  const [navOpen, setNavOpen] = useState(false);
  const menuRef = useRef<HTMLButtonElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const contentRef = useRef<HTMLDivElement>(null);
  const [mobile, setMobile] = useState(() => window.matchMedia("(max-width: 900px)").matches);

  useEffect(() => {
    document.documentElement.dataset.theme = appearance;
    try { localStorage.setItem("msp:appearance:v1", appearance); } catch { /* Storage may be unavailable. */ }
  }, [appearance]);
  useEffect(() => {
    document.documentElement.dataset.density = density;
    try { localStorage.setItem("msp:density:v1", density); } catch { /* Storage may be unavailable. */ }
  }, [density]);
  useEffect(() => {
    const media = window.matchMedia("(max-width: 900px)");
    const resize = () => { setMobile(media.matches); if (!media.matches) setNavOpen(false); };
    media.addEventListener("change", resize);
    return () => media.removeEventListener("change", resize);
  }, []);
  useEffect(() => {
    if (!navOpen) return;
    closeRef.current?.focus();
    function keyboard(event: KeyboardEvent) {
      if (event.key === "Escape") { setNavOpen(false); menuRef.current?.focus(); }
      if (event.key !== "Tab") return;
      const items = navRef.current?.querySelectorAll<HTMLButtonElement>("button:not(:disabled)");
      if (!items?.length) return;
      const first = items[0], last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
    document.addEventListener("keydown", keyboard);
    return () => document.removeEventListener("keydown", keyboard);
  }, [navOpen]);

  function navigate(next: ConsolePage) {
    onNavigate(next);
    setNavOpen(false);
    requestAnimationFrame(() => {
      contentRef.current?.focus();
      window.scrollTo({ top: 0, behavior: "instant" });
    });
  }

  return <div className="aws-shell">
    <a className="console-skip" href="#console-content" onClick={event => { event.preventDefault(); contentRef.current?.focus(); }}>Skip to content</a>
    <header className="console-global-header">
      <div className="console-brand-group">
        <button ref={menuRef} className="console-icon-button console-mobile-toggle" aria-label="Open service navigation" aria-expanded={navOpen} aria-controls="service-navigation" onClick={() => setNavOpen(true)}><Menu /></button>
        <button className="console-wordmark" onClick={() => navigate("inbox")} aria-label="MSP Drift Inbox">MSP<span /></button>
        <span className="console-global-divider" /><span className="console-global-label">Infrastructure management</span>
      </div>
      <div className="console-global-actions">
        {region && <span className="console-region">{region}</span>}
        <details className="console-preferences">
          <summary aria-label="Display preferences"><Settings size={16} /><span>Preferences</span><ChevronDown size={12} /></summary>
          <div className="console-preferences-panel">
            <label>Appearance<ConsoleSelect value={appearance} onChange={event => setAppearance(event.target.value as Appearance)}><option value="light">Light</option><option value="dark">Dark</option></ConsoleSelect></label>
            <label>Content density<ConsoleSelect value={density} onChange={event => setDensity(event.target.value as Density)}><option value="comfortable">Comfortable</option><option value="compact">Compact</option></ConsoleSelect></label>
          </div>
        </details>
        {onLogout && <><span className="console-global-divider" /><button className="console-signout" onClick={onLogout} disabled={busy}>Sign out</button></>}
      </div>
    </header>
    <div className="console-shell-layout">
      {navOpen && <button className="console-nav-backdrop" aria-label="Close service navigation" onClick={() => { setNavOpen(false); menuRef.current?.focus(); }} />}
      <nav ref={navRef} id="service-navigation" className={`console-navigation${navOpen ? " is-open" : ""}`} aria-label="Service navigation" inert={mobile && !navOpen}>
        <div className="console-service-title"><ShieldCheck /><div><strong>MSP</strong><span>Terraform drift management</span></div><button ref={closeRef} className="console-icon-button console-mobile-toggle" aria-label="Close service navigation" onClick={() => { setNavOpen(false); menuRef.current?.focus(); }}><X /></button></div>
        {groups.map(group => <div className="console-nav-group" key={group.title}><h2>{group.title}</h2>{group.pages.map(item => <button key={item.id} type="button" aria-current={page === item.id ? "page" : undefined} onClick={() => navigate(item.id)}><span>{item.label}</span>{item.id === "inbox" && <span className="console-nav-count">{findingCount}</span>}{item.id === "activity" && activityRunning && <span className="console-running-dot" aria-label="Activity running" />}</button>)}</div>)}
        <p className="console-nav-footer">MSP<br />Terraform drift management</p>
      </nav>
      <div id="console-content" className="console-content" tabIndex={-1} ref={contentRef} inert={mobile && navOpen}>{children}</div>
    </div>
  </div>;
}
