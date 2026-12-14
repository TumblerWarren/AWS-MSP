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
  } catch {
    return fallback;
  }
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
  const [appearance, setAppearance] = useState(() => preference("ballast:appearance:v1", ["light", "dark"] as const, "light"));
  const [density, setDensity] = useState(() => preference("ballast:density:v1", ["comfortable", "compact"] as const, "comfortable"));
  const [navOpen, setNavOpen] = useState(false);
  const menuRef = useRef<HTMLButtonElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const contentRef = useRef<HTMLDivElement>(null);
  const prefsRef = useRef<HTMLDetailsElement>(null);
  const prefsSummaryRef = useRef<HTMLElement>(null);
  const [mobile, setMobile] = useState(() => window.matchMedia("(max-width: 900px)").matches);

  useEffect(() => {
    document.documentElement.dataset.theme = appearance;
    try { localStorage.setItem("ballast:appearance:v1", appearance); } catch { /* Storage may be unavailable. */ }
  }, [appearance]);

  useEffect(() => {
    document.documentElement.dataset.density = density;
    try { localStorage.setItem("ballast:density:v1", density); } catch { /* Storage may be unavailable. */ }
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

  useEffect(() => {
    function handleOutsideClick(event: PointerEvent) {
      const details = prefsRef.current;
      if (!details?.open) return;
      const target = event.target as HTMLElement | null;
      if (details.contains(target) || target?.closest(".console-select-menu")) return;
      details.open = false;
    }
    function handleEscape(event: KeyboardEvent) {
      const details = prefsRef.current;
      if (event.key === "Escape" && details?.open) {
        event.preventDefault();
        details.open = false;
        prefsSummaryRef.current?.focus();
      }
    }
    document.addEventListener("pointerdown", handleOutsideClick);
    document.addEventListener("keydown", handleEscape);
    return () => {
      document.removeEventListener("pointerdown", handleOutsideClick);
      document.removeEventListener("keydown", handleEscape);
    };
  }, []);

  function navigate(next: ConsolePage) {
    onNavigate(next);
    setNavOpen(false);
    requestAnimationFrame(() => {
      contentRef.current?.focus();
      window.scrollTo({ top: 0, behavior: "instant" });
    });
  }

  return (
    <div className="aws-shell">
      <a className="console-skip" href="#console-content" onClick={event => { event.preventDefault(); contentRef.current?.focus(); }}>Skip to content</a>
      <header className="console-global-header">
        <div className="console-brand-group">
          <button type="button" ref={menuRef} className="console-icon-button console-mobile-toggle" aria-label="Open service navigation" aria-expanded={navOpen} aria-controls="service-navigation" onClick={() => setNavOpen(true)}>
            <Menu aria-hidden="true" />
          </button>
          <button type="button" className="console-wordmark" onClick={() => navigate("inbox")} aria-label="Ballast Drift Inbox">
            Ballast<span />
          </button>
          <span className="console-global-divider" aria-hidden="true" />
          <span className="console-global-label">Infrastructure management</span>
        </div>
        <div className="console-global-actions">
          {region && <span className="console-region">{region}</span>}
          <details className="console-preferences" ref={prefsRef}>
            <summary ref={prefsSummaryRef} aria-label="Display preferences">
              <Settings size={16} aria-hidden="true" />
              <span>Preferences</span>
              <ChevronDown size={12} aria-hidden="true" />
            </summary>
            <div className="console-preferences-panel">
              <label htmlFor="pref-appearance">
                Appearance
                <ConsoleSelect id="pref-appearance" value={appearance} onChange={event => setAppearance(event.target.value as Appearance)}>
                  <option value="light">Light</option>
                  <option value="dark">Dark</option>
                </ConsoleSelect>
              </label>
              <label htmlFor="pref-density">
                Content density
                <ConsoleSelect id="pref-density" value={density} onChange={event => setDensity(event.target.value as Density)}>
                  <option value="comfortable">Comfortable</option>
                  <option value="compact">Compact</option>
                </ConsoleSelect>
              </label>
            </div>
          </details>
          {onLogout && (
            <>
              <span className="console-global-divider" aria-hidden="true" />
              <button type="button" className="console-signout" onClick={onLogout} disabled={busy}>Sign out</button>
            </>
          )}
        </div>
      </header>
      <div className="console-shell-layout">
        {navOpen && (
          <button type="button" className="console-nav-backdrop" aria-label="Close service navigation" onClick={() => { setNavOpen(false); menuRef.current?.focus(); }} />
        )}
        <nav ref={navRef} id="service-navigation" className={`console-navigation${navOpen ? " is-open" : ""}`} aria-label="Service navigation" inert={mobile && !navOpen}>
          <div className="console-service-title">
            <ShieldCheck aria-hidden="true" />
            <div><strong>Ballast</strong><span>IaC drift management</span></div>
            <button type="button" ref={closeRef} className="console-icon-button console-mobile-toggle" aria-label="Close service navigation" onClick={() => { setNavOpen(false); menuRef.current?.focus(); }}>
              <X aria-hidden="true" />
            </button>
          </div>
          {groups.map(group => (
            <div className="console-nav-group" key={group.title}>
              <h2>{group.title}</h2>
              {group.pages.map(item => (
                <button key={item.id} type="button" aria-current={page === item.id ? "page" : undefined} onClick={() => navigate(item.id)}>
                  <span>{item.label}</span>
                  {item.id === "inbox" && <span className="console-nav-count">{findingCount}</span>}
                  {item.id === "activity" && activityRunning && <span className="console-running-dot" aria-label="Activity running" />}
                </button>
              ))}
            </div>
          ))}
          <p className="console-nav-footer">Ballast<br />IaC drift management</p>
        </nav>
        <div id="console-content" className="console-content" tabIndex={-1} ref={contentRef} inert={mobile && navOpen}>
          {children}
        </div>
      </div>
    </div>
  );
}
