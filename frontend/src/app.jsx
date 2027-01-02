import React, { useState, useEffect, useCallback, useRef, useMemo, createContext, useContext } from 'react';
import ReactDOM from 'react-dom/client';
import OverviewPage from './overview.jsx';

    // Same-origin: empty base means every fetch is relative ("/api/...", "/health"),
    // so the UI talks to whatever origin served it — localhost:5000/8080 in dev, or the
    // Railway URL in prod. Hardcoding a host (e.g. http://localhost:5000) breaks
    // the deployed app because the browser would call the user's own machine.
    const API_BASE = "";

    // Session auth uses an HttpOnly cookie set by /api/auth/login.
    // The cookie is sent automatically by the browser — no JS-readable
    // storage is used and no header needs to be constructed manually.
    const authHeaders = () => ({});

    // localStorage holds exactly two non-sensitive markers — the first-visit
    // flag below and the theme choice ('adte_theme') — never anything secret
    // (the auth promise above still holds). window.localStorage PROPERTY ACCESS
    // itself can throw in blocked-storage modes (e.g. Chrome with cookies
    // disabled), so every access sits inside try/catch, not just getItem. When
    // storage is unavailable every visit looks like a first visit and lands on
    // the Overview — the right degradation for a portfolio site.
    const SEEN_OVERVIEW_KEY = 'adte_seen_overview';
    const hasSeenOverview = () => {
      try { return window.localStorage.getItem(SEEN_OVERVIEW_KEY) === '1'; }
      catch { return false; }
    };

    // Theme: persisted choice first, OS preference on first visit, dark as the
    // final fallback (the console's native identity). Runs at bundle evaluation
    // — before the first React render — so the page never paints in the wrong
    // theme. The CSP forbids inline <script>, so the bundle is the earliest
    // point this can run.
    const THEME_KEY = 'adte_theme';
    const initialTheme = (() => {
      try {
        const stored = window.localStorage.getItem(THEME_KEY);
        if (stored === 'light' || stored === 'dark') return stored;
      } catch { /* blocked storage → fall through to OS preference */ }
      try {
        if (window.matchMedia('(prefers-color-scheme: light)').matches) return 'light';
      } catch { /* no matchMedia → dark */ }
      return 'dark';
    })();
    document.documentElement.setAttribute('data-theme', initialTheme);

    /* ------------------------------------------------------------------ */
    /* Constants                                                            */
    /* ------------------------------------------------------------------ */

    const SIGNAL_LABELS = {
      impossible_travel:  'Impossible Travel',
      mfa_fatigue:        'MFA Fatigue',
      ip_reputation:      'IP Reputation',
      device_novelty:     'Device Novelty',
      login_hour_anomaly: 'Login Hour Anomaly',
      cluster_context:    'Cluster Context',
      file_reputation:    'File Reputation',
    };

    const SIGNAL_WEIGHTS = {
      impossible_travel: 30, mfa_fatigue: 25, ip_reputation: 20,
      device_novelty: 15, login_hour_anomaly: 10, cluster_context: 15,
      file_reputation: 40,
    };

    const SIGNAL_ORDER = [
      'impossible_travel', 'mfa_fatigue', 'ip_reputation',
      'device_novelty', 'login_hour_anomaly', 'file_reputation', 'cluster_context',
    ];

    function getDisplayVerdict(verdict) {
      return verdict;
    }

    const VERDICT_COLOR = {
      high_risk: 'var(--high)', medium_risk: 'var(--medium)', low_risk: 'var(--low)',
    };
    const VERDICT_LABEL = {
      high_risk: 'HIGH RISK', medium_risk: 'MEDIUM RISK', low_risk: 'LOW RISK',
    };
    const VERDICT_BADGE_CLASS = {
      high_risk: 'badge-high', medium_risk: 'badge-medium', low_risk: 'badge-low',
    };

    // All four bundled scenarios /api/examples serves, severity-ordered.
    const EXAMPLE_KEYS = ['critical', 'high_risk', 'medium_risk', 'low_risk'];
    // Tile badges show the verdict each scenario actually produces. The engine
    // has three verdicts; the 'critical' scenario scores 100 and lands HIGH RISK,
    // so a "CRITICAL" badge here promised a verdict that never appears.
    const EXAMPLE_DISPLAY = { critical: 'HIGH RISK', high_risk: 'HIGH RISK', medium_risk: 'MEDIUM RISK', low_risk: 'LOW RISK' };
    const EXAMPLE_DESCRIPTIONS = {
      critical:    'CEO account takeover — Tor exit + data exfiltration',
      high_risk:   'Impossible travel + MFA fatigue',
      medium_risk: 'Ambiguous — needs human review',
      low_risk:    'Benign VPN travel',
    };
    const EXAMPLE_BADGE_CLASS = { critical: 'badge-high', high_risk: 'badge-high', medium_risk: 'badge-medium', low_risk: 'badge-low' };

    // Public demo passkey — deliberately embedded so a recruiter can try the live
    // deployment without being provisioned a key. It is its OWN credential
    // (ADTE_API_KEY_RECRUITER on the server), granting analyst scope only: runs
    // triage and reads the queue, cases, threat intel, and audit log; it cannot
    // delete anything or read config/other keys. To revoke, rotate
    // ADTE_API_KEY_RECRUITER on Railway — the real analyst key is untouched (this
    // literal stays in git history but stops working the moment the env changes).
    const RECRUITER_PASSKEY = '5547a65b2cbf0692a5a4a416278713d69465a12b70bf85ac';

    const VIEW_LABELS = {
      overview: 'Overview',
      triage: 'Triage', queue: 'Alert Queue', cases: 'Cases',
      signals: 'Signals', mitre: 'MITRE / NIST',
      intel: 'Threat Intel', agent: 'Agentic Analysis',
      safety: 'Safety Gates', audit: 'Audit Log', settings: 'Settings',
    };

    const VIEW_TO_KEY = {
      overview: 'overview',
      triage: 'triage', queue: 'alert-queue', cases: 'cases',
      signals: 'signals', mitre: 'mitre-nist',
      intel: 'threat-intel', agent: 'agent-view',
      safety: 'safety-gates', audit: 'audit-log', settings: 'settings',
    };

    // Three sections: where alerts arrive (CONSOLE), how a verdict is
    // understood (ANALYSIS), how the deployment is governed (SYSTEM).
    const NAV = [
      { section: 'CONSOLE', items: [
        { key: 'overview', label: 'Overview', action: 'view:overview', icon: 'M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6' },
        { key: 'triage', label: 'Triage', action: 'view:triage', icon: 'M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2' },
        { key: 'alert-queue', label: 'Alert Queue', action: 'view:queue', icon: 'M4 6h16M4 10h16M4 14h16M4 18h16' },
        { key: 'cases', label: 'Cases', action: 'view:cases', icon: 'M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z' },
      ]},
      { section: 'ANALYSIS', items: [
        { key: 'signals', label: 'Signals', action: 'view:signals', icon: 'M9 19v-6a2 2 0 00-2-2H5a2 2 0 00-2 2v6a2 2 0 002 2h2a2 2 0 002-2zm0 0V9a2 2 0 012-2h2a2 2 0 012 2v10m-6 0a2 2 0 002 2h2a2 2 0 002-2m0 0V5a2 2 0 012-2h2a2 2 0 012 2v14a2 2 0 01-2 2h-2a2 2 0 01-2-2z' },
        { key: 'mitre-nist', label: 'MITRE / NIST', action: 'view:mitre', icon: 'M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z' },
        { key: 'threat-intel', label: 'Threat Intel', action: 'view:intel', icon: 'M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z' },
        // Hidden from the nav (roadmap decision, 2026-12-14): the view is a
        // placeholder. AgentView and the 'view:agent' route stay in place.
        { key: 'agent-view', label: 'Agentic Analysis', action: 'view:agent', badge: 'IN PROGRESS', hidden: true, icon: 'M9.663 17h4.673M12 3v1m6.364 1.636l-.707.707M21 12h-1M4 12H3m3.343-5.657l-.707-.707m2.828 9.9a5 5 0 117.072 0l-.548.547A3.374 3.374 0 0014 18.469V19a2 2 0 11-4 0v-.531c0-.895-.356-1.754-.988-2.386l-.548-.547z' },
      ]},
      { section: 'SYSTEM', items: [
        { key: 'safety-gates', label: 'Safety Gates', action: 'view:safety', icon: 'M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z' },
        { key: 'audit-log', label: 'Audit Log', action: 'view:audit', icon: 'M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z' },
        { key: 'settings', label: 'Settings', action: 'view:settings', icon: 'M15 12a3 3 0 11-6 0 3 3 0 016 0z M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 010 2.83 2 2 0 01-2.83 0l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-2 2 2 2 0 01-2-2v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83 0 2 2 0 010-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 01-2-2 2 2 0 012-2h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 010-2.83 2 2 0 012.83 0l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 012-2 2 2 0 012 2v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 0 2 2 0 010 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 012 2 2 2 0 01-2 2h-.09a1.65 1.65 0 00-1.51 1z' },
      ]},
    ];

    // nist: the CSF 2.0 subcategory each signal stands for. Identity signals
    // analyse what identity monitoring sees (DE.CM-03); the two reputation
    // signals integrate threat intel (DE.AE-07); cluster_context correlates
    // (DE.AE-03). The text is resolved from /api/mitre/map, never copied here.
    const SIGNAL_META = {
      impossible_travel: {
        description: "Detects authentication from two geographically distant locations within a timeframe physically impossible for human travel. Threshold: >500 km/hr implied velocity.",
        mitre: "T1078.004 — Valid Accounts: Cloud Accounts",
        nist: "DE.CM-03",
        example: "Login from New York at 09:00 and Moscow at 09:30 UTC (7,500 km in 30 min).",
      },
      mfa_fatigue: {
        description: "Detects repeated MFA push denials followed by approval — a pattern consistent with MFA bombing where the user eventually approves to stop notifications.",
        mitre: "T1621 — MFA Request Generation",
        nist: "DE.CM-03",
        example: "12 MFA denials over 10 minutes followed by 1 approval.",
      },
      ip_reputation: {
        description: "Cross-references source IPs against AbuseIPDB, VirusTotal, and AlienVault OTX. Flags known C2 infrastructure, Tor exit nodes, and scanners.",
        mitre: "T1071 — Application Layer Protocol",
        nist: "DE.AE-07",
        example: "Source IP 198.51.100.23 tagged as C2/Cobalt-Strike infrastructure.",
      },
      device_novelty: {
        description: "Identifies authentication from a device not previously seen in the user's baseline. First-seen devices carry higher risk than recognised endpoints.",
        mitre: "T1078 — Valid Accounts",
        nist: "DE.CM-03",
        example: "User authenticates from device ID 'unknown-mobile-7f3a' — no prior history.",
      },
      login_hour_anomaly: {
        description: "Compares authentication timestamp against the user's historical login hour distribution. Logins outside the 95th percentile window are flagged.",
        mitre: "T1078 — Valid Accounts",
        nist: "DE.CM-03",
        example: "User typically logs in 08:00–18:00; authentication at 03:47 UTC is flagged.",
      },
      cluster_context: {
        description: "Correlated-case context — the alert is part of an active case (same source IP, user, or file hash within the 60-minute correlation window). Points ramp with sibling count (1 → 5, 2 → 8, 3+ → 10), plus +5 when an ascending ATT&CK kill-chain spans the siblings. Additive on top of the 100-point core score — context aggravates, never mitigates; solo alerts are unaffected.",
        mitre: "— (meta-context; sibling alerts carry their own techniques)",
        nist: "DE.AE-03",
        example: "2 related alerts in the last 60 min, kill-chain detected → +13 points.",
      },
      file_reputation: {
        description: "Multi-engine file-hash malware verdict. The embedded source verdict (Wazuh's VirusTotal integration), an ADTE VirusTotal /files lookup, and a confirmed-malware floor are scored independently — the strongest evidence wins. A detection ratio at or above 0.5 adds the full weight; a partial ratio adds 20; a source-confirmed file keeps a 15-point floor even when the scan comes back clean, because absence of a VirusTotal record is what a novel binary looks like. A clean scan registers 0 (negative evidence). A hash VirusTotal could not check is skipped, not counted as clean. Additive on top of the 100-point core score — malware aggravates, never mitigates; non-file alerts are unaffected.",
        mitre: "T1204 — User Execution / T1105 — Ingress Tool Transfer",
        nist: "DE.AE-07",
        example: "VirusTotal 58/72 engines flag /tmp/malware/eicar.com → +40 points → high risk.",
      },
    };

    const WEIGHTS_DATA = [
      { name: 'impossible_travel', label: 'Impossible Travel', weight: 30, color: '#ef4444', method: 'Geospatial velocity analysis', mitre: 'T1078.004' },
      { name: 'mfa_fatigue', label: 'MFA Fatigue', weight: 25, color: '#f97316', method: 'MFA denial sequence pattern matching', mitre: 'T1621' },
      { name: 'ip_reputation', label: 'IP Reputation', weight: 20, color: '#3b82f6', method: 'Multi-source threat intel aggregation', mitre: 'T1071' },
      { name: 'device_novelty', label: 'Device Novelty', weight: 15, color: '#8b5cf6', method: 'Device baseline comparison', mitre: 'T1078' },
      { name: 'login_hour_anomaly', label: 'Login Hour', weight: 10, color: '#22c55e', method: 'Historical hour distribution analysis', mitre: 'T1078' },
      { name: 'file_reputation', label: 'File Reputation', weight: 40, color: '#eab308', method: 'VirusTotal multi-engine hash verdict (embedded or /files lookup, additive)', mitre: 'T1204', context: true },
      { name: 'cluster_context', label: 'Cluster Context', weight: 15, color: '#14b8a6', method: 'Case-store sibling correlation (60-min window, additive)', mitre: '—', context: true },
    ];

    // Core scoring signals only (sum to 100) — excludes additive context signals.
    const CORE_WEIGHTS_DATA = WEIGHTS_DATA.filter(w => !w.context);

    const GATES = [
      { id: 1, name: 'Kill Switch', env: 'ADTE_KILL_SWITCH', cfgKey: 'kill_switch',
        desc: 'Reserved: would halt all automated actions engine-wide once an execution layer exists.',
        condition: 'ADTE_KILL_SWITCH=true',
        action: 'Reserved — no execution layer today; this gates nothing.',
        activeLabel: (v) => v ? ['TRIGGERED', 'var(--critical)'] : ['SAFE', 'var(--success)'],
      },
      { id: 2, name: 'Dry Run Mode', env: 'ADTE_DRY_RUN', cfgKey: 'dry_run',
        desc: 'Reserved: would log actions without executing writes once an execution layer exists.',
        condition: 'ADTE_DRY_RUN=true (default on)',
        action: 'Reserved — no execution layer today; this gates nothing.',
        activeLabel: (v) => v ? ['ACTIVE', 'var(--medium)'] : ['DISABLED', 'var(--success)'],
      },
      { id: 3, name: 'Execution Enabled', env: 'ADTE_EXECUTION_ENABLED', cfgKey: 'execution_enabled',
        desc: 'Reserved: master execution opt-in for a future execution layer.',
        condition: 'ADTE_EXECUTION_ENABLED=true required',
        action: 'Reserved — no execution layer today; this gates nothing.',
        activeLabel: (v) => v ? ['ENABLED', 'var(--success)'] : ['BLOCKED', 'var(--medium)'],
      },
      { id: 4, name: 'Tenant Allowlist', env: 'ADTE_TENANT_ALLOWLIST', cfgKey: 'tenant_allowlist',
        desc: 'Reserved: would restrict actions to approved tenant IDs.',
        condition: 'Incident tenant must be in allowlist',
        action: 'Reserved — no execution layer today; this gates nothing.',
        activeLabel: (v) => (Array.isArray(v) && v.length > 0) ? ['CONFIGURED', 'var(--success)'] : ['OPEN', 'var(--medium)'],
      },
      { id: 5, name: 'User / Severity', env: 'ADTE_USER_ALLOWLIST', cfgKey: 'user_allowlist',
        desc: 'Reserved: would restrict actions to approved users OR High+ severity incidents.',
        condition: 'User in allowlist OR severity High/Critical',
        action: 'Reserved — no execution layer today; this gates nothing.',
        activeLabel: (v) => (Array.isArray(v) && v.length > 0) ? ['CONFIGURED', 'var(--success)'] : ['OPEN', 'var(--medium)'],
      },
      { id: 6, name: 'Action Allowlist', env: 'ADTE_ACTION_ALLOWLIST', cfgKey: 'action_allowlist',
        desc: 'Reserved: would restrict permitted action types to an explicit set.',
        condition: 'Action type must be in allowlist',
        action: 'Reserved — no execution layer today; this gates nothing.',
        activeLabel: (v) => (Array.isArray(v) && v.length > 0) ? ['CONFIGURED', 'var(--success)'] : ['OPEN', 'var(--medium)'],
      },
    ];

    /* ------------------------------------------------------------------ */
    /* Icons                                                                */
    /* ------------------------------------------------------------------ */

    function NavIcon({ path, size = 18 }) {
      return (
        <svg className="nav-icon" width={size} height={size} viewBox="0 0 24 24" fill="none"
             stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
          <path d={path} />
        </svg>
      );
    }

    function IconSun({ size = 16 }) {
      return (
        <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/>
        </svg>
      );
    }

    function IconMoon({ size = 16 }) {
      return (
        <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"/>
        </svg>
      );
    }

    function IconChevron({ size = 16, direction = 'left' }) {
      const rotate = direction === 'right' ? 'rotate(180deg)' : 'rotate(0)';
      return (
        <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
             strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ transform: rotate }}>
          <polyline points="15 18 9 12 15 6"/>
        </svg>
      );
    }

    function IconSettings({ size = 16 }) {
      return (
        <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 010 2.83 2 2 0 01-2.83 0l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-2 2 2 2 0 01-2-2v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83 0 2 2 0 010-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 01-2-2 2 2 0 012-2h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 010-2.83 2 2 0 012.83 0l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 012-2 2 2 0 012 2v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 0 2 2 0 010 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 012 2 2 2 0 01-2 2h-.09a1.65 1.65 0 00-1.51 1z"/>
        </svg>
      );
    }

    /* ------------------------------------------------------------------ */
    /* Sidebar                                                              */
    /* ------------------------------------------------------------------ */

    function Sidebar({ activeView, onNav, triageCount, serverOnline, collapsed, onToggleCollapse, mobileOpen }) {
      const activeKey = VIEW_TO_KEY[activeView] || null;
      return (
        <div className={`sidebar ${collapsed ? 'collapsed' : ''} ${mobileOpen ? 'mobile-open' : ''}`}>
          {/* Brand */}
          <div style={{ padding: collapsed ? '14px 0' : '14px 16px', borderBottom: '1px solid var(--border)', display: 'flex', alignItems: 'center', justifyContent: collapsed ? 'center' : 'flex-start', gap: 12, minHeight: 56, transition: 'padding 0.25s ease' }}>
            {/* Bar-constructed eye mark */}
            <svg width="46" height="24" viewBox="-44 -23 88 46" fill="none" style={{ flexShrink: 0 }}>
              <g fill="var(--brand)">
                <rect x="-12" y="-22" width="24" height="5"/>
                <rect x="-23" y="-13" width="14" height="5"/>
                <rect x="9"   y="-13" width="14" height="5"/>
                <rect x="-31" y="-4"  width="19" height="5"/>
                <rect x="12"  y="-4"  width="19" height="5"/>
                <rect x="-6"  y="-4"  width="12" height="5"/>
                <rect x="-23" y="5"   width="14" height="5"/>
                <rect x="9"   y="5"   width="14" height="5"/>
                <rect x="-12" y="14"  width="24" height="5"/>
                <rect x="-42" y="-2"  width="10" height="2" opacity="0.5"/>
                <rect x="32"  y="-2"  width="10" height="2" opacity="0.5"/>
              </g>
            </svg>
            {/* Wordmark — hidden in collapsed mode via sidebar-brand-text class */}
            <div className="sidebar-brand-text" style={{ display: 'flex', flexDirection: 'column', gap: 3, flex: 1, minWidth: 0 }}>
              <span className="mono" style={{ fontSize: 17, fontWeight: 700, letterSpacing: 3, color: 'var(--text-primary)', lineHeight: 1 }}>ADTE</span>
              <span className="mono" style={{ fontSize: 7, letterSpacing: 2, color: 'var(--brand)', lineHeight: 1 }}>DETECTION ENGINE</span>
            </div>
          </div>

          {/* Nav sections */}
          <div style={{ flex: 1, overflowY: 'auto', paddingTop: 8 }}>
            {NAV.map(group => (
              <div key={group.section} style={{ marginBottom: 4 }}>
                <div className="nav-section-label" style={{
                  fontSize: 'var(--fs-caption)', fontWeight: 600, letterSpacing: '0.12em',
                  color: 'var(--text-muted)', textTransform: 'uppercase',
                  padding: '10px 16px 4px',
                }}>
                  {group.section}
                </div>
                {group.items.filter(item => !item.hidden).map(item => (
                  <button
                    key={item.key}
                    type="button"
                    className={`nav-item ${activeKey === item.key ? 'active' : ''}`}
                    onClick={() => onNav(item.action)}
                    title={collapsed ? item.label : ''}
                    aria-current={activeKey === item.key ? 'page' : undefined}
                  >
                    <NavIcon path={item.icon} />
                    <span className="nav-label" style={{ flex: 1 }}>{item.label}</span>
                    {item.badge && (
                      <span className="nav-label badge badge-medium" style={{ fontSize: 'var(--fs-micro)', padding: '2px 5px', letterSpacing: '0.08em', flexShrink: 0 }}>
                        {item.badge}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            ))}
          </div>

          {/* Footer */}
          <div style={{
            borderTop: '1px solid var(--border)',
            padding: collapsed ? '10px 8px' : '12px 16px',
            display: 'flex', flexDirection: 'column', alignItems: collapsed ? 'center' : 'stretch',
            gap: collapsed ? 8 : 6,
            transition: 'padding 0.25s ease',
          }}>
            {!collapsed && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', display: 'flex', justifyContent: 'space-between' }}>
                  <span>SESSION</span>
                  <span style={{ color: 'var(--text-secondary)' }}>TRG/{String(triageCount).padStart(3, '0')}</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <div style={{
                    width: 6, height: 6, borderRadius: '50%', flexShrink: 0,
                    background: serverOnline ? 'var(--success)' : 'var(--critical)',
                  }} />
                  <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: serverOnline ? 'var(--success)' : 'var(--critical)' }}>
                    {serverOnline ? 'ONLINE' : 'OFFLINE'}
                  </span>
                </div>
              </div>
            )}
            {collapsed && (
              <div title={serverOnline ? 'Server Online' : 'Server Offline'} style={{
                width: 8, height: 8, borderRadius: '50%',
                background: serverOnline ? 'var(--success)' : 'var(--critical)',
              }} />
            )}
            <button
              type="button"
              className="sidebar-collapse-btn"
              onClick={onToggleCollapse}
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              style={{
                width: collapsed ? 36 : '100%',
                height: 28, padding: 0,
                background: 'transparent', border: '1px solid var(--border)',
                borderRadius: 4, cursor: 'pointer', color: 'var(--text-muted)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                transition: 'width 0.25s ease',
              }}
            >
              <IconChevron size={14} direction={collapsed ? 'right' : 'left'} />
            </button>
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* Shared Components                                                    */
    /* ------------------------------------------------------------------ */

    // One-line view opener: a description and optional action buttons. The
    // view's TITLE lives in the app header (VIEW_LABELS) and nowhere else —
    // this component deliberately renders no heading.
    function ViewIntro({ description, actions }) {
      if (!description && !actions) return null;
      return (
        // flexWrap: on a phone the actions drop below the description instead
        // of squeezing it into a one-word-wide column.
        <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16, marginBottom: 20, flexWrap: 'wrap' }}>
          {description && (
            <p style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)', lineHeight: 1.6, maxWidth: 720, margin: 0, flex: '1 1 260px' }}>
              {description}
            </p>
          )}
          {actions && <div style={{ display: 'flex', gap: 8, flexShrink: 0 }}>{actions}</div>}
        </div>
      );
    }

    // Live view of the data-theme attribute. Charts paint onto <canvas> with
    // concrete color values (Chart.js cannot read CSS vars), so they must
    // re-draw when the theme flips — adding this hook's value to a chart
    // effect's deps is the stale-chart-theme fix. The MutationObserver keys
    // off the attribute itself, so it works no matter who toggles it.
    function useTheme() {
      const read = () => document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
      const [themeValue, setThemeValue] = useState(read);
      useEffect(() => {
        const obs = new MutationObserver(() => setThemeValue(read()));
        obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
        return () => obs.disconnect();
      }, []);
      return themeValue;
    }

    // Resolve a design token to its computed value — the bridge between the
    // index.html token block and canvas/Chart.js code that needs literals.
    const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

    // Canonical clickable-text treatment (index.html .link). A real <button>
    // so it is keyboard-focusable; `muted` for secondary actions ("show less",
    // "clear filter"), `mono` when it sits in monospace context (IPs, IDs).
    function InlineLink({ onClick, title, muted, mono, style, children }) {
      const cls = `link${muted ? ' link--muted' : ''}${mono ? ' mono' : ''}`;
      return (
        <button type="button" className={cls} title={title} style={style}
          onClick={onClick ? (e) => { e.stopPropagation(); onClick(e); } : undefined}>
          {children}
        </button>
      );
    }

    // One empty-state layout for every view (queue/cases/history/feedback/triage).
    function EmptyState({ icon, title, hint, actionLabel, onAction }) {
      return (
        <div style={{ textAlign: 'center', paddingTop: 60, paddingBottom: 24 }}>
          {icon}
          <div className="mono" style={{ color: 'var(--text-muted)', fontSize: 'var(--fs-caption)', letterSpacing: '0.15em', marginTop: icon ? 16 : 0, textTransform: 'uppercase' }}>
            {title}
          </div>
          {hint && (
            <div style={{ color: 'var(--text-muted)', fontSize: 'var(--fs-body)', marginTop: 8, maxWidth: 460, marginLeft: 'auto', marginRight: 'auto', lineHeight: 1.6 }}>
              {hint}
            </div>
          )}
          {actionLabel && (
            <button className="btn btn-primary" onClick={onAction} style={{ marginTop: 16 }}>{actionLabel}</button>
          )}
        </div>
      );
    }

    // Status strip (index.html .banner) — live/demo/auth/error surfaces.
    // tone: 'info' (accent) | 'success' | 'warn' | 'error' | 'neutral'.
    function Banner({ tone = 'info', label, style, children }) {
      const cls = tone === 'info' ? 'banner' : `banner banner--${tone}`;
      return (
        <div className={cls} style={style}>
          {label && <span className="banner-label">{label}</span>}
          <span>{children}</span>
        </div>
      );
    }

    // The three skeleton geometries every loading state maps to.
    function TableSkeleton({ rows = 3, rowHeight = 44 }) {
      return (
        <div>
          {Array.from({ length: rows }, (_, i) => (
            <div key={i} className="skeleton" style={{ height: rowHeight, marginBottom: 4 }} />
          ))}
        </div>
      );
    }

    function CardGridSkeleton({ cards = 6, columns = 2, height = 140 }) {
      return (
        <div style={{ display: 'grid', gridTemplateColumns: `repeat(${columns}, 1fr)`, gap: 12 }}>
          {Array.from({ length: cards }, (_, i) => (
            <div key={i} className="skeleton" style={{ height }} />
          ))}
        </div>
      );
    }

    // Right-aligned mono legend line under a table — at most two hints so the
    // footer reads as a hint, not a manual.
    function LegendFooter({ hints }) {
      const shown = (hints || []).slice(0, 2);
      if (!shown.length) return null;
      return (
        <div className="mono" style={{ marginTop: 10, fontSize: 'var(--fs-micro)', color: 'var(--text-muted)', display: 'flex', gap: 14, justifyContent: 'flex-end', flexWrap: 'wrap' }}>
          {shown.map(h => <span key={h}>{h}</span>)}
        </div>
      );
    }

    // Mini risk bar + number trio used in queue/batch/cases rows.
    function RiskCell({ score, color }) {
      const c = color || 'var(--text-muted)';
      return (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <div style={{ width: 32, height: 4, background: 'var(--border)', borderRadius: 2, overflow: 'hidden' }}>
            <div style={{ width: `${Math.max(0, Math.min(100, score))}%`, height: '100%', background: c, borderRadius: 2 }} />
          </div>
          <span className="mono" style={{ fontSize: 'var(--fs-small)', color: c, fontWeight: 600 }}>{score}</span>
        </div>
      );
    }

    // Header clock in its own component so the 1-second tick re-renders one
    // <span>, not the entire App tree.
    function UtcClock() {
      const [utcTime, setUtcTime] = useState('--:--:-- UTC');
      useEffect(() => {
        const tick = () => setUtcTime(new Date().toISOString().slice(11, 19) + ' UTC');
        tick();
        const id = setInterval(tick, 1000);
        return () => clearInterval(id);
      }, []);
      return <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>{utcTime}</span>;
    }

    function NoResultBanner({ onGoTriage }) {
      return (
        <div className="panel" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '14px 16px', marginBottom: 20 }}>
          <span style={{ fontSize: 'var(--fs-body)', color: 'var(--text-secondary)' }}>
            Run a triage first — load an example and click <strong>Run Triage</strong>
          </span>
          <button className="btn btn-primary" onClick={onGoTriage} style={{ flexShrink: 0 }}>
            Go to Triage
          </button>
        </div>
      );
    }

    // One verdict vocabulary everywhere: the badge always reads the full label
    // ("MEDIUM RISK"), so the same verdict never appears as two different words.
    // size="sm" only tightens the padding; table verdict columns are sized to
    // fit the longest label (120px) instead of truncating it.
    function VerdictBadge({ verdict, riskScore, size }) {
      const display = getDisplayVerdict(verdict);
      const cls = VERDICT_BADGE_CLASS[display] || 'badge-low';
      const full = VERDICT_LABEL[display] || display;
      return (
        <span className={`badge ${cls}`}
          style={{ fontSize: 'var(--fs-caption)', padding: size === 'sm' ? '3px 6px' : '4px 12px', whiteSpace: 'nowrap', justifySelf: 'start', letterSpacing: size === 'sm' ? '0.06em' : undefined }}>
          {full}
        </span>
      );
    }

    // ATT&CK technique map: ONE source of truth. App fetches GET /api/mitre/map
    // (built server-side from adte/data/mitre_technique_map.yaml, the same file
    // the triage output's mitre_details resolve against) once on mount and
    // hands it down through this context. `status` is explicit so a view can
    // tell "this ID is not in the map" apart from "the map has not arrived"
    // ('loading') or "the map could not be fetched" ('error'). The same
    // response carries the official NIST CSF 2.0 text for every subcategory
    // ADTE cites (adte/intel/nist_csf.py), so no framework text lives here.
    const EMPTY_MITRE_MAP = { status: 'loading', techniques: {}, killChainOrder: [], csfSubcategories: {} };
    const MitreMapContext = createContext(EMPTY_MITRE_MAP);
    const useMitreMap = () => useContext(MitreMapContext);

    // Map entry for one technique ID, or null. Own-property check only:
    // technique IDs reach here from alert data, and a plain object lookup
    // would resolve "constructor" or "__proto__" to Object.prototype members.
    function lookupTechnique(mitreMap, id) {
      if (mitreMap.status !== 'ready' || typeof id !== 'string') return null;
      return Object.prototype.hasOwnProperty.call(mitreMap.techniques, id) ? mitreMap.techniques[id] : null;
    }

    // What to say when a technique has no map entry. Only a LOADED map can
    // claim an ID is absent from it.
    function techniqueMissingText(mitreMap) {
      if (mitreMap.status === 'loading') return 'Loading technique details…';
      if (mitreMap.status === 'error') return 'Technique details unavailable';
      return "Not in ADTE's technique map";
    }

    // Multi-line hover text for a technique badge.
    function techniqueTooltip(mitreMap, id) {
      const info = lookupTechnique(mitreMap, id);
      if (!info) return `${id} — ${techniqueMissingText(mitreMap)}`;
      const nist = info.nist_csf ? `${info.nist_csf}${info.nist_csf_name ? ` · ${info.nist_csf_name}` : ''}` : '—';
      return `${id} — ${info.name || id}\nTactic: ${info.tactic || '—'}\nCSF 2.0 monitoring: ${nist}`;
    }

    // Official CSF 2.0 text for a subcategory ID ('' when unknown or the map
    // has not arrived). Own-property check: IDs reach here from responses.
    function csfText(mitreMap, id) {
      const table = mitreMap.csfSubcategories;
      if (typeof id !== 'string' || !table) return '';
      return Object.prototype.hasOwnProperty.call(table, id) ? table[id] : '';
    }

    // External ATT&CK reference, DERIVED from a validated ID — never a URL
    // taken from alert data (LESSONS.md 2026-07-13). Anything that is not a
    // well-formed technique or sub-technique ID gets no link at all.
    const ATTACK_ID_RE = /^T\d{4}(?:\.\d{3})?$/;
    function attackTechniqueUrl(id) {
      if (typeof id !== 'string' || !ATTACK_ID_RE.test(id)) return null;
      const [base, sub] = id.split('.');
      return sub
        ? `https://attack.mitre.org/techniques/${base}/${sub}/`
        : `https://attack.mitre.org/techniques/${base}/`;
    }

    function AttackLink({ id }) {
      const href = attackTechniqueUrl(id);
      if (!href) return null;
      return (
        <a className="link" href={href} target="_blank" rel="noopener noreferrer"
           style={{ fontSize: 'var(--fs-caption)', alignSelf: 'flex-start' }}>
          View {id} on MITRE ATT&CK →
        </a>
      );
    }

    // Provenance of a technique in the triage output's mitre_details.
    const TECH_SOURCE_LABEL = {
      signal:    { label: 'SIGNAL',    title: 'Derived from a fired ADTE scoring signal' },
      native:    { label: 'NATIVE',    title: 'Carried on the alert itself (e.g. Wazuh rule.mitre.id)' },
      rule_text: { label: 'RULE TEXT', title: 'Surfaced by rule-text enrichment' },
    };

    function MitreBadges({ techniques, phase }) {
      const mitreMap = useMitreMap();
      const techs = Array.isArray(techniques) ? techniques : [];
      if (!techs.length && !phase) return null;
      const phaseInfo = phase && NIST_800_61_PHASES[phase];
      return (
        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', alignItems: 'center', marginTop: 6 }}>
          {techs.map(t => {
            const info = lookupTechnique(mitreMap, t);
            const label = info && info.name ? `${t} · ${info.name}` : t;
            const title = techniqueTooltip(mitreMap, t);
            return (
              <span key={t} className="badge badge-accent" title={title} style={{ fontSize: 'var(--fs-caption)' }}>{label}</span>
            );
          })}
          {phase && (
            <span className="badge badge-medium" title={phaseInfo ? `${NIST_PHASE_LABEL[phase]}\n\n${phaseInfo.desc}` : phase} style={{ fontSize: 'var(--fs-caption)' }}>
              {phaseInfo ? `${phase} · ${phaseInfo.fn}` : phase}
            </span>
          )}
        </div>
      );
    }

    function ScoreBar({ riskScore, confidence, verdict, pct }) {
      const color = VERDICT_COLOR[getDisplayVerdict(verdict)] || 'var(--success)';
      return (
        <div style={{ margin: '16px 0' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', marginBottom: 10 }}>
            <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', letterSpacing: '0.08em' }}>RISK SCORE</span>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
              <span className="mono" style={{
                fontSize: 'var(--fs-hero)', fontWeight: 700, color, lineHeight: 1,
                animation: 'countUp 0.4s ease-out both',
              }}>{riskScore}</span>
              <span className="mono" style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)' }}>/100</span>
              <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginLeft: 8 }}>CONF {confidence}%</span>
            </div>
          </div>
          <div className="score-bar-track">
            <div className="score-bar-fill" style={{ width: `${pct}%`, background: color }} />
          </div>
        </div>
      );
    }

    function SignalCard({ name, signal, verdict }) {
      const label = SIGNAL_LABELS[name] || name;
      const maxPts = SIGNAL_WEIGHTS[name] ?? signal.max_possible ?? 10;
      const isSkipped = /skipped|weight redistributed|unavailable/i.test(signal.detail || '');
      const barPct = maxPts > 0 ? Math.min(100, (signal.score / maxPts) * 100) : 0;
      const confPct = Math.round((signal.confidence ?? 0) * 100);
      const barColor = !isSkipped && signal.score > 0
        ? (barPct >= 100 ? 'var(--critical)' : barPct >= 50 ? 'var(--high)' : 'var(--success)')
        : 'var(--border)';
      // Long rationale text used to hard-clamp at 3 lines with no way to read
      // the rest. Now: clamp, detect actual overflow, and offer show more.
      const [expanded, setExpanded] = useState(false);
      const [overflowing, setOverflowing] = useState(false);
      const detailRef = useRef(null);
      useEffect(() => {
        const el = detailRef.current;
        if (el && !expanded) setOverflowing(el.scrollHeight > el.clientHeight + 1);
      }, [signal.detail, expanded]);
      return (
        <div className="panel" style={{
          borderLeft: isSkipped
            ? '3px dashed var(--border-accent)'
            : `3px solid ${barColor}`,
          background: isSkipped ? 'transparent' : undefined,
        }}>
          <div style={{ padding: '12px 14px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', marginBottom: 6 }}>
              <span className="mono" style={{ fontSize: 'var(--fs-caption)', fontWeight: 600, letterSpacing: '0.06em', textTransform: 'uppercase', color: isSkipped ? 'var(--text-muted)' : 'var(--text-primary)' }}>
                {isSkipped ? '⊘ ' : ''}{label}
              </span>
              {isSkipped
                ? <span className="badge badge-low" style={{ opacity: 0.7 }}>SKIPPED</span>
                : <span className="mono" style={{ fontSize: 'var(--fs-small)', color: signal.score > 0 ? barColor : 'var(--text-muted)', fontWeight: 600 }}>{signal.score}/{maxPts}</span>
              }
            </div>
            {!isSkipped && (
              <div className="score-bar-track" style={{ height: 4, marginBottom: 8 }}>
                <div style={{ width: `${barPct}%`, height: '100%', background: barColor, borderRadius: 2 }} />
              </div>
            )}
            <div ref={detailRef} style={{
              fontSize: 'var(--fs-small)', color: isSkipped ? 'var(--text-muted)' : 'var(--text-secondary)', lineHeight: 1.5,
              ...(expanded ? {} : { display: '-webkit-box', WebkitLineClamp: 3, WebkitBoxOrient: 'vertical', overflow: 'hidden' }),
            }}>
              {signal.detail}
            </div>
            {(overflowing || expanded) && (
              <button type="button" className="link link--muted" aria-expanded={expanded}
                style={{ fontSize: 'var(--fs-caption)', marginTop: 4 }}
                onClick={() => setExpanded(e => !e)}>
                {expanded ? 'show less' : 'show more'}
              </button>
            )}
            {!isSkipped && (
              <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', textAlign: 'right', marginTop: 6 }}>conf {confPct}%</div>
            )}
          </div>
        </div>
      );
    }

    function ActionBanner({ result }) {
      const color = VERDICT_COLOR[getDisplayVerdict(result.verdict)] || 'var(--text-muted)';
      return (
        <div className="panel" style={{ borderLeft: `3px solid ${color}`, marginTop: 12 }}>
          <div style={{ padding: '14px 16px' }}>
            <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 6, letterSpacing: '0.08em' }}>RECOMMENDED ACTION</div>
            <div style={{ color, fontWeight: 600, fontSize: 'var(--fs-lead)', marginBottom: 8, lineHeight: 1.4 }}>
              {result.recommended_action}
            </div>
            {result.actions?.length > 0 && (
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 6 }}>
                {result.actions.map(a => (
                  <span key={a} className="badge" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}>{a}</span>
                ))}
              </div>
            )}
            {result.safety?.human_review_required && (
              <div className="mono" style={{ color: 'var(--medium)', fontSize: 'var(--fs-caption)', marginTop: 8 }}>
                ⚠ HUMAN REVIEW REQUIRED — analyst must review before acting on recommendations
              </div>
            )}
          </div>
        </div>
      );
    }

    function FeedbackPanel({ result }) {
      const [submitted, setSubmitted] = useState(null);
      const [busy, setBusy] = useState(false);
      const [failed, setFailed] = useState(false);
      const [ip, setIp] = useState('');

      const incidentId = (result.evidence && result.evidence.incident_id)
        || (result.report && result.report.incident_id)
        || result.incident_id || 'unknown';

      const submit = (label) => {
        setBusy(true); setFailed(false);
        const body = { incident_id: incidentId, label };
        if (ip.trim()) body.ip = ip.trim();
        fetch(`${API_BASE}/api/feedback`, {
          method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() },
          body: JSON.stringify(body),
        })
          .then(r => r.json().then(d => ({ ok: r.ok, d })))
          .then(({ ok, d }) => {
            if (ok) setSubmitted({ label, registryUpdated: d.registry_updated });
            else setFailed(true);
          })
          .catch(() => setFailed(true))
          .finally(() => setBusy(false));
      };

      if (submitted) {
        return (
          <div className="panel" style={{ marginTop: 12 }}>
            <div style={{ padding: '12px 16px' }}>
              <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--success)' }}>
                {submitted.label === 'fp' ? 'FALSE POSITIVE' : 'TRUE POSITIVE'} recorded
                {submitted.registryUpdated && ' — IP promoted to FP registry'}
              </span>
            </div>
          </div>
        );
      }

      return (
        <div className="panel" style={{ marginTop: 12 }}>
          <div className="panel-header">Analyst Feedback</div>
          <div style={{ padding: '12px 16px', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <input
              type="text" value={ip} onChange={e => setIp(e.target.value)}
              placeholder="Source IP (optional)" disabled={busy}
              className="mono"
              style={{ flex: '1 1 140px', minWidth: 120, maxWidth: 200, fontSize: 'var(--fs-small)' }}
            />
            <button className="btn btn-danger" onClick={() => submit('fp')} disabled={busy}>FALSE POSITIVE</button>
            <button className="btn btn-success" onClick={() => submit('tp')} disabled={busy}>TRUE POSITIVE</button>
            {failed && <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--critical)' }}>submission failed</span>}
          </div>
        </div>
      );
    }

    // Skeleton shaped like a triage result (badge, score bar, signal grid).
    function ResultSkeleton() {
      return (
        <div>
          <div className="skeleton" style={{ height: 56, marginBottom: 12 }} />
          <div className="skeleton" style={{ height: 50, marginBottom: 12, width: '70%' }} />
          <div className="skeleton" style={{ height: 52, marginBottom: 12 }} />
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 8 }}>
            {[1,2,3].map(i => <div key={i} className="skeleton" style={{ height: 100 }} />)}
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* Stat Cards                                                           */
    /* ------------------------------------------------------------------ */

    // With onPick, each card is a <button> that sets (or clears) the queue's
    // verdict filter. Counts always cover every loaded row, never the
    // filtered subset, so the cards keep answering "what came in".
    function StatCards({ rows, loading, onPick, active }) {
      const high   = rows ? rows.filter(r => r.verdict === 'high_risk').length   : 0;
      const medium = rows ? rows.filter(r => r.verdict === 'medium_risk').length : 0;
      const low    = rows ? rows.filter(r => r.verdict === 'low_risk').length    : 0;

      const cards = [
        { label: 'High Risk',    sublabel: 'high_risk',    value: high,   color: 'var(--high)' },
        { label: 'Medium Risk',  sublabel: 'medium_risk',  value: medium, color: 'var(--medium)' },
        { label: 'Low Risk',     sublabel: 'low_risk',     value: low,    color: 'var(--success)' },
      ];

      return (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12, marginBottom: 20 }}>
          {cards.map(card => {
            const isActive = active === card.sublabel;
            const body = (
              <>
                <div className="stat-label">{card.label}</div>
                {loading && rows === null
                  ? <div className="skeleton" style={{ height: 32, width: '60%', margin: '4px 0' }} />
                  : <div className="stat-value" style={{ color: card.color }}>{card.value}</div>
                }
              </>
            );
            if (!onPick) {
              return <div key={card.label} className="stat-card animate-in" style={{ borderLeft: `4px solid ${card.color}` }}>{body}</div>;
            }
            return (
              <button key={card.label} type="button" className="stat-card stat-card--button animate-in"
                aria-pressed={isActive}
                title={isActive ? `Clear the ${card.label} filter` : `Show only ${card.label} alerts`}
                onClick={() => onPick(card.sublabel)}
                style={{ borderLeft: `4px solid ${card.color}`, outline: isActive ? `2px solid ${card.color}` : undefined }}>
                {body}
              </button>
            );
          })}
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* Queue filters                                                        */
    /* ------------------------------------------------------------------ */

    // One entry per filterable field: the chip label and how a row matches.
    // Active filters combine with AND: a row shows only if every one matches.
    const QUEUE_FILTERS = {
      verdict:      { label: 'Verdict', show: v => VERDICT_LABEL[v] || v, match: (row, v) => row.verdict === v },
      user:         { label: 'User',    match: (row, v) => row.user === v },
      source_ip:    { label: 'IP',      match: (row, v) => row.source_ip === v },
      top_signal:   { label: 'Signal',  match: (row, v) => row.top_signal === v },
      mitre_tactic: { label: 'Tactic',  match: (row, v, mitreMap) => rowTactics(row, mitreMap).includes(v) },
      country:      { label: 'Country', match: (row, v) => rowCountries(row).includes(v) },
    };

    // Distinct non-blank ISO country codes across a queue row's events.
    function rowCountries(row) {
      const events = (row && row.incident_json && Array.isArray(row.incident_json.events)) ? row.incident_json.events : [];
      const out = [];
      for (const ev of events) {
        const c = ev && ev.location && ev.location.country;
        if (c && !out.includes(c)) out.push(c);
      }
      return out;
    }

    // Every ATT&CK tactic on a queue row. The server-owned technique map is the
    // source (one tactic per technique ID, de-duplicated). The row's own
    // mitre_tactic comes from the report text, so it is used only when the map
    // gives none (map loading, map error, or no mapped techniques); merging the
    // two could make near-duplicates such as "Initial access" / "Initial Access".
    function rowTactics(row, mitreMap) {
      const ids = row && Array.isArray(row.mitre_techniques) ? row.mitre_techniques : [];
      const out = [];
      for (const id of ids) {
        const t = lookupTechnique(mitreMap, id)?.tactic;
        if (typeof t === 'string' && t && !out.includes(t)) out.push(t);
      }
      if (out.length === 0 && row && typeof row.mitre_tactic === 'string' && row.mitre_tactic) out.push(row.mitre_tactic);
      return out;
    }

    function applyQueueFilters(rows, filters, mitreMap) {
      const active = Object.entries(filters).filter(([k, v]) => v != null && v !== '' && QUEUE_FILTERS[k]);
      if (active.length === 0) return rows;
      return rows.filter(row => active.every(([k, v]) => QUEUE_FILTERS[k].match(row, v, mitreMap)));
    }

    // Count values across rows. keyFn returns one value or an array of values
    // (a row adds at most 1 to each distinct value it carries). Blanks are
    // skipped. Sorted by count, then value, so the order is stable.
    function countBy(rows, keyFn) {
      const counts = new Map();
      for (const row of rows || []) {
        const raw = keyFn(row);
        const vals = Array.isArray(raw) ? raw : [raw];
        for (const v of new Set(vals)) {
          if (v == null || v === '') continue;
          counts.set(v, (counts.get(v) || 0) + 1);
        }
      }
      return [...counts.entries()]
        .map(([value, count]) => ({ value, count }))
        .sort((a, b) => b.count - a.count || String(a.value).localeCompare(String(b.value)));
    }

    // A panel of the top values as real <button>s: click sets the filter,
    // clicking the active value clears it. The caption says how many alerts
    // were counted, because /api/queue returns at most LIMIT rows.
    function RankedBars({ title, items, active, onPick, caption, emptyText, top = 5 }) {
      const shown = items.slice(0, top);
      const max = shown.length ? shown[0].count : 0;
      return (
        <div className="panel">
          <div className="panel-header">{title}</div>
          <div className="panel-body" style={{ padding: '10px 12px' }}>
            <div className="mono" style={{ fontSize: 'var(--fs-micro)', color: 'var(--text-muted)', marginBottom: 8 }}>{caption}</div>
            {shown.length === 0 && (
              <div style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>{emptyText || 'Nothing to count.'}</div>
            )}
            {shown.map(({ value, count }) => {
              const isActive = active === value;
              return (
                <button key={value} type="button" className="ranked-bar hover-row" aria-pressed={isActive}
                  title={isActive ? `Clear the filter on ${value}` : `Filter the queue to ${value}`}
                  onClick={() => onPick(value)}>
                  <span className="ranked-bar__label mono">{value}</span>
                  <span className="ranked-bar__count mono">{count}</span>
                  <span className="ranked-bar__track" aria-hidden="true">
                    <span className="ranked-bar__fill" style={{ width: `${max ? Math.max(4, Math.round(100 * count / max)) : 0}%` }} />
                  </span>
                </button>
              );
            })}
            {items.length > top && (
              <div className="mono" style={{ fontSize: 'var(--fs-micro)', color: 'var(--text-muted)', marginTop: 6 }}>
                +{items.length - top} more not shown
              </div>
            )}
          </div>
        </div>
      );
    }

    function FilterChips({ filters, onRemove, onClear, shown, total }) {
      const active = Object.entries(filters).filter(([k, v]) => v != null && v !== '' && QUEUE_FILTERS[k]);
      // Always rendered while the queue has rows (the caller guards on that), so the
      // table does not jump when the first chip is added or the last is removed.
      return (
        <div className="filter-bar">
          <span className="micro-label">FILTERS</span>
          <div className="filter-bar__chips">
            {active.length === 0 && <span className="filter-bar__none">None</span>}
            {active.map(([k, v]) => {
              const def = QUEUE_FILTERS[k];
              const text = def.show ? def.show(v) : v;
              // The tooltip carries the full value for a truncated chip. It is
              // hover-only, so on touch the full value is not reachable.
              return (
                <button key={k} type="button" className="pill pill--token" onClick={() => onRemove(k)}
                  title={`Remove the ${def.label} filter: ${text}`} aria-label={`Remove filter ${def.label}: ${text}`}>
                  <span className="pill__label">{def.label}: {text}</span>
                  <span className="pill__x" aria-hidden="true">×</span>
                </button>
              );
            })}
            {active.length > 0 && (
              <button type="button" className="link" onClick={onClear}>Clear all</button>
            )}
          </div>
          <div className="filter-bar__meta">
            {active.length > 1 && <span className="micro-label">Filters combine (AND)</span>}
            <span className="mono filter-bar__count">Showing {shown} of {total} loaded</span>
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* Donut Chart                                                          */
    /* ------------------------------------------------------------------ */

    function VerdictDonut({ rows, loading }) {
      const canvasRef = useRef(null);
      const chartRef = useRef(null);
      const theme = useTheme();

      const counts = useMemo(() => {
        if (!rows) return { high: 0, medium: 0, low: 0 };
        return {
          high:   rows.filter(r => r.verdict === 'high_risk').length,
          medium: rows.filter(r => r.verdict === 'medium_risk').length,
          low:    rows.filter(r => r.verdict === 'low_risk').length,
        };
      }, [rows]);

      // `theme` in the deps re-draws the canvas on toggle — cssVar() resolves
      // to the OTHER palette's literals only after the attribute flips.
      useEffect(() => {
        if (!canvasRef.current) return;
        if (chartRef.current) chartRef.current.destroy();

        const ctx = canvasRef.current.getContext('2d');

        chartRef.current = new Chart(ctx, {
          type: 'doughnut',
          data: {
            labels: ['High Risk', 'Medium Risk', 'Low Risk'],
            datasets: [{
              data: [counts.high, counts.medium, counts.low],
              backgroundColor: [cssVar('--high'), cssVar('--medium'), cssVar('--low')],
              borderColor: cssVar('--bg-surface'),
              borderWidth: 2,
            }],
          },
          options: {
            responsive: true,
            maintainAspectRatio: true,
            cutout: '65%',
            plugins: {
              legend: { display: false },
              tooltip: {
                backgroundColor: cssVar('--bg-elevated'),
                titleColor: cssVar('--text-primary'),
                bodyColor: cssVar('--text-secondary'),
                borderColor: cssVar('--border'),
                borderWidth: 1,
              },
            },
          },
        });

        return () => { if (chartRef.current) chartRef.current.destroy(); };
      }, [counts, theme]);

      return (
        <div className="panel animate-in">
          <div className="panel-header">Verdict Distribution</div>
          <div className="panel-body" style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
            {loading && rows === null ? (
              <>
                <div className="skeleton" style={{ width: 120, height: 120, borderRadius: '50%', flexShrink: 0 }} />
                <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {[70, 50, 80, 60].map((w, i) => (
                    <div key={i} className="skeleton" style={{ height: 14, width: `${w}%` }} />
                  ))}
                </div>
              </>
            ) : (
              <>
                {/* Chart.js sizes a responsive canvas from a relatively
                    positioned parent; flexShrink 0 stops it being squeezed. */}
                <div style={{ position: 'relative', width: 120, height: 120, flexShrink: 0 }}>
                  <canvas ref={canvasRef} />
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, flex: '1 1 120px', minWidth: 0 }}>
                  {[
                    { label: 'High Risk',   sublabel: 'high_risk',   color: 'var(--high)',   count: counts.high },
                    { label: 'Medium Risk', sublabel: 'medium_risk', color: 'var(--medium)', count: counts.medium },
                    { label: 'Low Risk',    sublabel: 'low_risk',    color: 'var(--low)',    count: counts.low },
                  ].map(item => (
                    <div key={item.label} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <div style={{ width: 10, height: 10, borderRadius: 2, background: item.color, flexShrink: 0 }} />
                      <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{item.label}</span>
                      <span className="mono" style={{ fontSize: 'var(--fs-small)', fontWeight: 600, color: item.color, marginLeft: 'auto' }}>{item.count}</span>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* Sparkline                                                            */
    /* ------------------------------------------------------------------ */

    function Sparkline({ rows }) {
      const canvasRef = useRef(null);
      const chartRef = useRef(null);
      const theme = useTheme();

      useEffect(() => {
        if (!canvasRef.current || !rows || rows.length === 0) return;
        if (chartRef.current) chartRef.current.destroy();

        const hourBuckets = {};
        rows.forEach(r => {
          const h = r.timestamp ? r.timestamp.slice(11, 13) : '00';
          hourBuckets[h] = (hourBuckets[h] || 0) + 1;
        });
        const labels = Array.from({ length: 24 }, (_, i) => String(i).padStart(2, '0'));
        const data = labels.map(l => hourBuckets[l] || 0);

        const ctx = canvasRef.current.getContext('2d');
        const gridColor = cssVar('--border');
        const tickColor = cssVar('--text-muted');

        chartRef.current = new Chart(ctx, {
          type: 'line',
          data: {
            labels,
            datasets: [{
              data,
              borderColor: cssVar('--accent'),
              backgroundColor: cssVar('--accent-dim'),
              borderWidth: 2,
              fill: true,
              tension: 0.4,
              pointRadius: 0,
              pointHoverRadius: 4,
            }],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
              x: {
                grid: { color: gridColor },
                ticks: { color: tickColor, font: { size: 9, family: 'JetBrains Mono' }, maxRotation: 0 },
              },
              y: {
                grid: { color: gridColor },
                ticks: { color: tickColor, font: { size: 9, family: 'JetBrains Mono' } },
                beginAtZero: true,
              },
            },
            plugins: { legend: { display: false }, tooltip: {
              backgroundColor: cssVar('--bg-elevated'),
              titleColor: cssVar('--text-primary'),
              bodyColor: cssVar('--text-secondary'),
              borderColor: cssVar('--border'),
              borderWidth: 1,
            }},
          },
        });

        return () => { if (chartRef.current) chartRef.current.destroy(); };
      }, [rows, theme]);

      return (
        <div className="panel animate-in">
          <div className="panel-header">Alert Volume (by hour)</div>
          <div className="panel-body" style={{ height: 120 }}>
            <canvas ref={canvasRef} />
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* TriageResult                                                         */
    /* ------------------------------------------------------------------ */

    // Alert-supplied URLs are UNTRUSTED (a hostile alert controls
    // data.virustotal.permalink). React does not sanitize href, so a
    // javascript:/data: URI would be executable on click. Render a link only
    // when it is an https:// URL on VirusTotal's own host.
    function safeVtPermalink(raw) {
      if (typeof raw !== 'string' || !raw) return null;
      try {
        const u = new URL(raw);
        if (u.protocol !== 'https:') return null;
        if (u.hostname !== 'virustotal.com' && !u.hostname.endsWith('.virustotal.com')) return null;
        return u.href;
      } catch {
        return null;  // not an absolute URL → never rendered as a link
      }
    }

    function MalwarePanel({ result }) {
      const files = result.evidence?.files;
      if (!files || files.length === 0) return null;
      const lookups = result.evidence?.file_reputation || {};
      return (
        <div className="panel" style={{ marginTop: 12, borderLeft: '3px solid var(--medium)' }}>
          <div className="panel-header" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span>Malware Evidence</span>
            <span className="badge" style={{ fontSize: 'var(--fs-micro)', background: 'var(--medium-dim)', color: 'var(--medium)', border: '1px solid var(--medium)' }}>FILE REPUTATION</span>
          </div>
          <div className="panel-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {files.map((f, i) => {
              const hash = f.sha256 || f.sha1 || f.md5 || '';
              const lookup = hash ? lookups[hash.toLowerCase()] : null;
              const hasEmbedded = f.vt_positives != null && f.vt_total;
              const ratio = hasEmbedded ? f.vt_positives / f.vt_total : null;
              const malicious = ratio != null ? ratio >= 0.5 : (lookup ? lookup.is_malicious : false);
              const ratioColor = malicious ? 'var(--high)' : 'var(--text-secondary)';
              // NB: a hex-alpha suffix cannot be appended to a var() — use the
              // -dim token for the tint instead.
              const ratioBg = malicious ? 'var(--high-dim)' : 'var(--bg-elevated)';
              return (
                <div key={i} style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  {f.path && (
                    <div className="mono" style={{ fontSize: 'var(--fs-body)', fontWeight: 600, wordBreak: 'break-all' }}>{f.path}</div>
                  )}
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    {hasEmbedded && (
                      <span className="badge" style={{ fontSize: 'var(--fs-caption)', background: ratioBg, color: ratioColor, border: `1px solid ${ratioColor}` }}>
                        VirusTotal {f.vt_positives}/{f.vt_total} engines
                      </span>
                    )}
                    {!hasEmbedded && lookup && lookup.not_checked && (
                      <span className="badge badge-medium" style={{ fontSize: 'var(--fs-caption)' }}>
                        NOT CHECKED · {lookup.not_checked}
                      </span>
                    )}
                    {!hasEmbedded && lookup && !lookup.not_checked && (
                      <span className="badge" style={{ fontSize: 'var(--fs-caption)', background: ratioBg, color: ratioColor, border: `1px solid ${ratioColor}` }}>
                        {lookup.is_malicious ? 'MALICIOUS' : 'CLEAN'} · {lookup.source}
                        {lookup.positives != null && lookup.total != null ? ` ${lookup.positives}/${lookup.total}` : ''}
                      </span>
                    )}
                    {f.fim_action && (
                      <span className="badge badge-accent" style={{ fontSize: 'var(--fs-caption)' }}>
                        FIM: {f.fim_action}{f.fim_action === 'deleted' ? ' (Wazuh active response)' : ''}
                      </span>
                    )}
                  </div>
                  {hash && (
                    <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }} title={hash}>
                      {hash.slice(0, 16)}… ({hash.length === 64 ? 'sha256' : hash.length === 40 ? 'sha1' : 'md5'})
                    </div>
                  )}
                  {(() => {
                    const href = safeVtPermalink(f.vt_permalink);
                    if (!href) return null;
                    return (
                      <a href={href} target="_blank" rel="noopener noreferrer"
                         style={{ fontSize: 'var(--fs-caption)', color: 'var(--accent)' }}>
                        VirusTotal report →
                      </a>
                    );
                  })()}
                </div>
              );
            })}
            <div style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', fontStyle: 'italic' }}>
              ADTE recommends containment — Wazuh's active response is the executor. ADTE never deletes.
            </div>
          </div>
        </div>
      );
    }

    function TriageResult({ result, scoreBarPct, onOpenCase }) {
      const signalSummary = result.report?.signal_summary || {};
      const caseInfo = result.case;
      return (
        <div>
          <div style={{ marginBottom: 12 }}>
            <VerdictBadge verdict={result.verdict} riskScore={result.risk_score} />
          </div>
          <ScoreBar riskScore={result.risk_score} confidence={result.confidence} verdict={result.verdict} pct={scoreBarPct} />
          <MitreBadges techniques={result.mitre_techniques} phase={result.nist_phase} />
          {caseInfo && (
            <div className="panel" style={{ marginTop: 12, borderLeft: `3px solid ${caseInfo.escalated ? 'var(--high)' : 'var(--accent)'}` }}>
              <div className="panel-header" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span className="mono case-id">{caseInfo.case_id}</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  {caseInfo.escalated && <span className="badge badge-high" style={{ fontSize: 'var(--fs-micro)' }}>ESCALATED</span>}
                  <VerdictBadge verdict={caseInfo.case_verdict} riskScore={caseInfo.case_score} />
                </div>
              </div>
              <div className="panel-body" style={{ fontSize: 'var(--fs-body)', color: 'var(--text-secondary)', display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div>
                  {caseInfo.alert_count} correlated alert{caseInfo.alert_count === 1 ? '' : 's'} in the {caseInfo.window_minutes} min window
                  · case score <span className="mono" style={{ fontWeight: 600 }}>{caseInfo.case_score}</span>
                </div>
                {caseInfo.kill_chain?.detected && <TacticChips tactics={caseInfo.kill_chain.tactics_in_order} />}
                {caseInfo.related_incident_ids?.length > 0 && (
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>
                    Related: {caseInfo.related_incident_ids.join(', ')}
                  </div>
                )}
                {onOpenCase && (
                  <button className="btn" style={{ alignSelf: 'flex-start', fontSize: 'var(--fs-small)' }}
                    onClick={() => onOpenCase(caseInfo.case_id)}>
                    View case →
                  </button>
                )}
              </div>
            </div>
          )}
          <MalwarePanel result={result} />
          {result.report?.one_paragraph_summary && (() => {
            const isMock = (result.report.confidence_note || '').includes('template-based');
            return (
              <div className="panel" style={{ marginTop: 12 }}>
                <div className="panel-header" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <span>Summary</span>
                  <span className={`badge ${isMock ? '' : 'badge-accent'}`} style={{ fontSize: 'var(--fs-micro)' }}>
                    {isMock ? 'DETERMINISTIC' : 'CLAUDE'}
                  </span>
                </div>
                <div className="panel-body" style={{ fontSize: 'var(--fs-body)', lineHeight: 1.65, color: 'var(--text-secondary)' }}>
                  {result.report.one_paragraph_summary}
                </div>
                {result.report.confidence_note && (
                  <div style={{ padding: '4px 12px 10px', fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', fontStyle: 'italic' }}>
                    {result.report.confidence_note}
                  </div>
                )}
              </div>
            );
          })()}
          <div style={{ marginTop: 16 }}>
            <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', letterSpacing: '0.08em', marginBottom: 10 }}>SIGNAL BREAKDOWN</div>
            <div className="signal-grid">
              {SIGNAL_ORDER.map(name => {
                const s = signalSummary[name];
                return s ? <SignalCard key={name} name={name} signal={s} verdict={result.verdict} /> : null;
              })}
            </div>
          </div>
          {result.report && <MitrePanel result={result} />}
          <ActionBanner result={result} />
          <FeedbackPanel result={result} />
          <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginTop: 14, display: 'flex', gap: 14, justifyContent: 'flex-end', flexWrap: 'wrap' }}>
            {result.report?.incident_id && <span>INC: {result.report.incident_id}</span>}
            {result.report?.user && <span>USER: {result.report.user}</span>}
            {result.report?.timestamp && <span>{result.report.timestamp.slice(0,19).replace('T',' ')} UTC</span>}
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* MitrePanel                                                           */
    /* ------------------------------------------------------------------ */

    // Same technique set as the MITRE / NIST view's last-triage panel: the
    // top-level IDs + mitre_details, not report.mitre_techniques (a signal-only
    // subset that drops native IDs such as T1090.003).
    function MitrePanel({ result }) {
      const mitreMap = useMitreMap();
      const report = result.report;
      const techniques = lastTriageTechniques(result, mitreMap);
      const reportTactics = Array.isArray(report.mitre_tactics) ? report.mitre_tactics.filter(t => typeof t === 'string' && t) : [];
      const tactics = [...new Set([...reportTactics, ...techniques.map(t => t.tactic).filter(Boolean)])];
      const phases = report.nist_phases || [];
      if (tactics.length === 0 && techniques.length === 0) return null;
      return (
        <div className="panel" style={{ marginTop: 12 }}>
          <div className="panel-header">MITRE ATT&CK / NIST CSF 2.0</div>
          <div className="panel-body">
            {tactics.length > 0 && (
              <div style={{ marginBottom: 10, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {tactics.map(t => <span key={t} className="badge badge-high">{t}</span>)}
              </div>
            )}
            {techniques.length > 0 && (
              <div style={{ marginBottom: 10 }}>
                {techniques.map(t => (
                  <div key={t.id} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                    <span className="badge badge-accent">{t.id}</span>
                    <span style={{ fontSize: 'var(--fs-small)', color: t.name ? 'var(--text-secondary)' : 'var(--text-muted)' }}>{t.name || techniqueMissingText(mitreMap)}</span>
                  </div>
                ))}
              </div>
            )}
            {phases.length > 0 && (
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                <span className="micro-label">CSF 2.0</span>
                {phases.map(p => (
                  <span key={p} className="badge badge-medium" title={csfText(mitreMap, p) || p}>{p}</span>
                ))}
              </div>
            )}
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: QueueView                                                      */
    /* ------------------------------------------------------------------ */

    function QueueView({ onLoadIncident, onGoIntel }) {
      const [rows, setRows] = useState(null);
      const [loading, setLoading] = useState(true);
      const [dataSource, setDataSource] = useState(null);
      const [hours, setHours] = useState(24);
      const [limit, setLimit] = useState(50);
      const [minLevel, setMinLevel] = useState(1);
      const [lastFetch, setLastFetch] = useState(null);
      const [authError, setAuthError] = useState(null);
      const [sortCol, setSortCol] = useState('risk_score');
      const [sortDir, setSortDir] = useState('desc');
      // Active filters, one value per QUEUE_FILTERS key. They survive a
      // refetch on purpose: a chip is never dropped silently.
      const [filters, setFilters] = useState({});

      // Clicking the active value clears that filter; any other value sets it.
      const toggleFilter = useCallback((key, value) => {
        setFilters(f => {
          const next = { ...f };
          if (next[key] === value) delete next[key];
          else next[key] = value;
          return next;
        });
      }, []);
      const removeFilter = useCallback(key => {
        setFilters(f => { const next = { ...f }; delete next[key]; return next; });
      }, []);
      const clearFilters = useCallback(() => setFilters({}), []);

      const load = useCallback((h, lim, ml) => {
        setLoading(true);
        const params = new URLSearchParams({ hours: h, limit: lim, min_level: ml });
        fetch(`${API_BASE}/api/queue?${params}`, { headers: authHeaders() })
          .then(r => {
            // An auth failure is NOT a Wazuh outage.  A 401/403 body is valid
            // JSON, so without this status check it parsed cleanly, left
            // rows/source undefined, and rendered the amber "WAZUH
            // UNAVAILABLE" banner — telling the operator to configure a SIEM
            // when they simply needed to log in.  Sessions end after 8 hours,
            // on logout, or when their key is rotated, so this is a common
            // case, not an edge case.  (They survive a redeploy since the
            // Railway Volume, checked live 2026-12-14.)
            if (r.status === 401 || r.status === 403) {
              const err = new Error('auth');
              err.authStatus = r.status;
              throw err;
            }
            return r.json();
          })
          .then(data => {
            setAuthError(null);
            setRows(data.rows || []);
            setDataSource(data.source || null);
            setLastFetch(new Date());
            setLoading(false);
          })
          .catch(e => {
            setAuthError(e && e.authStatus ? e.authStatus : null);
            setRows([]);
            setDataSource(null);
            setLoading(false);
          });
      }, []);

      // The auto-refresh reads the CURRENT params from this ref. It used to
      // close over the first render's hours/limit/level, so every 60 s tick
      // silently refetched with the defaults and undid the analyst's change.
      const paramsRef = useRef({ hours, limit, minLevel });
      paramsRef.current = { hours, limit, minLevel };

      useEffect(() => {
        load(hours, limit, minLevel);
        const id = setInterval(() => {
          const p = paramsRef.current;
          load(p.hours, p.limit, p.minLevel);
        }, 60000);
        return () => clearInterval(id);
      }, []);

      const applyPreset = h => {
        setHours(h);
        load(h, limit, minLevel);
      };
      const HOUR_PRESETS = [{ h: 1, label: '1h' }, { h: 24, label: '24h' }, { h: 168, label: '7d' }];

      const mitreMap = useMitreMap();
      const filteredRows = useMemo(() => (rows ? applyQueueFilters(rows, filters, mitreMap) : []), [rows, filters, mitreMap]);
      const hasFilters = Object.keys(filters).length > 0;

      const sortedRows = useMemo(() => {
        return [...filteredRows].sort((a, b) => {
          let va = a[sortCol], vb = b[sortCol];
          if (typeof va === 'string') va = va.toLowerCase();
          if (typeof vb === 'string') vb = vb.toLowerCase();
          if (va < vb) return sortDir === 'asc' ? -1 : 1;
          if (va > vb) return sortDir === 'asc' ? 1 : -1;
          return 0;
        });
      }, [filteredRows, sortCol, sortDir]);

      const handleSort = (col) => {
        if (sortCol === col) setSortDir(d => d === 'asc' ? 'desc' : 'asc');
        else { setSortCol(col); setSortDir('desc'); }
      };

      const handleRefresh = () => load(hours, limit, minLevel);

      const colTemplate = '80px 130px 1fr 120px 70px 120px 70px';
      const headers = [
        { key: 'timestamp', label: 'Time' },
        { key: 'incident_id', label: 'Incident ID' },
        { key: 'user', label: 'User' },
        { key: 'source_ip', label: 'Source IP' },
        { key: 'risk_score', label: 'Risk' },
        { key: 'verdict', label: 'Verdict' },
        { key: 'status', label: 'Status' },
      ];

      // Live-source banner styling as data, not code: adding a future
      // adapter (splunk, elastic, ...) is one entry here — any source not
      // in this map falls through to the DEMO MODE banner.
      const LIVE_SOURCE_BANNERS = {
        wazuh:    { label: 'WAZUH LIVE',    tone: 'success', noun: 'alert' },
        sentinel: { label: 'SENTINEL LIVE', tone: 'info',    noun: 'incident' },
      };

      // IIFE used here because the banner has three possible outcomes
      // (null / live-source banner / demo banner) — cleaner than nested ternaries.
      const sourceBanner = (() => {
        if (loading && rows === null) return null;
        // Auth first: a logged-out session must never be reported as a SIEM
        // outage.  Sessions expire (8 h TTL), end on logout, or die with a
        // rotated key.
        if (authError) {
          return (
            <Banner label={authError === 403 ? 'INSUFFICIENT ROLE' : 'AUTHENTICATION REQUIRED'} style={{ marginBottom: 16 }}>
              {authError === 403
                ? 'This passkey lacks the analyst role needed to read the queue.'
                : 'Your session expired or was signed out. Log in again in Settings. Recruiters: grab the recruiter passkey there.'}
            </Banner>
          );
        }
        const liveBanner = LIVE_SOURCE_BANNERS[dataSource];
        if (liveBanner) {
          return (
            <Banner tone={liveBanner.tone} label={liveBanner.label} style={{ marginBottom: 16 }}>
              {rows ? rows.length : 0} {liveBanner.noun}{rows && rows.length !== 1 ? 's' : ''} retrieved (last {hours}h)
            </Banner>
          );
        }
        // Demo mode is the EXPECTED state for the hosted deployment (the Wazuh
        // Indexer lives on a private VM), so it reads as deliberate, not as an
        // outage.  The old copy shouted "WAZUH UNAVAILABLE" in warning amber
        // and told visitors to configure an env var — an operator message on a
        // showcase, which made a healthy deploy look broken.
        return (
          <Banner label="DEMO MODE" style={{ marginBottom: 16 }}>
            {rows ? rows.length : 8} sample alert{(!rows || rows.length !== 1) ? 's' : ''}: identity attacks plus a live Wazuh
            FIM → VirusTotal → active-response malware pipeline. Click any row to triage it.
            Point <code>ADTE_WAZUH_HOST</code> at a Wazuh Indexer — or set the <code>ADTE_SENTINEL_*</code> credentials for a live Microsoft Sentinel workspace — to stream real alerts.
          </Banner>
        );
      })();

      return (
        <div className="view">
          {sourceBanner}
          <StatCards rows={rows} loading={loading} active={filters.verdict}
            onPick={v => toggleFilter('verdict', v)} />

          {/* Two charts side by side when there is room; stacked on a phone. */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 320px), 1fr))', gap: 12, marginBottom: 20 }}>
            <VerdictDonut rows={rows} loading={loading} />
            <Sparkline rows={rows} />
          </div>

          {/* Breakdown: top values in the loaded (and filtered) alerts. Each
              bar is a button that sets that filter. */}
          {!loading && rows && rows.length > 0 && (() => {
            const n = filteredRows.length;
            const caption = hasFilters
              ? `in the ${n} of ${rows.length} loaded alert${rows.length === 1 ? '' : 's'} that match the filters`
              : `in the ${n} loaded alert${n === 1 ? '' : 's'}`;
            const panels = [
              { key: 'source_ip',    title: 'Top source IPs', fn: r => r.source_ip },
              { key: 'user',         title: 'Top users',      fn: r => r.user },
              { key: 'top_signal',   title: 'Top signals',    fn: r => r.top_signal },
              { key: 'mitre_tactic', title: 'Tactics',        fn: r => rowTactics(r, mitreMap),
                note: 'An alert counts once per tactic.' },
            ];
            return (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 240px), 1fr))', gap: 12, marginBottom: 20 }}>
                {panels.map(p => (
                  <RankedBars key={p.key} title={p.title} caption={p.note ? <>{caption}<br />{p.note}</> : caption}
                    items={countBy(filteredRows, p.fn)} active={filters[p.key]}
                    onPick={v => toggleFilter(p.key, v)}
                    emptyText={hasFilters ? 'No values in the filtered alerts.' : 'No values in the loaded alerts.'} />
                ))}
                {/* Countries: every country is listed (no top-5 cut), so each
                    one stays filterable here even where a map can't show it.
                    An incident counts once per country, however many events. */}
                <RankedBars title="Sign-in countries" top={Infinity}
                  caption={<>{caption}<br />Identity alerts only; host alerts carry no location.</>}
                  items={countBy(filteredRows, rowCountries)} active={filters.country}
                  onPick={v => toggleFilter('country', v)}
                  emptyText={hasFilters ? 'No sign-in locations in the filtered alerts.' : 'No sign-in locations in the loaded alerts.'} />
              </div>
            );
          })()}

          {/* Controls */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 14, flexWrap: 'wrap' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <label className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>HOURS</label>
              <input type="number" min="1" max="168" value={hours}
                onChange={e => setHours(Math.max(1, Math.min(168, parseInt(e.target.value) || 24)))}
                style={{ width: 56, fontFamily: 'JetBrains Mono, monospace', fontSize: 'var(--fs-small)' }} />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <label className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>LIMIT</label>
              <input type="number" min="1" max="500" value={limit}
                onChange={e => setLimit(Math.max(1, Math.min(500, parseInt(e.target.value) || 50)))}
                style={{ width: 60, fontFamily: 'JetBrains Mono, monospace', fontSize: 'var(--fs-small)' }} />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <label className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>LEVEL</label>
              <input type="number" min="1" max="15" value={minLevel}
                onChange={e => setMinLevel(Math.max(1, Math.min(15, parseInt(e.target.value) || 1)))}
                style={{ width: 50, fontFamily: 'JetBrains Mono, monospace', fontSize: 'var(--fs-small)' }} />
            </div>
            <button className="btn btn-primary" onClick={handleRefresh} disabled={loading}>
              {loading ? 'Loading…' : 'Refresh'}
            </button>
            <div role="group" aria-label="Time window" style={{ display: 'flex', alignItems: 'center' }}>
              {HOUR_PRESETS.map(p => (
                <button key={p.h} type="button" className={`tab${hours === p.h ? ' active' : ''}`}
                  aria-pressed={hours === p.h} disabled={loading}
                  onClick={() => applyPreset(p.h)} style={{ padding: '6px 10px' }}
                  title={`Load alerts from the last ${p.label}`}>
                  {p.label}
                </button>
              ))}
            </div>
            <span className="mono" style={{ marginLeft: 'auto', fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>
              {lastFetch ? `Last: ${lastFetch.toLocaleTimeString()}` : ''}
            </span>
          </div>
          {dataSource === 'demo' && (
            <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginTop: -6, marginBottom: 14 }}>
              Demo alerts are fixed samples from Jan 2025; the time window applies to live Wazuh or Sentinel alerts.
            </div>
          )}

          {/* Table */}
          {loading && <TableSkeleton />}

          {!loading && (!rows || rows.length === 0) && (
            <EmptyState title="No alerts in queue"
              hint="Live sources are polled every 60 seconds — or lower the LEVEL filter to include informational alerts." />
          )}

          {!loading && rows && rows.length > 0 && (
            <FilterChips filters={filters} onRemove={removeFilter} onClear={clearFilters}
              shown={filteredRows.length} total={rows.length} />
          )}

          {!loading && rows && rows.length > 0 && hasFilters && filteredRows.length === 0 && (
            <EmptyState title="No loaded alerts match these filters"
              hint={`None of the ${rows.length} loaded alert${rows.length === 1 ? '' : 's'} match every active filter. Remove a chip above, or clear them all.`}
              actionLabel="Clear filters" onAction={clearFilters} />
          )}

          {!loading && rows && filteredRows.length > 0 && (
            <div className="data-table data-table--scroll">
              <div className="data-table-header" style={{ gridTemplateColumns: colTemplate }}>
                {headers.map(h => (
                  <span key={h.key} onClick={() => handleSort(h.key)} style={{ cursor: 'pointer' }}>
                    {h.label} {sortCol === h.key ? (sortDir === 'asc' ? '↑' : '↓') : ''}
                  </span>
                ))}
              </div>
              {sortedRows.map(row => {
                const qTechs = Array.isArray(row.mitre_techniques) ? row.mitre_techniques : [];
                return (
                  <div key={row.incident_id}>
                    <div className="data-table-row" style={{ gridTemplateColumns: colTemplate }}
                      onClick={() => onLoadIncident(row)}>
                      <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>
                        {row.timestamp ? row.timestamp.slice(11,19) : '—'}
                      </span>
                      <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{row.incident_id}</span>
                      <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{row.user}</span>
                      {row.source_ip
                        ? <InlineLink mono style={{ fontSize: 'var(--fs-small)' }}
                            onClick={() => onGoIntel && onGoIntel(row.source_ip)}
                            title={`Look up ${row.source_ip} in Threat Intel`}>
                            {row.source_ip}
                          </InlineLink>
                        : <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>—</span>}
                      <RiskCell score={row.risk_score} color={VERDICT_COLOR[getDisplayVerdict(row.verdict, row.risk_score)]} />
                      <VerdictBadge verdict={row.verdict} riskScore={row.risk_score} size="sm" />
                      <span className="badge badge-low">OPEN</span>
                    </div>
                    {(qTechs.length > 0 || row.nist_phase) && (
                      <div style={{ padding: '0 16px 8px' }}>
                        <MitreBadges techniques={qTechs} phase={row.nist_phase} />
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
          <LegendFooter hints={['Auto-refreshes every 60s', 'Click a row to triage it']} />
        </div>
      );
    }

    // Summary table for /api/triage/batch responses. Reuses the QueueView
    // data-table idiom; clicking a success row focuses that entry as the
    // single `result` so TriageResult and every downstream view (Signals,
    // MITRE, Intel, Audit) work on it unchanged.
    function BatchResultsTable({ results, meta, selectedIndex, onSelect, onOpenCase }) {
      const colTemplate = '32px 1.2fr 1fr 90px 110px 76px';
      const caseSummaries = meta.cases || [];
      return (
        <div style={{ marginBottom: 24 }}>
          <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', letterSpacing: '0.08em', marginBottom: 8 }}>
            BATCH — {meta.count} alerts · <span style={{ color: 'var(--success)' }}>{meta.succeeded} triaged</span>
            {meta.failed > 0 && <> · <span style={{ color: 'var(--medium)' }}>{meta.failed} failed</span></>}
          </div>
          {caseSummaries.length > 0 && (
            <div style={{ marginBottom: 12 }}>
              <div className="micro-label" style={{ marginBottom: 6 }}>CORRELATED CASES</div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
              {caseSummaries.map(c => (
                <div key={c.case_id} className="panel" style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '6px 10px', cursor: onOpenCase ? 'pointer' : 'default', borderLeft: `3px solid ${c.escalated ? 'var(--high)' : 'var(--accent)'}` }}
                  onClick={onOpenCase ? () => onOpenCase(c.case_id) : undefined}
                  title={onOpenCase ? `Open ${c.case_id} in the Cases view` : c.case_id}>
                  <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-secondary)' }}>{c.case_id}</span>
                  <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>{c.alert_count} alert{c.alert_count === 1 ? '' : 's'}</span>
                  <VerdictBadge verdict={c.case_verdict} riskScore={c.case_score} />
                  {c.escalated && <span className="badge badge-high" style={{ fontSize: 'var(--fs-micro)' }}>ESCALATED</span>}
                  {c.kill_chain?.detected && <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--high)' }} title={c.kill_chain.tactics_in_order.join(' → ')}>⛓</span>}
                </div>
              ))}
              </div>
            </div>
          )}
          <div className="data-table data-table--scroll">
            <div className="data-table-header" style={{ gridTemplateColumns: colTemplate }}>
              <span>#</span><span>INCIDENT</span><span>USER</span><span>RISK</span><span>VERDICT</span><span>CASE</span>
            </div>
            {results.map(r => {
              if (!r.ok) {
                return (
                  <div key={r.index} className="data-table-row" style={{ gridTemplateColumns: '32px 1fr', cursor: 'default' }}>
                    <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>{r.index + 1}</span>
                    <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--medium)' }}>⚠ {r.error}</span>
                  </div>
                );
              }
              const techs = Array.isArray(r.mitre_techniques) ? r.mitre_techniques : [];
              const focused = selectedIndex === r.index;
              return (
                <div key={r.index}>
                  <div className="data-table-row" style={{ gridTemplateColumns: colTemplate, background: focused ? 'var(--accent-dim)' : undefined }}
                    onClick={() => onSelect(r)} title="Show full triage result">
                    <span className="mono" style={{ fontSize: 'var(--fs-small)', color: focused ? 'var(--accent)' : 'var(--text-muted)' }}>{r.index + 1}</span>
                    <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{r.report?.incident_id || '—'}</span>
                    <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{r.report?.user || '—'}</span>
                    <RiskCell score={r.risk_score} color={VERDICT_COLOR[getDisplayVerdict(r.verdict, r.risk_score)]} />
                    <VerdictBadge verdict={r.verdict} riskScore={r.risk_score} size="sm" />
                    <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: r.case ? (r.case.escalated ? 'var(--high)' : 'var(--accent)') : 'var(--text-muted)' }}
                      title={r.case ? r.case.case_id : 'Not correlated'}>
                      {r.case ? r.case.case_id.slice(-6) : '—'}
                    </span>
                  </div>
                  {techs.length > 0 && (
                    <div style={{ padding: '0 16px 8px' }}>
                      <MitreBadges techniques={techs} phase={r.nist_phase} />
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          <LegendFooter hints={['Click a row for the full result', 'Signals / MITRE views follow the focused alert']} />
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: CasesView — correlated alert clusters                          */
    /* ------------------------------------------------------------------ */

    // Ordered kill-chain tactic chips with arrows between stages.
    function TacticChips({ tactics }) {
      if (!tactics || tactics.length === 0) return null;
      return (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', letterSpacing: '0.08em' }}>KILL CHAIN</span>
          {tactics.map((t, i) => (
            <React.Fragment key={`${t}-${i}`}>
              {i > 0 && <span style={{ color: 'var(--text-muted)', fontSize: 'var(--fs-small)' }}>→</span>}
              <span className="badge badge-high" style={{ fontSize: 'var(--fs-micro)' }}>{t}</span>
            </React.Fragment>
          ))}
        </div>
      );
    }

    const CASE_STATUS_FILTERS = ['all', 'open', 'closed'];

    function CasesView({ focusCaseId, onGoIntel }) {
      const [rows, setRows] = useState(null);
      const [statusFilter, setStatusFilter] = useState('all');
      const [expandedId, setExpandedId] = useState(focusCaseId || null);
      const [detail, setDetail] = useState(null);
      const [detailError, setDetailError] = useState(null);
      const [error, setError] = useState(null);

      // Stale flags: two quick filter clicks (or expand/collapse) put two
      // requests in flight; without the cleanup guard the LAST response to
      // resolve would win regardless of the currently selected filter/case.
      useEffect(() => {
        let stale = false;
        setError(null);
        fetch(`${API_BASE}/api/cases?status=${statusFilter}&limit=100`, { headers: authHeaders() })
          .then(r => r.json().then(d => ({ ok: r.ok, status: r.status, d })))
          .then(({ ok, status, d }) => {
            if (stale) return;
            if (ok) setRows(d.cases || []);
            else if (status === 401) setError('Authentication required — open Settings (gear icon) and log in.');
            else setError(d?.error || 'Failed to load cases');
          })
          .catch(() => { if (!stale) setError('Could not reach the cases API'); });
        return () => { stale = true; };
      }, [statusFilter]);

      useEffect(() => {
        if (!expandedId) { setDetail(null); setDetailError(null); return; }
        let stale = false;
        setDetail(null);
        setDetailError(null);
        fetch(`${API_BASE}/api/cases/${expandedId}`, { headers: authHeaders() })
          .then(r => r.json().then(d => ({ ok: r.ok, status: r.status, d })))
          .then(({ ok, status, d }) => {
            if (stale) return;
            if (ok) setDetail(d);
            else setDetailError(d?.error || `Failed to load case (HTTP ${status})`);
          })
          .catch(() => { if (!stale) setDetailError('Could not reach the cases API'); });
        return () => { stale = true; };
      }, [expandedId]);

      const colTemplate = '1.3fr 60px 1.4fr 90px 120px 56px 150px 64px';
      return (
        <div className="view">
          <ViewIntro
            description="Correlated cases — alerts sharing a source IP, user, or file hash inside the rolling window."
            actions={CASE_STATUS_FILTERS.map(s => (
              <button key={s} className={`pill ${statusFilter === s ? 'active' : ''}`} onClick={() => setStatusFilter(s)}>
                {s.toUpperCase()}
              </button>
            ))} />
          {error && (
            <Banner tone="warn" label="ERROR" style={{ marginBottom: 12 }}>{error}</Banner>
          )}
          {!error && rows && rows.length === 0 && (
            <EmptyState title="No cases yet"
              hint="Run triage on related alerts — same source IP, user, or file hash within the window — and they will group here." />
          )}
          {!error && rows && rows.length > 0 && (
            <div className="data-table data-table--scroll">
              <div className="data-table-header" style={{ gridTemplateColumns: colTemplate }}>
                <span>CASE</span><span>ALERTS</span><span>ENTITIES</span><span>RISK</span><span>VERDICT</span><span>CHAIN</span><span>LAST ACTIVITY</span><span>STATUS</span>
              </div>
              {rows.map(c => {
                const expanded = expandedId === c.case_id;
                const entities = [...(c.users || []), ...(c.ips || [])];
                return (
                  <div key={c.case_id}>
                    <div className="data-table-row" style={{ gridTemplateColumns: colTemplate, background: expanded ? 'var(--accent-dim)' : undefined }}
                      onClick={() => setExpandedId(expanded ? null : c.case_id)} title={expanded ? 'Collapse' : 'Expand case detail'}>
                      <span className="mono case-id" style={{ fontSize: 'var(--fs-small)', color: expanded ? 'var(--accent)' : 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {c.case_id}{c.escalated && <span style={{ color: 'var(--high)', marginLeft: 6 }} title="Escalated by correlation">▲</span>}
                      </span>
                      <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{c.alert_count}</span>
                      <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                        title={entities.join(', ')}>
                        {entities[0] || '—'}{entities.length > 1 && <span style={{ color: 'var(--text-muted)' }}> +{entities.length - 1}</span>}
                      </span>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <div style={{ width: 32, height: 4, background: 'var(--border)', borderRadius: 2, overflow: 'hidden' }}>
                          <div style={{ width: `${c.case_score}%`, height: '100%', background: VERDICT_COLOR[c.case_verdict], borderRadius: 2 }} />
                        </div>
                        <span className="mono" style={{ fontSize: 'var(--fs-small)', color: VERDICT_COLOR[c.case_verdict], fontWeight: 600 }}>{c.case_score}</span>
                      </div>
                      <VerdictBadge verdict={c.case_verdict} riskScore={c.case_score} />
                      <span className="mono" style={{ fontSize: 'var(--fs-small)', color: c.kill_chain?.detected ? 'var(--high)' : 'var(--text-muted)' }}
                        title={c.kill_chain?.detected ? c.kill_chain.tactics_in_order.join(' → ') : 'No kill-chain progression'}>
                        {c.kill_chain?.detected ? '⛓ ✓' : '—'}
                      </span>
                      <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                        {(c.last_activity || '').slice(0, 19).replace('T', ' ')}
                      </span>
                      <span>
                        <span className={`badge ${c.status === 'open' ? 'badge-accent' : 'badge-low'}`} style={{ fontSize: 'var(--fs-micro)' }}>
                          {(c.status || '').toUpperCase() || '—'}
                        </span>
                      </span>
                    </div>
                    {expanded && !detail && (
                      <div className="mono" style={{ padding: '8px 16px', borderBottom: '1px solid var(--border)', fontSize: 'var(--fs-caption)', color: detailError ? 'var(--medium)' : 'var(--text-muted)' }}>
                        {detailError ? `⚠ ${detailError}` : 'Loading…'}
                      </div>
                    )}
                    {/* Expanded detail renders as a NESTED inset panel with its
                        own header — its member grid makes no pretense of
                        aligning with the outer table's 7 columns. */}
                    {expanded && detail && detail.case_id === c.case_id && (
                      <div style={{ padding: '10px 16px 14px', borderBottom: '1px solid var(--border)' }}>
                        <div className="inset-panel" style={{ padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 10 }}>
                          <div className="micro-label"><span className="case-id">{c.case_id}</span> · DETAIL</div>
                          {detail.kill_chain?.detected && <TacticChips tactics={detail.kill_chain.tactics_in_order} />}
                          <div>
                            <div className="micro-label" style={{ marginBottom: 6 }}>ESCALATION RATIONALE</div>
                            {(detail.escalation_rationale || []).map((r, i) => (
                              <div key={i} style={{ display: 'flex', justifyContent: 'space-between', gap: 12, fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', padding: '2px 0' }}>
                                <span>{r.detail}</span>
                                <span className="mono" style={{ color: r.points >= 0 ? 'var(--accent)' : 'var(--text-muted)', fontWeight: 600, flexShrink: 0 }}>
                                  {r.points >= 0 ? `+${r.points}` : r.points}
                                </span>
                              </div>
                            ))}
                          </div>
                          <div>
                            <div className="micro-label" style={{ marginBottom: 6 }}>
                              MEMBER ALERTS ({(detail.members || []).length})
                            </div>
                            {(detail.members || []).map((m, i) => (
                              <div key={i} style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr 1.4fr 60px 120px', gap: 8, alignItems: 'center', fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', padding: '3px 0' }}>
                                <span className="mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{m.incident_id}</span>
                                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{m.user || '—'}</span>
                                <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={[...(m.ips || []), m.rule_name].filter(Boolean).join(', ')}>
                                  {(m.ips || []).map((ip, j) => (
                                    <React.Fragment key={ip}>
                                      {j > 0 && <span style={{ color: 'var(--text-muted)' }}>, </span>}
                                      <InlineLink mono
                                        onClick={() => onGoIntel && onGoIntel(ip)} title={`Look up ${ip} in Threat Intel`}>
                                        {ip}
                                      </InlineLink>
                                    </React.Fragment>
                                  ))}
                                  {m.rule_name && <span style={{ color: 'var(--text-muted)' }}>{(m.ips || []).length ? ' · ' : ''}{m.rule_name}</span>}
                                </span>
                                <span className="mono" style={{ color: VERDICT_COLOR[m.verdict], fontWeight: 600 }}>{Math.round(m.risk_score)}</span>
                                <VerdictBadge verdict={m.verdict} riskScore={m.risk_score} size="sm" />
                              </div>
                            ))}
                            <div className="mono" style={{ marginTop: 6, fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>
                              Members are stored summaries — re-run an incident through Triage for the full signal breakdown.
                            </div>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
          {rows && rows.length > 0 && (
            <LegendFooter hints={['Click a row to expand its detail', 'Click an IP to enrich it']} />
          )}
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: SignalsView — LAST TRIAGE | WEIGHT MODEL tabs                  */
    /* (merges the former Signal Breakdown and Signal Weights views)        */
    /* ------------------------------------------------------------------ */

    function SignalsLastTriageTab({ result, onGoTriage }) {
      const mitreMap = useMitreMap();
      const summary = result?.report?.signal_summary || {};
      const rationale = result?.rationale || [];

      return (
        <div className="view">
          <ViewIntro description={result
            ? 'Live scores from the last triage run, over the full signal reference.'
            : 'What each signal detects, with its ATT&CK technique, CSF 2.0 subcategory and an example.'} />
          {!result && <NoResultBanner onGoTriage={onGoTriage} />}

          {SIGNAL_ORDER.map((name, idx) => {
            const meta = SIGNAL_META[name] || {};
            const s = summary[name];
            const rat = rationale.find(r => r.signal === name);
            const maxPts = SIGNAL_WEIGHTS[name] || 10;
            const score = s?.score ?? 0;
            const barPct = s ? Math.min(100, (score / maxPts) * 100) : 0;
            const confPct = s ? Math.round((s.confidence ?? 0) * 100) : null;
            const barColor = barPct >= 100 ? 'var(--critical)' : barPct >= 50 ? 'var(--high)' : barPct > 0 ? 'var(--success)' : 'var(--border)';
            const isSkipped = s && /skipped|weight redistributed/i.test(s.detail || '');
            const sigColor = WEIGHTS_DATA.find(w => w.name === name)?.color || '#666';

            return (
              <div key={name} className="panel animate-in" style={{ marginBottom: 12, borderLeft: `3px solid ${sigColor}` }}>
                <div style={{ padding: '12px 16px', borderBottom: '1px solid var(--border)', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <span className="mono" style={{ fontSize: 'var(--fs-body)', fontWeight: 700, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
                    {SIGNAL_LABELS[name]}
                  </span>
                  <span className="badge" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)', color: 'var(--text-muted)' }}>
                    {maxPts} pts max
                  </span>
                </div>
                <div style={{ padding: '14px 16px' }}>
                  <p style={{ fontSize: 'var(--fs-body)', color: 'var(--text-secondary)', lineHeight: 1.6, marginBottom: 12 }}>{meta.description}</p>

                  {result && s && (
                    <div style={{ marginBottom: 12 }}>
                      <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginBottom: 8 }}>
                        <span className="mono" style={{ fontSize: 'var(--fs-display)', fontWeight: 700, color: isSkipped ? 'var(--text-muted)' : barColor, lineHeight: 1 }}>
                          {isSkipped ? '—' : score}
                        </span>
                        <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>/ {maxPts} pts</span>
                        {confPct !== null && !isSkipped && (
                          <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginLeft: 8 }}>conf {confPct}%</span>
                        )}
                        {isSkipped && <span className="badge badge-low">SKIPPED</span>}
                      </div>
                      {!isSkipped && (
                        <div className="score-bar-track" style={{ height: 5, marginBottom: 10 }}>
                          <div style={{ width: `${barPct}%`, height: '100%', background: barColor, borderRadius: 3, transition: 'width 0.25s var(--ease)' }} />
                        </div>
                      )}
                      {(s?.detail || rat?.detail) && (
                        <div style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', lineHeight: 1.6, background: 'var(--bg-elevated)', padding: '10px 12px', borderLeft: `2px solid ${barColor}`, borderRadius: '0 4px 4px 0' }}>
                          {s?.detail || rat?.detail}
                        </div>
                      )}
                    </div>
                  )}

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8, marginTop: 10 }}>
                    {[
                      { label: 'MITRE', value: meta.mitre },
                      { label: 'NIST CSF 2.0', value: csfText(mitreMap, meta.nist) ? `${meta.nist} · ${csfText(mitreMap, meta.nist)}` : meta.nist },
                      { label: 'Example', value: meta.example },
                    ].map(({ label, value }) => (
                      <div key={label} style={{ background: 'var(--bg-elevated)', padding: '8px 10px', borderRadius: 4 }}>
                        <div className="mono" style={{ fontSize: 'var(--fs-caption)', fontWeight: 600, color: 'var(--text-muted)', marginBottom: 4 }}>{label}</div>
                        <div style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>{value}</div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: MitreView                                                      */
    /* ------------------------------------------------------------------ */

    // Incident-handling phases. The names are the familiar SP 800-61 life-cycle
    // phases (stored in every audit row as nist_phase). SP 800-61 Rev. 3
    // (April 2025) superseded Rev. 2 and keeps those phases only as a mapping
    // onto the CSF 2.0 Functions, its Table 1, which `fn` and `csf` follow.
    // Rev. 3 numbers no phases, so neither does this table.
    const NIST_800_61_PHASES = {
      'Detection & Analysis': {
        fn: 'DETECT',
        csf: 'CSF 2.0 DETECT (DE.AE Adverse Event Analysis)',
        desc: 'Identify, analyze, and prioritize events. Determine whether the event constitutes an incident, assess scope and impact, and assign initial severity.',
      },
      'Containment': {
        fullName: 'Containment, Eradication & Recovery',
        fn: 'RESPOND · RECOVER',
        csf: 'CSF 2.0 RESPOND (RS.MI Incident Mitigation) and RECOVER',
        desc: 'Limit damage and prevent further exploitation. Disable accounts, revoke sessions, isolate affected systems. Then eradicate the threat root cause and restore systems to normal operation. ADTE recommends these steps; it never performs them.',
      },
      'Preparation': {
        fn: 'GOVERN · IDENTIFY · PROTECT',
        csf: 'CSF 2.0 GOVERN, IDENTIFY and PROTECT',
        desc: 'Establish incident response capability before incidents occur: define policies, assemble tools, conduct training, and set up communication channels.',
      },
      'Post-Incident Activity': {
        fn: 'IDENTIFY',
        csf: 'CSF 2.0 IDENTIFY (ID.IM Improvement)',
        desc: 'Review the incident handling process, document lessons learned, update detection rules, and improve defenses to prevent recurrence.',
      },
    };

    // Normalise the last triage's techniques to { id, name, tactic, source,
    // nist_csf, nist_csf_name } rows. The top-level mitre_techniques (IDs:
    // signal-derived, then native, then rule-text) + mitre_details are
    // authoritative; report.mitre_techniques is a signal-only subset and is
    // read only when a result carries neither top-level field. Empty detail
    // fields fall back to the shared map.
    function lastTriageTechniques(result, mitreMap) {
      if (!result) return [];
      const hasTopIds = Array.isArray(result.mitre_techniques);
      const hasDetails = Array.isArray(result.mitre_details);
      const detailsById = new Map();
      if (hasDetails) {
        for (const d of result.mitre_details) {
          if (d && typeof d.id === 'string' && d.id && !detailsById.has(d.id)) detailsById.set(d.id, d);
        }
      }
      let entries;   // [{ id, name?, source? }] before map fallback
      if (hasTopIds || hasDetails) {
        const ids = hasTopIds ? result.mitre_techniques : [...detailsById.keys()];
        entries = ids.filter(id => typeof id === 'string' && id).map(id => ({ id, ...(detailsById.get(id) || {}) }));
      } else {
        const legacy = Array.isArray(result.report?.mitre_techniques) ? result.report.mitre_techniques : [];
        entries = legacy
          .map(t => (typeof t === 'string' ? { id: t } : (t && typeof t.id === 'string' ? { id: t.id, name: t.name } : null)))
          .filter(e => e && e.id);
      }
      const str = (v) => (typeof v === 'string' ? v : '');
      const seen = new Set();
      const rows = [];
      for (const e of entries) {
        if (seen.has(e.id)) continue;
        seen.add(e.id);
        const info = lookupTechnique(mitreMap, e.id) || {};
        rows.push({
          id: e.id,
          name: str(e.name) || str(info.name),
          tactic: str(e.tactic) || str(info.tactic),
          source: str(e.source),
          nist_csf: str(e.nist_csf) || str(info.nist_csf),
          nist_csf_name: str(e.nist_csf_name) || str(info.nist_csf_name),
        });
      }
      return rows;
    }

    // Element a cross-view link aims at: a technique row, one phase card, or
    // the whole NIST column. Only one scope renders at a time, so both scopes
    // share these ids.
    function mitreFocusElementId(target) {
      if (typeof target !== 'string' || !target) return null;
      if (target === '__nist__') return 'mitre-nist-section';
      if (target.startsWith('phase:')) return `mitre-phase-${target.slice(6)}`;
      return `mitre-tech-${target}`;
    }

    // Scroll to and briefly flash the focused element. `focus` is
    // { target, nonce }: a fresh nonce re-flashes even when the same chip is
    // clicked twice. `ready` holds the lookup until async content has rendered.
    function useMitreFocusFlash(focus, ready) {
      useEffect(() => {
        if (!ready || !focus) return;
        const id = mitreFocusElementId(focus.target);
        const el = id ? document.getElementById(id) : null;
        if (!el) return;
        el.scrollIntoView({ behavior: 'smooth', block: 'center' });
        el.classList.remove('mitre-highlight-flash');
        // void offsetWidth forces a synchronous reflow so the browser registers
        // the class removal before re-adding it; otherwise a repeat visit to the
        // same element would not re-trigger the CSS animation.
        void el.offsetWidth;
        el.classList.add('mitre-highlight-flash');
        // Matches the 300ms CSS pulse (+50ms slack).
        const t = setTimeout(() => el.classList.remove('mitre-highlight-flash'), 350);
        return () => clearTimeout(t);
      }, [focus?.nonce, ready]);
    }

    // One incident-handling phase: its name, CSF 2.0 Function per SP 800-61
    // Rev. 3 Table 1, what the phase involves, and (ALL INCIDENTS) how many
    // logged incidents sit in it.
    function PhaseCard({ phase, count, header }) {
      const ph = NIST_800_61_PHASES[phase] || { fn: '', csf: '', desc: '' };
      return (
        <div id={`mitre-phase-${phase}`} className="panel" style={{ borderLeft: '3px solid var(--medium)', marginBottom: 8 }}>
          {header && <div className="panel-header" style={{ color: 'var(--medium)' }}>{header}</div>}
          <div className="panel-body">
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: ph.desc ? 10 : 0, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 'var(--fs-lead)', fontWeight: 700 }}>{ph.fullName || phase}</span>
              {ph.fn && (
                <span className="badge badge-medium" title={ph.csf} style={{ fontSize: 'var(--fs-caption)', padding: '3px 10px' }}>{ph.fn}</span>
              )}
              {count != null && (
                <span className="mono" style={{ marginLeft: 'auto', fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>
                  {count} {count === 1 ? 'incident' : 'incidents'}
                </span>
              )}
            </div>
            {ph.desc && <div style={{ fontSize: 'var(--fs-body)', color: 'var(--text-secondary)', lineHeight: 1.65 }}>{ph.desc}</div>}
            {ph.csf && (
              <div style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)', lineHeight: 1.6, marginTop: 8 }}>
                SP 800-61 Rev. 3 maps this phase to {ph.csf}.
              </div>
            )}
          </div>
        </div>
      );
    }

    // CSF 2.0 Functions strip plus the recommend-only note, shown under both scopes.
    function CsfFunctionsFooter() {
      const NIST_FUNCTIONS = ['GOVERN', 'IDENTIFY', 'PROTECT', 'DETECT', 'RESPOND', 'RECOVER'];
      return (
        <>
          <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 8 }}>CSF 2.0 FUNCTIONS</div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 16 }}>
            {NIST_FUNCTIONS.map(fn => (
              <span key={fn} className={`badge ${fn === 'DETECT' ? 'badge-accent' : ''}`}
                style={fn !== 'DETECT' ? { background: 'var(--bg-elevated)', border: '1px solid var(--border)', color: 'var(--text-muted)' } : {}}>
                {fn}
              </span>
            ))}
          </div>
          <div className="panel">
            <div className="panel-body" style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)', lineHeight: 1.6 }}>
              ADTE covers the <strong style={{ color: 'var(--accent)' }}>DETECT</strong> function.
              Response actions (<strong>RESPOND</strong>) are not implemented: ADTE recommends only, and the safety-gate config is reserved for a future execution layer.
            </div>
          </div>
        </>
      );
    }

    // MITRE / NIST, scoped. LAST TRIAGE is the incident on the Triage page;
    // ALL INCIDENTS counts the incidents in the audit log, each once (analyst login).
    function MitreView({ result, onGoTriage, scope, onScopeChange, focus, onLogin }) {
      return (
        <div>
          <div style={{ display: 'flex', borderBottom: '1px solid var(--border)', paddingLeft: 24 }}>
            <button className={`tab ${scope !== 'all' ? 'active' : ''}`} onClick={() => onScopeChange('last')}>LAST TRIAGE</button>
            <button className={`tab ${scope === 'all' ? 'active' : ''}`} onClick={() => onScopeChange('all')}>ALL INCIDENTS</button>
          </div>
          {scope === 'all'
            ? <MitreAllIncidents focus={focus} onLogin={onLogin} />
            : <MitreLastTriage result={result} onGoTriage={onGoTriage} focus={focus} />}
        </div>
      );
    }

    function MitreLastTriage({ result, onGoTriage, focus }) {
      const mitreMap = useMitreMap();
      const techniques = lastTriageTechniques(result, mitreMap);
      const reportTactics = Array.isArray(result?.report?.mitre_tactics) ? result.report.mitre_tactics.filter(t => typeof t === 'string' && t) : [];
      // Tactics that light the matrix: the report's own tactics UNION every
      // technique's tactic (native IDs carry tactics the signal path never saw).
      const tactics = [...new Set([...reportTactics, ...techniques.map(t => t.tactic).filter(Boolean)])];
      const nistPhases = result?.report?.nist_phases || [];
      const incidentPhase = typeof result?.nist_phase === 'string' ? result.nist_phase : '';
      const tacticSet = new Set(tactics);
      const killChainOrder = mitreMap.status === 'ready' ? mitreMap.killChainOrder : [];

      useMitreFocusFlash(focus, true);

      return (
        <div className="view">
          {!result && <NoResultBanner onGoTriage={onGoTriage} />}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 380px), 1fr))', gap: 20 }}>

            {/* LEFT — MITRE ATT&CK */}
            <div>
              <h3 className="heading" style={{ fontSize: 'var(--fs-title)', fontWeight: 700, marginBottom: 12 }}>MITRE ATT&CK</h3>

              {result && tactics.length > 0 && (
                <div style={{ marginBottom: 14, display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {tactics.map(t => <span key={t} className="badge badge-high">{t}</span>)}
                </div>
              )}
              {result && techniques.length > 0 && (
                <div style={{ marginBottom: 16 }}>
                  {techniques.map(t => {
                    const known = Boolean(t.name) || Boolean(lookupTechnique(mitreMap, t.id));
                    const src = Object.prototype.hasOwnProperty.call(TECH_SOURCE_LABEL, t.source) ? TECH_SOURCE_LABEL[t.source] : null;
                    return (
                      <div key={t.id} id={`mitre-tech-${t.id}`} className="panel" style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 14px', marginBottom: 6 }}>
                        <span className="badge badge-accent" style={{ flexShrink: 0 }}>{t.id}</span>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
                          {known
                            ? <span style={{ fontSize: 'var(--fs-body)', fontWeight: 600 }}>{t.name || t.id}</span>
                            : <span style={{ fontSize: 'var(--fs-body)', fontWeight: 600, color: 'var(--text-muted)' }}>{techniqueMissingText(mitreMap)}</span>}
                          <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>
                            {t.tactic || '—'}
                            {t.nist_csf && (
                              <> · CSF 2.0 <span style={{ color: 'var(--accent)', fontWeight: 600 }}>{t.nist_csf}</span>{t.nist_csf_name ? ` ${t.nist_csf_name}` : ''}</>
                            )}
                          </span>
                          {!known && mitreMap.status !== 'loading' && <AttackLink id={t.id} />}
                        </div>
                        {src && (
                          <span className="micro-label" title={src.title} style={{ marginLeft: 'auto', flexShrink: 0 }}>{src.label}</span>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
              <div className="panel">
                <div className="panel-header">Tactic Coverage Matrix</div>
                <div className="panel-body" style={{ padding: 0 }}>
                  {/* Rows come from the map's kill_chain_order (all 14 ATT&CK
                      tactics). No map yet / no map at all → say so, never an
                      empty panel. */}
                  {killChainOrder.length === 0 && (
                    <div style={{ padding: '10px 14px', fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>
                      {mitreMap.status === 'loading' ? 'Loading tactic list…' : 'Tactic list unavailable'}
                    </div>
                  )}
                  {killChainOrder.map((tactic, i) => {
                    const fired = tacticSet.has(tactic);
                    return (
                      <div key={tactic} style={{
                        display: 'flex', alignItems: 'center', gap: 10,
                        padding: '8px 14px',
                        borderBottom: i < killChainOrder.length - 1 ? '1px solid var(--border)' : 'none',
                        background: fired ? 'var(--critical-dim)' : 'transparent',
                      }}>
                        <div style={{
                          width: 8, height: 8, borderRadius: '50%',
                          background: fired ? 'var(--critical)' : 'transparent',
                          border: `2px solid ${fired ? 'var(--critical)' : 'var(--border-accent)'}`,
                        }} />
                        <span style={{ fontSize: 'var(--fs-body)', color: fired ? 'var(--text-primary)' : 'var(--text-muted)', fontWeight: fired ? 600 : 400 }}>{tactic}</span>
                        {fired && <span className="badge badge-critical" style={{ marginLeft: 'auto' }}>DETECTED</span>}
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* RIGHT — NIST */}
            <div id="mitre-nist-section">
              <h3 className="heading" style={{ fontSize: 'var(--fs-title)', fontWeight: 700, marginBottom: 12 }}>Incident handling: NIST SP 800-61 Rev. 3 and CSF 2.0</h3>

              {incidentPhase && <PhaseCard phase={incidentPhase} header="THIS INCIDENT'S PHASE" />}

              <div className="panel" style={{ borderLeft: '3px solid var(--accent)', marginBottom: 14 }}>
                <div className="panel-body">
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', fontWeight: 600, color: 'var(--accent)', marginBottom: 2 }}>DETECT Function · NIST CSF 2.0</div>
                  <div style={{ fontSize: 'var(--fs-body)', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
                    CSF 2.0 splits detection in two. Monitoring (DE.CM, Continuous Monitoring) is the SIEM's job: it watches networks, identities and hosts and raises the alert. Analysis (DE.AE, Adverse Event Analysis) is ADTE's: it analyzes the alert, correlates it with related alerts, brings in threat intelligence, and declares an incident when the verdict is high risk.
                  </div>
                </div>
              </div>

              {nistPhases.length > 0 && (() => {
                const groups = [
                  { key: 'cm', label: 'WHERE IT WOULD BE SEEN · DE.CM', ids: nistPhases.filter(p => typeof p === 'string' && p.startsWith('DE.CM-')) },
                  { key: 'ae', label: 'WHAT ADTE DID · DE.AE', ids: nistPhases.filter(p => typeof p === 'string' && p.startsWith('DE.AE-')) },
                ].filter(g => g.ids.length > 0);
                if (groups.length === 0) return null;   // e.g. a pre-CSF-2.0 result in memory
                return (
                  <div style={{ marginBottom: 16 }}>
                    <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 8 }}>THIS INCIDENT · CSF 2.0 SUBCATEGORIES</div>
                    {groups.map(g => (
                      <div key={g.key} style={{ marginBottom: 10 }}>
                        <div className="micro-label" style={{ marginBottom: 4 }}>{g.label}</div>
                        {g.ids.map(id => (
                          <div key={id} className="panel" style={{ display: 'flex', alignItems: 'baseline', gap: 10, padding: '8px 14px', marginBottom: 4 }}>
                            <span className="badge badge-accent" style={{ flexShrink: 0 }}>{id}</span>
                            <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>{csfText(mitreMap, id) || id}</span>
                          </div>
                        ))}
                      </div>
                    ))}
                  </div>
                );
              })()}

              <CsfFunctionsFooter />
            </div>

          </div>
        </div>
      );
    }

    // Every incident in the audit log, counted once each (its latest run).
    // Reads /api/verdicts, which needs an analyst login: anonymous visitors
    // get a login prompt, never an empty table that reads as "no incidents".
    // Not /api/stats/mitre: that counts runs (a re-triage counts twice) and
    // carries no NIST phase.
    const ALL_INCIDENTS_LIMIT = 500;   // /api/verdicts caps limit at 500

    function MitreAllIncidents({ focus, onLogin }) {
      const mitreMap = useMitreMap();
      const [state, setState] = useState({ status: 'loading', incidents: [], runs: 0, message: '' });

      useEffect(() => {
        let cancelled = false;
        fetch(`${API_BASE}/api/verdicts?limit=${ALL_INCIDENTS_LIMIT}`, { headers: authHeaders() })
          .then(async r => {
            let d = null;
            try { d = await r.json(); } catch { /* non-JSON body */ }
            return { ok: r.ok, status: r.status, d };
          })
          .then(({ ok, status, d }) => {
            if (cancelled) return;
            if (ok) {
              const runs = Array.isArray(d?.verdicts) ? d.verdicts : [];
              setState({ status: 'ready', incidents: latestRunPerIncident(runs), runs: runs.length, message: '' });
            } else if (status === 401 || status === 403) {
              setState({ status: 'auth', incidents: [], runs: 0, message: d?.error || '' });
            } else {
              setState({ status: 'error', incidents: [], runs: 0, message: d?.error || `HTTP ${status}` });
            }
          })
          .catch(() => { if (!cancelled) setState({ status: 'error', incidents: [], runs: 0, message: 'Network error' }); });
        return () => { cancelled = true; };
      }, []);

      // Wait for the technique map too: it decides the tactic grouping, and a
      // regroup after the flash would remount the target and lose it.
      useMitreFocusFlash(focus, state.status === 'ready' && mitreMap.status !== 'loading');

      if (state.status === 'loading') return <div className="view"><TableSkeleton rows={4} rowHeight={40} /></div>;
      if (state.status === 'auth') {
        return (
          <div className="view">
            <EmptyState title="Analyst login required"
              hint={`ALL INCIDENTS counts the incidents in the audit log (from its newest ${ALL_INCIDENTS_LIMIT} runs), which needs an analyst login. Open Settings and log in. Recruiters: use the recruiter passkey ${RECRUITER_PASSKEY}.`}
              actionLabel="Open Settings" onAction={onLogin} />
          </div>
        );
      }
      if (state.status === 'error') {
        return <div className="view"><Banner tone="warn" label="ERROR">{`Could not load the audit log: ${state.message}`}</Banner></div>;
      }
      if (state.incidents.length === 0) {
        return (
          <div className="view">
            <EmptyState title="No incidents logged yet" hint="Run a triage. Every verdict lands in the audit log, and this view counts them." />
          </div>
        );
      }

      // Technique and tactic counts, per incident: an incident counts once per
      // technique and once per tactic, however many of its IDs share one.
      const techIncidents = new Map();     // technique ID -> incident count
      const tacticIncidents = new Map();   // tactic ('' = not in the map) -> Set of incident IDs
      const phaseIncidents = new Map();    // phase -> incident count
      for (const row of state.incidents) {
        for (const id of new Set(rowTechniques(row))) {
          techIncidents.set(id, (techIncidents.get(id) || 0) + 1);
          const tactic = lookupTechnique(mitreMap, id)?.tactic || '';
          if (!tacticIncidents.has(tactic)) tacticIncidents.set(tactic, new Set());
          tacticIncidents.get(tactic).add(row.incident_id);
        }
        if (row.nist_phase) phaseIncidents.set(row.nist_phase, (phaseIncidents.get(row.nist_phase) || 0) + 1);
      }
      const killChainOrder = mitreMap.status === 'ready' ? mitreMap.killChainOrder : [];
      const tacticOrder = [...killChainOrder, ...[...tacticIncidents.keys()].filter(t => t && !killChainOrder.includes(t)), ''];
      const tacticGroups = tacticOrder
        .filter(t => tacticIncidents.has(t))
        .map(tactic => ({
          tactic,
          count: tacticIncidents.get(tactic).size,
          techs: [...techIncidents.keys()]
            .filter(id => (lookupTechnique(mitreMap, id)?.tactic || '') === tactic)
            .sort((a, b) => techIncidents.get(b) - techIncidents.get(a) || a.localeCompare(b)),
        }));
      const phases = [
        ...NIST_PHASE_ORDER.filter(p => phaseIncidents.has(p)),
        ...[...phaseIncidents.keys()].filter(p => !NIST_PHASE_ORDER.includes(p)),
      ];
      const n = state.incidents.length;
      const capped = state.runs >= ALL_INCIDENTS_LIMIT;
      // A chip from a verdict-filtered Audit list can name a technique or phase
      // that only an EARLIER run of an incident carried. This view counts each
      // incident's latest run, so there is nothing to flash: say why.
      const focusTarget = typeof focus?.target === 'string' ? focus.target : '';
      const focusIsPhase = focusTarget.startsWith('phase:');
      const focusMissing = Boolean(focusTarget) && focusTarget !== '__nist__' && (
        focusIsPhase ? !phaseIncidents.has(focusTarget.slice(6)) : !techIncidents.has(focusTarget));

      return (
        <div className="view">
          <ViewIntro description={`${n} ${n === 1 ? 'incident' : 'incidents'} in the audit log, each counted once (its latest run), across ${techIncidents.size} ${techIncidents.size === 1 ? 'technique' : 'techniques'}.${capped ? ` Built from the newest ${ALL_INCIDENTS_LIMIT} runs.` : ''}`} />
          {focusMissing && (
            <Banner tone="info" label="NOTE" style={{ marginBottom: 16 }}>
              {`${focusIsPhase ? focusTarget.slice(6) : focusTarget} appears only in an earlier run of an incident. This view counts each incident's latest run, so it is not listed here.`}
            </Banner>
          )}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 380px), 1fr))', gap: 20 }}>

            {/* LEFT — techniques grouped by tactic, kill-chain order */}
            <div>
              <h3 className="heading" style={{ fontSize: 'var(--fs-title)', fontWeight: 700, marginBottom: 12 }}>MITRE ATT&CK</h3>
              {tacticGroups.length === 0 && (
                <div style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>No ATT&CK techniques recorded on these incidents.</div>
              )}
              {tacticGroups.map(g => (
                <div key={g.tactic || '__unmapped__'} className="panel" style={{ marginBottom: 10 }}>
                  <div className="panel-header" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <span>{g.tactic || techniqueMissingText(mitreMap)}</span>
                    <span className="mono" style={{ marginLeft: 'auto', color: 'var(--text-secondary)' }}>{g.count} {g.count === 1 ? 'incident' : 'incidents'}</span>
                  </div>
                  <div className="panel-body" style={{ padding: 0 }}>
                    {g.techs.map((id, i) => {
                      const info = lookupTechnique(mitreMap, id);
                      const count = techIncidents.get(id);
                      return (
                        <div key={id} id={`mitre-tech-${id}`} title={techniqueTooltip(mitreMap, id)} style={{
                          display: 'flex', alignItems: 'center', gap: 10, padding: '8px 14px',
                          borderBottom: i < g.techs.length - 1 ? '1px solid var(--border)' : 'none',
                        }}>
                          <span className="badge badge-accent" style={{ flexShrink: 0 }}>{id}</span>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
                            <span style={{ fontSize: 'var(--fs-body)', color: info ? 'var(--text-primary)' : 'var(--text-muted)' }}>
                              {info ? (info.name || id) : techniqueMissingText(mitreMap)}
                            </span>
                            {!info && mitreMap.status !== 'loading' && <AttackLink id={id} />}
                          </div>
                          <span className="mono" style={{ marginLeft: 'auto', flexShrink: 0, fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{count}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>

            {/* RIGHT — incident-handling phases */}
            <div id="mitre-nist-section">
              <h3 className="heading" style={{ fontSize: 'var(--fs-title)', fontWeight: 700, marginBottom: 6 }}>Incident handling: NIST SP 800-61 Rev. 3 and CSF 2.0</h3>
              <div style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)', lineHeight: 1.6, marginBottom: 12 }}>
                Each incident's phase comes from its verdict: high risk means containment is recommended; anything else is still in detection and analysis.
              </div>
              {phases.map(phase => <PhaseCard key={phase} phase={phase} count={phaseIncidents.get(phase)} />)}
              <CsfFunctionsFooter />
            </div>

          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: IntelView                                                      */
    /* ------------------------------------------------------------------ */

    const TAGS_VISIBLE_DEFAULT = 5;

    const PROVIDER_LABEL = { abuseipdb: 'AbuseIPDB', virustotal: 'VirusTotal', otx: 'OTX' };
    const PROVIDER_STATUS_BADGE = { answered: 'badge-success', error: 'badge-high', rate_limited: 'badge-medium', not_configured: 'badge-low' };

    // Says where a lookup answer came from: live providers, the built-in sample, or a reserved address.
    function ResolutionNote({ resolution }) {
      if (resolution === 'live') {
        return (
          <div style={{ padding: '0 16px 14px', fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
            MALICIOUS = a provider that answered flagged it, or the average of answering providers is 50%+. CLEAN = none that answered flagged it. Errored, rate-limited or unconfigured providers give no opinion.
          </div>
        );
      }
      if (resolution === 'synthetic') {
        return (
          <Banner tone="warn" label="SAMPLE DATA" style={{ margin: '0 16px 14px' }}>
            No live provider answered. This verdict is from the built-in sample feed, not from a provider. CLEAN here means no match in the sample.
          </Banner>
        );
      }
      if (resolution) {
        return (
          <Banner tone="neutral" label="RESERVED ADDRESS" style={{ margin: '0 16px 14px' }}>
            Reserved address, not looked up. No provider was asked, so this verdict is not a reputation check.
          </Banner>
        );
      }
      return null;
    }

    // One row per provider: its status, and its own verdict when it answered.
    function ProviderRows({ providers }) {
      if (!providers || providers.length === 0) return null;
      return (
        <div style={{ padding: '0 16px 14px' }}>
          <div className="micro-label" style={{ marginBottom: 6 }}>PROVIDER ANSWERS</div>
          {providers.map(p => (
            <div key={p.provider} style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8, padding: '8px 0', borderTop: '1px solid var(--border)' }}>
              <span className="mono" style={{ minWidth: 92, fontSize: 'var(--fs-body)' }}>{PROVIDER_LABEL[p.provider] || p.provider}</span>
              <span className={`badge ${PROVIDER_STATUS_BADGE[p.status]}`}>{p.status.replace('_', ' ').toUpperCase()}</span>
              {p.status === 'answered' && (
                <>
                  <span className={`badge ${p.is_malicious ? 'badge-critical' : 'badge-low'}`}>{p.is_malicious ? 'FLAGGED' : 'NOT FLAGGED'}</span>
                  <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{(p.confidence * 100).toFixed(0)}%</span>
                  {p.tags.slice(0, TAGS_VISIBLE_DEFAULT).map(t => <span key={t} className="badge badge-low">{t}</span>)}
                  {p.tags.length > TAGS_VISIBLE_DEFAULT && <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>+{p.tags.length - TAGS_VISIBLE_DEFAULT} more</span>}
                </>
              )}
              {p.detail && <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>{p.detail}</span>}
            </div>
          ))}
        </div>
      );
    }

    function HashLookup() {
      const [hash, setHash] = useState('');
      const [res, setRes] = useState(null);
      const [err, setErr] = useState(null);
      const [loading, setLoading] = useState(false);

      const lookup = () => {
        if (!hash.trim()) return;
        setLoading(true); setErr(null); setRes(null);
        fetch(`${API_BASE}/api/intel/hash?hash=${encodeURIComponent(hash.trim())}`, { headers: authHeaders() })
          .then(r => r.json().then(d => ({ ok: r.ok, d })))
          .then(({ ok, d }) => (ok ? setRes(d) : setErr(d.error || 'Lookup failed')))
          .catch(() => setErr('Network error — is the server running?'))
          .finally(() => setLoading(false));
      };

      const vt = res && res.providers[0];
      // No verdict from anyone: say why, never CLEAN. EICAR keeps its sample verdict.
      const unchecked = res && res.is_malicious === null;
      const color = res && res.is_malicious ? 'var(--critical)' : 'var(--success)';

      return (
        <>
          <div className="micro-label" style={{ marginBottom: 12 }}>FILE HASH LOOKUP</div>
          <div style={{ display: 'flex', gap: 8, marginBottom: 20 }}>
            <input
              type="text" value={hash} onChange={e => setHash(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && lookup()}
              placeholder="MD5, SHA-1 or SHA-256 hash"
              className="mono" style={{ flex: 1, fontSize: 'var(--fs-body)' }}
            />
            <button className="btn btn-primary" style={{ whiteSpace: 'nowrap' }} onClick={lookup} disabled={loading || !hash.trim()}>
              {loading ? 'Loading…' : 'Look up'}
            </button>
          </div>
          {err && <Banner tone="warn" label="ERROR" style={{ marginBottom: 16 }}>{err}</Banner>}
          {unchecked && (
            <Banner tone="warn" label="NOT CHECKED" style={{ marginBottom: 16 }}>
              {vt.detail.startsWith('daily') ? 'VirusTotal daily budget used up, resets at 00:00 UTC.' : `VirusTotal ${vt.detail}. Wait 15 seconds, then try again.`} This is not a clean result.
            </Banner>
          )}
          {res && !unchecked && (
            <div className="panel" style={{ marginBottom: 20 }}>
              <div style={{ padding: '16px', borderBottom: '1px solid var(--border)', display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                <span className="mono" style={{ fontSize: 'var(--fs-body)', wordBreak: 'break-all' }}>{res.hash}</span>
                <span className={`badge ${res.is_malicious ? 'badge-critical' : 'badge-success'}`} style={{ fontSize: 'var(--fs-small)', padding: '4px 12px' }}>
                  {res.is_malicious ? 'MALICIOUS' : 'CLEAN'}
                </span>
              </div>
              <div className="panel-body" style={{ display: 'flex', flexWrap: 'wrap', gap: 20 }}>
                <div>
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 4 }}>ENGINES</div>
                  <span className="mono" style={{ fontSize: 'var(--fs-body)', color, fontWeight: 600 }}>
                    {res.total ? `${res.positives} of ${res.total}` : '—'}
                  </span>
                </div>
                <div>
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 4 }}>CONFIDENCE</div>
                  <span className="mono" style={{ fontSize: 'var(--fs-body)', color, fontWeight: 600 }}>{(res.confidence * 100).toFixed(0)}%</span>
                </div>
                <div>
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 4 }}>SOURCE</div>
                  <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{res.source}</span>
                </div>
              </div>
              {res.tags.length > 0 && (
                <div style={{ padding: '0 16px 14px', display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {res.tags.map(t => <span key={t} className={`badge ${res.is_malicious ? 'badge-critical' : 'badge-low'}`}>{t}</span>)}
                </div>
              )}
              <ResolutionNote resolution={res.resolution} />
              {res.resolution === 'synthetic' && (
                <div style={{ padding: '0 16px 14px', fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>
                  {res.tags.some(t => t.startsWith('VirusTotal not checked'))
                    ? 'VirusTotal did not check this hash. The next lookup tries again.'
                    : 'A sample answer is kept for up to 1 hour, so a repeat lookup may not try VirusTotal again.'}
                </div>
              )}
              <ProviderRows providers={res.providers} />
              {res.resolution === 'live' && res.permalink.startsWith('https://www.virustotal.com/') && (
                <div style={{ padding: '0 16px 14px' }}>
                  <a className="link" href={res.permalink} target="_blank" rel="noopener noreferrer">Full report on VirusTotal</a>
                </div>
              )}
            </div>
          )}
        </>
      );
    }

    function IntelView({ intelIp, setIntelIp, intelResult, setIntelResult, intelLoading, setIntelLoading, intelError, setIntelError, intelHistory, setIntelHistory, autoLookupTrigger, result }) {
      const IP_REGEX = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
      const IP_REGEX_G = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
      const [tagsExpanded, setTagsExpanded] = useState(false);

      // Collapse tag list whenever a new result comes in
      useEffect(() => { setTagsExpanded(false); }, [intelResult?.ip]);

      // IP Reputation signal from last triage
      const ipRepSignal = result?.report?.signal_summary?.ip_reputation;
      const repDetail = ipRepSignal?.detail || result?.rationale?.find(r => r.signal === 'ip_reputation')?.detail || '';
      const repIps = [...new Set(repDetail.match(IP_REGEX_G) || [])];
      const repScore = ipRepSignal?.score ?? 0;
      const repMaxPts = SIGNAL_WEIGHTS.ip_reputation;
      const repConf = ipRepSignal?.confidence ?? 0;
      const repIsMalicious = repScore > 0;
      const repColor = repIsMalicious ? 'var(--critical)' : 'var(--success)';

      useEffect(() => {
        if (result && !intelIp) {
          const detail = result?.report?.signal_summary?.ip_reputation?.detail || '';
          const match = detail.match(IP_REGEX);
          if (match) setIntelIp(match[0]);
        }
      }, [result]);

      const handleLookup = useCallback(() => {
        if (!intelIp.trim()) return;
        setIntelLoading(true); setIntelError(null); setIntelResult(null);
        fetch(`${API_BASE}/api/intel?ip=${encodeURIComponent(intelIp.trim())}`, { headers: authHeaders() })
          .then(r => r.json().then(d => ({ ok: r.ok, d })))
          .then(({ ok, d }) => {
            if (!ok) { setIntelError(d.error || 'Lookup failed'); return; }
            setIntelResult(d);
            setIntelHistory(h => [d, ...h.filter(x => x.ip !== d.ip)].slice(0, 5));
          })
          .catch(() => setIntelError('Network error — is the server running?'))
          .finally(() => setIntelLoading(false));
      }, [intelIp]);

      // Auto-lookup when navigated here programmatically (e.g. click IP in queue)
      useEffect(() => {
        if (autoLookupTrigger > 0 && intelIp.trim()) handleLookup();
      }, [autoLookupTrigger]);

      const verdictColor = intelResult
        ? (intelResult.is_malicious ? 'var(--critical)' : 'var(--success)')
        : 'var(--text-muted)';

      return (
        <div className="view view--narrow">
          <ViewIntro description="Check an IPv4 address's reputation, with each provider's own answer listed under the verdict, or look up a file hash. Any IP link in the queue, a case or a triage result opens here and runs the lookup for you." />
          {/* IP Reputation Signal — from last triage */}
          {result && (
            <>
              <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', letterSpacing: '0.08em', marginBottom: 8 }}>IP REPUTATION SIGNAL — LAST TRIAGE</div>
              <div className="panel" style={{ marginBottom: repIps.length > 0 ? 10 : 20 }}>
                <div className="panel-body">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', marginBottom: 8 }}>
                    <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>SIGNAL SCORE</span>
                    <span className="mono" style={{ fontSize: 'var(--fs-body)', color: repColor, fontWeight: 600 }}>{repScore}/{repMaxPts} pts · conf {Math.round(repConf * 100)}%</span>
                  </div>
                  <div className="score-bar-track" style={{ height: 5, marginBottom: 10 }}>
                    <div style={{ width: `${Math.min(100, (repScore / repMaxPts) * 100)}%`, height: '100%', background: repColor, borderRadius: 3 }} />
                  </div>
                  <div style={{ fontSize: 'var(--fs-body)', color: 'var(--text-secondary)', lineHeight: 1.6 }}>{repDetail || 'No detail available.'}</div>
                </div>
              </div>
              {repIps.length > 0 && (
                <>
                  <div className="data-table" style={{ marginBottom: 6 }}>
                    <div className="data-table-header" style={{ gridTemplateColumns: '1fr 80px 1fr' }}>
                      <span>IP Address</span><span>Score</span><span>Tags</span>
                    </div>
                    {repIps.map(ip => (
                      <div key={ip} className="data-table-row" style={{ gridTemplateColumns: '1fr 80px 1fr', cursor: 'pointer' }}
                        onClick={() => { setIntelIp(ip); setIntelError(null); setIntelResult(null); }}
                        title={`Populate lookup for ${ip}`}>
                        <InlineLink mono style={{ fontSize: 'var(--fs-body)', color: repIsMalicious ? 'var(--critical)' : undefined }}
                          onClick={() => { setIntelIp(ip); setIntelError(null); setIntelResult(null); }}>
                          {ip}
                        </InlineLink>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                          <div style={{ width: 32, height: 4, background: 'var(--border)', borderRadius: 2, overflow: 'hidden' }}>
                            <div style={{ width: `${Math.round(repConf * 100)}%`, height: '100%', background: repColor, borderRadius: 2 }} />
                          </div>
                          <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: repColor }}>{Math.round(repConf * 100)}</span>
                        </div>
                        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                          {repIsMalicious
                            ? ['c2', 'malicious'].map(t => <span key={t} className="badge badge-critical">{t}</span>)
                            : <span className="badge badge-success">clean</span>
                          }
                        </div>
                      </div>
                    ))}
                  </div>
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 8, textAlign: 'right' }}>
                    Click any IP to populate the lookup below
                  </div>
                </>
              )}
              <div style={{ borderTop: '1px solid var(--border)', margin: '16px 0' }} />
            </>
          )}

          <div className="micro-label" style={{ marginBottom: 12 }}>IP LOOKUP</div>

          <div style={{ display: 'flex', gap: 8, marginBottom: 20 }}>
            <input
              type="text" value={intelIp} onChange={e => setIntelIp(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && handleLookup()}
              placeholder="Enter IPv4 address (e.g. 198.51.100.23)"
              className="mono" style={{ flex: 1, fontSize: 'var(--fs-body)' }}
            />
            <button className="btn btn-primary" onClick={handleLookup} disabled={intelLoading || !intelIp.trim()}>
              {intelLoading ? 'Loading…' : 'Enrich'}
            </button>
          </div>

          {intelError && (
            <Banner tone="warn" label="ERROR" style={{ marginBottom: 16 }}>{intelError}</Banner>
          )}

          {intelResult && (
            <div className="panel" style={{ marginBottom: 20 }}>
              <div style={{ padding: '16px', borderBottom: '1px solid var(--border)', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span className="mono" style={{ fontSize: 'var(--fs-title)', fontWeight: 500 }}>{intelResult.ip}</span>
                <span className={`badge ${intelResult.is_malicious ? 'badge-critical' : 'badge-success'}`} style={{ fontSize: 'var(--fs-small)', padding: '4px 12px' }}>
                  {intelResult.is_malicious ? 'MALICIOUS' : 'CLEAN'}
                </span>
              </div>
              <div className="panel-body" style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
                <div>
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 4 }}>CONFIDENCE</div>
                  <div className="score-bar-track" style={{ height: 4, marginBottom: 4 }}>
                    <div style={{ width: `${(intelResult.confidence * 100).toFixed(0)}%`, height: '100%', background: verdictColor, borderRadius: 2 }} />
                  </div>
                  <span className="mono" style={{ fontSize: 'var(--fs-body)', color: verdictColor, fontWeight: 600 }}>{(intelResult.confidence * 100).toFixed(0)}%</span>
                </div>
                <div>
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 4 }}>SOURCE</div>
                  <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{intelResult.source}</span>
                </div>
                <div>
                  <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 4 }}>QUERIED</div>
                  <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>
                    {intelResult.queried_at ? intelResult.queried_at.slice(0,19).replace('T',' ') : '—'}
                  </span>
                </div>
              </div>
              {intelResult.tags && intelResult.tags.length > 0 && (() => {
                const tags = intelResult.tags;
                const badgeCls = intelResult.is_malicious ? 'badge-critical' : 'badge-low';
                const hasMore = tags.length > TAGS_VISIBLE_DEFAULT;
                const visible = tagsExpanded ? tags : tags.slice(0, TAGS_VISIBLE_DEFAULT);
                return (
                  <div style={{ padding: '0 16px 14px' }}>
                    <div className="mono" style={{ fontSize: 'var(--fs-micro)', color: 'var(--text-muted)', marginBottom: 6, letterSpacing: '0.06em' }}>
                      TAGS · {tags.length} total
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                      {visible.map(tag => (
                        <span key={tag} className={`badge ${badgeCls}`}>{tag}</span>
                      ))}
                      {hasMore && !tagsExpanded && (
                        <InlineLink style={{ fontSize: 'var(--fs-caption)', whiteSpace: 'nowrap' }} onClick={() => setTagsExpanded(true)}>
                          +{tags.length - TAGS_VISIBLE_DEFAULT} more — see all
                        </InlineLink>
                      )}
                      {tagsExpanded && (
                        <InlineLink muted style={{ fontSize: 'var(--fs-caption)', whiteSpace: 'nowrap' }} onClick={() => setTagsExpanded(false)}>
                          show less
                        </InlineLink>
                      )}
                    </div>
                  </div>
                );
              })()}
              <ResolutionNote resolution={intelResult.resolution} />
              <ProviderRows providers={intelResult.providers} />
            </div>
          )}

          {!result && !intelResult && !intelError && !intelLoading && intelHistory.length === 0 && (
            <EmptyState title="No lookups yet"
              hint="Try 198.51.100.23. Documentation addresses like it always answer from the built-in sample data, so they use no provider quota. For a file hash, try 44d88612fea8a8f36de82e1278abb02f (the EICAR test file)." />
          )}

          {intelHistory.length > 0 && (
            <div className="panel">
              <div className="panel-header">Recent Lookups</div>
              {intelHistory.map((h, i) => (
                <div key={h.ip} className="hover-row" onClick={() => { setIntelIp(h.ip); setIntelResult(h); setIntelError(null); }}
                  style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 16px', borderBottom: i < intelHistory.length - 1 ? '1px solid var(--border)' : 'none' }}>
                  <span className="mono" style={{ fontSize: 'var(--fs-body)', flex: 1, color: h.is_malicious ? 'var(--critical)' : 'var(--text-primary)' }}>{h.ip}</span>
                  <span className={`badge ${h.is_malicious ? 'badge-critical' : 'badge-success'}`}>
                    {h.is_malicious ? 'MALICIOUS' : 'CLEAN'}
                  </span>
                  {h.resolution && h.resolution !== 'live' && (
                    <span className="badge badge-medium" title={h.resolution === 'synthetic' ? 'Built-in sample data, not a live provider answer' : 'Reserved address, not looked up'}>
                      {h.resolution === 'synthetic' ? 'SAMPLE' : 'RESERVED'}
                    </span>
                  )}
                  <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>{(h.confidence * 100).toFixed(0)}%</span>
                  <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>›</span>
                </div>
              ))}
            </div>
          )}

          <div style={{ borderTop: '1px solid var(--border)', margin: '16px 0' }} />
          <HashLookup />
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: SafetyView                                                     */
    /* ------------------------------------------------------------------ */

    function SafetyView() {
      const [cfg, setCfg] = useState(null);
      const [loading, setLoading] = useState(true);

      useEffect(() => {
        fetch(`${API_BASE}/api/config`, { headers: authHeaders() })
          .then(r => r.json())
          .then(d => { setCfg(d); setLoading(false); })
          .catch(() => setLoading(false));
      }, []);

      return (
        <div className="view">
          <ViewIntro description="Reserved configuration for a future execution layer — ADTE is triage-only and executes no automated actions today. These gate values are read-only from /api/config." />

          {loading && <CardGridSkeleton />}

          {!loading && (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 12 }}>
              {GATES.map((gate, idx) => {
                const val = cfg?.[gate.cfgKey];
                const [statusLabel, statusColor] = gate.activeLabel(val);
                return (
                  <div key={gate.id} className="panel animate-in">
                    <div style={{ padding: '14px 16px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', background: 'var(--bg-elevated)', padding: '2px 8px', borderRadius: 3 }}>
                            {gate.id}
                          </span>
                          <span style={{ fontSize: 'var(--fs-body)', fontWeight: 700 }}>{gate.name}</span>
                        </div>
                        <span className="mono" style={{ fontSize: 'var(--fs-caption)', fontWeight: 700, color: statusColor, border: `1px solid ${statusColor}`, padding: '2px 8px', borderRadius: 3 }}>
                          {statusLabel}
                        </span>
                      </div>
                      <p style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', marginBottom: 8, lineHeight: 1.6 }}>{gate.desc}</p>
                      <div style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', lineHeight: 1.7 }}>
                        <span style={{ color: 'var(--text-secondary)' }}>Condition:</span> {gate.condition}<br/>
                        <span style={{ color: 'var(--text-secondary)' }}>Action:</span> {gate.action}
                      </div>
                      <div className="mono" style={{ marginTop: 8, fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', background: 'var(--bg-elevated)', padding: '3px 8px', borderRadius: 3, display: 'inline-block' }}>
                        {gate.env}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* Signals — WEIGHT MODEL tab (the former Signal Weights view)          */
    /* ------------------------------------------------------------------ */

    function SignalsWeightModelTab() {
      const donutRef = useRef(null);
      const chartRef = useRef(null);
      const theme = useTheme();

      useEffect(() => {
        if (!donutRef.current) return;
        if (chartRef.current) chartRef.current.destroy();
        const ctx = donutRef.current.getContext('2d');

        chartRef.current = new Chart(ctx, {
          type: 'doughnut',
          data: {
            labels: CORE_WEIGHTS_DATA.map(w => w.label),
            datasets: [{
              data: CORE_WEIGHTS_DATA.map(w => w.weight),
              backgroundColor: CORE_WEIGHTS_DATA.map(w => w.color),
              borderColor: cssVar('--bg-base'),
              borderWidth: 3,
            }],
          },
          options: {
            responsive: true, maintainAspectRatio: true, cutout: '60%',
            plugins: { legend: { display: false } },
          },
        });
        return () => { if (chartRef.current) chartRef.current.destroy(); };
      }, [theme]);

      const WAZUH_SKIPPED = ['impossible_travel', 'mfa_fatigue'];
      const remaining3 = CORE_WEIGHTS_DATA.filter(w => !WAZUH_SKIPPED.includes(w.name));
      const skipped3 = CORE_WEIGHTS_DATA.filter(w => WAZUH_SKIPPED.includes(w.name));
      const total3 = remaining3.reduce((s, w) => s + w.weight, 0);

      return (
        <div className="view">
          <ViewIntro description="Core signals sum to 100. Two additive signals sit on top — Cluster Context (up to +15 with correlated case context) and File Reputation (up to +40 on file evidence) — final score capped at 100. Alerts with neither are unaffected." />

          <div style={{ display: 'flex', gap: 30, alignItems: 'flex-start', marginBottom: 24, flexWrap: 'wrap' }}>
            <div style={{ width: 180, height: 180, flexShrink: 0 }}>
              <canvas ref={donutRef} />
            </div>
            <div style={{ flex: 1, minWidth: 220 }}>
              {CORE_WEIGHTS_DATA.map(w => (
                <div key={w.name} style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
                  <div style={{ width: 12, height: 12, borderRadius: 2, background: w.color, flexShrink: 0 }} />
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: 'var(--fs-body)', fontWeight: 600, marginBottom: 2 }}>{w.label}</div>
                    <div className="score-bar-track" style={{ height: 4 }}>
                      <div style={{ width: `${w.weight}%`, height: '100%', background: w.color, borderRadius: 2 }} />
                    </div>
                  </div>
                  <span className="mono" style={{ fontSize: 'var(--fs-body)', fontWeight: 700, color: w.color, width: 28, textAlign: 'right' }}>{w.weight}</span>
                </div>
              ))}
              {/* Additive signals — sit outside the 100-pt core donut. */}
              {WEIGHTS_DATA.filter(w => w.context).map((cc, i) => (
                <div key={cc.name} style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 6, paddingTop: 10, borderTop: i === 0 ? '1px dashed var(--border)' : 'none' }}>
                  <div style={{ width: 12, height: 12, borderRadius: 2, background: cc.color, flexShrink: 0 }} />
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: 'var(--fs-body)', fontWeight: 600, marginBottom: 2, display: 'flex', alignItems: 'center', gap: 6 }}>
                      {cc.label}
                      <span className="badge" style={{ fontSize: 'var(--fs-micro)', background: `${cc.color}1f`, color: cc.color, border: `1px solid ${cc.color}` }}>ADDITIVE</span>
                    </div>
                    <div className="score-bar-track" style={{ height: 4 }}>
                      {/* Additive weights can exceed 100% of the 100-pt core scale; clamp the bar. */}
                      <div style={{ width: `${Math.min(100, cc.weight)}%`, height: '100%', background: cc.color, borderRadius: 2 }} />
                    </div>
                  </div>
                  <span className="mono" style={{ fontSize: 'var(--fs-body)', fontWeight: 700, color: cc.color, width: 28, textAlign: 'right' }}>+{cc.weight}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Detail table */}
          <div className="data-table" style={{ marginBottom: 20 }}>
            <div className="data-table-header" style={{ gridTemplateColumns: '1fr 60px 1fr 80px' }}>
              <span>Signal</span><span>Weight</span><span>Detection Method</span><span>MITRE</span>
            </div>
            {WEIGHTS_DATA.map(w => (
              <div key={w.name} className="data-table-row" style={{ gridTemplateColumns: '1fr 60px 1fr 80px', cursor: 'default' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <div style={{ width: 8, height: 8, borderRadius: 2, background: w.color }} />
                  <span style={{ fontSize: 'var(--fs-body)', fontWeight: 600 }}>{w.label}</span>
                  {w.context && (
                    <span className="badge" style={{ fontSize: 'var(--fs-micro)', background: `${w.color}1f`, color: w.color, border: `1px solid ${w.color}` }}>ADDITIVE +{w.weight}</span>
                  )}
                </div>
                <span className="mono" style={{ fontSize: 'var(--fs-body)', color: w.color, fontWeight: 700 }}>{w.weight}</span>
                <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{w.method}</span>
                <span className="badge badge-accent">{w.mitre}</span>
              </div>
            ))}
          </div>

          {/* Redistribution */}
          <div className="panel" style={{ marginBottom: 8 }}>
            <div className="panel-header">Weight Redistribution (Live-SIEM Mode)</div>
            <div className="panel-body">
              <p style={{ fontSize: 'var(--fs-body)', color: 'var(--text-secondary)', marginBottom: 4 }}>
                Wazuh and live Sentinel Query-API alerts carry no geolocation or MFA data. The two skipped signals' combined
                weight ({skipped3.reduce((s,w) => s+w.weight, 0)} pts) is redistributed proportionally
                across the {remaining3.length} evaluable core signals ({total3} pts → scaled to 100).
                Additive signals (File Reputation, Cluster Context) are excluded — they never enter redistribution.
              </p>
              <div className="data-table" style={{ marginTop: 12 }}>
                <div className="data-table-header" style={{ gridTemplateColumns: '1fr 80px 100px 80px' }}>
                  <span>Signal</span><span>Original</span><span>Redistributed</span><span>Change</span>
                </div>
                {skipped3.map(w => (
                  <div key={w.name} className="data-table-row" style={{ gridTemplateColumns: '1fr 80px 100px 80px', cursor: 'default', opacity: 0.5 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <div style={{ width: 8, height: 8, borderRadius: 2, background: w.color, flexShrink: 0 }} />
                      <span style={{ fontSize: 'var(--fs-body)', fontWeight: 600, textDecoration: 'line-through', color: 'var(--text-muted)' }}>{w.label}</span>
                    </div>
                    <span className="mono" style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)' }}>{w.weight}</span>
                    <span className="badge" style={{ fontSize: 'var(--fs-caption)', alignSelf: 'center' }}>SKIPPED</span>
                    <span className="mono" style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)' }}>—</span>
                  </div>
                ))}
                {remaining3.map(w => {
                  const redist = Math.round(w.weight * 100 / total3);
                  const diff = redist - w.weight;
                  return (
                    <div key={w.name} className="data-table-row" style={{ gridTemplateColumns: '1fr 80px 100px 80px', cursor: 'default' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <div style={{ width: 8, height: 8, borderRadius: 2, background: w.color, flexShrink: 0 }} />
                        <span style={{ fontSize: 'var(--fs-body)', fontWeight: 600 }}>{w.label}</span>
                      </div>
                      <span className="mono" style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)' }}>{w.weight}</span>
                      <span className="mono" style={{ fontSize: 'var(--fs-body)', color: w.color, fontWeight: 700 }}>{redist}</span>
                      <span className="mono" style={{ fontSize: 'var(--fs-body)', color: 'var(--success)' }}>+{diff}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      );
    }

    // The merged Signals view. `tab` is owned by App so the legacy
    // 'view:weights' nav alias can land directly on the WEIGHT MODEL tab.
    function SignalsView({ result, onGoTriage, tab, onTabChange }) {
      return (
        <div>
          <div style={{ display: 'flex', borderBottom: '1px solid var(--border)', paddingLeft: 24 }}>
            <button className={`tab ${tab === 'last' ? 'active' : ''}`} onClick={() => onTabChange('last')}>LAST TRIAGE</button>
            <button className={`tab ${tab === 'weights' ? 'active' : ''}`} onClick={() => onTabChange('weights')}>WEIGHT MODEL</button>
          </div>
          {tab === 'last' && <SignalsLastTriageTab result={result} onGoTriage={onGoTriage} />}
          {tab === 'weights' && <SignalsWeightModelTab />}
        </div>
      );
    }

    // Hover label per phase, derived from the one phase table above.
    const NIST_PHASE_LABEL = Object.fromEntries(
      Object.entries(NIST_800_61_PHASES).map(([phase, info]) => [phase, `${phase} · ${info.csf}`])
    );

    // Life-cycle display order (the phase table above is keyed, not ordered).
    const NIST_PHASE_ORDER = ['Preparation', 'Detection & Analysis', 'Containment', 'Post-Incident Activity'];

    // Latest audit row per incident. /api/verdicts returns rows newest-first,
    // so the first row seen for an incident_id is its latest run. The Audit
    // Log and the MITRE / NIST "ALL INCIDENTS" scope both count through this,
    // so a re-triaged incident is one incident in both places, never two.
    function latestRunPerIncident(rows) {
      const seen = new Set();
      return (Array.isArray(rows) ? rows : []).filter(r => {
        if (!r || seen.has(r.incident_id)) return false;
        seen.add(r.incident_id);
        return true;
      });
    }

    // A logged row's technique IDs (stored as a JSON string; [] if unreadable).
    function rowTechniques(row) {
      try {
        const ids = JSON.parse(row?.mitre_techniques || '[]');
        return Array.isArray(ids) ? ids.filter(t => typeof t === 'string' && t) : [];
      } catch { return []; }
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: VerdictHistoryView                                             */
    /* ------------------------------------------------------------------ */

    // Coverage badge clouds cap at this many before the "+n more" expander.
    const TECH_CLOUD_CAP = 8;

    function VerdictHistoryView({ result, onNav, rerunnableIds, onRerun }) {
      const mitreMap = useMitreMap();
      const [rows, setRows] = useState(null);
      const [loading, setLoading] = useState(true);
      const [error, setError] = useState(null);
      const [filter, setFilter] = useState('');
      const [dateRange, setDateRange] = useState('all');
      const [techsExpanded, setTechsExpanded] = useState(false);
      const activeId = result?.incident_id;

      const sinceParam = (range) => {
        if (range === '24h') return new Date(Date.now() - 86400000).toISOString();
        if (range === '7d')  return new Date(Date.now() - 604800000).toISOString();
        return null;
      };

      const load = useCallback((verdict, range) => {
        setLoading(true); setError(null);
        const params = new URLSearchParams({ limit: 100 });
        if (verdict) params.set('verdict', verdict);
        const since = sinceParam(range || 'all');
        if (since) params.set('since', since);
        fetch(`${API_BASE}/api/verdicts?${params}`, { headers: authHeaders() })
          .then(r => r.json().then(d => ({ ok: r.ok, d })))
          .then(({ ok, d }) => { if (ok) setRows(d.verdicts || []); else setError(d.error || 'Failed'); })
          .catch(() => setError('Network error'))
          .finally(() => setLoading(false));
      }, []);

      useEffect(() => { load('', 'all'); }, [load]);

      const handleDateRangeChange = (e) => { const v = e.target.value; setDateRange(v); load(filter || null, v); };

      const handleClear = () => {
        if (!window.confirm('Clear all triage history? This cannot be undone.')) return;
        fetch(`${API_BASE}/api/verdicts`, { method: 'DELETE', headers: authHeaders() })
          .then(r => r.json())
          .then(d => { if (d.status === 'ok') { setRows([]); setFilter(''); setDateRange('all'); } else setError('Clear failed'); })
          .catch(() => setError('Clear failed'));
      };

      const colTemplate = '220px 170px 1fr minmax(150px, 200px)';

      // One row per incident (its latest run); shared with MITRE / NIST.
      const dedupedRows = latestRunPerIncident(rows);

      // Pre-compute aggregates so both summary strip and column headers can share them
      const allTechs = [...new Set(dedupedRows.flatMap(rowTechniques))];
      const allPhases = [...new Set(dedupedRows.map(r => r.nist_phase).filter(Boolean))];

      return (
        <div className="view">
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 16 }}>
            <select value={dateRange} onChange={handleDateRangeChange} className="mono" style={{ fontSize: 'var(--fs-small)' }}>
              <option value="all">All time</option>
              <option value="24h">Last 24 h</option>
              <option value="7d">Last 7 days</option>
            </select>
            <button className="btn btn-danger" onClick={handleClear} disabled={!rows || rows.length === 0} style={{ marginLeft: 'auto' }}>
              Clear All
            </button>
          </div>

          {loading && <TableSkeleton rowHeight={48} />}
          {error && !loading && (
            <Banner tone="warn" label="ERROR">{error}</Banner>
          )}
          {!loading && !error && rows && rows.length === 0 && (
            <EmptyState title={filter ? 'No matching verdicts' : 'No verdicts logged yet'}
              hint={filter ? 'No incidents carry this verdict in the selected range.' : 'Run a triage — every verdict is logged here automatically.'}
              actionLabel={filter ? 'Show all verdicts' : undefined}
              onAction={filter ? () => { setFilter(''); load('', dateRange); } : undefined} />
          )}
          {!loading && !error && rows && (rows.length > 0 || filter) && (() => {
            const verdictCounts = dedupedRows.reduce((acc, r) => { acc[r.verdict] = (acc[r.verdict] || 0) + 1; return acc; }, {});
            const visibleTechs = techsExpanded ? allTechs : allTechs.slice(0, TECH_CLOUD_CAP);
            return (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginBottom: 16 }}>
                {/* Block 1 — stat row: the count plus verdict pills that ARE the filter */}
                <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
                  <div>
                    <div className="micro-label" style={{ marginBottom: 4 }}>INCIDENTS</div>
                    <span style={{ fontSize: 'var(--fs-title)', fontWeight: 700, color: 'var(--text-primary)' }}>{dedupedRows.length}</span>
                    <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginLeft: 6 }}>
                      {rows.length > dedupedRows.length ? `unique · ${rows.length} total runs` : 'logged'}
                    </span>
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginLeft: 'auto' }}>
                    <button className={`pill ${filter === '' ? 'active' : ''}`}
                      onClick={() => { setFilter(''); load('', dateRange); }}>
                      ALL
                    </button>
                    {['high_risk', 'medium_risk', 'low_risk'].map(v => (
                      <button key={v} className={`pill ${filter === v ? 'active' : ''}`}
                        onClick={() => { const next = filter === v ? '' : v; setFilter(next); load(next, dateRange); }}
                        title={`Filter to ${VERDICT_LABEL[v]} verdicts${filter === v ? ' (active — click to clear)' : ''}`}>
                        {VERDICT_LABEL[v].replace(' RISK', '')}
                        {verdictCounts[v] != null && <span className="pill-count">{verdictCounts[v]}</span>}
                      </button>
                    ))}
                  </div>
                </div>
                {/* Block 2 — coverage: technique / phase badge clouds, capped */}
                {(allTechs.length > 0 || allPhases.length > 0) && (
                  <div className="inset-panel" style={{ padding: '12px 14px', display: 'flex', flexDirection: 'column', gap: 12 }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'baseline', gap: 10, marginBottom: 6 }}>
                        <span className="micro-label">TECHNIQUES ({allTechs.length})</span>
                        {allTechs.length > 0 && (
                          <InlineLink style={{ fontSize: 'var(--fs-caption)' }} title="Every technique across all incidents, grouped by tactic"
                            onClick={() => onNav('view:mitre', { scope: 'all' })}>
                            View all in MITRE / NIST →
                          </InlineLink>
                        )}
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                        {visibleTechs.length ? visibleTechs.map(t => (
                          <span key={t} className="badge badge-accent badge-clickable"
                            onClick={() => onNav('view:mitre', { scope: 'all', target: t })}
                            title={`${techniqueTooltip(mitreMap, t)}\n\nClick to view this technique`}
                            style={{ fontSize: 'var(--fs-caption)' }}>{t}</span>
                        )) : <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>—</span>}
                        {allTechs.length > TECH_CLOUD_CAP && (
                          <InlineLink muted style={{ fontSize: 'var(--fs-caption)' }} onClick={() => setTechsExpanded(e => !e)}>
                            {techsExpanded ? 'show less' : `+${allTechs.length - TECH_CLOUD_CAP} more`}
                          </InlineLink>
                        )}
                      </div>
                    </div>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'baseline', gap: 10, marginBottom: 6 }}>
                        <span className="micro-label">NIST PHASES ({allPhases.length})</span>
                        {allPhases.length > 0 && (
                          <InlineLink style={{ fontSize: 'var(--fs-caption)' }} title="Every incident-handling phase across all incidents"
                            onClick={() => onNav('view:mitre', { scope: 'all', target: '__nist__' })}>
                            View all in MITRE / NIST →
                          </InlineLink>
                        )}
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {allPhases.length ? allPhases.map(phase => (
                          <span key={phase} className="badge badge-medium badge-clickable"
                            onClick={() => onNav('view:mitre', { scope: 'all', target: `phase:${phase}` })}
                            title={`${NIST_PHASE_LABEL[phase] || phase}\n\nClick to view this phase`}
                            style={{ fontSize: 'var(--fs-caption)' }}>{phase}</span>
                        )) : <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>—</span>}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })()}

          {!loading && !error && rows && rows.length > 0 && (
            <div className="data-table data-table--scroll">
              {/* Headers are labels, not links — deep links live in the strip
                  above and in the badges below. */}
              <div className="data-table-header" style={{ gridTemplateColumns: colTemplate }}>
                <span>Incident · Timestamp</span>
                <span>Verdict · Risk</span>
                <span>MITRE Techniques</span>
                <span>NIST Phase</span>
              </div>
              {dedupedRows.map(row => {
                let techs = [];
                try { techs = row.mitre_techniques ? JSON.parse(row.mitre_techniques) : []; } catch {}
                // The ID links only where it can deliver: the loaded incident
                // opens its signals; a bundled example re-runs in Triage. The
                // audit row stores no incident JSON, so anything else is text.
                const isLoaded = activeId === row.incident_id;
                const canRerun = !isLoaded && Boolean(rerunnableIds && rerunnableIds.has(row.incident_id));
                return (
                  <div key={row.id} className="data-table-row" style={{ gridTemplateColumns: colTemplate, cursor: 'default', alignItems: 'start', paddingTop: 10, paddingBottom: 10 }}>

                    {/* Incident ID — the single row-level link */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
                      {isLoaded || canRerun ? (
                        <InlineLink mono style={{ fontSize: 'var(--fs-small)' }}
                          onClick={() => (isLoaded ? onNav('view:signals') : onRerun(row.incident_id))}
                          title={isLoaded ? 'View signal breakdown' : 'Bundled example: load and re-run it in Triage'}>
                          {row.incident_id}
                          {canRerun && <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginLeft: 4 }}>↩</span>}
                        </InlineLink>
                      ) : (
                        <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{row.incident_id}</span>
                      )}
                      <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>
                        {row.logged_at ? row.logged_at.slice(0,19).replace('T',' ') : '—'}
                      </span>
                    </div>

                    {/* Verdict badge + Risk score — data, not a duplicate link */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                      <VerdictBadge verdict={row.verdict} riskScore={row.risk_score} size="sm" />
                      <span className="mono" style={{ fontSize: 'var(--fs-body)', color: VERDICT_COLOR[row.verdict] || 'var(--text-muted)', fontWeight: 700 }}>
                        {row.risk_score}
                        <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', fontWeight: 400, marginLeft: 2 }}>/ 100</span>
                      </span>
                    </div>

                    {/* MITRE technique badges — each deep-links to its panel in MITRE view */}
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'flex-start' }}>
                      {techs.length
                        ? techs.map(t => {
                            const meta = lookupTechnique(mitreMap, t) || {};
                            const tip = `${techniqueTooltip(mitreMap, t)}\n\nClick to see this technique across the logged incidents`;
                            return (
                              <div key={t} style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', gap: 2 }}>
                                <span className="badge badge-accent badge-clickable"
                                  onClick={() => onNav('view:mitre', { scope: 'all', target: t })} title={tip}
                                  style={{ fontSize: 'var(--fs-caption)' }}>
                                  {t}
                                </span>
                                {meta.tactic && (
                                  <span style={{ fontSize: 'var(--fs-micro)', color: 'var(--text-muted)', paddingLeft: 1, letterSpacing: '0.02em' }}>
                                    {meta.tactic}
                                  </span>
                                )}
                              </div>
                            );
                          })
                        : <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>—</span>
                      }
                    </div>

                    {/* NIST phase badge — deep-links to NIST section; text may wrap */}
                    {row.nist_phase ? (
                      <span className="badge badge-medium badge-clickable"
                        onClick={() => onNav('view:mitre', { scope: 'all', target: `phase:${row.nist_phase}` })}
                        title={`${NIST_PHASE_LABEL[row.nist_phase] || row.nist_phase}\n\nClick to see this phase across the logged incidents`}
                        style={{ fontSize: 'var(--fs-caption)', justifySelf: 'start' }}>
                        {row.nist_phase}
                      </span>
                    ) : (
                      <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>—</span>
                    )}

                  </div>
                );
              })}
            </div>
          )}
          {!loading && !error && rows && rows.length > 0 && (
            <LegendFooter hints={['Incident ID → Signals, or ↩ re-runs a bundled example', 'Badges → MITRE / NIST, logged incidents']} />
          )}
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: FeedbackHistoryView                                            */
    /* ------------------------------------------------------------------ */

    function FeedbackHistoryView() {
      const [rows, setRows] = useState(null);
      const [loading, setLoading] = useState(true);
      const [error, setError] = useState(null);
      const [labelFilter, setLabelFilter] = useState('all');
      const [searchText, setSearchText] = useState('');

      // Load from server whenever the label filter changes.
      const load = useCallback((label) => {
        setLoading(true); setError(null);
        const params = new URLSearchParams();
        if (label && label !== 'all') params.set('label', label);
        const qs = params.toString();
        fetch(`${API_BASE}/api/feedback${qs ? '?' + qs : ''}`, { headers: authHeaders() })
          .then(r => r.json().then(d => ({ ok: r.ok, d })))
          .then(({ ok, d }) => { if (ok) setRows(d.feedback || []); else setError(d.error || 'Failed'); })
          .catch(() => setError('Network error'))
          .finally(() => setLoading(false));
      }, []);

      useEffect(() => { load('all'); }, [load]);

      const handleLabelChange = (e) => {
        const v = e.target.value;
        setLabelFilter(v);
        setSearchText('');  // clear search when label changes
        load(v);
      };

      const handleClear = () => {
        if (!window.confirm('Clear all feedback history? This cannot be undone.')) return;
        fetch(`${API_BASE}/api/feedback`, { method: 'DELETE', headers: authHeaders() })
          .then(r => r.json())
          .then(d => { if (d.status === 'ok') { setRows([]); setSearchText(''); } else setError('Clear failed'); })
          .catch(() => setError('Clear failed'));
      };

      // Client-side filter: substring match on incident_id and ip (case-insensitive).
      const visibleRows = rows
        ? rows.filter(r =>
            !searchText ||
            r.incident_id.toLowerCase().includes(searchText.toLowerCase()) ||
            (r.ip || '').toLowerCase().includes(searchText.toLowerCase())
          )
        : null;

      const colTemplate = '170px 150px 90px 1fr';
      const inputStyle = { fontSize: 'var(--fs-small)', fontFamily: 'JetBrains Mono, monospace', background: 'var(--bg-elevated)', border: '1px solid var(--border)', borderRadius: 4, color: 'var(--text-primary)', padding: '4px 8px' };

      return (
        <div className="view">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16, flexWrap: 'wrap' }}>
            {/* Label filter — server-side */}
            <select value={labelFilter} onChange={handleLabelChange} style={inputStyle}>
              <option value="all">All Labels</option>
              <option value="fp">False Positive</option>
              <option value="tp">True Positive</option>
            </select>

            {/* Text search — client-side, partial match on ID or IP */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
              <input type="text" value={searchText} onChange={e => setSearchText(e.target.value)}
                placeholder="Search ID or IP…" style={{ ...inputStyle, minWidth: 180 }} />
              {searchText && (
                <button onClick={() => setSearchText('')}
                  style={{ background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: 'var(--fs-body)', padding: '2px 4px' }}>✕</button>
              )}
            </div>

            {/* Row count badge */}
            {!loading && rows !== null && (
              <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>
                {searchText
                  ? `${visibleRows.length} of ${rows.length}`
                  : `${rows.length} row${rows.length !== 1 ? 's' : ''}`}
              </span>
            )}

            <button className="btn btn-danger" onClick={handleClear} disabled={!rows || rows.length === 0} style={{ marginLeft: 'auto' }}>
              Clear All
            </button>
          </div>

          {loading && <TableSkeleton rowHeight={40} />}
          {error && !loading && (
            <Banner tone="warn" label="ERROR">{error}</Banner>
          )}
          {!loading && !error && visibleRows && visibleRows.length === 0 && (
            <EmptyState title={rows && rows.length > 0 ? 'No matching rows' : 'No feedback yet'}
              hint={rows && rows.length > 0
                ? 'Nothing matches your search — clear it to see every entry.'
                : 'Label a triage result TRUE or FALSE POSITIVE and it lands here.'} />
          )}
          {!loading && !error && visibleRows && visibleRows.length > 0 && (
            <div className="data-table data-table--scroll">
              <div className="data-table-header" style={{ gridTemplateColumns: colTemplate }}>
                {['Submitted At', 'Incident ID', 'Label', 'IP'].map(h => <span key={h}>{h}</span>)}
              </div>
              {visibleRows.map(row => (
                <div key={row.id} className="data-table-row" style={{ gridTemplateColumns: colTemplate, cursor: 'default' }}>
                  <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>
                    {row.submitted_at ? row.submitted_at.slice(0,19).replace('T',' ') : '—'}
                  </span>
                  <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{row.incident_id}</span>
                  <span className={`badge ${row.label === 'fp' ? 'badge-critical' : 'badge-success'}`}>
                    {row.label === 'fp' ? 'FALSE POS' : 'TRUE POS'}
                  </span>
                  <span className="mono" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)' }}>{row.ip || '—'}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: AuditView (Verdict History + Feedback History)                */
    /* ------------------------------------------------------------------ */

    function AuditView({ result, onNav, rerunnableIds, onRerun }) {
      const [tab, setTab] = useState('verdicts');
      return (
        <div>
          <div style={{ display: 'flex', borderBottom: '1px solid var(--border)', paddingLeft: 24 }}>
            <button className={`tab ${tab === 'verdicts' ? 'active' : ''}`} onClick={() => setTab('verdicts')}>TRIAGE HISTORY</button>
            <button className={`tab ${tab === 'feedback' ? 'active' : ''}`} onClick={() => setTab('feedback')}>ANALYST FEEDBACK</button>
          </div>
          {tab === 'verdicts' && <VerdictHistoryView result={result} onNav={onNav} rerunnableIds={rerunnableIds} onRerun={onRerun} />}
          {tab === 'feedback' && <FeedbackHistoryView />}
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* VIEW: SettingsView (LLM Config)                                      */
    /* ------------------------------------------------------------------ */

    function SettingsView({ llmAvailable }) {
      const [adteApiKey, setAdteApiKey] = useState('');
      const [keyStatus, setKeyStatus] = useState(null); // null | 'checking' | 'ok' | 'invalid'
      const [keyRole, setKeyRole] = useState('');

      // On mount: probe whether an existing HttpOnly session cookie is valid.
      // JS cannot read the cookie itself — the browser sends it automatically.
      useEffect(() => {
        fetch(`${API_BASE}/api/auth-check`, { credentials: 'include' })
          .then(r => r.json().then(d => ({ ok: r.ok, d })))
          .then(({ ok, d }) => {
            if (ok && d.authenticated && d.role && d.role !== 'open') {
              setKeyStatus('ok');
              setKeyRole(d.role);
            }
          })
          .catch(() => {});
      }, []);

      const handleLogin = () => {
        const trimmed = adteApiKey.trim();
        if (!trimmed) return;
        setKeyStatus('checking');
        // POST key once to exchange for an HttpOnly session cookie.
        // The raw key is never written to sessionStorage or localStorage.
        fetch(`${API_BASE}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ api_key: trimmed }),
        })
          .then(r => r.json().then(d => ({ ok: r.ok, d })))
          .then(({ ok, d }) => {
            if (ok && d.authenticated) {
              setKeyStatus('ok');
              setKeyRole(d.role || '');
              setAdteApiKey(''); // wipe input — key is now server-side only
            } else {
              setKeyStatus('invalid');
              setKeyRole('');
            }
          })
          .catch(() => { setKeyStatus('invalid'); setKeyRole(''); });
      };

      const handleLogout = () => {
        fetch(`${API_BASE}/api/auth/logout`, { method: 'POST', credentials: 'include' })
          .finally(() => { setKeyStatus(null); setKeyRole(''); setAdteApiKey(''); });
      };

      const isLoggedIn = keyStatus === 'ok';
      const keyStatusLabel = keyStatus === 'checking' ? 'VERIFYING…'
        : keyStatus === 'ok' ? `SESSION ACTIVE · ${keyRole.toUpperCase().replace(/_/g, ' ')}`
        : keyStatus === 'invalid' ? 'INVALID KEY'
        : 'OPEN MODE';
      const keyStatusClass = keyStatus === 'ok' ? 'badge-success'
        : keyStatus === 'invalid' ? 'badge-high'
        : '';
      const panelBorder = keyStatus === 'ok' ? '3px solid var(--success)'
        : keyStatus === 'invalid' ? '3px solid var(--high)'
        : '3px solid var(--border)';

      return (
        <div className="view view--narrow">
          <ViewIntro description="All API keys are stored server-side as environment variables. The browser session uses an HttpOnly cookie — the key is never stored in JS-accessible storage." />

          <div className="panel" style={{ marginBottom: 16, borderLeft: panelBorder }}>
            <div className="panel-header" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span>ADTE Session</span>
              <span className={`badge ${keyStatusClass}`} style={{ fontSize: 'var(--fs-micro)' }}>
                {keyStatusLabel}
              </span>
            </div>
            <div className="panel-body">
              {isLoggedIn ? (
                <div>
                  <div style={{ fontSize: 'var(--fs-small)', color: 'var(--success)', marginBottom: 10 }}>
                    Authenticated as <strong>{keyRole.replace(/_/g, ' ')}</strong>. Session expires in 8 hours.
                  </div>
                  <button className="btn btn-danger" onClick={handleLogout}>Log Out</button>
                </div>
              ) : (
                <div>
                  <input type="password" value={adteApiKey}
                    onChange={e => { setAdteApiKey(e.target.value); setKeyStatus(null); setKeyRole(''); }}
                    onKeyDown={e => e.key === 'Enter' && handleLogin()}
                    placeholder="Paste your ADTE passkey…" className="mono"
                    style={{ width: '100%', fontSize: 'var(--fs-body)', marginBottom: 8 }} />
                  <div style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 10 }}>
                    The passkey is exchanged for an HttpOnly session cookie — it is never stored in the browser after login.
                  </div>
                  <button className="btn btn-primary" onClick={handleLogin} disabled={!adteApiKey.trim()}
                    style={{ marginBottom: keyStatus === 'invalid' ? 10 : 0 }}>Log In</button>
                  {keyStatus === 'invalid' && (
                    <div style={{ fontSize: 'var(--fs-caption)', color: 'var(--high)', marginBottom: 8, fontWeight: 600 }}>
                      Passkey not recognised — check it matches an <code>ADTE_API_KEY_*</code> value in your <code>.env</code>.
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>


          {!isLoggedIn && (
            <div className="panel" style={{ marginTop: 16, borderLeft: '3px solid var(--accent)' }}>
              <div className="panel-header">Recruiter access</div>
              <div className="panel-body" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
                Trying the live demo? Use the shared analyst passkey below. It runs triage and
                reads the alert queue, cases, threat intel, and audit log (it cannot delete
                anything or read configuration).
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 10, flexWrap: 'wrap' }}>
                  <code className="mono" style={{ fontSize: 'var(--fs-small)', background: 'var(--bg-elevated)', border: '1px solid var(--border)', padding: '4px 8px', borderRadius: 4, userSelect: 'all', wordBreak: 'break-all' }}>
                    {RECRUITER_PASSKEY}
                  </code>
                  <button className="btn" style={{ fontSize: 'var(--fs-caption)', padding: '5px 12px', flexShrink: 0 }}
                    onClick={() => { setAdteApiKey(RECRUITER_PASSKEY); setKeyStatus(null); setKeyRole(''); }}>
                    Fill passkey
                  </button>
                </div>
              </div>
            </div>
          )}

          <div className="panel" style={{ marginTop: 20, borderLeft: '3px solid var(--medium)' }}>
            <div className="panel-body" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)', lineHeight: 1.6 }}>
              <strong style={{ color: 'var(--medium)' }}>Note:</strong> LLM output is display-only and never feeds back into scoring.
              All verdicts are deterministic. RBAC is enforced server-side only when <code>ADTE_API_KEY_*</code> env vars are set.
              Threat intel keys (VirusTotal, OTX, AbuseIPDB) are configured server-side via env vars — see <code>.env.example</code>.
            </div>
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* Agent View — in-progress placeholder                                 */
    /* ------------------------------------------------------------------ */

    function AgentView() {
      return (
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', minHeight: 440, padding: '60px 24px', textAlign: 'center' }}>
          <div style={{ width: 64, height: 64, borderRadius: '50%', background: 'var(--bg-elevated)', border: '1px solid var(--border-accent)', display: 'flex', alignItems: 'center', justifyContent: 'center', marginBottom: 24 }}>
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M9.663 17h4.673M12 3v1m6.364 1.636l-.707.707M21 12h-1M4 12H3m3.343-5.657l-.707-.707m2.828 9.9a5 5 0 117.072 0l-.548.547A3.374 3.374 0 0014 18.469V19a2 2 0 11-4 0v-.531c0-.895-.356-1.754-.988-2.386l-.548-.547z" />
            </svg>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14 }}>
            <span className="mono" style={{ fontSize: 'var(--fs-title)', fontWeight: 700, color: 'var(--text-primary)', letterSpacing: '0.06em' }}>AGENTIC ANALYSIS</span>
            <span className="badge badge-medium" style={{ fontSize: 'var(--fs-micro)', letterSpacing: '0.1em' }}>IN PROGRESS</span>
          </div>

          <p style={{ color: 'var(--text-muted)', fontSize: 'var(--fs-body)', maxWidth: 500, lineHeight: 1.75, marginBottom: 32 }}>
            Natural language querying and autonomous alert investigation are under active development.
            This capability will allow analysts to ask questions about incidents, request deeper analysis,
            and generate guided response recommendations.
          </p>

          <div className="panel" style={{ borderLeft: '3px solid var(--accent)', maxWidth: 500, width: '100%', textAlign: 'left' }}>
            <div className="panel-body" style={{ fontSize: 'var(--fs-small)', color: 'var(--text-muted)', lineHeight: 1.7 }}>
              <strong style={{ color: 'var(--text-secondary)' }}>Planned capabilities:</strong> on-demand incident summarisation, cross-alert correlation queries, and guided MITRE technique drill-down with full audit trail.
            </div>
          </div>
        </div>
      );
    }

    /* ------------------------------------------------------------------ */
    /* App                                                                  */
    /* ------------------------------------------------------------------ */

    // Back trail depth: enough to retrace a session, small enough to stay a trail.
    const NAV_STACK_CAP = 10;

    // The view an action lands on ('view:weights' is an alias for Signals).
    function navTargetView(action) {
      const view = String(action || '').replace('view:', '');
      return view === 'weights' ? 'signals' : view;
    }

    function App() {
      const [inputText, setInputText] = useState('');
      const [examples, setExamples] = useState(null);
      const [exampleCursor, setExampleCursor] = useState(0);
      const [loadedKey, setLoadedKey] = useState(null);
      const [result, setResult] = useState(null);
      const [batchResults, setBatchResults] = useState(null);   // array of per-alert entries from /api/triage/batch
      const [batchMeta, setBatchMeta] = useState(null);         // { count, succeeded, failed }
      const [loading, setLoading] = useState(false);
      const [error, setError] = useState(null);
      const [triageCount, setTriageCount] = useState(0);
      const [scoreBarPct, setScoreBarPct] = useState(0);
      // First visit lands on the Overview; once the visitor enters the console
      // (by any route) the flag is set and later visits open the queue as before.
      // The #overview fragment ALWAYS forces the Overview regardless of the flag —
      // it's the link shared on resumes/portfolio, so every click lands on the
      // pitch page even for a repeat visitor.
      const [activeView, setActiveView] = useState(() => {
        if (window.location.hash === '#overview') return 'overview';
        return hasSeenOverview() ? 'queue' : 'overview';
      });
      const [serverOnline, setServerOnline] = useState(true);
      const [lastTriageTime, setLastTriageTime] = useState(null);
      const [intelIp, setIntelIp] = useState('');
      const [intelResult, setIntelResult] = useState(null);
      const [intelHistory, setIntelHistory] = useState([]);
      const [intelLoading, setIntelLoading] = useState(false);
      const [intelError, setIntelError] = useState(null);
      const [intelAutoLookupTrigger, setIntelAutoLookupTrigger] = useState(0);
      const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
      // initialTheme already set the data-theme attribute at bundle evaluation;
      // this state just mirrors it for the toggle button.
      const [theme, setTheme] = useState(initialTheme);
      const [llmAvailable, setLlmAvailable] = useState(false);
      const [mitreScope, setMitreScope] = useState('last');   // 'last' | 'all' — MITRE / NIST scope tab
      const [mitreFocus, setMitreFocus] = useState(null);     // { target, nonce }: element a cross-view link flashes
      // Back trail: snapshots of the views cross-view links left (newest last).
      const [navStack, setNavStack] = useState([]);
      const [focusCaseId, setFocusCaseId] = useState(null);   // case pre-expanded when opening the Cases view
      const [signalsTab, setSignalsTab] = useState('last');   // 'last' | 'weights' — inner tab of the merged Signals view
      const [mobileNavOpen, setMobileNavOpen] = useState(false); // ≤900px off-canvas drawer state
      // Shared ATT&CK technique map (MitreMapContext). One state object, set
      // atomically, so its identity — and every consumer — changes only when
      // the fetch settles.
      const [mitreMap, setMitreMap] = useState(EMPTY_MITRE_MAP);

      useEffect(() => {
        fetch(`${API_BASE}/api/examples`, { headers: authHeaders() }).then(r => r.json()).then(setExamples).catch(() => {});
      }, []);

      // Public route, fetched once on success. A failed attempt is retried
      // twice with a short backoff (a dropped request should not blank every
      // technique card for the whole session); the status stays 'loading'
      // until the last attempt fails. A non-OK status or a malformed body is
      // then an 'error' state the views name as such — never a throw, never
      // an empty map that would read as "no technique is in ADTE's map".
      useEffect(() => {
        let cancelled = false;
        let retryTimer = null;
        const RETRY_DELAYS_MS = [1000, 3000];
        const attempt = (n) => {
          fetch(`${API_BASE}/api/mitre/map`, { headers: authHeaders() })
            .then(r => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
            .then(d => {
              const techniques = d && d.techniques;
              const order = d && d.kill_chain_order;
              const csf = d && d.csf_subcategories;
              if (!techniques || typeof techniques !== 'object' || Array.isArray(techniques) || !Array.isArray(order)) {
                throw new Error('Malformed /api/mitre/map response');
              }
              // CSF text only labels IDs; a missing or odd table degrades to
              // bare IDs rather than failing the whole technique map.
              const csfSubcategories = csf && typeof csf === 'object' && !Array.isArray(csf) ? csf : {};
              if (!cancelled) {
                setMitreMap({ status: 'ready', techniques, killChainOrder: order.filter(t => typeof t === 'string' && t), csfSubcategories });
              }
            })
            .catch(() => {
              if (cancelled) return;
              if (n < RETRY_DELAYS_MS.length) retryTimer = setTimeout(() => attempt(n + 1), RETRY_DELAYS_MS[n]);
              else setMitreMap({ ...EMPTY_MITRE_MAP, status: 'error' });
            });
        };
        attempt(0);
        return () => { cancelled = true; clearTimeout(retryTimer); };
      }, []);

      // Mark the Overview as seen the moment the visitor leaves it by ANY route
      // (Enter Console, sidebar, settings gear, query bar) — no exit path can
      // forget to set the flag.
      useEffect(() => {
        if (activeView !== 'overview') {
          try { window.localStorage.setItem(SEEN_OVERVIEW_KEY, '1'); }
          catch { /* blocked storage: Overview simply shows again next visit */ }
        }
      }, [activeView]);

      useEffect(() => {
        const check = () => fetch(`${API_BASE}/health`, { headers: authHeaders() }).then(r => setServerOnline(r.ok)).catch(() => setServerOnline(false));
        check(); const id = setInterval(check, 30000); return () => clearInterval(id);
      }, []);

      useEffect(() => {
        fetch(`${API_BASE}/api/config`, { headers: authHeaders() })
          .then(r => r.json())
          .then(d => setLlmAvailable(d.llm_available === true))
          .catch(() => {});
      }, []);

      useEffect(() => {
        if (!result) return;
        // Reset to 0 first so the CSS width transition always plays from zero.
        // Double rAF: the first frame paints the reset, the second sets the
        // target — frame-accurate, unlike the old arbitrary 80ms timeout.
        setScoreBarPct(0);
        let raf2 = 0;
        const raf1 = requestAnimationFrame(() => {
          raf2 = requestAnimationFrame(() => setScoreBarPct(result.risk_score));
        });
        return () => { cancelAnimationFrame(raf1); cancelAnimationFrame(raf2); };
      }, [result]);

      const toggleTheme = () => {
        const next = theme === 'dark' ? 'light' : 'dark';
        setTheme(next);
        document.documentElement.setAttribute('data-theme', next);
        try { window.localStorage.setItem(THEME_KEY, next); }
        catch { /* blocked storage: toggle still works, just not persisted */ }
      };

      const isLive = lastTriageTime && (Date.now() - lastTriageTime) < 60000;

      // What a Back press must restore. Read through a ref so the navigation
      // callbacks always see the CURRENT view without being rebuilt on every
      // state change. The Threat Intel IP is deliberately NOT in it: a Back to
      // another view must not rewrite the IP box away from the result it shows.
      const navSnapshotRef = useRef(null);
      navSnapshotRef.current = { view: activeView, signalsTab, mitreScope, focusCaseId };

      // Remember the view a cross-view link is leaving. A link to the view you
      // are already on is not a step you can go back from, so it is not kept.
      const pushNav = useCallback((destView) => {
        const cur = navSnapshotRef.current;
        if (!cur || destView === cur.view) return;
        setNavStack(st => [...st, cur].slice(-NAV_STACK_CAP));
      }, []);

      // applyNav routes to any view. MITRE links may carry
      // { scope: 'last' | 'all', target }: target is a technique ID, '__nist__'
      // or 'phase:<name>', and the view scrolls to and flashes that element.
      const applyNav = useCallback((action, ctx) => {
        const view = action.replace('view:', '');
        // 'view:weights' survives as a compat alias (overview cards and any
        // old link emit it): it lands on Signals with the WEIGHT MODEL tab up.
        if (view === 'weights') {
          setActiveView('signals');
          setSignalsTab('weights');
        } else {
          setActiveView(view);
          if (view === 'signals') setSignalsTab('last');
        }
        if (view === 'mitre') {
          setMitreScope(ctx?.scope || 'last');
          setMitreFocus(ctx?.target ? { target: ctx.target, nonce: Date.now() } : null);
        }
        // A plain navigation shows the fresh case list; only openCase()
        // pre-expands a specific case.
        setFocusCaseId(null);
        // Any navigation closes the mobile drawer (no-op on desktop).
        setMobileNavOpen(false);
      }, []);

      // Sidebar: a fresh start, so the Back trail is cleared.
      const navigateTop = useCallback((action, ctx) => {
        setNavStack([]);
        applyNav(action, ctx);
      }, [applyNav]);

      // Every other cross-view link: remember where it came from, then go.
      const navigateCross = useCallback((action, ctx) => {
        pushNav(navTargetView(action));
        applyNav(action, ctx);
      }, [pushNav, applyNav]);

      const goTriage = useCallback(() => navigateCross('view:triage'), [navigateCross]);

      // Back restores the snapshot directly, not through applyNav (which
      // would reset the Signals tab and drop the focused case), and it never
      // re-runs a triage.
      const goBack = useCallback(() => {
        const prev = navStack[navStack.length - 1];
        if (!prev) return;
        setNavStack(navStack.slice(0, -1));
        setActiveView(prev.view);
        setSignalsTab(prev.signalsTab);
        setMitreScope(prev.mitreScope);
        setMitreFocus(null);
        setFocusCaseId(prev.focusCaseId);
        setMobileNavOpen(false);
      }, [navStack]);

      const openCase = useCallback((caseId) => {
        pushNav('cases');
        setFocusCaseId(caseId);
        setActiveView('cases');
        setMobileNavOpen(false);
      }, [pushNav]);

      const navigateToIntel = useCallback((ip) => {
        pushNav('intel');
        setIntelIp(ip);
        setIntelResult(null);
        setIntelError(null);
        setActiveView('intel');
        setMobileNavOpen(false);
        // Increment (not toggle) so navigating to the same IP twice still fires
        // IntelView's useEffect — a boolean flip would no-op on repeated calls.
        setIntelAutoLookupTrigger(t => t + 1);
      }, [pushNav]);

      const handleLoadExample = useCallback(() => {
        if (!examples) return;
        const key = EXAMPLE_KEYS[exampleCursor % EXAMPLE_KEYS.length];
        setInputText(JSON.stringify(examples[key], null, 2));
        setLoadedKey(key);
        setExampleCursor(c => (c + 1) % EXAMPLE_KEYS.length);
        setResult(null); setError(null); setBatchResults(null); setBatchMeta(null);
      }, [examples, exampleCursor]);

      const handleLoadSpecific = useCallback((key) => {
        if (!examples) return;
        setInputText(JSON.stringify(examples[key], null, 2));
        setLoadedKey(key);
        setResult(null); setError(null); setBatchResults(null); setBatchMeta(null);
      }, [examples]);

      const runTriage = useCallback((parsed) => {
        setLoading(true); setError(null); setResult(null); setBatchResults(null); setBatchMeta(null);
        const useLlm = llmAvailable;
        const url = useLlm ? `${API_BASE}/api/triage?use_llm=true` : `${API_BASE}/api/triage`;
        fetch(url, {
          method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() },
          credentials: 'include',   // send the HttpOnly adte_session cookie set by /api/auth/login
          body: JSON.stringify(parsed),
        })
          // Parse the body defensively: an auth/RBAC block or a proxy/CSRF
          // rejection may carry a non-JSON body, and a parse throw must never
          // be reported as a generic "network error".
          .then(async r => {
            let d = null;
            try { d = await r.json(); } catch { /* non-JSON body */ }
            return { ok: r.ok, status: r.status, d };
          })
          .then(({ ok, status, d }) => {
            if (ok) { setResult(d); setTriageCount(c => c + 1); setLastTriageTime(Date.now()); return; }
            // Surface the real reason per HTTP status so a role-based-access
            // failure is not mislabelled as a CORS or network problem.
            if (status === 401) {
              setError(`${d?.error || 'Authentication required'} — open Settings (gear icon, top-right) and log in. Recruiters: use the recruiter passkey ${RECRUITER_PASSKEY}`);
            } else if (status === 403) {
              // Includes the CSRF "Cross-origin request rejected" and the
              // demo-mode / insufficient-permissions messages verbatim.
              setError(d?.error || 'Request forbidden by the server.');
            } else {
              setError(d?.error || `Triage failed (HTTP ${status}).`);
            }
          })
          .catch(() => setError('Could not reach the triage API — check your connection, or sign in via Settings if this deployment is secured.'))
          .finally(() => setLoading(false));
      }, [llmAvailable]);

      const runBatchTriage = useCallback((parsed) => {
        setLoading(true); setError(null); setResult(null); setBatchResults(null); setBatchMeta(null);
        fetch(`${API_BASE}/api/triage/batch`, {
          method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() },
          credentials: 'include',   // send the HttpOnly adte_session cookie set by /api/auth/login
          body: JSON.stringify(parsed),
        })
          .then(async r => {
            let d = null;
            try { d = await r.json(); } catch { /* non-JSON body */ }
            return { ok: r.ok, status: r.status, d };
          })
          .then(({ ok, status, d }) => {
            if (ok) {
              setBatchResults(d.results || []);
              setBatchMeta({ count: d.count, succeeded: d.succeeded, failed: d.failed, cases: d.cases || [] });
              setTriageCount(c => c + (d.succeeded || 0));
              setLastTriageTime(Date.now());
              return;
            }
            if (status === 401) {
              setError(`${d?.error || 'Authentication required'} — open Settings (gear icon, top-right) and log in. Recruiters: use the recruiter passkey ${RECRUITER_PASSKEY}`);
            } else if (status === 403) {
              setError(d?.error || 'Request forbidden by the server.');
            } else {
              setError(d?.error || `Batch triage failed (HTTP ${status}).`);
            }
          })
          .catch(() => setError('Could not reach the triage API — check your connection, or sign in via Settings if this deployment is secured.'))
          .finally(() => setLoading(false));
      }, []);

      const handleRunTriage = useCallback(() => {
        let parsed;
        try { parsed = JSON.parse(inputText); }
        catch { setError('Invalid JSON — check syntax before submitting'); return; }
        // Batch detection mirrors the backend's _extract_batch_items: a bare
        // array, {"alerts":[...]} (unless it's a raw Sentinel incident, which
        // legitimately carries an `alerts` list), or a full _search response.
        // Single-element wrappers stay on /api/triage, which unwraps them.
        const batchItems = Array.isArray(parsed) ? parsed
          : (parsed && Array.isArray(parsed.alerts) && !(parsed.incident_id && parsed.title)) ? parsed.alerts
          : (parsed && parsed.hits && Array.isArray(parsed.hits.hits)) ? parsed.hits.hits
          : null;
        if (batchItems && batchItems.length > 1) runBatchTriage(parsed);
        else runTriage(parsed);
      }, [inputText, runTriage, runBatchTriage]);

      const handleLoadIncident = useCallback((row) => {
        const json = row.incident_json;
        pushNav('triage');
        setInputText(JSON.stringify(json, null, 2));
        setLoadedKey(null);
        setActiveView('triage');
        runTriage(json);
      }, [runTriage, pushNav]);

      // The bundled examples are the only audit rows ADTE can re-run: an audit
      // row stores the verdict, not the incident JSON.
      const exampleKeyById = useMemo(() => {
        const byId = new Map();
        if (examples) {
          for (const key of EXAMPLE_KEYS) {
            const id = examples[key]?.incident_id;
            if (typeof id === 'string' && id) byId.set(id, key);
          }
        }
        return byId;
      }, [examples]);
      const rerunnableIds = useMemo(() => new Set(exampleKeyById.keys()), [exampleKeyById]);

      const rerunExample = useCallback((incidentId) => {
        const key = exampleKeyById.get(incidentId);
        if (!key || !examples) return;
        pushNav('triage');
        setInputText(JSON.stringify(examples[key], null, 2));
        setLoadedKey(key);
        setActiveView('triage');
        setMobileNavOpen(false);
        runTriage(examples[key]);
      }, [exampleKeyById, examples, pushNav, runTriage]);

      const canRun = !loading && inputText.trim().length > 0;

      return (
        <MitreMapContext.Provider value={mitreMap}>
        <div>
          <Sidebar
            activeView={activeView} onNav={navigateTop}
            triageCount={triageCount} serverOnline={serverOnline}
            collapsed={sidebarCollapsed} onToggleCollapse={() => setSidebarCollapsed(c => !c)}
            mobileOpen={mobileNavOpen}
          />
          {/* Click-to-close backdrop behind the mobile drawer (display:none ≥901px) */}
          {mobileNavOpen && <div className="sidebar-backdrop" onClick={() => setMobileNavOpen(false)} />}

          {/* margin-left comes from the .sidebar.collapsed ~ .content-area CSS
              sibling rule — an inline duplicate here would shadow it. */}
          <div className="content-area">
            {/* Header */}
            <header className={`app-header${navStack.length > 0 ? ' has-back' : ''}`}>
              <div className="app-header-left">
                {/* Hamburger — only rendered ≤900px, where the sidebar is an
                    off-canvas drawer (it used to simply vanish with NO nav). */}
                <button className="mobile-only" onClick={() => setMobileNavOpen(o => !o)}
                  title="Menu" aria-label="Open navigation" aria-expanded={mobileNavOpen}
                  style={{ background: 'none', border: 'none', color: 'var(--text-primary)', cursor: 'pointer', padding: 4, alignItems: 'center' }}>
                  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
                    <path d="M4 6h16M4 12h16M4 18h16" />
                  </svg>
                </button>
                {navStack.length > 0 && (() => {
                  const backLabel = VIEW_LABELS[navStack[navStack.length - 1].view] || 'previous view';
                  return (
                    <button type="button" className="link back-link" onClick={goBack} title={`Back to ${backLabel}`}>
                      ← <span className="back-link-prefix">Back to </span>{backLabel}
                    </button>
                  );
                })()}
                <span className="app-header-title" style={{ fontSize: 'var(--fs-body)', fontWeight: 600, color: 'var(--text-primary)' }}>
                  {VIEW_LABELS[activeView] || activeView}
                </span>
              </div>
              <div className="app-header-right">
                {isLive && <span className="mono badge badge-success live-badge" style={{ fontSize: 'var(--fs-caption)' }}>● LIVE</span>}
                <span className="mono header-meta" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>TRG/{String(triageCount).padStart(3,'0')}</span>
                <span className="header-meta"><UtcClock /></span>
                <button onClick={toggleTheme} className="theme-toggle" title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`} />
                {/* Gear = shortcut to the Settings view (also a nav item now);
                    it lights up when Settings is the active view. */}
                <button onClick={() => navigateCross('view:settings')} title="Settings"
                  style={{ background: 'none', border: 'none', color: activeView === 'settings' ? 'var(--accent)' : 'var(--text-muted)', cursor: 'pointer', padding: 4 }}>
                  <IconSettings size={18} />
                </button>
              </div>
            </header>

            {/* Content */}
            <div style={{ flex: 1, overflowY: 'auto', paddingBottom: 24, minHeight: 0 }}>
              {/* Enter Console lands on Triage (a full workspace for an
                  anonymous visitor) rather than the auth-gated queue — the cold
                  first impression the Overview exists to fix. */}
              {activeView === 'overview' && <OverviewPage onEnterConsole={goTriage} onNav={navigateCross} />}
              {activeView === 'queue' && <QueueView onLoadIncident={handleLoadIncident} onGoIntel={navigateToIntel} />}
              {activeView === 'cases' && <CasesView focusCaseId={focusCaseId} onGoIntel={navigateToIntel} />}
              {activeView === 'signals' && <SignalsView result={result} onGoTriage={goTriage} tab={signalsTab} onTabChange={setSignalsTab} />}
              {activeView === 'mitre' && <MitreView result={result} onGoTriage={goTriage}
                  scope={mitreScope} onScopeChange={sc => { setMitreScope(sc); setMitreFocus(null); }}
                  focus={mitreFocus} onLogin={() => navigateCross('view:settings')} />}
              {activeView === 'intel' && (
                <IntelView intelIp={intelIp} setIntelIp={setIntelIp}
                  intelResult={intelResult} setIntelResult={setIntelResult}
                  intelLoading={intelLoading} setIntelLoading={setIntelLoading}
                  intelError={intelError} setIntelError={setIntelError}
                  intelHistory={intelHistory} setIntelHistory={setIntelHistory}
                  autoLookupTrigger={intelAutoLookupTrigger}
                  result={result} />
              )}
              {activeView === 'safety' && <SafetyView />}
              {activeView === 'audit' && <AuditView result={result} onNav={navigateCross} rerunnableIds={rerunnableIds} onRerun={rerunExample} />}
              {activeView === 'settings' && <SettingsView llmAvailable={llmAvailable} />}
              {activeView === 'agent' && <AgentView />}

              {activeView === 'triage' && (
                <div className="triage-layout">
                  {/* Left: Input — bottom clearance comes from the outer scroll
                      container's paddingBottom, not repeated here */}
                  <div style={{ borderRight: '1px solid var(--border)', padding: 24, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 12 }}>
                    <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', letterSpacing: '0.08em' }}>ALERT INPUT</div>
                    <textarea
                      value={inputText}
                      onChange={e => { setInputText(e.target.value); setError(null); }}
                      placeholder={"// Paste alert JSON — NormalizedIncident, raw Wazuh or Sentinel,\n// or a multi-alert batch. Or click Load Example.\n{\n  \"incident_id\": \"INC-...\",\n  ...\n}"}
                      style={{ flex: 1, minHeight: 200, width: '100%' }}
                      spellCheck={false}
                    />

                    {/* Scenario tiles — fill space, replace generic Load Example */}
                    <div>
                      <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', marginBottom: 8, letterSpacing: '0.08em' }}>QUICK LOAD</div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {EXAMPLE_KEYS.map(key => (
                          <button key={key} className="btn" onClick={() => handleLoadSpecific(key)} disabled={!examples}
                            style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', textAlign: 'left',
                              borderColor: loadedKey === key ? 'var(--accent)' : undefined,
                              background: loadedKey === key ? 'var(--accent-dim)' : undefined }}>
                            <span style={{ fontSize: 'var(--fs-small)', color: 'var(--text-secondary)' }}>{EXAMPLE_DESCRIPTIONS[key]}</span>
                            <span className={`badge ${EXAMPLE_BADGE_CLASS[key]}`} style={{ fontSize: 'var(--fs-micro)', flexShrink: 0, marginLeft: 8 }}>{EXAMPLE_DISPLAY[key]}</span>
                          </button>
                        ))}
                      </div>
                    </div>

                    <button className="btn btn-primary" onClick={handleRunTriage} disabled={!canRun} style={{ width: '100%' }}>
                      {loading ? 'Loading…' : '▶ Run Triage'}
                    </button>
                    {error && (
                      <Banner tone="warn" label="ERROR">{error}</Banner>
                    )}
                  </div>

                  {/* Right: Results */}
                  <div style={{ padding: 24, overflowY: 'auto' }}>
                    <div className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', letterSpacing: '0.08em', marginBottom: 12 }}>TRIAGE RESULTS</div>
                    {loading && <ResultSkeleton />}
                    {!loading && !result && !batchResults && (
                      <EmptyState
                        icon={
                          <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="var(--border-accent)" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" style={{ display: 'inline-block' }}>
                            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                          </svg>
                        }
                        title="Awaiting input"
                        hint="Paste alert JSON or load an example" />
                    )}
                    {!loading && batchResults && (
                      <BatchResultsTable
                        results={batchResults} meta={batchMeta}
                        selectedIndex={result ? result.index : null}
                        onSelect={r => setResult(r)}
                        onOpenCase={openCase}
                      />
                    )}
                    {!loading && result && <TriageResult result={result} scoreBarPct={scoreBarPct} onOpenCase={openCase} />}
                  </div>
                </div>
              )}
            </div>
          </div>

        </div>
        </MitreMapContext.Provider>
      );
    }

    ReactDOM.createRoot(document.getElementById('root')).render(<App />);
