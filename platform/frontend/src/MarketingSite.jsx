import React from "react";

const links = [
  ["/", "Home"],
  ["/about", "About"],
  ["/team", "Team"],
  ["/guide", "Guide"],
];

const contributors = [
  { login: "aayushpandey2", name: "Aayush Pandey", work: "Agent foundation, investigation, and orchestration." },
  { login: "pulkitsinghdev", name: "Pulkit Singh", work: "Platform API, Flagsmith adapter, approvals, and dashboard." },
  { login: "dhruvdumra", name: "Dhruv Dumra", work: "Controlled security checks, target allowlist, and evidence." },
  { login: "valenbloodhunter", name: "Debashis Das", work: "Flag coverage, staged rollout, rollback, and reports." },
];

export function ThemeToggle({ theme, onToggle }) {
  return (
    <button
      className="theme-toggle"
      type="button"
      onClick={onToggle}
      aria-label={theme === "light" ? "Switch to dark mode" : "Switch to light mode"}
      aria-pressed={theme === "dark"}
      title={theme === "light" ? "Dark mode" : "Light mode"}
    >
      <span aria-hidden="true">{theme === "light" ? "☾" : "☀"}</span>
      <span className="theme-toggle-label">{theme === "light" ? "Dark" : "Light"}</span>
    </button>
  );
}

function SiteHeader({ route, theme, setTheme }) {
  return (
    <header className="site-header">
      <a className="site-brand" href="/" aria-label="Veto-Switch home">
        <span className="site-mark">V</span><span>VETO<span className="brand-dash">·</span>SWITCH</span>
      </a>
      <nav className="site-nav" aria-label="Main navigation">
        {links.map(([href, label]) => (
          <a key={href} href={href} aria-current={route === href ? "page" : undefined}>{label}</a>
        ))}
      </nav>
      <div className="site-actions">
        <ThemeToggle theme={theme} onToggle={() => setTheme(theme === "light" ? "dark" : "light")} />
        <a className="site-button site-button-primary site-dashboard-link" href="/dashboard">Open platform <span aria-hidden="true">↗</span></a>
      </div>
    </header>
  );
}

function SiteFooter() {
  return (
    <footer className="site-footer">
      <a className="site-brand" href="/"><span className="site-mark">V</span><span>VETO<span className="brand-dash">·</span>SWITCH</span></a>
      <nav aria-label="Footer navigation">
        {links.map(([href, label]) => <a href={href} key={href}>{label}</a>)}
        <a href="/dashboard">Platform</a>
      </nav>
      <a className="made-by" href="https://github.com/pulkitsinghdev" target="_blank" rel="noreferrer">Made with ❤️ by Pulkit Singh</a>
    </footer>
  );
}

function HomePage() {
  return (
    <>
      <section className="hero">
        <div className="hero-copy">
          <div className="site-eyebrow"><span className="live-dot" /> TOGGLE WARS · FEATURE FLAGS</div>
          <h1>Contain the flaw.<br /><em>Keep the service on.</em></h1>
          <p>We turn a verified security finding into a scoped Flagsmith change. You approve the proposal; we check the app’s response.</p>
          <div className="hero-actions"><a className="site-button site-button-primary" href="/dashboard">Open platform <span>↗</span></a><a className="site-button" href="/guide">How it works <span>→</span></a></div>
          <div className="hero-note"><span>HUMAN APPROVAL</span><span>·</span><span>VERIFIED CHANGE</span></div>
        </div>
        <div className="terminal-card" aria-label="Veto-Switch response flow">
          <div className="terminal-top"><div className="window-dots"><i /><i /><i /></div><span>VETO / RESPONSE FLOW</span><span className="terminal-live">FLOW</span></div>
          <div className="terminal-body">
            <p><b>01</b><span>finding checked</span><i>evidence</i></p>
            <p><b>02</b><span>flag change reviewed</span><i>scoped</i></p>
            <p className="terminal-active"><b>03</b><span>operator approval</span><i>required</i></p>
            <p><b>04</b><span>app behavior checked</span><i>verified</i></p>
            <div className="terminal-rule" />
            <div className="terminal-prompt"><span>›</span> Flagsmith / controlled response<span className="terminal-cursor">_</span></div>
          </div>
          <div className="terminal-bottom"><span>REVIEW BEFORE APPLY</span><span>01 / 04</span></div>
        </div>
      </section>
      <section className="home-signals">
        <div className="section-heading"><div><span className="site-eyebrow">THE RESPONSE FLOW</span><h2>One finding.<br />One reviewed change.</h2></div><a href="/about" className="text-link">About the project <span>→</span></a></div>
        <div className="signal-grid">
          <article className="signal-card"><span className="signal-index">01 / EVIDENCE</span><h3>Check the finding</h3><p>Review the affected route, test result, and current flag state.</p></article>
          <article className="signal-card signal-accent"><span className="signal-index">02 / APPROVAL</span><h3>Approve the proposal</h3><p>Inspect the exact change before an operator applies it.</p></article>
          <article className="signal-card"><span className="signal-index">03 / VERIFICATION</span><h3>Check the app</h3><p>Read back the flag state and confirm the route’s behavior.</p></article>
        </div>
      </section>
      <section className="home-cta"><span className="site-eyebrow">VETO-SWITCH · FLAGSMITH</span><h2>Review a containment change.</h2><a className="site-button site-button-dark" href="/dashboard">Open the platform <span>↗</span></a></section>
    </>
  );
}

function AboutPage() {
  return (
    <section className="subpage">
      <div className="subpage-intro"><span className="site-eyebrow">ABOUT VETO-SWITCH</span><h1>Security response<br /><em>through feature flags.</em></h1><p>We connect security evidence to a scoped Flagsmith change. You review the proposal, approve the exact action, and check the app after it runs.</p></div>
      <div className="about-layout">
        <article className="about-card"><span className="site-eyebrow">WHAT THE PLATFORM DOES</span><h2>Evidence before action.</h2><p>We map supported findings to a route and its feature flag. You review and approve each change; we check Flagsmith and the app afterward.</p><a href="/guide" className="text-link">Follow the guide <span>→</span></a></article>
        <article className="about-card about-highlight"><span className="site-eyebrow">CURRENT SCOPE</span><h2>Controlled test data.</h2><p>Our checks cover SQL injection on <code>/search</code> and path traversal on <code>/files</code>. We use synthetic identities and sample traffic; no customer traffic is connected.</p><a href="/dashboard" className="text-link">Open the platform <span>↗</span></a></article>
      </div>
    </section>
  );
}

function TeamPage() {
  return (
    <section className="subpage">
      <div className="subpage-intro team-intro"><span className="site-eyebrow">THE TEAM</span><h1>Four people.<br /><em>One response flow.</em></h1><p>We built the agent, security, recovery, and platform lanes behind Veto-Switch.</p></div>
      <div className="team-grid">
        {contributors.map(({ login, name, work }, index) => (
          <a className="team-card" href={"https://github.com/" + login} target="_blank" rel="noreferrer" key={login}>
            <div className="team-card-top"><span>TEAM / 0{index + 1}</span><span aria-hidden="true">↗</span></div>
            <div className="team-avatar"><span aria-hidden="true">{name.charAt(0)}</span><img src={"https://github.com/" + login + ".png?size=256"} alt="" loading="lazy" onError={(event) => { event.currentTarget.style.display = "none"; }} /></div>
            <h2>{name}</h2><p className="team-handle">@{login}</p><p className="team-work">{work}</p><span className="team-card-link">GitHub profile <b>→</b></span>
          </a>
        ))}
      </div>
    </section>
  );
}

function GuidePage() {
  const steps = [
    ["01", "Start and connect", "Run the platform stack, then connect with the operator passphrase from your private .env file."],
    ["02", "Review a finding", "Choose a finding or add a controlled test case. Check its evidence, route, and current flag state."],
    ["03", "Inspect the proposal", "Analyze the finding and review the exact flag, environment, expiry, and proposal hash."],
    ["04", "Approve and apply", "Approve or reject the exact proposal. Apply it as a separate action."],
    ["05", "Verify the outcome", "Check Flagsmith readback and the app response. A missing or unknown result stays unverified."],
  ];
  return (
    <section className="subpage guide-page">
      <div className="subpage-intro"><span className="site-eyebrow">PLATFORM GUIDE</span><h1>Review.<br />Approve.<br /><em>Verify.</em></h1><p>Use the same sequence for every containment change.</p><a className="site-button site-button-primary" href="/dashboard">Open platform <span>↗</span></a></div>
      <div className="guide-steps">{steps.map(([number, title, copy]) => <article className="guide-step" key={number}><span>{number}</span><div><h2>{title}</h2><p>{copy}</p></div></article>)}
        <div className="guide-note"><span>TEST SCOPE</span><p>Only supported findings map to a change. Patch checks, rollout stages, and rollback proposals each need their own review and approval.</p></div>
      </div>
    </section>
  );
}

export default function MarketingSite({ route, theme, setTheme }) {
  const pages = { "/": <HomePage />, "/about": <AboutPage />, "/team": <TeamPage />, "/guide": <GuidePage /> };
  const page = pages[route] || pages["/"];
  const title = route === "/team" ? "Team" : route === "/guide" ? "Guide" : route === "/about" ? "About" : "Home";
  return (
    <div className="marketing-shell" data-theme={theme}>
      <SiteHeader route={route} theme={theme} setTheme={setTheme} />
      <main className="site-main"><div className="site-page-label"><span>VETO-SWITCH</span><span> / </span><b>{title.toUpperCase()}</b></div>{page}</main>
      <SiteFooter />
    </div>
  );
}
