import { useEffect, useMemo, useState, Fragment, type ReactNode } from "react";
import { api, type LoginResult } from "./api";
import Logo from "./Logo";
import TraceView from "./TraceView";

const ROLE_LABEL: Record<string, string> = { admin: "Administrator", analyst: "CheckAm desk", regulator: "Authority", operator: "Operator fraud team", judge: "Judge (view only)" };
const KEY = "checkam.analyst";
type Session = { token: string; name: string; org: string; role: string };
type Filter = { label: string; flagged?: boolean; scamType?: string; number?: string; operator?: string };
type View = { name: "overview" } | { name: "campaigns" } | { name: "dossier"; id: string } | { name: "checks"; filter?: Filter } | { name: "memory" } | { name: "alerts" } | { name: "admin" } | { name: "watchlist" } | { name: "oversight" } | { name: "reports" } | { name: "feedback"; id?: string } | { name: "notifications" }
  | { name: "check"; id: string } | { name: "number"; code: string } | { name: "alert"; id: string };
type Go = (v: View) => void;
// what each detail page belongs to in the left rail
const PARENT: Record<string, string> = { dossier: "campaigns", check: "checks", number: "checks", alert: "alerts" };

export default function Portal() {
  const [s, setS] = useState<Session | null>(() => {
    try { return JSON.parse(sessionStorage.getItem(KEY) ?? "null"); } catch { return null; }
  });
  const save = (x: Session | null) => {
    setS(x);
    try { x ? sessionStorage.setItem(KEY, JSON.stringify(x)) : sessionStorage.removeItem(KEY); } catch {}
  };
  useEffect(() => { document.title = "CheckAm Intel"; document.documentElement.dataset.theme = "dark"; }, []);
  return s ? <Desk s={s} out={() => save(null)} /> : <Login onIn={save} />;
}

function Login({ onIn }: { onIn: (s: Session) => void }) {
  const [email, setEmail] = useState("");
  const [pw, setPw] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState<"password" | "setupcode" | "setup" | "code" | "recovery" | "reset">("password");
  const [rc, setRc] = useState({ reset_code: "", second_code: "", new_password: "" });
  const [done, setDone] = useState("");
  const [challenge, setChallenge] = useState("");
  const [code, setCode] = useState("");
  const [key, setKey] = useState<{ secret: string; uri: string } | null>(null);
  const [saved, setSaved] = useState<{ session: Session; codes: string[] } | null>(null);
  const [qr, setQr] = useState("");
  // the QR code is made in the browser from the key; it is loaded only on this screen
  useEffect(() => { if (key) import("qrcode").then((m) => m.toDataURL(key.uri, { margin: 1, width: 220 })).then(setQr).catch(() => setQr("")); }, [key]);
  const session = (r: LoginResult): Session => ({ token: r.token ?? "", name: r.analyst?.name ?? "", org: r.analyst?.org ?? "", role: r.analyst?.role ?? "" });
  const run = async (f: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setErr("");
    try { await f(); } catch (e) { setErr((e as Error).message || fallback); } finally { setBusy(false); }
  };
  const password = (e: React.FormEvent) => {
    e.preventDefault();
    run(async () => {
      let r: LoginResult;
      try { r = await api.login(email, pw); } catch { throw new Error("Wrong email or password."); }
      if (r.token) return onIn(session(r));
      setChallenge(r.challenge ?? "");
      setCode("");
      if (r.step === "setup" && r.setup_code_required) return setStep("setupcode");
      if (r.step === "setup") setKey(await api.twofaStart(r.challenge ?? ""));
      setStep(r.step === "setup" ? "setup" : "code");
    }, "Could not sign in.");
  };
  const withSetupCode = (e: React.FormEvent) => {
    e.preventDefault();
    run(async () => { setKey(await api.twofaStart(challenge, code.trim())); setCode(""); setStep("setup"); }, "That set-up code is not right. Ask your administrator for a new one.");
  };
  const second = (e: React.FormEvent) => {
    e.preventDefault();
    run(async () => {
      if (step === "setup") {
        const r = await api.twofaSetup(challenge, code);
        setSaved({ session: session(r), codes: r.recovery_codes ?? [] });
        setStep("recovery");
      } else {
        onIn(session(await api.twofaVerify(challenge, code)));
      }
    }, "That code did not work.");
  };
  const doReset = (e: React.FormEvent) => {
    e.preventDefault();
    run(async () => { await api.resetPassword({ email, ...rc }); setDone("Your password is changed. Sign in with the new one."); setRc({ reset_code: "", second_code: "", new_password: "" }); setPw(""); setStep("password"); }, "Those details are not right. Ask your administrator for a new reset code.");
  };
  const grouped = (key?.secret.match(/.{1,4}/g) ?? []).join(" ");
  return (
    <div className="gate">
      <aside className="gate-art">
        <a className="brand" href="/"><Logo /><span>Check<b>Am</b> <small>Intel</small></span></a>
        <h1>See the campaign,<br />not just the message.</h1>
        <p>Citizen checks, scam reports and public alerts, linked into campaigns you can act on. Every link carries its evidence.</p>
        <ul className="gate-points">
          <li>Scam reports and checks linked into campaigns you can act on</li>
          <li>Every link shows the evidence behind it</li>
          <li>Public alerts are signed before they go out</li>
        </ul>
      </aside>
      {step === "password" && (
        <form className="gate-form" onSubmit={password}>
          <h2>Analyst sign-in</h2>
          <p className="muted small">Accounts are created by an administrator for verified fraud, CERT and fact-checking teams.</p>
          <label className="field"><span>Work email</span><input type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required /></label>
          <label className="field"><span>Password</span><input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" required /></label>
          <button className="primary" disabled={busy}>{busy ? "Signing in" : "Sign in"}</button>
          {err && <p className="error" role="alert">{err}</p>}
          {done && <p role="status" className="muted small">{done}</p>}
          <button type="button" className="link small" onClick={() => { setStep("reset"); setErr(""); setDone(""); }}>Forgot your password?</button>
          <a className="link small" href="/">← Back to CheckAm</a>
        </form>
      )}
      {step === "reset" && (
        <form className="gate-form" onSubmit={doReset}>
          <h2>Reset your password</h2>
          <p className="muted small">Ask your CheckAm administrator for a one-time reset code (in person or by a call). You also need the 6-digit code from your authenticator app, or a recovery code. Without both, nobody can reset your password.</p>
          <label className="field"><span>Work email</span><input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required /></label>
          <label className="field"><span>Reset code</span><input value={rc.reset_code} onChange={(e) => setRc({ ...rc, reset_code: e.target.value })} autoComplete="off" placeholder="xxxx-xxxx-xxxx-xxxx" required /></label>
          <label className="field"><span>Authenticator code or recovery code</span><input value={rc.second_code} onChange={(e) => setRc({ ...rc, second_code: e.target.value })} autoComplete="one-time-code" /></label>
          <label className="field"><span>New password (12 characters or more)</span><input type="password" value={rc.new_password} onChange={(e) => setRc({ ...rc, new_password: e.target.value })} autoComplete="new-password" required /></label>
          <button className="primary" disabled={busy || rc.new_password.length < 12 || rc.reset_code.length < 10}>{busy ? "Checking" : "Change my password"}</button>
          {err && <p className="error" role="alert">{err}</p>}
          <button type="button" className="link small" onClick={() => { setStep("password"); setErr(""); }}>← Back to sign-in</button>
        </form>
      )}
      {step === "setupcode" && (
        <form className="gate-form" onSubmit={withSetupCode}>
          <h2>Your set-up code</h2>
          <p className="muted small">Your administrator gave you a one-time set-up code for this account. Type it here to add CheckAm to your authenticator app. It works once and expires after three days.</p>
          <label className="field"><span>Set-up code</span><input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="off" maxLength={20} placeholder="xxxx-xxxx-xxxx" required autoFocus /></label>
          <button className="primary" disabled={busy || code.trim().length < 10}>{busy ? "Checking" : "Continue"}</button>
          {err && <p className="error" role="alert">{err}</p>}
          <button type="button" className="link small" onClick={() => { setStep("password"); setErr(""); setPw(""); setCode(""); }}>← Start again</button>
        </form>
      )}
      {step === "setup" && (
        <form className="gate-form" onSubmit={second}>
          <h2>Set up two-step sign-in</h2>
          <p className="muted small">This account can change and delete things, so a password alone is not enough. Add CheckAm to an authenticator app once (Google Authenticator, Microsoft Authenticator, Authy or 1Password).</p>
          {qr && <img className="setup-qr" src={qr} alt="QR code that adds CheckAm to your authenticator app" width={200} height={200} />}
          <ol className="setup-steps">
            <li>On your phone, open the app, choose to add an account and scan the code above. Signing in from your phone? <a href={key?.uri}>Tap here to open the app instead</a>.</li>
            <li>Cannot scan? Choose to enter a setup key and type this one (spaces do not matter):<div className="setup-key mono" aria-label="Setup key">{grouped}</div>
              <button type="button" className="link small" onClick={() => navigator.clipboard?.writeText(key?.secret ?? "")}>Copy the key</button></li>
            <li>Type the 6-digit code the app now shows:</li>
          </ol>
          <label className="field"><span>6-digit code</span><input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" maxLength={7} required /></label>
          <button className="primary" disabled={busy || code.replace(/\s/g, "").length !== 6}>{busy ? "Checking" : "Confirm and continue"}</button>
          {err && <p className="error" role="alert">{err}</p>}
          <button type="button" className="link small" onClick={() => { setStep("password"); setErr(""); setPw(""); }}>← Start again</button>
        </form>
      )}
      {step === "code" && (
        <form className="gate-form" onSubmit={second}>
          <h2>Enter your code</h2>
          <p className="muted small">Open your authenticator app and type the 6-digit code for CheckAm. Lost your phone? Type one of your recovery codes instead (like a1b2-c3d4). Each works once.</p>
          <label className="field"><span>Code</span><input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" maxLength={9} required autoFocus /></label>
          <button className="primary" disabled={busy || code.trim().length < 6}>{busy ? "Checking" : "Sign in"}</button>
          {err && <p className="error" role="alert">{err}</p>}
          <button type="button" className="link small" onClick={() => { setStep("password"); setErr(""); setPw(""); }}>← Back</button>
        </form>
      )}
      {step === "recovery" && saved && (
        <div className="gate-form">
          <h2>Save your recovery codes</h2>
          <p className="muted small">If you lose your phone, each of these signs you in once. They are shown only now. Store them somewhere safe, away from the phone (a password manager is ideal).</p>
          <ul className="recovery mono">{saved.codes.map((c) => <li key={c}>{c}</li>)}</ul>
          <button type="button" className="ghost" onClick={() => navigator.clipboard?.writeText(saved.codes.join("\n"))}>Copy all</button>
          <button type="button" className="primary" onClick={() => onIn(saved.session)}>I have saved them, continue</button>
        </div>
      )}
    </div>
  );
}

function Desk({ s, out }: { s: Session; out: () => void }) {
  // a stack of the pages visited: every record opens its own page and Back returns to the one before
  const [stack, setStack] = useState<View[]>([{ name: "overview" }]);
  const view = stack[stack.length - 1];
  const go: Go = (v) => setStack((st) => [...st, v]);
  const back = () => setStack((st) => (st.length > 1 ? st.slice(0, -1) : st));
  const [toast, setToast] = useState("");
  const say = (m: string) => { setToast(m); window.clearTimeout((say as unknown as { t?: number }).t); (say as unknown as { t?: number }).t = window.setTimeout(() => setToast(""), 8000); };
  const desk = s.role === "admin" || s.role === "analyst";
  const nav: [View["name"], string][] = [["overview", "Overview"],
    ...(s.role !== "operator" ? [["campaigns", "Campaigns"] as [View["name"], string]] : []), ["checks", "Citizen checks"], ["watchlist", "Watchlist"],
    ...(s.role === "regulator" || s.role === "judge" || desk ? [["oversight", "Operators"] as [View["name"], string]] : []),
    ...(desk ? [["memory", "Review & memory"] as [View["name"], string]] : []), ["alerts", "Published alerts"], ...(s.role === "admin" ? [["feedback", "Feedback"] as [View["name"], string]] : []), ["reports", "Reports"],
    ...(s.role === "admin" ? [["admin", "Administration"] as [View["name"], string]] : [])];
  const guard = (p: Promise<any>) => p.catch((e) => { if (e.status === 401) out(); throw e; });
  const [notes, setNotes] = useState<{ unread: number; items: any[] }>({ unread: 0, items: [] });
  useEffect(() => {
    const load = () => api.notifications(s.token).then(setNotes).catch(() => {});
    load();
    const t = window.setInterval(load, 60000);
    return () => window.clearInterval(t);
  }, [s.token]);
  const here = PARENT[view.name] ?? view.name;
  return (
    <div className="desk">
      <aside className="rail">
        <a className="brand" href="/"><Logo /><span>Check<b>Am</b> <small>Intel</small></span></a>
        <div className="rail-body">
        <nav>
          {nav.map(([k, label]) => (
            <button key={k} className={here === k ? "on" : ""} onClick={() => setStack([{ name: k } as View])}>{label}</button>
          ))}
        </nav>
        <div className="notes">
          <button className="link small" onClick={() => { setStack([{ name: "notifications" } as View]); if (notes.unread) api.notificationsRead(s.token).then(() => setNotes((n) => ({ ...n, unread: 0 }))).catch(() => {}); }} aria-current={view.name === "notifications" ? "page" : undefined}>Notifications{notes.unread ? ` (${notes.unread} new)` : ""}</button>
        </div>
        </div>
        <div className="who"><b>{s.name}</b><span>{s.org}</span><span className="muted small">{ROLE_LABEL[s.role] ?? s.role}</span><button className="link small" onClick={out}>Sign out</button></div>
      </aside>
      <main className="pane">
        {stack.length > 1 && view.name !== "dossier" && view.name !== "check" && <button className="link back" onClick={back}>← Back</button>}
        {view.name === "overview" && <Overview token={s.token} guard={guard} go={go} role={s.role} />}
        {view.name === "campaigns" && <Campaigns token={s.token} guard={guard} open={(id) => go({ name: "dossier", id })} />}
        {view.name === "dossier" && <Dossier token={s.token} guard={guard} id={view.id} back={back} go={go} />}
        {view.name === "checks" && <Checks token={s.token} guard={guard} go={go} filter={view.filter} clear={() => setStack((st) => [...st.slice(0, -1), { name: "checks" }])} />}
        {view.name === "check" && <CheckDetail token={s.token} guard={guard} id={view.id} say={say} back={back} go={go} />}
        {view.name === "number" && <NumberDetail token={s.token} guard={guard} code={view.code} go={go} />}
        {view.name === "oversight" && <Oversight token={s.token} guard={guard} go={go} />}
        {view.name === "notifications" && <Notifications items={notes.items} go={go} />}
        {view.name === "feedback" && s.role === "admin" && <FeedbackDesk token={s.token} guard={guard} say={say} focus={view.id} />}
        {view.name === "reports" && <ReportsView token={s.token} guard={guard} say={say} />}
        {view.name === "watchlist" && <Watchlist token={s.token} guard={guard} say={say} go={go} />}
        {view.name === "memory" && <Memory token={s.token} guard={guard} say={say} open={(id) => go({ name: "check", id })} />}
        {view.name === "alerts" && <PublishedAlerts go={go} token={s.token} role={s.role} />}
        {view.name === "alert" && <AlertDetail id={view.id} go={go} />}
        {view.name === "admin" && s.role === "admin" && <AdminView token={s.token} guard={guard} notify={say} />}
      </main>
      {toast && <div className="toast" role="status" aria-live="polite"><span>{toast}</span><button className="link" onClick={() => setToast("")} aria-label="Dismiss">×</button></div>}
    </div>
  );
}

// A record that opens. Keyboard and screen reader users reach it through a real button inside the row (RowLink); the
// click handler on the row only widens the target for the mouse, so rows keep their table and list semantics.
const hit = (fn: () => void) => ({ onClick: fn });
function RowLink({ children, expanded, title }: { children: ReactNode; expanded?: boolean; title?: string }) {
  return <button type="button" className="rowlink" aria-expanded={expanded} title={title}>{children}</button>;
}

// every field of a record, for rows that expand in place
function FieldList({ rec }: { rec: Record<string, any> }) {
  return <dl className="detail-grid">{Object.entries(rec).filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => (
    <div key={k}><dt>{k.replace(/_/g, " ")}</dt><dd>{Array.isArray(v) ? v.join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v)}</dd></div>
  ))}</dl>;
}

type G = (p: Promise<any>) => Promise<any>;
const VERDICTS = ["scam", "suspicious", "cant_tell", "looks_genuine"] as const;
const VLABEL: Record<string, string> = { scam: "Scam", suspicious: "Be careful", cant_tell: "Can't tell", looks_genuine: "Genuine" };

function Overview({ token, guard, go, role }: { token: string; guard: G; go: Go; role: string }) {
  const own = role === "operator"; // an operator account sees its own network only: no operator tabs, no cross-operator figures
  const open = (id: string) => go({ name: "dossier", id });
  const [st, setSt] = useState<any>(null);
  const [camps, setCamps] = useState<any[]>([]);
  // operator view first proposed by Chelsey in her FraudLens 360 mock-up
  const [op, setOp] = useState("");
  useEffect(() => {
    guard(api.stats(token, op)).then(setSt).catch(() => {});
  }, [token, op]);
  useEffect(() => {
    if (!own) guard(api.campaigns(token)).then((r) => setCamps(r.campaigns)).catch(() => {});
  }, [token]);
  const days = useMemo(() => {
    const m = new Map<string, Record<string, number>>();
    for (const r of st?.by_day ?? []) m.set(r.day, { ...(m.get(r.day) ?? {}), [r.verdict]: r.n });
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b)).slice(-14);
  }, [st]);
  if (!st) return <p className="muted">Loading the desk…</p>;
  const flagged = (st.by_verdict.scam ?? 0) + (st.by_verdict.suspicious ?? 0);
  return (
    <>
      <header className="pane-head"><h1>Overview</h1><p className="muted">{own ? "Messages that name your network or carry numbers from its number ranges." : "Live from the case store and the campaign graph."}</p></header>
      {!own && <div className="ops" role="group" aria-label="Operator">
        {OPS.map(([k, label]) => (
          <button key={k} className={`op ${k || "all"} ${op === k ? "on" : ""}`} onClick={() => setOp(k)} aria-pressed={op === k}>
            {label}{k && st.by_operator?.[k] ? <small>{st.by_operator[k].checks}</small> : null}
          </button>
        ))}
      </div>}
      <div className="kpis">
        <Kpi label="Citizen checks" value={st.total} onOpen={() => go({ name: "checks", filter: op ? { label: `Checks from ${op}`, operator: op } : undefined })} />
        <Kpi label="FCFA demanded in flagged messages" value={st.kept_fcfa} sub="the amounts these messages asked for, not money lost or saved" tone="safe" onOpen={() => go({ name: "checks", filter: { label: "Flagged checks", flagged: true, operator: op || undefined } })} />
        <Kpi label="Flagged as scam or risky" value={flagged} sub={st.total ? `${Math.round((100 * flagged) / st.total)}% of checks` : ""} tone="danger" onOpen={() => go({ name: "checks", filter: { label: "Flagged checks", flagged: true, operator: op || undefined } })} />
        {!own && <Kpi label="Active campaigns" value={camps.length} sub={`${camps.filter((c) => c.citizen_checks).length} fed by citizen checks`} tone="signal" onOpen={() => go({ name: "campaigns" })} />}
        <Kpi label={own ? "Alerts about your network" : "Alerts published"} value={st.alerts} tone="safe" onOpen={() => go({ name: "alerts" })} />
      </div>
      <div className="cards">
        <section className="card wide">
          <h3>Checks per day</h3>
          <DayBars days={days} />
          <Legend />
        </section>
        <section className="card">
          <h3>Verdicts</h3>
          <Stack counts={st.by_verdict} />
        </section>
        {!own && <section className="card">
          <h3>By operator <small>checks, flagged</small></h3>
          <ul className="bars ops-bars">{OPS.filter(([k]) => k).map(([k, label]) => {
            const r = st.by_operator?.[k] ?? { checks: 0, flagged: 0 };
            const max = Math.max(1, ...Object.values<any>(st.by_operator ?? {}).map((x) => x.checks));
            return <li key={k}><span>{label}</span><i className={`op-${k}`} style={{ width: `${(100 * r.checks) / max}%` }} /><b>{r.checks} · {r.flagged}</b></li>;
          })}</ul>
        </section>}
        <section className="card">
          <h3>Latest flagged checks</h3>
          {st.flagged?.length ? (
            <ul className="feed">{st.flagged.map((f: any) => (
              <li key={f.id} className={`${f.verdict} clickable`} title="Open this check" {...hit(() => go({ name: "check", id: f.id }))}>
                <span className={`chip v-${f.verdict}`}>{f.verdict === "scam" ? "Scam" : "Risky"}</span>
                <p><RowLink>{f.masked_text.slice(0, 110)}</RowLink></p>
                <small>{(f.operator || "other").toUpperCase()} · {f.created.slice(5, 16).replace("T", " ")}{f.amount_fcfa ? ` · ${f.amount_fcfa.toLocaleString()} FCFA` : ""}</small>
              </li>
            ))}</ul>
          ) : <p className="muted small">Nothing flagged yet.</p>}
        </section>
        <section className="card">
          <h3>Most reported numbers <small>(codes, never real numbers)</small></h3>
          <Bars rows={st.top_numbers} mono onOpen={(k) => go({ name: "number", code: k })} />
        </section>
        <section className="card">
          <h3>Scam types in flagged checks</h3>
          <Bars rows={st.top_types.map((r: any) => ({ ...r, raw: r.key, key: r.key.replace(/_/g, " ") }))} onOpen={(_, r) => go({ name: "checks", filter: { label: `Flagged checks of type ${r.key}`, flagged: true, scamType: r.raw } })} />
        </section>
        {!own && <section className="card wide">
          <h3>Campaigns to look at first</h3>
          <CampTable camps={camps.slice(0, 6)} open={open} />
        </section>}
      </div>
    </>
  );
}

const OPS: [string, string][] = [["", "All operators"], ["mtn", "MTN"], ["orange", "Orange"], ["nexttel", "Nexttel"], ["camtel", "Camtel"], ["other", "Other"]];

function Kpi({ label, value, sub, tone, onOpen }: { label: string; value: any; sub?: string; tone?: string; onOpen?: () => void }) {
  const body = <><span>{label}</span><b>{typeof value === "number" ? value.toLocaleString() : value}</b>{sub && <small>{sub}</small>}</>;
  return onOpen ? <button type="button" className={`kpi clickable ${tone ?? ""}`} title={`Open: ${label}`} onClick={onOpen}>{body}</button> : <div className={`kpi ${tone ?? ""}`}>{body}</div>;
}

function DayBars({ days }: { days: [string, Record<string, number>][] }) {
  if (!days.length) return <p className="muted small">No checks yet.</p>;
  const max = Math.max(...days.map(([, v]) => Object.values(v).reduce((a, b) => a + b, 0)), 1);
  const W = 640, H = 150, bw = W / days.length;
  return (
    <svg viewBox={`0 0 ${W} ${H + 18}`} className="chart" role="img" aria-label="Checks per day by verdict">
      {days.map(([day, v], i) => {
        let y = H;
        return (
          <g key={day}>
            {VERDICTS.map((k) => {
              const h = ((v[k] ?? 0) / max) * (H - 6);
              y -= h;
              return h > 0 ? <rect key={k} x={i * bw + (bw - Math.min(bw * 0.64, 40)) / 2} y={y} width={Math.min(bw * 0.64, 40)} height={h} className={`v-${k}`} rx="2" /> : null;
            })}
            <text x={i * bw + bw / 2} y={H + 14} textAnchor="middle">{day.slice(5)}</text>
          </g>
        );
      })}
    </svg>
  );
}

function Legend() {
  return <p className="legend">{VERDICTS.map((k) => <span key={k}><i className={`v-${k}`} />{VLABEL[k]}</span>)}</p>;
}

function Stack({ counts }: { counts: Record<string, number> }) {
  const total = VERDICTS.reduce((a, k) => a + (counts[k] ?? 0), 0) || 1;
  return (
    <div className="stack">
      <div className="stack-bar">{VERDICTS.map((k) => counts[k] ? <i key={k} className={`v-${k}`} style={{ width: `${(100 * counts[k]) / total}%` }} /> : null)}</div>
      <ul>{VERDICTS.map((k) => <li key={k}><i className={`v-${k}`} />{VLABEL[k]}<b>{counts[k] ?? 0}</b></li>)}</ul>
    </div>
  );
}

function Bars({ rows, mono, onOpen }: { rows: { key: string; n: number }[]; mono?: boolean; onOpen?: (key: string, row: any) => void }) {
  if (!rows?.length) return <p className="muted small">Nothing yet.</p>;
  const max = Math.max(...rows.map((r) => r.n));
  return <ul className="bars">{rows.map((r) => (
    <li key={r.key} className={onOpen ? "clickable" : ""} title={onOpen ? "Open the records behind this" : undefined} {...(onOpen ? hit(() => onOpen(r.key, r)) : {})}>
      <span className={mono ? "mono" : ""}>{onOpen ? <RowLink>{r.key}</RowLink> : r.key}</span><i style={{ width: `${(100 * r.n) / max}%` }} /><b>{r.n}</b></li>
  ))}</ul>;
}

function CampTable({ camps, open }: { camps: any[]; open: (id: string) => void }) {
  if (!camps.length) return <p className="muted small">The graph has not linked anything yet.</p>;
  return (
    <table className="tbl">
      <thead><tr><th>Records</th><th>Citizen checks</th><th>Signals</th><th>Numbers</th><th>Scam types</th><th>Last seen</th><th /></tr></thead>
      <tbody>
        {camps.map((c) => (
          <tr key={c.id} className="clickable" title="Open this campaign" {...hit(() => open(c.id))}>
            <td><RowLink><b>{c.size}</b> <small className="muted">{Object.entries(c.kinds).map(([k, v]) => `${v} ${k}`).join(" · ")}</small></RowLink></td>
            <td>{c.citizen_checks ? <span className="chip signal">{c.citizen_checks}</span> : "–"}</td>
            <td>{c.signals.join(", ")}</td>
            <td className="mono">{c.numbers.slice(0, 2).join(" ") || "–"}</td>
            <td>{c.scam_types.slice(0, 2).map((s: string) => s.replace(/_/g, " ")).join(", ") || "–"}</td>
            <td className="mono">{c.last_seen?.slice(0, 10)}</td>
            <td className="go">Open →</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Campaigns({ token, guard, open }: { token: string; guard: G; open: (id: string) => void }) {
  const [camps, setCamps] = useState<any[] | null>(null);
  useEffect(() => { guard(api.campaigns(token)).then((r) => setCamps(r.campaigns)).catch(() => {}); }, [token]);
  return (
    <>
      <header className="pane-head"><h1>Campaigns</h1><p className="muted">Records the World Model links by a shared number, a shared link, or near-identical wording. Citizen-fed campaigns first.</p></header>
      {camps ? <section className="card wide flat"><CampTable camps={camps} open={open} /></section> : <p className="muted">Loading the campaign graph…</p>}
    </>
  );
}

function Dossier({ token, guard, id, back, go }: { token: string; guard: G; id: string; back: () => void; go: Go }) {
  const [openMember, setOpenMember] = useState<string | null>(null);
  const [d, setD] = useState<any>(null);
  const [alert, setAlert] = useState<any>(null);
  const [done, setDone] = useState<any>(null);
  const [err, setErr] = useState("");
  const [concerns, setConcerns] = useState<string[]>([]);
  useEffect(() => { guard(api.dossier(token, id)).then((x) => { setD(x); setAlert(x.alert); }).catch(() => {}); }, [id]);
  if (!d) return <><button className="link" onClick={back}>← Back</button><p className="muted">The agents are investigating this campaign: pulling the records, checking every link, writing the dossier…</p></>;
  const publish = async () => {
    setErr("");
    try {
      setDone(await guard(api.publish(token, { ...alert, campaign_id: d.campaign_id, run_id: d.run_id, operators: concerns })));
    } catch (e: any) {
      setErr(e.message);
    }
  };
  return (
    <>
      <button className="link" onClick={back}>← Back</button>
      <header className="pane-head"><h1>{d.name}</h1><p>{d.summary}</p>{d.how_it_works && <p className="muted">{d.how_it_works}</p>}</header>
      <div className="kpis">
        <Kpi label="Linked records" value={d.facts.members} />
        <Kpi label="Citizen checks" value={d.facts.citizen_checks} tone="signal" />
        <Kpi label="Reported loss (FCFA)" value={d.facts.reported_loss_fcfa ?? 0} tone="danger" />
        <Kpi label="First seen" value={d.facts.first_seen} />
        <Kpi label="Last seen" value={d.facts.last_seen} />
      </div>
      <div className="cards">
        <section className="card wide">
          <h3>Why these records belong together</h3>
          <ul className="links">{d.links.map((l: any, i: number) => <li key={i}><code>{l.a.split(":").pop()}</code><i>↔</i><code>{l.b.split(":").pop()}</code><span>{l.why}</span></li>)}</ul>
          {d.review.length > 0 && <p className="muted small">For your review (borderline similarity): {d.review.map((r: any) => `${r.a} ↔ ${r.b}`).join(", ")}</p>}
        </section>
        <section className="card wide">
          <h3>Members</h3>
          <table className="tbl">
            <thead><tr><th>Kind</th><th>Id</th><th>What it says</th><th>Source</th></tr></thead>
            <tbody>{d.members.map((m: any) => {
              const isCheck = /^C-[0-9a-f]{8,16}$/.test(String(m.id));
              const expanded = openMember === m.id;
              return (
                <Fragment key={m.id}>
                  <tr className="clickable" title={isCheck ? "Open this check" : "Show everything held about this record"} {...hit(() => (isCheck ? go({ name: "check", id: m.id }) : setOpenMember(expanded ? null : m.id)))}>
                    <td><span className={`chip ${m.kind}`}>{m.kind}</span></td><td className="mono"><RowLink expanded={isCheck ? undefined : expanded}>{m.id}</RowLink></td><td>{m.text}</td>
                    <td>{m.url ? <a href={m.url} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}>{m.outlet}</a> : m.region || m.date || "–"}</td></tr>
                  {expanded && <tr className="expand"><td colSpan={4}><FieldList rec={m} /></td></tr>}
                </Fragment>
              );
            })}</tbody>
          </table>
        </section>
        <section className="card">
          <h3>Numbers involved</h3>
          <ul className="bars plain">{d.numbers.map((n: any) => <li key={n.phone_id} className="clickable" title="Open everything held about this number" {...hit(() => go({ name: "number", code: n.phone_id }))}><span className="mono"><RowLink>{n.phone_id}</RowLink></span><b>{n.times_reported ?? 0} reports · {n.times_in_alerts ?? 0} alerts</b></li>)}</ul>
        </section>
        <section className="card">
          <h3>Recommended actions</h3>
          <ul className="actions-list">{d.recommended_actions.map((a: string) => <li key={a}>{a}</li>)}</ul>
          <p className="muted small">Limitation: {d.limitations}</p>
        </section>
        <section className="card wide publish">
          <h3>Public alert <small>signed and published to every CheckAm user</small></h3>
          {done ? (
            <div className="published">
              <p><b>Published as {done.id}.</b> It is live on the public alerts feed.</p>
              <p className="mono small">contract {done.contract?.contractId} · approvals {done.approvals?.join(", ")}</p>
              {done.signature && <p className="mono small">ed25519 {done.signature.slice(0, 32)}… · chain {done.hash?.slice(0, 16)}…</p>}
            </div>
          ) : (
            <div className="editor">
              <div className="two">
                <label className="field"><span>Title (English)</span><input value={alert.title} onChange={(e) => setAlert({ ...alert, title: e.target.value })} /></label>
                <label className="field"><span>Titre (français)</span><input value={alert.title_fr ?? ""} placeholder="Left empty, it is translated for you" onChange={(e) => setAlert({ ...alert, title_fr: e.target.value })} /></label>
              </div>
              <div className="two">
                <label className="field"><span>English</span><textarea rows={4} value={alert.body_en} onChange={(e) => setAlert({ ...alert, body_en: e.target.value })} /></label>
                <label className="field"><span>Français</span><textarea rows={4} value={alert.body_fr} onChange={(e) => setAlert({ ...alert, body_fr: e.target.value })} /></label>
              </div>
              <fieldset className="field"><legend>Who does this alert concern?</legend>
                <p className="muted small">Leave all unticked for a national alert (fake jobs, scholarships, ministry scams). Tick an operator when the scam abuses its name or uses its numbers: that operator's team will see the alert in its own list.</p>
                {[["mtn", "MTN"], ["orange", "Orange"], ["nexttel", "Nexttel"], ["camtel", "Camtel"]].map(([k, l]) => <label key={k} className="check"><input type="checkbox" checked={concerns.includes(k)} onChange={(e) => setConcerns(e.target.checked ? [...concerns, k] : concerns.filter((x) => x !== k))} /> {l}</label>)}
              </fieldset>
              <button className="primary inline" onClick={publish}>Approve, sign and publish</button>
              {err && <p className="error">{err}</p>}
            </div>
          )}
        </section>
        <details className="card wide"><summary>How the agents built this dossier</summary><TraceView lines={d.trace} /></details>
      </div>
    </>
  );
}

function Checks({ token, guard, go, filter, clear }: { token: string; guard: G; go: Go; filter?: Filter; clear: () => void }) {
  const [rows, setRows] = useState<any[] | null>(null);
  useEffect(() => { guard(api.checks(token)).then((r) => setRows(r.checks)).catch(() => {}); }, [token]);
  const shown = useMemo(() => (rows ?? []).filter((c) =>
    (!filter?.flagged || c.verdict === "scam" || c.verdict === "suspicious")
    && (!filter?.scamType || (c.scam_types ?? []).includes(filter.scamType) || c.scheme === filter.scamType)
    && (!filter?.number || (c.numbers ?? []).includes(filter.number))
    && (!filter?.operator || (c.operator || "other") === filter.operator)), [rows, filter]);
  return (
    <>
      <header className="pane-head"><h1>{filter?.label ?? "Citizen checks"}</h1><p className="muted">Stored without the person's number. Numbers inside messages appear only as codes. Click a check to see everything held about it, a number to see its history, or a campaign to open it.</p>
        {filter && <p className="small"><span className="chip signal">{shown.length} shown</span> <button className="link" onClick={clear}>Show all checks</button></p>}</header>
      <section className="card wide flat">
        {!rows ? <p className="muted">Loading…</p> : shown.length === 0 ? <p className="muted">No check matches.</p> : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead><tr><th>When</th><th>Verdict</th><th>Message (masked)</th><th>Numbers</th><th>Campaign</th><th /></tr></thead>
              <tbody>{shown.map((c) => (
                <tr key={c.id} className="clickable" {...hit(() => go({ name: "check", id: c.id }))} title="Open this check">
                  <td className="mono"><RowLink>{c.created.slice(0, 16).replace("T", " ")}</RowLink></td><td><span className={`chip v-${c.verdict}`}>{VLABEL[c.verdict]}</span></td>
                  <td className="clip">{c.masked_text}</td>
                  <td className="mono">{c.numbers.length ? c.numbers.map((n: string) => <button key={n} className="link mono" title="Open this number" onClick={(e) => { e.stopPropagation(); go({ name: "number", code: n }); }}>{n}</button>) : "–"}</td>
                  <td className="mono">{c.campaign_id ? <button className="link mono" title="Open this campaign" onClick={(e) => { e.stopPropagation(); go({ name: "dossier", id: c.campaign_id }); }}>{c.campaign_id.slice(-6)}</button> : "–"}</td>
                  <td className="go">Open ›</td></tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function NumberDetail({ token, guard, code, go }: { token: string; guard: G; code: string; go: Go }) {
  const [d, setD] = useState<any>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => { setD(null); setFailed(false); guard(api.numberDetail(token, code)).then(setD).catch(() => setFailed(true)); }, [code]);
  if (failed) return <p className="muted">Nothing could be loaded for this number.</p>;
  if (!d) return <p className="muted">Loading…</p>;
  const r = d.record;
  return (
    <>
      <header className="pane-head"><h1>Number <span className="mono">{d.code}</span></h1><p className="muted">A code, never a real number. Everything CheckAm holds that mentions it.</p></header>
      <div className="kpis">
        <Kpi label="Reports naming it" value={d.reports.length} />
        <Kpi label="Public alerts naming it" value={d.alerts.length} />
        <Kpi label="Citizen checks" value={d.checks.length} tone="signal" />
        <Kpi label="First seen" value={r?.first_seen ?? "–"} />
        <Kpi label="Prefix" value={r?.prefix ?? "–"} />
      </div>
      <div className="cards">
        {r && <section className="card wide"><h3>Dataset record</h3><FieldList rec={r} /></section>}
        <section className="card wide"><h3>Citizen checks</h3>
          {d.checks.length ? <ul className="adm-list">{d.checks.map((c: any) => (
            <li key={c.id} className="clickable" title="Open this check" {...hit(() => go({ name: "check", id: c.id }))}><span className="mono small"><RowLink>{c.created.slice(0, 16).replace("T", " ")}</RowLink></span><span className="clip">{c.masked_text}</span><span className={`chip v-${c.verdict}`}>{VLABEL[c.verdict] ?? c.verdict}</span></li>
          ))}</ul> : <p className="muted small">No citizen check mentions this number.</p>}
        </section>
        <section className="card"><h3>Reports</h3>
          {d.reports.length ? <ul className="adm-list">{d.reports.map((x: any) => <li key={x.id}><span className="mono">{x.id}</span><span className="muted small">{[x.submitted_month, x.channel, x.region].filter(Boolean).join(" · ")}</span></li>)}</ul> : <p className="muted small">None.</p>}
        </section>
        <section className="card"><h3>Public alerts</h3>
          {d.alerts.length ? <ul className="adm-list">{d.alerts.map((x: any) => <li key={x.id}><span>{x.title}</span><span className="muted small">{[x.source, x.date_published].filter(Boolean).join(" · ")}</span></li>)}</ul> : <p className="muted small">None.</p>}
        </section>
      </div>
    </>
  );
}

// the authorities' and the desk's comparison of operators
function Oversight({ token, guard, go }: { token: string; guard: G; go: Go }) {
  const [d, setD] = useState<{ operators: any[]; shared_case_files: Record<string, number> } | null>(null);
  useEffect(() => { guard(api.oversight(token)).then(setD).catch(() => setD({ operators: [], shared_case_files: {} })); }, [token]);
  if (!d) return <p className="muted">Loading…</p>;
  const st = (m: Record<string, number>) => Object.entries(m).map(([k, v]) => `${v} ${k}`).join(", ") || "none";
  return (
    <>
      <header className="pane-head"><h1>Operators</h1><p className="muted">Each operator side by side: citizen checks, how many were flagged, and the state of its case files.</p></header>
      <div className="cards">
        {d.operators.map((o) => (
          <section key={o.operator} className="card clickable" title={`Open the flagged checks that name ${o.operator}`}
            onClick={() => go({ name: "checks", filter: { label: `Flagged checks, ${o.operator}`, flagged: true, operator: o.operator } })}>
            <h3 style={{ textTransform: "uppercase" }}><RowLink>{o.operator}</RowLink></h3>
            <p><b>{o.checks}</b> checks, <b>{o.flagged}</b> flagged</p>
            <p className="muted small">Case files: {st(o.case_files)}</p>
          </section>
        ))}
        <section className="card"><h3>Shared case files</h3><p className="muted small">{st(d.shared_case_files)}</p></section>
      </div>
    </>
  );
}

// signed PDF reports for audits, legal files and authorities
function ReportsView({ token, guard, say }: { token: string; guard: G; say: (m: string) => void }) {
  const [kind, setKind] = useState("period");
  const [code, setCode] = useState("");
  const [subject, setSubject] = useState("number");
  const [days, setDays] = useState(30);
  const [busy, setBusy] = useState(false);
  const [past, setPast] = useState<any[]>([]);
  const loadPast = () => guard(api.reportList(token)).then((r) => setPast(r.reports)).catch(() => {});
  useEffect(() => { loadPast(); }, [token]);
  const make = () => {
    setBusy(true);
    guard(api.report(token, { kind, code, subject, days })).then(({ blob, id }) => {
      const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `CheckAm-${id}.pdf`; a.click(); URL.revokeObjectURL(a.href);
      say(`Report ${id} issued and downloaded. Anyone can confirm it at /verify/report/${id}.`);
      loadPast();
    }).catch((e) => say(e.message || "Could not make the report.")).finally(() => setBusy(false));
  };
  const needsCode = kind !== "period";
  const KIND: Record<string, string> = { period: "Fraud summary", case_file: "Case file", check: "Record of one check" };
  return (
    <>
      <header className="pane-head"><h1>Reports</h1><p className="muted">A signed PDF for an audit, a legal file or an authority. Each report names the person who made it and the organisation, gets a number, and can be confirmed as genuine by anyone.</p></header>
      <div className="cards">
        <section className="card wide">
          <div className="row">
            <label className="field"><span>Kind of report</span>
              <select value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="period">Fraud summary for a period</option>
                <option value="case_file">Case file for a number or link</option>
                <option value="check">Record of one check</option>
              </select>
            </label>
            {kind === "period" && <label className="field"><span>Days covered</span><input type="number" min={1} max={366} value={days} onChange={(e) => setDays(Math.max(1, Math.min(366, Number(e.target.value) || 30)))} /></label>}
            {kind === "case_file" && <label className="field"><span>Subject</span><select value={subject} onChange={(e) => setSubject(e.target.value)}><option value="number">Number code</option><option value="link">Link</option></select></label>}
          </div>
          {needsCode && <label className="field"><span>{kind === "check" ? "Check number, for example C-1a2b3c4d" : "Number code or link address"}</span><input value={code} onChange={(e) => setCode(e.target.value)} /></label>}
          <button className="primary inline" disabled={busy || (needsCode && code.length < 3)} onClick={make}>{busy ? "Making the report…" : "Make the PDF"}</button>
        </section>
        <section className="card wide">
          <h3>Reports already made</h3>
          {past.length ? <table className="tbl">
            <thead><tr><th>Date</th><th>Report</th><th>About</th><th>Made by</th><th>Organisation</th><th>Number</th></tr></thead>
            <tbody>{past.map((r) => <tr key={r.id}><td>{r.created.slice(0, 16).replace("T", " ")}</td><td>{KIND[r.kind] ?? r.kind}</td><td>{r.subject}</td><td>{r.issued_name || r.issued_to}</td><td>{r.issued_org || "–"}</td><td className="mono"><a href={`/verify/report/${r.id}`} target="_blank" rel="noreferrer">{r.id}</a></td></tr>)}</tbody>
          </table> : <p className="muted small">No report has been made yet.</p>}
        </section>
      </div>
    </>
  );
}

// the fraud team's case files: a status and a note for each number or link, a lookup that takes a real number,
// and a download for the operator's own systems
function Watchlist({ token, guard, say, go }: { token: string; guard: G; say: (m: string) => void; go: Go }) {
  const [d, setD] = useState<{ watchlist: any[]; statuses: string[]; priorities: string[]; operator: string } | null>(null);
  const [number, setNumber] = useState("");
  const [found, setFound] = useState<any>(null);
  const [form, setForm] = useState({ kind: "number", code: "", status: "investigating", priority: "normal", owner: "", due: "", note: "" });
  const [fStatus, setFStatus] = useState("");
  const [fPriority, setFPriority] = useState("");
  const [q, setQ] = useState("");
  const [openHist, setOpenHist] = useState<string | null>(null);
  const load = () => guard(api.watchlist(token)).then(setD as any).catch(() => setD({ watchlist: [], statuses: [], priorities: [], operator: "" }));
  useEffect(() => { load(); }, [token]);
  const look = () => guard(api.lookup(token, number)).then((r) => { setFound(r); setForm((f) => ({ ...f, kind: "number", code: r.code })); }).catch((e) => { setFound(null); say(e.message || "That does not look like a Cameroon phone number."); });
  const save = (body: Record<string, string>) => guard(api.watchSet(token, body)).then(() => { say("Saved."); load(); }).catch((e) => say(e.message || "Could not save."));
  const download = () => guard(api.watchExport(token)).then((b) => { const a = document.createElement("a"); a.href = URL.createObjectURL(b); a.download = "checkam-watchlist.csv"; a.click(); URL.revokeObjectURL(a.href); }).catch(() => say("Could not download."));
  if (!d) return <p className="muted">Loading…</p>;
  const today = new Date().toISOString().slice(0, 10);
  const rank: Record<string, number> = { urgent: 0, high: 1, normal: 2, low: 3 };
  const rows = d.watchlist
    .filter((w) => (!fStatus || w.status === fStatus) && (!fPriority || (w.priority || "normal") === fPriority) && (!q || (w.code + " " + (w.note || "") + " " + (w.owner || "")).toLowerCase().includes(q.toLowerCase())))
    .sort((a, b) => (rank[a.priority || "normal"] ?? 2) - (rank[b.priority || "normal"] ?? 2) || String(b.updated).localeCompare(String(a.updated)));
  const count = (s: string) => d.watchlist.filter((w) => w.status === s).length;
  const overdue = d.watchlist.filter((w) => w.due && w.due < today && w.status !== "cleared").length;
  const DESC: Record<string, string> = { new: "Just added, nobody has looked yet", investigating: "Someone is working on it", blocked: "Action taken: the number or link was blocked or taken down", cleared: "Looked at, nothing wrong found" };
  return (
    <>
      <header className="pane-head"><h1>Watchlist</h1><p className="muted">{d.operator ? `Case files for ${d.operator.toUpperCase()}.` : "Case files for every operator."} The numbers and links your team is following, with who owns each one and what was done.</p></header>
      <div className="cards">
        <section className="card wide"><h3>What the watchlist is for</h3>
          <p className="muted small">When a number or link keeps appearing in scam checks, open a case file for it here. Give it an owner, a priority and a review date, change its status as you act (for example once you block the number), and write a short note. Every change is kept in the file's history with the name of the person who made it, so the team can see what was done and when. CheckAm shows beside each file how many citizens asked about it and how many in the last 7 days, so you can see whether the scam is growing.</p>
        </section>
        <section className="card wide"><h3>Where your files stand</h3>
          <div className="ops" role="group" aria-label="Filter by status">
            <button className={`op ${fStatus === "" ? "on" : ""}`} onClick={() => setFStatus("")} aria-pressed={fStatus === ""}>All<small>{d.watchlist.length}</small></button>
            {d.statuses.map((x) => <button key={x} className={`op ${fStatus === x ? "on" : ""}`} onClick={() => setFStatus(fStatus === x ? "" : x)} aria-pressed={fStatus === x} title={DESC[x]}>{x[0].toUpperCase() + x.slice(1)}<small>{count(x)}</small></button>)}
          </div>
          {overdue > 0 && <p className="error small">{overdue} file{overdue === 1 ? " is" : "s are"} past the review date.</p>}
        </section>
        <section className="card wide"><h3>Look up a real number</h3>
          <p className="muted small">Type a number your team holds. CheckAm turns it into its code on the server, shows what is known about it and does not store the number.</p>
          <div className="row"><label className="field"><span>Phone number</span><input value={number} inputMode="tel" onChange={(e) => setNumber(e.target.value)} /></label><button className="primary inline" disabled={number.length < 6} onClick={look}>Look up</button></div>
          {found && <p>Code <span className="mono">{found.code}</span>: {found.reports.length} reports, {found.alerts.length} public alerts, {found.checks.length} citizen checks. <button className="link" onClick={() => go({ name: "number", code: found.code })}>Open</button></p>}
        </section>
        <section className="card wide"><h3>Open or update a case file</h3>
          <div className="row">
            <label className="field"><span>Kind</span><select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}><option value="number">Phone number (code)</option><option value="link">Link</option></select></label>
            <label className="field"><span>Code or address</span><input value={form.code} onChange={(e) => setForm({ ...form, code: e.target.value })} /></label>
            <label className="field"><span>Status</span><select value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>{d.statuses.map((x) => <option key={x} value={x}>{x[0].toUpperCase() + x.slice(1)}</option>)}</select></label>
          </div>
          <div className="row">
            <label className="field"><span>Priority</span><select value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })}>{d.priorities.map((x) => <option key={x} value={x}>{x[0].toUpperCase() + x.slice(1)}</option>)}</select></label>
            <label className="field"><span>Owner (who is handling it)</span><input value={form.owner} maxLength={80} onChange={(e) => setForm({ ...form, owner: e.target.value })} /></label>
            <label className="field"><span>Review by</span><input type="date" value={form.due} onChange={(e) => setForm({ ...form, due: e.target.value })} /></label>
          </div>
          <label className="field"><span>Note</span><input value={form.note} maxLength={500} onChange={(e) => setForm({ ...form, note: e.target.value })} /></label>
          <button className="primary inline" disabled={form.code.length < 3} onClick={() => save(form)}>Save</button>
        </section>
        <section className="card wide"><h3>Case files ({rows.length}{rows.length !== d.watchlist.length ? ` of ${d.watchlist.length}` : ""})</h3>
          <div className="row">
            <label className="field"><span>Search</span><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="code, note or owner" /></label>
            <label className="field"><span>Priority</span><select value={fPriority} onChange={(e) => setFPriority(e.target.value)}><option value="">Any</option>{d.priorities.map((x) => <option key={x} value={x}>{x[0].toUpperCase() + x.slice(1)}</option>)}</select></label>
          </div>
          {rows.length ? <ul className="adm-list">{rows.map((w) => {
            const k = w.kind + w.code + w.operator;
            const late = w.due && w.due < today && w.status !== "cleared";
            const set = (patch: Record<string, string>) => save({ kind: w.kind, code: w.code, status: w.status, priority: w.priority || "normal", owner: w.owner || "", due: w.due || "", note: w.note || "", operator: w.operator === "all" ? "" : w.operator, ...patch });
            return (
              <li key={k}>
                <span><span className="mono">{w.code}</span> <span className="muted small">{w.kind === "number" ? "number" : "link"}{w.operator === "all" ? "" : `, ${w.operator.toUpperCase()}`}</span> <span className={`chip prio-${w.priority || "normal"}`}>{(w.priority || "normal")}</span></span>
                <span className="muted small">{w.checks} checks, {w.recent_7d} in the last 7 days{w.first_seen ? `, first seen ${w.first_seen}` : ""}{(w.carriers || []).length ? `. Number range: ${w.carriers.map((c: string) => c.toUpperCase()).join(", ")}` : ""}</span>
                <span className="muted small">{w.owner ? `Owner: ${w.owner}. ` : "No owner. "}{w.due ? <span className={late ? "error" : ""}>Review by {w.due}{late ? " (late)" : ""}</span> : "No review date."}</span>
                <select value={w.status} aria-label={`Status of ${w.code}`} onChange={(e) => set({ status: e.target.value })}>{d.statuses.map((x) => <option key={x} value={x}>{x[0].toUpperCase() + x.slice(1)}</option>)}</select>
                <select value={w.priority || "normal"} aria-label={`Priority of ${w.code}`} onChange={(e) => set({ priority: e.target.value })}>{d.priorities.map((x) => <option key={x} value={x}>{x[0].toUpperCase() + x.slice(1)}</option>)}</select>
                {w.note && <span className="clip">{w.note}</span>}
                <button className="link small" onClick={() => setOpenHist(openHist === k ? null : k)}>{openHist === k ? "Hide history" : "History"}</button>
                {openHist === k && <ul className="plain small">{(w.history || []).map((h: any, i: number) => <li key={i}>{h.at.slice(0, 16).replace("T", " ")} · {h.who.split("@")[0]} · {h.change}</li>)}</ul>}
              </li>
            );
          })}</ul> : <p className="muted small">No case files match.</p>}
          {d.watchlist.length > 0 && <button className="link" onClick={download}>Download as a spreadsheet (CSV)</button>}
        </section>
      </div>
    </>
  );
}

// the full list of what the signed-in team has been told; a click opens the item itself, the rail only shows the heading
function Notifications({ items, go }: { items: any[]; go: (v: View) => void }) {
  const [open, setOpen] = useState<number | null>(null);
  const target = (n: any): View | null => (!n.link ? null : /^FB-/.test(n.link) ? { name: "feedback", id: n.link } : { name: "alert", id: n.link } as View);
  return (
    <>
      <header className="pane-head"><h1>Notifications</h1><p className="muted">What happened that concerns your team. Select one to read it.</p></header>
      <section className="card wide flat">
        {items.length === 0 ? <p className="muted">Nothing yet.</p> : items.map((n) => {
          const t = target(n);
          return (
            <article key={n.id} className="fb-item">
              <button type="button" className="link" aria-expanded={open === n.id} onClick={() => setOpen(open === n.id ? null : n.id)}>{n.text.length > 70 ? n.text.slice(0, 70) + "…" : n.text}</button>
              <div className="muted small mono">{n.at.slice(0, 16).replace("T", " ")}{n.read ? "" : " · new"}</div>
              {open === n.id && (<><p className="flag-text">{n.text}</p>{t && <button type="button" className="fb-btn" onClick={() => go(t)}>Open</button>}</>)}
            </article>
          );
        })}
      </section>
    </>
  );
}

// what people send from the "Send feedback" button; screenshots are fetched with the sign-in and shown only here
function FeedbackDesk({ token, guard, say, focus }: { token: string; guard: G; say: (m: string) => void; focus?: string }) {
  const [status, setStatus] = useState<"open" | "done">("open");
  const [items, setItems] = useState<any[] | null>(null);
  const [shots, setShots] = useState<Record<string, string>>({});
  const load = () => guard(api.feedbackList(token, status)).then((r) => setItems(r.items)).catch(() => setItems([]));
  useEffect(() => { setItems(null); load(); }, [token, status]);
  const show = (id: string) => guard(api.feedbackImage(token, id)).then((u) => setShots((x) => ({ ...x, [id]: u }))).catch(() => say("The screenshot could not be loaded."));
  const done = (id: string) => guard(api.feedbackDone(token, id)).then(() => { say("Marked as handled."); load(); }).catch(() => say("Could not save."));
  return (
    <>
      <header className="pane-head"><h1>Feedback</h1>
        <p className="muted">Notes sent from the site by testers, friends and citizens. A screenshot may show private details, so open it only when you need it. Nothing here changes an answer.</p></header>
      <section className="card wide flat">
        <div className="fb-row">
          <button type="button" className="fb-btn" disabled={status === "open"} onClick={() => setStatus("open")}>Open</button>
          <button type="button" className="fb-btn ghost" disabled={status === "done"} onClick={() => setStatus("done")}>Handled</button>
        </div>
        {!items ? <p className="muted">Loading…</p> : items.length === 0 ? <p className="muted">Nothing here.</p> : items.map((f) => (
          <article key={f.id} className={"fb-item" + (f.id === focus ? " focus" : "")} id={f.id}>
            <div className="flag-meta"><span className="mono">{f.created.slice(0, 16).replace("T", " ")}</span><span className="chip">{f.kind.replace("_", " ")}</span><span>{f.page}</span></div>
            <p className="flag-text">{f.message}</p>
            <p className="muted small">{f.contact ? <>Reply to: <a href={`mailto:${f.contact}`}>{f.contact}</a>. </> : "No email left. "}{f.device}</p>
            {f.has_image && (shots[f.id] ? <img src={shots[f.id]} alt="Screenshot sent with this note" /> : <button type="button" className="fb-btn ghost" onClick={() => show(f.id)}>Show screenshot</button>)}
            {status === "open" && <div className="fb-row"><button type="button" className="fb-btn" onClick={() => done(f.id)}>Mark handled</button></div>}
          </article>
        ))}
      </section>
    </>
  );
}

// people's "this looks wrong" waits here; what an analyst confirms becomes memory (Meterless H-MEM) and
// later checks of similar messages recall it as evidence
function Memory({ token, guard, say, open }: { token: string; guard: G; say: (m: string) => void; open: (id: string) => void }) {
  const [openMem, setOpenMem] = useState<string | null>(null);
  const [flags, setFlags] = useState<any[] | null>(null);
  const [mem, setMem] = useState<{ health: any; memories: any[] } | null>(null);
  const [note, setNote] = useState<Record<string, string>>({});
  const load = () => {
    guard(api.flags(token)).then((r) => setFlags(r.flags)).catch(() => setFlags([]));
    guard(api.memory(token)).then(setMem).catch(() => setMem(null));
  };
  useEffect(load, [token]);
  const act = (f: any, action: "confirm" | "dismiss", verdict = "") =>
    guard(api.review(token, f.id, action, verdict, note[f.id] ?? "")).then(() => { say(action === "confirm" ? "Saved. CheckAm will remember this and recall it on similar messages." : "Report dismissed. The answer stays as it was."); load(); }).catch((e) => say(e.message || "Could not save."));
  const sleep = () => guard(api.sleep(token)).then((r) => { say(`Memory settled: ${r.report.consolidated} moved to long-term memory, ${r.report.archived} faded.`); load(); }).catch(() => say("The memory engine is not reachable."));
  return (
    <>
      <header className="pane-head"><h1>Review & memory</h1>
        <p className="muted">When someone says an answer looks wrong, it waits here. Open a report to see the whole check, then confirm what it really was. CheckAm remembers what you confirm and recalls it on similar messages. Nothing a citizen sends changes an answer by itself.</p></header>
      <section className="card wide flat">
        <h3>Waiting for review {flags ? `(${flags.length})` : ""}</h3>
        {!flags ? <p className="muted">Loading…</p> : flags.length === 0 ? <p className="muted">Nothing waiting.</p> : (
          <ul className="flag-list">{flags.map((f) => (
            <li key={f.id} className="flag-card" title="Open the whole check" onClick={() => open(f.check_id)}>
              <div className="flag-meta">
                <span className="mono">{f.created.slice(0, 16).replace("T", " ")}</span>
                <span>Answer given <span className={`chip v-${f.verdict}`}>{VLABEL[f.verdict] ?? f.verdict}</span></span>
                <span>Person says <b>{VLABEL[f.suggested] ?? "not sure"}</b></span>
                <span className="go"><RowLink>Open the check ›</RowLink></span>
              </div>
              <p className="flag-text">{f.masked_text}</p>
              <div className="flag-actions" onClick={(e) => e.stopPropagation()}>
                <input className="mini" defaultValue={f.note} placeholder="Your note (optional)" onChange={(e) => setNote({ ...note, [f.id]: e.target.value })} aria-label="Analyst note" />
                <button className="ghost small" title="Confirm this was a scam. CheckAm remembers it and warns on similar messages." onClick={() => act(f, "confirm", "scam")}>It is a scam</button>
                <button className="ghost small" title="Confirm this was genuine. CheckAm remembers it so similar real messages are not flagged." onClick={() => act(f, "confirm", "looks_genuine")}>It is genuine</button>
                <button className="link small" title="The report is mistaken. Close it and keep the answer as it was." onClick={() => act(f, "dismiss")}>Dismiss</button>
              </div>
            </li>
          ))}</ul>
        )}
      </section>
      <section className="card wide flat">
        <h3>What CheckAm remembers {mem?.health ? `(${mem.health.memories}, ${mem.health.long_term} settled)` : ""}</h3>
        <p className="muted small">A correction starts in short-term memory. Once a day the memory settles the ones that keep proving right into long-term memory and lets one-offs fade. Every change is recorded.</p>
        <button className="ghost small" title="Runs the daily settling now. Corrections that keep proving right move to long-term memory; one-off ones fade. It also runs by itself once a day, so you rarely need this." onClick={sleep}>Settle memory now</button>
        {!mem ? <p className="muted">The memory engine is not reachable.</p> : (
          <div className="tbl-wrap">
            <table className="tbl static">
              <thead><tr><th>Kind</th><th>Verdict</th><th>Memory</th><th>What was learned</th><th>From</th></tr></thead>
              <tbody>{mem.memories.slice().reverse().map((m) => (
                <Fragment key={m.id}>
                  <tr className="clickable" title="Show everything held about this memory" {...hit(() => setOpenMem(openMem === m.id ? null : m.id))}><td><RowLink expanded={openMem === m.id}>{m.kind}</RowLink></td><td><span className={`chip v-${m.verdict}`}>{VLABEL[m.verdict] ?? m.verdict}</span></td>
                    <td className="mono">{m.layer}</td><td className="clip">{m.content}</td><td className="mono small">{m.source}</td></tr>
                  {openMem === m.id && <tr className="expand"><td colSpan={5}><FieldList rec={m} /></td></tr>}
                </Fragment>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function CheckDetail({ token, guard, id, say, back, go }: { token: string; guard: G; id: string; say: (m: string) => void; back: () => void; go: Go }) {
  const openCampaign = (cid: string) => go({ name: "dossier", id: cid });
  const [d, setD] = useState<any>(null);
  const [gone, setGone] = useState(false);
  const [note, setNote] = useState("");
  const load = () => guard(api.checkDetail(token, id)).then((x) => { setD(x); setGone(false); }).catch(() => setGone(true));
  useEffect(() => { setD(null); setNote(""); load(); }, [id]);
  if (gone) return <><button className="link" onClick={back}>← Back</button><p className="muted">This check is no longer in the live database. It may have been archived or deleted.</p></>;
  if (!d) return <p className="muted">Loading…</p>;
  const c = d.check;
  const openFlags = d.flags.filter((f: any) => f.status === "open");
  const decide = (verdict: string) => {
    const call = openFlags.length ? api.review(token, openFlags[0].id, "confirm", verdict, note) : api.correct(token, c.id, verdict, note);
    guard(call).then(() => { say("Saved. CheckAm will remember this and recall it on similar messages."); setNote(""); load(); }).catch((e) => say(e.message || "Could not save."));
  };
  const dismiss = () => guard(api.review(token, openFlags[0].id, "dismiss", "", note)).then(() => { say("Report dismissed. The answer stays as it was."); load(); }).catch((e) => say(e.message || "Could not save."));
  const facts: [string, React.ReactNode][] = [
    ["Checked", c.created.slice(0, 16).replace("T", " ")],
    ["Answer given", <span className={`chip v-${c.verdict}`}>{VLABEL[c.verdict] ?? c.verdict}</span>],
    ["Kind of scam", c.scheme || (c.scam_types || []).join(", ") || "–"],
    ["Language", c.language || "–"], ["Arrived as", c.channel || "–"], ["Operator", c.operator || "–"],
    ["Amount (FCFA)", c.amount_fcfa ?? "–"],
    ["Numbers (codes)", (c.numbers || []).length ? <span className="mono">{c.numbers.map((n: string) => <button key={n} className="link mono" title="Open everything held about this number" onClick={() => go({ name: "number", code: n })}>{n}</button>)}</span> : "–"],
    ["Links", <span className="mono">{(c.links || []).join(" ") || "–"}</span>],
    ["Campaign", c.campaign_id ? <button className="link" onClick={() => openCampaign(c.campaign_id)}>Open campaign {String(c.campaign_id).slice(-6)} ›</button> : "–"],
  ];
  return (
    <>
      <button className="link" onClick={back}>← Back</button>
      <header className="pane-head"><h1>Check {c.id}</h1><p className="muted">Everything CheckAm holds about this check. The message is stored with numbers as codes.</p></header>
      <section className="card wide">
        <h3>Message (masked)</h3>
        <blockquote className="msg-quote">{c.masked_text}</blockquote>
      </section>
      <section className="card wide">
        <h3>What was found</h3>
        <dl className="detail-grid">{facts.map(([k, v]) => (<div key={k}><dt>{k}</dt><dd>{v}</dd></div>))}</dl>
        {d.receipt && <p className="small"><a href={`/v/${c.id}`} target="_blank" rel="noreferrer">Open the signed answer people see when it is shared ›</a></p>}
      </section>
      {(d.reputation?.length > 0 || d.forensics) && (
        <section className="card wide">
          <h3>What people reported, and the image</h3>
          {d.reputation?.length > 0 && (
            <ul className="adm-list">{d.reputation.map((r: any) => (
              <li key={r.kind + r.subject}><span className="mono small">{r.kind === "number" ? `number ${r.subject}` : r.subject}</span>
                <span>{r.status}: {r.reporters} reporter{r.reporters === 1 ? "" : "s"}, {r.days} day{r.days === 1 ? "" : "s"}{r.quarantined ? `, ${r.quarantined} set aside` : ""}{r.analyst_confirmed ? ", analyst confirmed" : ""}</span>
                <span className="muted small">{(r.reasons ?? []).join("; ")}</span></li>
            ))}</ul>
          )}
          {d.forensics && (
            <p className="small">Image signals (a hint for you, never proof, never shown to the person): {d.forensics.signals.length ? d.forensics.signals.map((x: any) => `${x.name} ${x.strength}`).join(", ") : "none"}. Score {d.forensics.score}{d.forensics.confident ? ", two strong signals, the person was told to check on the phone itself" : ""}.</p>
          )}
        </section>
      )}
      <section className="card wide">
        <h3>Your decision</h3>
        {openFlags.length > 0 ? <p className="muted small">{openFlags.length === 1 ? "Someone reported this answer as wrong" : `${openFlags.length} people reported this answer as wrong`}
          {openFlags[0].suggested ? `, saying it is ${VLABEL[openFlags[0].suggested] ?? "not sure"}` : ""}.</p>
          : <p className="muted small">No one has reported this answer. You can still correct it if you know better.</p>}
        <input className="mini wide-input" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why (optional). Kept with the correction." aria-label="Note" />
        <div className="row">
          <button className="ghost" title="Confirm this was a scam. CheckAm remembers it and warns on similar messages." onClick={() => decide("scam")}>It is a scam</button>
          <button className="ghost" title="Confirm this was genuine. CheckAm remembers it so similar real messages are not flagged." onClick={() => decide("looks_genuine")}>It is genuine</button>
          {openFlags.length > 0 && <button className="link" title="The report is mistaken. Close it and keep the answer as it was." onClick={dismiss}>Dismiss the report</button>}
        </div>
        {d.flags.length > 0 && (<><h4>Reports on this check</h4><ul className="adm-list">{d.flags.map((f: any) => (
          <li key={f.id}><span className="mono small">{f.created.slice(0, 16).replace("T", " ")}</span><span>says {VLABEL[f.suggested] ?? "not sure"}{f.note ? `: ${f.note}` : ""}</span><span className="muted small">{f.status}{f.reviewed_by ? ` by ${f.reviewed_by}` : ""}</span></li>
        ))}</ul></>)}
      </section>
      <details className="card wide how-checked">
        <summary>Every step the agents took ({d.trace.length})</summary>
        {d.trace.length ? <TraceView lines={d.trace} /> : <p className="muted small">The step log for this check is no longer available.</p>}
      </details>
    </>
  );
}

function PublishedAlerts({ go, token, role }: { go: Go; token: string; role: string }) {
  const [rows, setRows] = useState<any[] | null>(null);
  const load = () => api.analystAlerts(token).then((r) => setRows(r.alerts)).catch(() => setRows([]));
  useEffect(() => { load(); }, [token]);
  const [f, setF] = useState({ title: "", body_en: "", body_fr: "" });
  const [msg, setMsg] = useState("");
  const [sending, setSending] = useState(false);
  const publishOwn = () => {
    if (!window.confirm("Publish this alert to every CheckAm user? It is signed, public and tied to your network. The desk is told when you publish.")) return;
    setSending(true);
    api.publish(token, { ...f }).then(() => { setMsg("Published and signed."); setF({ title: "", body_en: "", body_fr: "" }); load(); }).catch((e) => setMsg(e.message || "Could not publish.")).finally(() => setSending(false));
  };
  return (
    <>
      <header className="pane-head"><h1>Published alerts</h1><p className="muted">{role === "operator" ? "The public alerts that concern your network." : "Every alert shows who it concerns."} Each carries a signature and a link to the alert before it. Click one to see all of it.</p></header>
      {role === "operator" && <div className="cards"><section className="card wide"><h3>Publish an alert about your network</h3>
        <p className="muted small">Use this when your fraud team has confirmed a scam that abuses your name or uses your numbers. The alert is signed, shown to every CheckAm user, tied to your network and marked as issued by you. Do not write phone numbers or personal details in it.</p>
        <label className="field"><span>Title</span><input value={f.title} maxLength={160} onChange={(e) => setF({ ...f, title: e.target.value })} /></label>
        <label className="field"><span>What people should know and do (English)</span><textarea rows={3} maxLength={1500} value={f.body_en} onChange={(e) => setF({ ...f, body_en: e.target.value })} /></label>
        <label className="field"><span>Français (optional)</span><textarea rows={3} maxLength={1500} value={f.body_fr} onChange={(e) => setF({ ...f, body_fr: e.target.value })} /></label>
        <button className="primary inline" disabled={sending || f.title.length < 5 || f.body_en.length < 20} onClick={publishOwn}>{sending ? "Publishing…" : "Sign and publish"}</button>
        {msg && <p role="status" className="muted small">{msg}</p>}
      </section></div>}
      <div className="cards">{rows?.map((a) => (
        <section key={a.id} className="card clickable" title="Open this alert" {...hit(() => go({ name: "alert", id: a.id }))}>
          <h3><RowLink>{a.title}</RowLink></h3><p>{a.body_en}</p>
          <p className="mono small">{a.id} · {a.created.slice(0, 16)}{a.source ? ` · issued by ${a.source}` : ""} · {(a.operators || []).length ? a.operators.map((o: string) => o.toUpperCase()).join(", ") : "National"}</p>
          {a.signature && <p className="mono small sig">✓ signed {a.signature.slice(0, 24)}…</p>}
        </section>
      ))}{rows && !rows.length && <p className="muted">{role === "operator" ? "No public alert concerns your network at the moment." : "No alerts are published."}</p>}</div>
    </>
  );
}

function AlertDetail({ id, go }: { id: string; go: Go }) {
  const [a, setA] = useState<any>(null);
  const [verdict, setVerdict] = useState<any>(null);
  useEffect(() => {
    api.alerts().then((r) => setA(r.alerts.find((x: any) => x.id === id) ?? false)).catch(() => setA(false));
    fetch(`/alerts/verify/${id}`).then((r) => r.json()).then(setVerdict).catch(() => setVerdict(null));
  }, [id]);
  if (a === false) return <p className="muted">This alert is no longer on the public feed.</p>;
  if (!a) return <p className="muted">Loading…</p>;
  return (
    <>
      <header className="pane-head"><h1>{a.title}</h1>{a.title_fr && <p className="muted">{a.title_fr}</p>}</header>
      <div className="cards">
        <section className="card wide"><h3>English</h3><p>{a.body_en}</p></section>
        {a.body_fr && <section className="card wide"><h3>Français</h3><p>{a.body_fr}</p></section>}
        <section className="card wide"><h3>Record and proof</h3>
          <dl className="detail-grid">
            <div><dt>Id</dt><dd className="mono">{a.id}</dd></div><div><dt>Published</dt><dd className="mono">{a.created.slice(0, 16).replace("T", " ")}</dd></div>
            <div><dt>Campaign</dt><dd>{a.campaign_id ? <button className="link mono" onClick={() => go({ name: "dossier", id: a.campaign_id })}>{String(a.campaign_id).slice(-6)} ›</button> : "–"}</dd></div>
            <div><dt>Contract</dt><dd className="mono">{a.contract_id || "–"}</dd></div>
            <div><dt>Hash</dt><dd className="mono">{a.hash || "–"}</dd></div><div><dt>Previous hash</dt><dd className="mono">{a.prev_hash || "–"}</dd></div>
            <div><dt>Signature</dt><dd className="mono">{a.signature || "–"}</dd></div>
            <div><dt>Verification</dt><dd>{verdict ? (verdict.valid === false ? <span className="error">Does not verify</span> : <span className="sig">✓ verifies</span>) : "–"}</dd></div>
          </dl>
          {(a.numbers || []).length > 0 && <p>Numbers: {a.numbers.map((n: string) => <button key={n} className="link mono" onClick={() => go({ name: "number", code: n })}>{n}</button>)}</p>}
        </section>
      </div>
    </>
  );
}

// The administrator desk: only an account with the admin role sees it, and the server checks the role again on every call.
const SETTING_LABELS: [string, string, string][] = [
  ["check_keep_days", "Keep saved checks (days)", "After this, a check is counted into monthly totals, archived and removed from the live database and the campaign graph."],
  ["archive_keep_days", "Keep the compressed archive (days)", "Extra time the archive stays after the live period. 0 means no archive: old checks are deleted outright."],
  ["answer_keep_days", "Keep the answer cache (days)", "Cached answers make a repeated message instant."],
  ["alert_show_days", "Show an alert on the public page (days)", "Older alerts leave the page but stay in the signed log, so their proof still verifies."],
];

function AdminView({ token, guard, notify }: { token: string; guard: G; notify: (m: string) => void }) {
  const [ov, setOv] = useState<any>(null);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [form, setForm] = useState<Record<string, number>>({});
  const [msg, setMsg] = useState("");
  const [preview, setPreview] = useState<any>(null);
  const [delId, setDelId] = useState("");
  const [people, setPeople] = useState<any[]>([]);
  const [np, setNp] = useState({ email: "", name: "", org: "", password: "", role: "operator" });
  const [orgs, setOrgs] = useState<{ operator: { key: string; name: string }[]; regulator: string[]; analyst: string[] } | null>(null);
  const [orgPick, setOrgPick] = useState("");
  const [orgOther, setOrgOther] = useState("");
  useEffect(() => { guard(api.adminOrganisations(token)).then(setOrgs).catch(() => {}); }, [token]);
  const orgValue = np.role === "analyst" ? "CheckAm" : orgPick === "__other" ? (np.role === "operator" ? `Other: ${orgOther.trim()}` : orgOther.trim()) : orgPick;
  const [editing, setEditing] = useState<string | null>(null);
  const [ed, setEd] = useState({ name: "", org: "", password: "" });
  const load = () => {
    guard(api.adminOverview(token)).then((x) => { setOv(x); setForm(x.settings); }).catch(() => setMsg("Could not load. Are you signed in as the administrator?"));
    guard(api.adminAlerts(token)).then((x) => setAlerts(x.alerts)).catch(() => {});
    guard(api.adminAnalysts(token)).then((x) => setPeople(x.analysts)).catch(() => {});
  };
  useEffect(load, [token]);
  const say = (m: string) => { setMsg(m); notify(m); };
  const saveSettings = () => guard(api.adminSettings(token, form)).then(() => { say("Settings saved."); load(); }).catch((e) => say(e.message || "Could not save"));
  const dry = () => guard(api.adminRetention(token, true)).then(setPreview).catch((e) => say(e.message));
  const run = () => {
    if (!window.confirm("Archive and delete everything older than the keep period? This cannot be undone, apart from the compressed archive.")) return;
    guard(api.adminRetention(token, false)).then((r) => { say(`Cleanup done: ${r.archived ?? 0} checks archived, ${r.deleted?.checks ?? 0} removed.`); setPreview(null); load(); }).catch((e) => say(e.message));
  };
  const retract = (a: any) => {
    const reason = window.prompt(`Why take down "${a.title}"? (kept in the admin log)`, "");
    if (reason === null) return;
    guard(api.adminRetract(token, a.id, reason)).then(() => { say("Alert taken off the public page. The signed record is kept."); load(); }).catch((e) => say(e.message));
  };
  const restore = (a: any) => guard(api.adminRestore(token, a.id)).then(() => { say("Alert is public again."); load(); }).catch((e) => say(e.message));
  const del = () => {
    if (!window.confirm(`Delete check ${delId} everywhere (database, signed answer, review flags, campaign graph)?`)) return;
    guard(api.adminDeleteCheck(token, delId.trim())).then((r) => { say(`Deleted: ${r.checks} check, ${r.receipts} signed answer, ${r.flags} flags.`); setDelId(""); load(); }).catch((e) => say(e.message || "Could not delete"));
  };
  const addPerson = () => guard(api.adminAddAnalyst(token, { ...np, org: orgValue })).then((r: any) => { setShown({ email: np.email, code: r.setup_code }); say(`Account created for ${np.email}. Hand over the set-up code shown below: it appears only once.`); setNp({ email: "", name: "", org: "", password: "", role: "analyst" }); load(); }).catch((e) => say(e.message || "Could not create the account (password needs 12 characters or more)"));
  const saveEdit = (email: string) => {
    const body: Record<string, string> = { email, name: ed.name, org: ed.org };
    if (ed.password) body.password = ed.password;
    guard(api.adminUpdateAnalyst(token, body)).then(() => { say(ed.password ? `Updated ${email} and changed the password.` : `Updated ${email}.`); setEditing(null); load(); }).catch((e) => say(e.message || "Could not update (a new password needs 12 characters or more)."));
  };
  const [shown, setShown] = useState<{ email: string; code: string; reset?: boolean } | null>(null);
  const [vt, setVt] = useState({ token: "", reason: "" });
  const [revealed, setRevealed] = useState<{ kind: string; value: string } | null>(null);
  const resetCode = (email: string) => {
    if (!window.confirm(`Issue a password reset code for ${email}? It works once, lasts one day, and the person also needs their authenticator.`)) return;
    guard(api.adminResetCode(token, email)).then((r) => { setShown({ email, code: r.reset_code, reset: true }); say("Reset code issued. It appears only once."); }).catch((e) => say(e.message || "Could not issue a code."));
  };
  const newCode = (email: string) => {
    if (!window.confirm(`Issue a new set-up code for ${email}? Their current phone stops working at once.`)) return;
    guard(api.adminSetupCode(token, email)).then((r) => { setShown({ email, code: r.setup_code }); say("New set-up code issued. It appears only once."); }).catch((e) => say(e.message || "Could not issue a code."));
  };
  const reveal = () => guard(api.adminVaultReveal(token, vt.token.trim(), vt.reason.trim())).then(setRevealed).catch((e) => { setRevealed(null); say(e.message || "Could not recover it."); });
  const removePerson = (email: string) => {
    if (!window.confirm(`Remove the account ${email}? They will no longer be able to sign in.`)) return;
    guard(api.adminRemoveAnalyst(token, email)).then(() => { say(`Removed ${email}.`); load(); }).catch((e) => say(e.message));
  };
  const download = async (name: string) => {
    const r = await fetch(`/admin/archive/${name}`, { headers: { Authorization: `Bearer ${token}` } });
    if (!r.ok) return say("Could not download that archive.");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await r.blob());
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  };
  if (!ov) return <p className="muted">{msg || "Loading administration…"}</p>;
  const c = ov.counts;
  return (
    <>
      <header className="pane-head"><h1>Administration</h1><p className="muted">Only this account can change retention, take alerts down or delete a check. Every action is written to the log at the bottom.</p></header>
      {msg && <p className="note" role="status">{msg}</p>}

      <section className="card wide">
        <h3>What is stored</h3>
        <div className="adm-tiles">
          {([["Saved checks", c.checks], ["Archived checks (counted)", c.archived_checks], ["Cached answers", c.answers_cached], ["Open review flags", c.flags_open],
            ["Published alerts", c.alerts], ["Taken down", c.alerts_hidden], ["Analyst accounts", c.analysts]] as [string, number][]).map(([k, v]) => (
            <div key={k}><b>{v}</b><span>{k}</span></div>
          ))}
        </div>
        <p className="muted small">Campaign graph: {ov.engine ? `${ov.engine.observations} observations, ${ov.engine.edges} links` : "not reachable"}.</p>
      </section>

      <section className="card wide">
        <h3>Retention</h3>
        <div className="adm-form">
          {SETTING_LABELS.map(([k, label, help]) => (
            <label key={k} className="field"><span>{label}</span>
              <input type="number" min={0} value={form[k] ?? ""} onChange={(e) => setForm({ ...form, [k]: Number(e.target.value) })} />
              <small className="muted">{help}</small></label>
          ))}
        </div>
        <div className="row">
          <button className="primary inline" title="Save the retention periods above" onClick={saveSettings}>Save settings</button>
          <button className="ghost" title="Shows what the cleanup would archive and delete, without changing anything" onClick={dry}>Preview the cleanup</button>
          <button className="ghost danger" title="Archives and deletes everything older than the keep period, now. It also runs by itself every day." onClick={run}>Run the cleanup now</button>
        </div>
        {preview && <p className="mono small">Would archive {preview.checks_due} checks. Would remove: {Object.entries(preview.would_delete).map(([k, v]) => `${v} ${k}`).join(", ")}. Nothing has changed yet.</p>}
        {ov.last_retention && <p className="muted small">Last cleanup {ov.last_retention.at?.slice(0, 16)} by {ov.last_retention.by}: {ov.last_retention.archived ?? 0} archived, {ov.last_retention.deleted?.checks ?? 0} removed.</p>}
        <h4>Archive files</h4>
        {ov.archive.length === 0 ? <p className="muted small">None yet.</p> : (
          <ul className="adm-list">{ov.archive.map((f: any) => (
            <li key={f.name}><span className="mono">{f.name}</span><span className="muted small">{(f.bytes / 1024).toFixed(1)} KB</span><button className="link small" onClick={() => download(f.name)}>Download</button></li>
          ))}</ul>
        )}
      </section>

      <section className="card wide">
        <h3>Published alerts</h3>
        <p className="muted small">Taking an alert down removes it from the public page. The signed record stays in the log, so the chain still verifies.</p>
        <ul className="adm-list">{alerts.map((a) => (
          <li key={a.id}>
            <span><b>{a.title}</b> <span className="muted small">{a.created.slice(0, 10)}{a.title_fr ? "" : " · no French title"}{a.hidden ? ` · taken down${a.reason ? `: ${a.reason}` : ""}` : ""}</span></span>
            {a.hidden ? <button className="link small" title="Show this alert on the public page again" onClick={() => restore(a)}>Restore</button> : <button className="link small" title="Remove this alert from the public page. The signed record stays." onClick={() => retract(a)}>Take down</button>}
          </li>
        ))}</ul>
      </section>

      <section className="card wide">
        <h3>Accounts</h3>
        <ul className="adm-list">{people.map((p) => (
          <li key={p.email} className="acct">
            <span><b>{p.name}</b> <span className="muted small">{p.email} · {p.org || "no organisation"} · {p.role}</span></span>
            <span className="acct-actions">
              <button className="link small" title="Change the name, the organisation or the password" onClick={() => { setEditing(editing === p.email ? null : p.email); setEd({ name: p.name, org: p.org || "", password: "" }); }}>{editing === p.email ? "Close" : "Edit"}</button>
              {p.role === "admin" ? <span className="muted small">set on the host</span> : <><button className="link small" title="Give this person a new set-up code for their authenticator. Use it when they lose their phone." onClick={() => newCode(p.email)}>New set-up code</button> <button className="link small" title="For a forgotten password: a one-time code the person uses together with their authenticator." onClick={() => resetCode(p.email)}>Reset password</button> <button className="link small" title="Remove this account. They can no longer sign in." onClick={() => removePerson(p.email)}>Remove</button></>}
            </span>
            {editing === p.email && (
              <div className="acct-edit">
                <label className="field"><span>Name</span><input value={ed.name} onChange={(e) => setEd({ ...ed, name: e.target.value })} /></label>
                <label className="field"><span>Organisation</span><input value={ed.org} onChange={(e) => setEd({ ...ed, org: e.target.value })} /></label>
                <label className="field"><span>New password (leave empty to keep the current one)</span><input type="password" value={ed.password} onChange={(e) => setEd({ ...ed, password: e.target.value })} autoComplete="new-password" /></label>
                <button className="primary inline" disabled={!ed.name || (ed.password.length > 0 && ed.password.length < 12)} onClick={() => saveEdit(p.email)}>Save changes</button>
                {ed.password.length > 0 && ed.password.length < 12 && <small className="muted">{ed.password.length} of 12 characters</small>}
              </div>
            )}
          </li>
        ))}</ul>
        <h4>Add an analyst</h4>
        <div className="adm-form">
          <label className="field"><span>Work email</span><input value={np.email} onChange={(e) => setNp({ ...np, email: e.target.value })} autoComplete="off" /></label>
          <label className="field"><span>Name</span><input value={np.name} onChange={(e) => setNp({ ...np, name: e.target.value })} /></label>
          <label className="field"><span>Kind of account</span>
            <select value={np.role} onChange={(e) => { setNp({ ...np, role: e.target.value }); setOrgPick(""); setOrgOther(""); }}>
              <option value="operator">Operator fraud team (sees only its own network)</option>
              <option value="regulator">Authority (sees every operator, can publish national alerts)</option>
              <option value="analyst">CheckAm desk analyst (sees and does everything except administration)</option>
            </select>
          </label>
          {np.role !== "analyst" && <label className="field"><span>{np.role === "operator" ? "Operator" : "Authority"}</span>
            <select value={orgPick} onChange={(e) => setOrgPick(e.target.value)}>
              <option value="">Choose…</option>
              {np.role === "operator" ? orgs?.operator.filter((o) => o.key !== "other").map((o) => <option key={o.key} value={o.name}>{o.name}</option>) : orgs?.regulator.map((o) => <option key={o} value={o}>{o}</option>)}
              <option value="__other">Other (type its name)</option>
            </select>
          </label>}
          {np.role !== "analyst" && orgPick === "__other" && <label className="field"><span>Name of the {np.role === "operator" ? "operator" : "authority"}</span><input value={orgOther} onChange={(e) => setOrgOther(e.target.value)} maxLength={60} /></label>}
          <label className="field"><span>Password (12 characters or more)</span><input type="password" value={np.password} onChange={(e) => setNp({ ...np, password: e.target.value })} autoComplete="new-password" /></label>
        </div>
        <button className="primary inline" disabled={!np.email || !np.name || np.password.length < 12 || (np.role !== "analyst" && (!orgPick || (orgPick === "__other" && orgOther.trim().length < 2)))} onClick={addPerson}>Create account</button>
        {shown && <div className="note-box" role="status"><p><b>{shown.reset ? "Password reset code" : "Set-up code"} for {shown.email}:</b> <span className="mono">{shown.code}</span></p><p className="muted small">{shown.reset ? "Give it to that person only, in person or by a call, never by email. It works once and expires after one day. They also need a code from their authenticator app, so the code alone is useless to anyone else. The old password and every open session stop working when they use it." : "Give it to that person only, by a different channel from the password. It is shown once, works once and expires after three days. Without it they cannot add the authenticator."}</p><button className="link small" onClick={() => setShown(null)}>Done, hide it</button></div>}
        {(!np.email || !np.name || np.password.length < 12) && <p className="muted small">{!np.email ? "Enter the work email." : !np.name ? "Enter the name." : `The password needs 12 characters or more (${np.password.length} so far).`}</p>}
      </section>

      <section className="card wide">
        <h3>Delete one check</h3>
        <p className="muted small">Removes it from the database, its signed answer, any review flags and the campaign graph.</p>
        <div className="row">
          <input value={delId} onChange={(e) => setDelId(e.target.value)} placeholder="C-1a2b3c4d" aria-label="Check id" />
          <button className="ghost danger" disabled={!/^C-[0-9a-f]{8,16}$/.test(delId.trim())} onClick={del}>Delete</button>
        </div>
      </section>

      <section className="card wide">
        <h3>Recover hidden details</h3>
        <p className="muted small">Messages are stored with emails, bank accounts, cards and identity numbers replaced by a token such as [EMAIL:1a2b3c4d]. The numbers that a scam message tells people to call or pay are kept encrypted under their CheckAm code (for example 677-abcdef). Use this only when it is really necessary, for example to follow a campaign tied to a scammer's number. A reason is required and every recovery is written to the administration log. Citizens' own numbers are never kept, so they cannot be recovered.</p>
        <label className="field"><span>Token</span><input value={vt.token} onChange={(e) => setVt({ ...vt, token: e.target.value })} placeholder="[EMAIL:1a2b3c4d] or 677-abcdef" /></label>
        <label className="field"><span>Reason (at least 15 characters)</span><input value={vt.reason} onChange={(e) => setVt({ ...vt, reason: e.target.value })} maxLength={300} /></label>
        <button className="ghost" disabled={!/^(\[(EMAIL|ACCOUNT|CARD|ID):[0-9a-f]{8}\]|\d{3}-[a-z]{6})$/.test(vt.token.trim()) || vt.reason.trim().length < 15} onClick={reveal}>Recover</button>
        {revealed && <p role="status"><b>{revealed.kind}:</b> <span className="mono">{revealed.value}</span></p>}
      </section>

      <section className="card wide">
        <h3>Administration log</h3>
        <ul className="adm-list">{ov.audit.map((a: any, i: number) => (
          <li key={i}><span className="mono small">{a.at.slice(0, 16)}</span><span>{a.who}</span><span><b>{a.action}</b> <span className="muted small">{a.detail}</span></span></li>
        ))}</ul>
      </section>
    </>
  );
}
