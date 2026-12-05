import { useEffect, useRef, useState } from "react";
import { loadOfflineModel, looksRisky } from "./offline";
import { api, streamCheck, MAX_SHOTS, type Card, type Context, type TraceLine, type PublicStats } from "./api";

// which of the six visible stages a live agent step belongs to
function phase(l: TraceLine): number {
  if (l.agent_name === "Intake") return 0;
  if (l.agent_name === "Planner") return 1;
  if (l.agent_name === "Investigator") {
    if (l.action === "genuine_twin") return 2;
    if (l.action.startsWith("world") || l.action === "campaign" || l.action === "model_judgement") return 3;
    return 1;
  }
  if (l.agent_name === "Critic") return 4;
  if (l.agent_name === "Reporter") return 5;
  return 0;
}
import { fill, plural, LANGS, pickLang, type Dict, type Lang } from "./i18n";
import VerdictReport from "./VerdictReport";
import Logo from "./Logo";
import Feedback from "./Feedback";
import { Microphone, SPEECH_LANG, type Speech } from "./voice";
import VoiceHelp, { type VoiceHelpState } from "./VoiceHelp";

// iPhones do not let a web app into the share sheet, so iPhone users share to Telegram and the bot instead
const isIOS = typeof navigator !== "undefined" && (/iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1));
const canPaste = typeof navigator !== "undefined" && !!navigator.clipboard?.readText;

type InstallEvent = Event & { prompt: () => Promise<void> };

function savedTheme(): "light" | "dark" | null {
  try {
    const saved = localStorage.getItem("checkam.theme");
    return saved === "light" || saved === "dark" ? saved : null;
  } catch { return null; }
}

function pickTheme(): "light" | "dark" {
  return savedTheme() ?? (window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light");
}

export default function Site() {
  const [lang, setLang] = useState<Lang>(pickLang);
  const [theme, setTheme] = useState<"light" | "dark">(pickTheme);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    // the phone status bar takes the page colour too
    document.querySelectorAll("meta[name=theme-color]").forEach((m) => m.setAttribute("content", theme === "light" ? "#f5f3ee" : "#090d14"));
  }, [theme]);
  useEffect(() => {
    // follow the phone's own setting until the person picks one
    const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
    const on = (e: MediaQueryListEvent) => { if (!savedTheme()) setTheme(e.matches ? "dark" : "light"); };
    mq?.addEventListener("change", on);
    return () => mq?.removeEventListener("change", on);
  }, []);
  const toggleTheme = () => {
    const next = theme === "light" ? "dark" : "light";
    try { localStorage.setItem("checkam.theme", next); } catch {}
    setTheme(next);
  };
  const t = LANGS[lang];
  const [install, setInstall] = useState<InstallEvent | null>(null);
  const [stats, setStats] = useState<PublicStats | null>(null);

  useEffect(() => {
    try { localStorage.setItem("checkam.lang", lang); } catch {}
    document.documentElement.lang = lang;
  }, [lang]);
  useEffect(() => {
    const on = (e: Event) => { e.preventDefault(); setInstall(e as InstallEvent); };
    window.addEventListener("beforeinstallprompt", on);
    api.publicStats().then(setStats).catch(() => {});
    return () => window.removeEventListener("beforeinstallprompt", on);
  }, []);

  // text shared from another app ("Share → CheckAm") arrives as ?text=
  const q = new URLSearchParams(location.search);
  const shared = (q.get("text") || q.get("title") || q.get("url") || "").trim();
  useEffect(() => { if (location.search) history.replaceState(null, "", location.pathname); }, []);
  const onPrivacy = location.pathname === "/privacy";
  useEffect(() => {
    if (location.pathname === "/" || onPrivacy) {
      document.title = onPrivacy ? `${t.privacy_title} · CheckAm` : t.meta_title;
      document.querySelector("meta[name=description]")?.setAttribute("content", t.meta_desc);
    }
  }, [lang, onPrivacy]);

  return (
    <div className="site">
      <a className="skip-link" href="#main">{t.skip}</a>
      <header className="masthead">
        <a className="brand" href="/" aria-label="CheckAm"><Logo /><span>Check<b>Am</b></span></a>
        <nav className="links">
          <a href="/#how">{t.nav_how}</a>
          <a href="/#alerts">{t.nav_alerts}</a>
        </nav>
        <Menu t={t} />
        <div className="actions">
          <button className="theme" onClick={toggleTheme} aria-label={theme === "light" ? t.aria_dark : t.aria_light}>{theme === "light" ? "☾" : "☀"}</button>
          <button className="lang" lang={lang === "en" ? "fr" : "en"} onClick={() => setLang(lang === "en" ? "fr" : "en")}>{t.lang}</button>
          {install && <button className="pill-btn" onClick={() => install.prompt()}>{t.install}</button>}
        </div>
      </header>

      <main id="main" tabIndex={-1}>
      {onPrivacy ? <PrivacyPage t={t} keep={stats?.retention?.keep_months ?? 24} archive={stats?.retention?.archive_months ?? 72} /> : (<>
        <Hero t={t} lang={lang} shared={shared} />
        <Stats t={t} stats={stats} />
        <RadarStrip t={t} radar={stats?.radar} />
        <How t={t} />
        <Alerts t={t} lang={lang} />
        <section className="duo single">
          <div className="panel install">
            <h2>{t.install_title}</h2>
            <p>{t.install_sub}</p>
            <div className="phone-steps"><span>SMS</span><i>→</i><span>{t.share_word}</span><i>→</i><span className="hl">CheckAm</span></div>
            {install ? <button className="primary" onClick={() => install.prompt()}>{t.install}</button> : <p className="muted small">{t.install_ios}</p>}
          </div>
        </section>
      </>)}
      </main>

      <footer className="foot">
        <div className="brand small"><Logo /><span>Check<b>Am</b></span></div>
        <p>{t.footer_data}</p>
        <p className="foot-links"><a href="/privacy">{t.privacy_title}</a> · <a href="/analyst">{t.footer_analysts}</a> · <Feedback lang={lang} /></p>
      </footer>
    </div>
  );
}

// the narrow-screen menu: closes on Escape (focus goes back to its button), on a tap outside, and after a link is chosen
function Menu({ t }: { t: Dict }) {
  const box = useRef<HTMLDetailsElement>(null);
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => { if (box.current && !box.current.contains(e.target as Node)) box.current.open = false; };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape" && box.current) { box.current.open = false; box.current.querySelector("summary")?.focus(); } };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("keydown", esc); };
  }, [open]);
  return (
    <details className="menu" ref={box} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary aria-label={t.nav_menu}><span aria-hidden>☰</span></summary>
      <div onClick={(e) => { if ((e.target as HTMLElement).closest("a") && box.current) box.current.open = false; }}>
        <a href="/#how">{t.nav_how}</a><a href="/#alerts">{t.nav_alerts}</a><a href="/privacy">{t.privacy_title}</a>
      </div>
    </details>
  );
}

function cleanContext(c: Context): Context {
  const out: Context = {};
  if (c.channel) out.channel = c.channel;
  if (c.relation) out.relation = c.relation;
  if (c.wants?.length) out.wants = c.wants;
  if (c.dictated) out.dictated = true;
  return out;
}

function Hero({ t, lang, shared }: { t: Dict; lang: Lang; shared: string }) {
  const [text, setText] = useState(shared);
  const [sender, setSender] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState<TraceLine[]>([]);
  const [card, setCard] = useState<Card | null>(null);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [hint, setHint] = useState<"risky" | "clear" | null>(null);  // the phone-only hint, shown when the server cannot be reached
  const [ctx, setCtx] = useState<Context>({});
  const [listening, setListening] = useState(false);
  const [voiceMsg, setVoiceMsg] = useState("");
  const [speech, setSpeech] = useState<Speech>(lang);  // the language the person speaks, which may differ from the site's
  const [voiceHelp, setVoiceHelp] = useState<VoiceHelpState | null>(null);
  useEffect(() => { loadOfflineModel(); }, []);  // fetched once; the service worker keeps it for the next time with no signal
  const recog = useRef<{ stop: () => void } | null>(null);
  const top = useRef<HTMLElement>(null);
  const box = useRef<HTMLTextAreaElement>(null);
  const [refocus, setRefocus] = useState(false);
  // "Check another" brings the person back to an empty message box, not to the top of the page
  useEffect(() => { if (refocus && !card) { box.current?.focus(); setRefocus(false); } }, [refocus, card]);
  const step = live.reduce((s, l) => Math.max(s, phase(l)), 0);
  const last = live[live.length - 1];
  const [secs, setSecs] = useState(0);
  useEffect(() => {
    if (!busy) { setSecs(0); return; }
    const t0 = Date.now();
    const id = window.setInterval(() => setSecs(Math.floor((Date.now() - t0) / 1000)), 1000);
    return () => window.clearInterval(id);
  }, [busy]);
  // the verdict is decided before the explanation is written; show it the moment it exists
  // the waiting view only shows what the server has really reported: the stage it is in, the latest step it names, and how many it has taken
  const acts = t.acts as Record<string, string>;
  const who = t.agents as Record<string, string>;
  const latest = [...live].reverse().find((l) => acts[l.action] && who[l.agent_name] && l.action !== "card");
  const stage = t.steps[Math.min(step, t.steps.length - 1)];
  const gate = live.find((l) => l.action === "verdict_gate");
  const early = gate ? (() => { try { return JSON.parse(gate.output_summary || "{}").verdict as string; } catch { return ""; } })() : "";

  // dictate the story in your own words: the browser turns speech into text, which is checked like a pasted message.
  // The microphone is asked for from the tap itself, so the browser shows its own prompt; every way it can fail says
  // so on screen with the steps that fix it for this kind of phone: a silent button is worse than no button
  async function dictate() {
    if (listening) { recog.current?.stop(); return; }
    setVoiceMsg("");
    setVoiceHelp(null);
    if (Microphone.inApp()) { setVoiceHelp({ kind: "inapp", detail: "" }); return; }
    const R = (window as unknown as { SpeechRecognition?: new () => any; webkitSpeechRecognition?: new () => any }).SpeechRecognition
      ?? (window as unknown as { webkitSpeechRecognition?: new () => any }).webkitSpeechRecognition;
    if (!R) { setVoiceMsg(t.voice_unsupported); return; }
    let heard = false;
    let failed = false;
    const r = new R();
    r.lang = SPEECH_LANG[speech];
    r.interimResults = false;
    r.continuous = false;
    r.onstart = () => setVoiceMsg(t.voice_listening);
    r.onresult = (e: any) => {
      const said = Array.from(e.results as ArrayLike<any>).slice(e.resultIndex).map((x: any) => x[0].transcript).join(" ").trim();
      if (said) { heard = true; setCtx((c) => ({ ...c, dictated: true })); setText((was) => (was ? was + " " : "") + said); }
    };
    r.onerror = (e: any) => {
      failed = true;
      const code = String(e?.error ?? "");
      setListening(false);
      if (code === "not-allowed") {
        // the browser's own prompt is the first thing that should appear; only when it refused do we look at why
        setVoiceMsg("");
        void Microphone.probe().then((mic) => {
          if (mic.kind === "nomic") setVoiceMsg(t.voice_nomic);
          else if (mic.kind === "ok") setVoiceHelp({ kind: "service", detail: "speech recognition: not-allowed, microphone itself allowed" });
          else setVoiceHelp({ kind: mic.kind === "unknown" ? "phone" : (mic.kind as "policy" | "site" | "phone" | "busy"), detail: `${mic.error || "NotAllowedError"}, site setting ${mic.siteState}${mic.policyAllows === false ? ", page policy blocks it" : ""}` });
        });
        return;
      }
      if (code === "service-not-allowed") { setVoiceHelp({ kind: "service", detail: "speech recognition: service-not-allowed" }); setVoiceMsg(""); return; }
      setVoiceMsg(code === "no-speech" ? t.voice_nospeech : code === "audio-capture" ? t.voice_nomic : code === "network" ? t.voice_network : code === "aborted" ? "" : t.voice_failed);
    };
    r.onend = () => {
      setListening(false);
      if (!heard && !failed) setVoiceMsg(t.voice_nospeech);
      else if (heard) setVoiceMsg(speech === "pcm" ? t.voice_pidgin_note : t.voice_done);
    };
    recog.current = r;
    setListening(true);
    try { r.start(); } catch { setListening(false); setVoiceMsg(t.voice_failed); }
  }
  const canDictate = typeof window !== "undefined" && !!((window as any).SpeechRecognition || (window as any).webkitSpeechRecognition);

  async function go(who = sender, body = text) {
    if (!body.trim() && !files.length) return;
    setBusy(true);
    setErr("");
    setNote("");  // an older note never stays beside a new check
    setHint(null);
    setLive([]);
    try {
      const c = await streamCheck({ text: body, sender: who, language: lang, files, context: cleanContext(ctx) }, (l) => setLive((x) => [...x, l]));
      if (c.nothing) { setErr(""); setNote(c.error ?? ""); }  // a greeting is not a failure
      else if (c.error) setErr(c.error);
      else { setNote(""); setCard(c); }
      top.current?.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    } catch (e) {
      // only a request that never reached the server (no signal, server down) gets the phone-only hint; a refusal from the server does not
      const unreachable = e instanceof TypeError || !navigator.onLine;
      const m = unreachable && body.trim() ? await loadOfflineModel() : null;
      if (m) { setErr(t.offline_no_server); setHint(looksRisky(m, body) ? "risky" : "clear"); }
      else setErr(t.error);
    } finally {
      setBusy(false);
      setCtx((c) => (c.dictated ? { ...c, dictated: undefined } : c));  // the next message is typed again until it is dictated
    }
  }

  if (card) {
    return (
      <section className="hero report-wrap" ref={top} id="check">
        <VerdictReport card={card} t={t} onAgain={() => { setCard(null); setText(""); setSender(""); setFiles([]); setRefocus(true); }}
          askSender={card.ask_sender && !sender.trim() ? (who) => { setSender(who); setCard(null); go(who); } : undefined}
          // the person's answer goes back to the agents with the message, so they judge both together
          followUp={(a) => { const more = `${text}

${t.followup_prefix} ${a})`; setText(more); setCard(null); go(sender, more); }} />
      </section>
    );
  }

  return (
    <section className="hero" ref={top} id="check">
      <div className="hero-copy">
        <p className="eyebrow"><span className="dot" />{t.eyebrow}</p>
        <h1>{t.hero_1}<br /><em>{t.hero_2}</em></h1>
        <p className="lede">{t.hero_sub}</p>
      </div>

      <div className={`console ${busy ? "busy" : ""}`} aria-busy={busy}>
        <div className="console-bar"><span /><span /><span /><code>checkam://check</code></div>
        <div className="field">
          <label className="field-label" htmlFor="message-box">{t.paste_label}</label>
          <textarea id="message-box" ref={box} value={text} onChange={(e) => setText(e.target.value)} placeholder={t.paste_placeholder} rows={6} maxLength={4000} disabled={busy} />
        </div>
        {/* the tools sit outside the label so a press never also clicks the text box, and they flow to the width they are given */}
        {(canPaste || canDictate) && (
          <div className="tools" role="group" aria-label={t.paste_label}>
            {canPaste && <button type="button" className="tool paste" disabled={busy} aria-label={t.paste_btn}
              onClick={() => { navigator.clipboard.readText().then((s) => s.trim() && setText(s.slice(0, 4000))).catch(() => setVoiceMsg(t.paste_blocked)); }}>
              <svg viewBox="0 0 24 24" aria-hidden><path d="M9 4h6v3H9z M7 5H5v15h14V5h-2" /></svg><span>{t.paste_btn}</span></button>}
            {canDictate && <button type="button" className={listening ? "tool mic on" : "tool mic"} disabled={busy} aria-pressed={listening}
              onClick={() => { void dictate(); }}>
              <svg viewBox="0 0 24 24" aria-hidden><path d="M12 3a3 3 0 0 1 3 3v6a3 3 0 0 1-6 0V6a3 3 0 0 1 3-3z M5 11a7 7 0 0 0 14 0 M12 18v3" /></svg>
              <span>{listening ? t.voice_stop : t.voice_start}</span></button>}
            {canDictate && <div className="seg" role="group" aria-label={t.voice_language}>
              {([["en", "EN"], ["fr", "FR"], ["pcm", t.voice_pidgin]] as [Speech, string][]).map(([l, label]) => (
                <button key={l} type="button" aria-pressed={speech === l} className={speech === l ? "on" : ""} disabled={busy || listening}
                  onClick={() => setSpeech(l)}>{label}</button>
              ))}
            </div>}
          </div>
        )}
        {voiceHelp && <VoiceHelp t={t} help={voiceHelp} retry={() => { setVoiceHelp(null); void dictate(); }} close={() => setVoiceHelp(null)} />}
        {(voiceMsg || !canDictate) && <p className="voice-msg" role="status" aria-live="polite">{voiceMsg || t.voice_hint}</p>}
        <div className="row">
          <label className="field grow">
            <span>{t.sender_label}</span>
            <input value={sender} onChange={(e) => setSender(e.target.value)} placeholder={t.sender_placeholder} disabled={busy} />
          </label>
          <label className="file">
            {/* each pick adds to the list: a long chat is several screenshots, read in the order they were added */}
            <input type="file" accept="image/*" multiple className="sr-only" disabled={busy}
              onChange={(e) => { const picked = Array.from(e.target.files ?? []); e.target.value = ""; const all = [...files, ...picked]; if (all.length > MAX_SHOTS) setNote(fill(t.shots_limit, { n: MAX_SHOTS })); setFiles(all.slice(0, MAX_SHOTS)); }} />
            <svg viewBox="0 0 24 24" aria-hidden><path d="M4 7h3l2-2h6l2 2h3v12H4z M12 17a4 4 0 1 0 0-8 4 4 0 0 0 0 8z" /></svg>
            {files.length ? plural(t, "screenshots_n", files.length) : t.screenshot}
          </label>
        </div>
        {files.length > 0 && (
          <ul className="shots">
            {files.map((f, i) => (
              <li key={`${f.name}-${f.lastModified}-${i}`}><Thumb file={f} n={i + 1} />
                <button type="button" className="link" disabled={busy} aria-label={`${t.remove} ${i + 1}`} onClick={() => setFiles((had) => had.filter((_, j) => j !== i))}>{t.remove}</button></li>
            ))}
          </ul>
        )}

        {!busy && (
          <details className="context">
            <summary>{t.ctx_title}</summary>
            {([["channel", ["sms", "whatsapp", "call", "voice_note", "social", "email", "in_person"]],
               ["relation", ["stranger", "claims_known", "known", "organisation"]]] as [keyof Context, string[]][]).map(([k, opts]) => (
              <div key={k} className="ctx-group"><b>{t[`ctx_${k}` as keyof Dict] as string}</b>
                <div className="chips">{opts.map((o) => (
                  <button key={o} type="button" aria-pressed={ctx[k] === o} className={ctx[k] === o ? "chip on" : "chip"} onClick={() => setCtx((c) => ({ ...c, [k]: c[k] === o ? undefined : o }))}>{t[`ctx_${k}_${o}` as keyof Dict] as string}</button>
                ))}</div></div>
            ))}
            <div className="ctx-group"><b>{t.ctx_wants}</b>
              <div className="chips">{["money", "code", "link", "call", "documents"].map((o) => (
                <button key={o} type="button" aria-pressed={!!ctx.wants?.includes(o)} className={ctx.wants?.includes(o) ? "chip on" : "chip"}
                  onClick={() => setCtx((c) => ({ ...c, wants: c.wants?.includes(o) ? c.wants.filter((x) => x !== o) : [...(c.wants ?? []), o] }))}>{t[`ctx_wants_${o}` as keyof Dict] as string}</button>
              ))}</div></div>
          </details>
        )}

        {busy ? (
          <div className="live">
            <ol className="pipeline">
              {t.steps.map((s, i) => <li key={s} className={i < step ? "done" : i === step ? "now" : ""} aria-current={i === step ? "step" : undefined}><i aria-hidden />{s}<span className="sr-only">{i < step ? ` (${t.wait_done})` : i === step ? ` (${t.working})` : ""}</span></li>)}
            </ol>
            {/* the bar is the share of stages the server has finished; before its first report it only shows that we are waiting */}
            <div className={live.length ? "wait-bar" : "wait-bar idle"} aria-hidden><i style={{ width: live.length ? `${Math.round((step / t.steps.length) * 100)}%` : undefined }} /></div>
            <p className="ticker" aria-hidden>
              {latest
                ? <><span>{fill(t.wait_latest, { agent: who[latest.agent_name], act: acts[latest.action] })}</span><small>{plural(t, "steps_done", live.length)}</small></>
                : <span>{t.wait_sending}</span>}
            </p>
            <p className="wait-note">{secs >= 25 ? t.wait_long : t.wait_usual} <span className="wait-secs">{fill(t.wait_secs, { n: secs })}</span></p>
            {early && (
              <p className={`early ${early}`} role="status"><b>{t[`verdict_${early}` as keyof Dict] as string}</b> <span>{t.writing_explanation}</span></p>
            )}
          </div>
        ) : (
          <button className="primary" disabled={!text.trim() && !files.length} onClick={() => go()}>{t.check}<span aria-hidden>→</span></button>
        )}
        <p className="sr-only" role="status">{busy ? stage : ""}</p>
        {err && <p className="error" role="alert">{err}</p>}
        {hint && <p className="quick-hint" role="status">{hint === "risky" ? t.offline_hint_risky : t.offline_hint_clear}</p>}
        {note && <p className="note" role="status">{note}</p>}
        <p className="privacy"><svg viewBox="0 0 24 24" aria-hidden><path d="M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6z" /></svg>{t.privacy}</p>
        {isIOS && (
          // Apple keeps web apps out of the share menu; a one-time Shortcut puts CheckAm there for every app
          <details className="ios-hint">
            <summary>{t.ios_share_title}</summary>
            <ol>{t.ios_share_steps.map((s) => <li key={s}>{s}</li>)}</ol>
            <p>{t.ios_share_other} <a href="https://t.me/checkam_bot" target="_blank" rel="noopener">@checkam_bot</a>.</p>
          </details>
        )}
      </div>
    </section>
  );
}

// what is going round this week, from people's own checks: warn before it reaches you
function RadarStrip({ t, radar }: { t: Dict; radar?: PublicStats["radar"] }) {
  if (!radar || !radar.top.length) return null;
  const max = Math.max(...radar.top.map((r) => r.n));
  const names = t.schemes as Record<string, string>;
  return (
    <section className="radar" aria-labelledby="radar-h">
      <div className="radar-head">
        <span className="pulse" aria-hidden />
        <h2 id="radar-h">{t.radar_title}</h2>
        <small>{fill(t.radar_sub, { n: radar.flagged, days: radar.days })}</small>
      </div>
      <ol>
        {radar.top.map((r) => (
          <li key={r.scheme}>
            <span className="radar-name">{names[r.scheme] ?? r.scheme}</span>
            <i style={{ width: `${Math.max(8, (100 * r.n) / max)}%` }} />
            <b>{r.n}</b>
          </li>
        ))}
      </ol>
    </section>
  );
}

function Stats({ t, stats }: { t: Dict; stats: { checks: number; flagged: number } | null }) {
  return (
    <section className="stats">
      <div><b>{stats ? stats.checks.toLocaleString() : "–"}</b><span>{t.stat_checks}</span></div>
      <div><b>{stats ? stats.flagged.toLocaleString() : "–"}</b><span>{t.stat_flagged}</span></div>
      <div><b>220</b><span>{t.stat_reports}</span></div>
    </section>
  );
}

function Thumb({ file, n }: { file: File; n: number }) {
  const [url, setUrl] = useState("");
  useEffect(() => { const u = URL.createObjectURL(file); setUrl(u); return () => URL.revokeObjectURL(u); }, [file]);
  return <>{url ? <img src={url} alt="" /> : <b>{n}</b>}<span>{file.name.slice(0, 22)}</span></>;
}

function How({ t }: { t: Dict }) {
  return (
    <section className="how" id="how">
      <h2>{t.nav_how}</h2>
      <p className="lede">{t.how_sub}</p>
      <ol className="steps3">
        {([1, 2, 3] as const).map((n) => (
          <li key={n}>
            <span className="n">0{n}</span>
            <h3>{t[`how_${n}_t` as keyof Dict] as string}</h3>
            <p>{t[`how_${n}_d` as keyof Dict] as string}</p>
          </li>
        ))}
      </ol>
    </section>
  );
}

function PrivacyPage({ t, keep, archive }: { t: Dict; keep: number; archive: number }) {
  const parts = [1, 2, 3, 4, 5, 6, 7] as const;
  return (
    <section className="legal">
      <h1>{t.privacy_title}</h1>
      <p className="lede">{t.privacy_intro}</p>
      {parts.map((n) => (
        <div key={n}>
          <h2>{t[`privacy_h${n}` as keyof Dict] as string}</h2>
          <p>{fill((n === 4 && archive === 0 ? t.privacy_p4_none : t[`privacy_p${n}` as keyof Dict]) as string, { keep, archive, years: Math.round(archive / 12) })}</p>
        </div>
      ))}
      <p><a className="ghost" href="/">{t.privacy_back}</a></p>
    </section>
  );
}

function Alerts({ t, lang }: { t: Dict; lang: Lang }) {
  const [alerts, setAlerts] = useState<any[] | null>(null);
  useEffect(() => { api.alerts().then((r) => setAlerts(r.alerts)).catch(() => setAlerts([])); }, []);
  const body = (a: any) => (lang === "fr" && a.body_fr) || a.body_en;
  return (
    <section className="alerts" id="alerts">
      <h2>{t.alerts_title}</h2>
      <p className="lede">{t.alerts_sub}</p>
      {alerts?.length === 0 && <p className="muted">{t.alerts_empty}</p>}
      <div className="alert-grid">
        {alerts?.filter((a, i, all) => !a.campaign_id || all.findIndex((b) => b.campaign_id === a.campaign_id) === i).slice(0, 6).map((a) => (
          <article key={a.id} className="alert">
            <header><time>{a.created.slice(0, 10)}</time>{a.signature ? <span className="sig" title={a.signature}>✓ {t.verified}</span> : <span className="unsig">{t.not_signed}</span>}</header>
            <h3>{(lang === "fr" && a.title_fr) || a.title}</h3>
            <p>{body(a)}</p>
            {a.numbers?.length > 0 && <footer>{a.numbers.map((n: string) => <code key={n}>{n}</code>)}</footer>}
          </article>
        ))}
      </div>
    </section>
  );
}

export { fill };
