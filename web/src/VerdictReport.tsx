import Contribute from "./Contribute";
import { useEffect, useRef, useState } from "react";
import { api, type Card, type Evidence } from "./api";
import { fill, plural, type Dict } from "./i18n";

const TONE: Record<Card["verdict"], string> = { scam: "danger", suspicious: "caution", looks_genuine: "safe", cant_tell: "unsure" };

// evidence in words anyone can read; table names, ids and scores stay in the trace for analysts
function source(e: Evidence, t: Dict): string {
  const key = (e.table === "message" ? (e.id === "sender" ? "src_sender" : "src_route") : `src_${e.table}`) as keyof Dict;
  const label = (t[key] as string) || t.evidence;
  return e.table === "genuine_messages" && e.operator ? `${label} (${e.operator.toUpperCase()})` : label;
}

function plain(e: Evidence, t: Dict): string {
  if (e.table === "world_model") return plural(t, "n_linked", (e.count ?? 0) + 1);
  if (e.table === "genuine_messages") return e.text ? `"${e.text.slice(0, 140)}"` : "";
  if (e.table === "messages" || e.table === "nemotron") return e.detail ? `"${e.detail}"` : "";
  return e.detail ?? "";
}

export default function VerdictReport({ card, t, onAgain, askSender, followUp }: { card: Card; t: Dict; onAgain: () => void; askSender?: (who: string) => void; followUp?: (answer: string) => void }) {
  const [who, setWho] = useState("");
  const [answer, setAnswer] = useState("");
  const [flagOpen, setFlagOpen] = useState(false);
  const [flagged, setFlagged] = useState(false);
  const [flagNote, setFlagNote] = useState("");
  const [acted, setActed] = useState("");
  const [after, setAfter] = useState<string[]>([]);
  const [loadingAfter, setLoadingAfter] = useState(false);
  const titleRef = useRef<HTMLHeadingElement>(null);
  useEffect(() => { titleRef.current?.focus({ preventScroll: true }); }, []);   // the result is announced and keyboard users land on it
  const pickActed = (a: string) => {
    setActed(a);
    if (a === "nothing") { setAfter([]); return; }
    setLoadingAfter(true);
    const brands = ((card as unknown as { facts?: { brands?: string[] } }).facts?.brands) ?? [];
    api.afterAction({ acted: a, verdict: card.verdict, scheme: card.scheme ?? "", brands, why: card.why.map((w) => w.text), language: card.language })
      .then((r) => setAfter(r.steps)).catch(() => setAfter([])).finally(() => setLoadingAfter(false));
  };
  const sendFlag = (suggested: string) =>
    api.flag(card.check_id, suggested, flagNote).then(() => setFlagged(true)).catch(() => setFlagged(true));
  const label = (card.quiet ? t.verdict_quiet : t[`verdict_${card.verdict}` as keyof Dict]) as string;
  const twin = card.genuine_twin;
  const share = () => {
    // the signed answer travels with the warning, so the person receiving it can check it is real
    const msg = card.receipt ? `${fill(t.share_receipt, { verdict: label })} ${card.receipt.url}` : `${fill(t.share_text, { verdict: label })} ${location.origin}`;
    if (navigator.share) navigator.share({ text: msg }).catch(() => {});
    else window.open(`https://wa.me/?text=${encodeURIComponent(msg)}`, "_blank", "noopener");
  };
  return (
    <article className={`report ${card.quiet ? "unsure" : TONE[card.verdict]}`}>
      <header className="report-head">
        <div className="stamp"><span>{label}</span></div>
        {/* how much evidence stands behind the answer, in words: a percentage would claim a precision we have not measured */}
        <div className="meter">
          <i style={{ width: `${{ strong: 90, positive: 75, limited: 45, none: 20, quiet: 30 }[card.evidence_level ?? "limited"]}%` }} />
          <small>{t[`evidence_${card.evidence_level ?? "limited"}` as keyof Dict] as string}</small>
        </div>
      </header>

      <h1 className="report-title" tabIndex={-1} ref={titleRef}>{card.headline}</h1>
      <p className="report-explain">{card.explain}</p>
      {card.image_note && <p className="image-note" role="note">{card.image_note}</p>}
      {card.campaign && <p className="campaign"><span className="pulse" />{fill(t.campaign_badge, { n: card.campaign.size })}</p>}

      {askSender && (
        <form className="sheet ask" onSubmit={(e) => { e.preventDefault(); if (who.trim()) askSender(who.trim()); }}>
          <h2>{t.ask_sender_title}</h2>
          <p className="muted">{t.ask_sender_sub}</p>
          <div className="row">
            <input value={who} onChange={(e) => setWho(e.target.value)} maxLength={80} placeholder={t.sender_placeholder} aria-label={t.ask_sender_title} />
            <button className="primary inline" disabled={!who.trim()}>{t.check_again}</button>
          </div>
        </form>
      )}

      {followUp && card.questions && card.questions.length > 0 && (
        <form className="sheet ask" onSubmit={(e) => { e.preventDefault(); if (answer.trim()) followUp(answer.trim()); }}>
          <h2>{t.followup_title}</h2>
          <ul className="questions">{card.questions.map((q) => <li key={q}>{q}</li>)}</ul>
          <textarea value={answer} onChange={(e) => setAnswer(e.target.value)} rows={3} maxLength={1000} placeholder={t.followup_placeholder} aria-label={t.followup_title} />
          <button className="primary inline" disabled={!answer.trim()}>{t.check_again}</button>
        </form>
      )}

      <div className="report-grid">
        {card.why.length > 0 && (
          <section className="sheet why">
            <h2>{t.why}</h2>
            <ol>
              {card.why.map((w, i) => (
                <li key={i} className={w.weight}>
                  <p>{w.text}</p>
                  {w.evidence.length > 0 && (
                    <details>
                      <summary>{w.evidence.length} {w.evidence.length === 1 ? t.evidence_one : t.evidence_many}</summary>
                      <ul>{w.evidence.map((e, j) => <li key={j}><b>{source(e, t)}</b>{plain(e, t) ? <span> {plain(e, t)}</span> : null}</li>)}</ul>
                    </details>
                  )}
                </li>
              ))}
            </ol>
          </section>
        )}

        {card.verdict !== "looks_genuine" && !card.quiet && (
          <section className="sheet acted">
            <h2>{t.acted_q}</h2>
            <div className="chips">
              {(["nothing", "clicked", "code", "money", "documents", "installed"] as const).map((a) => (
                <button key={a} type="button" aria-pressed={acted === a} className={acted === a ? "chip on" : "chip"} onClick={() => pickActed(a)}>{t[`acted_${a}` as keyof Dict] as string}</button>
              ))}
            </div>
            {loadingAfter && <p className="muted small" role="status">{t.working_steps}</p>}
            {after.length > 0 && <ul className="do">{after.map((d) => <li key={d}>{d}</li>)}</ul>}
          </section>
        )}

        <section className="sheet steps">
          {after.length === 0 && <h2>{t.do_now}</h2>}
          {after.length === 0 && <ul className="do">{card.do_now.map((d) => <li key={d}>{d}</li>)}</ul>}
          {card.dont.length > 0 && (<><h2>{t.dont}</h2><ul className="dont">{card.dont.map((d) => <li key={d}>{d}</li>)}</ul></>)}
        </section>
      </div>

      {twin?.text && (
        <section className="sheet twin">
          <h2>{t.twin_title} <small>{twin.operator} · {twin.kind}</small></h2>
          <blockquote>{twin.text}</blockquote>
          {twin.only_in_yours && twin.only_in_yours.length > 0 && (
            <p className="diff"><span>{t.twin_only_yours}</span>{twin.only_in_yours.map((w) => <mark key={w}>{w}</mark>)}</p>
          )}
        </section>
      )}

      <footer className="report-actions">
        <button className="ghost" onClick={share}>{t.share}</button>
        {card.receipt && <a className="ghost" href={new URL(card.receipt.url).pathname} target="_blank" rel="noopener">{t.signed_answer}</a>}
        <button className="primary inline" onClick={onAgain}>{t.check_another}</button>
      </footer>
      {card.check_id && <Contribute t={t} checkId={card.check_id} />}
      {card.check_id && (
        <div className="flag">
          {flagged ? <p className="muted small">{t.flag_thanks}</p> : !flagOpen ? (
            <button className="link small" onClick={() => setFlagOpen(true)}>{t.flag_open}</button>
          ) : (
            <div className="flag-box">
              <p className="small">{t.flag_ask}</p>
              <input value={flagNote} onChange={(e) => setFlagNote(e.target.value)} maxLength={300} placeholder={t.flag_note} aria-label={t.flag_note} />
              <div className="row">
                <button className="ghost small" onClick={() => sendFlag("scam")}>{t.flag_is_scam}</button>
                <button className="ghost small" onClick={() => sendFlag("looks_genuine")}>{t.flag_is_genuine}</button>
                <button className="ghost small" onClick={() => sendFlag("not_sure")}>{t.flag_not_sure}</button>
              </div>
            </div>
          )}
        </div>
      )}
    </article>
  );
}
