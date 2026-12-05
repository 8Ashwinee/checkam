import { useEffect, useRef, useState } from "react";
import { api } from "./api";
import type { Lang } from "./i18n";

const T = {
  en: {
    open: "Send feedback", title: "Tell us what to fix or improve", kind: "What is it about?",
    kinds: { idea: "An idea", bug: "Something is broken", wrong_answer: "A wrong answer", other: "Something else" },
    message: "Your message", ph: "Say it the way you would tell a friend. What did you expect, and what happened?",
    contact: "Your email, if you want an answer (optional)", contactNote: "We use it only to reply to this note and delete it once the note is handled.", badEmail: "That does not look like an email address.", shot: "Add a screenshot (optional)",
    warn: "A screenshot can show names, numbers or messages. Hide anything private before you send it.",
    send: "Send", sending: "Sending…", close: "Close", thanks: "Thank you. Your note reached the team.",
    fail: "Could not send. Check your connection and try again.", short: "Please write a few more words.", remove: "Remove screenshot",
  },
  fr: {
    open: "Envoyer un avis", title: "Dites-nous quoi corriger ou améliorer", kind: "De quoi s'agit-il ?",
    kinds: { idea: "Une idée", bug: "Quelque chose ne marche pas", wrong_answer: "Une mauvaise réponse", other: "Autre chose" },
    message: "Votre message", ph: "Dites-le comme à un ami. Qu'attendiez-vous, et que s'est-il passé ?",
    contact: "Votre e-mail, si vous voulez une réponse (facultatif)", contactNote: "Nous l'utilisons seulement pour répondre à ce message et le supprimons une fois le message traité.", badEmail: "Cette adresse e-mail ne semble pas valide.", shot: "Ajouter une capture d'écran (facultatif)",
    warn: "Une capture d'écran peut montrer des noms, des numéros ou des messages. Cachez ce qui est privé avant d'envoyer.",
    send: "Envoyer", sending: "Envoi…", close: "Fermer", thanks: "Merci. Votre message est bien arrivé à l'équipe.",
    fail: "Envoi impossible. Vérifiez votre connexion et réessayez.", short: "Écrivez encore quelques mots, s'il vous plaît.", remove: "Retirer la capture",
  },
} as const;

// shrinks the screenshot in the browser so a phone photo never hits the size limit; returns bare base64
async function shrink(file: File): Promise<string> {
  const bmp = await createImageBitmap(file);
  const k = Math.min(1, 1280 / Math.max(bmp.width, bmp.height));
  const c = document.createElement("canvas");
  c.width = Math.round(bmp.width * k);
  c.height = Math.round(bmp.height * k);
  c.getContext("2d")!.drawImage(bmp, 0, 0, c.width, c.height);
  return c.toDataURL("image/jpeg", 0.8).split(",")[1];
}

export default function Feedback({ lang }: { lang: Lang }) {
  const t = T[lang];
  const [on, setOn] = useState(false);
  const [kind, setKind] = useState("idea");
  const [message, setMessage] = useState("");
  const [contact, setContact] = useState("");
  const [shot, setShot] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [sent, setSent] = useState(false);
  const area = useRef<HTMLTextAreaElement>(null);
  useEffect(() => { if (on) area.current?.focus(); }, [on]);
  useEffect(() => {
    if (!on) return;
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") setOn(false); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [on]);
  const pick = async (f?: File) => {
    if (!f) return;
    try { setShot(await shrink(f)); setMsg(""); } catch { setMsg(t.fail); }
  };
  const submit = async () => {
    if (message.trim().length < 5) { setMsg(t.short); return; }
    if (contact.trim() && !/^[^@\s]+@[^@\s]+\.[^@\s.]{2,}$/.test(contact.trim())) { setMsg(t.badEmail); return; }
    setBusy(true); setMsg("");
    try {
      await api.sendFeedback({
        kind, message: message.trim(), contact: contact.trim(), page: location.pathname.slice(0, 80),
        device: `${innerWidth}x${innerHeight}, ${navigator.language}, ${navigator.userAgent.slice(0, 90)}`.slice(0, 160), image_b64: shot,
      });
      setSent(true); setMessage(""); setShot(""); setContact("");
    } catch { setMsg(t.fail); }
    setBusy(false);
  };
  return (
    <>
      <button type="button" className="fb-open" onClick={() => { setSent(false); setOn(true); }}>{t.open}</button>
      {on && (
        <div className="fb-back" onClick={(e) => { if (e.target === e.currentTarget) setOn(false); }}>
          <div className="fb-box" role="dialog" aria-modal="true" aria-labelledby="fb-title">
            <h2 id="fb-title">{t.title}</h2>
            {sent ? (
              <>
                <p role="status">{t.thanks}</p>
                <div className="fb-row"><button type="button" className="fb-btn" onClick={() => setOn(false)}>{t.close}</button></div>
              </>
            ) : (
              <>
                <label>{t.kind}
                  <select value={kind} onChange={(e) => setKind(e.target.value)}>
                    {Object.entries(t.kinds).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                  </select>
                </label>
                <label>{t.message}
                  <textarea ref={area} rows={5} maxLength={1500} value={message} placeholder={t.ph} onChange={(e) => setMessage(e.target.value)} />
                </label>
                <label>{t.contact}
                  <input type="email" inputMode="email" maxLength={120} value={contact} onChange={(e) => setContact(e.target.value)} autoComplete="email" />
                </label>
                <p className="muted small">{t.contactNote}</p>
                <label>{t.shot}
                  <input type="file" accept="image/png,image/jpeg,image/webp" onChange={(e) => pick(e.target.files?.[0])} />
                </label>
                <p className="muted small">{t.warn}</p>
                {shot && (
                  <p>
                    <img className="fb-thumb" alt="" src={`data:image/jpeg;base64,${shot}`} />{" "}
                    <button type="button" className="fb-open" onClick={() => setShot("")}>{t.remove}</button>
                  </p>
                )}
                {msg && <p role="alert" className="fb-err">{msg}</p>}
                <div className="fb-row">
                  <button type="button" className="fb-btn" disabled={busy} onClick={submit}>{busy ? t.sending : t.send}</button>
                  <button type="button" className="fb-btn ghost" onClick={() => setOn(false)}>{t.close}</button>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </>
  );
}
