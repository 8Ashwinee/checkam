import { useState } from "react";
import { api } from "./api";
import type { Dict } from "./i18n";

// "Give this message to improve CheckAm": the person agrees first, then says what the message really was. Nothing is sent without the yes.
export default function Contribute({ t, checkId }: { t: Dict; checkId: string }) {
  const [open, setOpen] = useState(false);
  const [agree, setAgree] = useState(false);
  const [done, setDone] = useState(false);
  const send = (label: string) => { api.contribute(checkId, label).then(() => setDone(true)).catch(() => setDone(true)); };
  if (done) return <p className="muted small contribute">{t.contrib_thanks}</p>;
  if (!open) return <div className="contribute"><button className="link small" onClick={() => setOpen(true)}>{t.contrib_open}</button></div>;
  return (
    <section className="contribute box" aria-labelledby="contrib-h">
      <b id="contrib-h">{t.contrib_title}</b>
      <p className="small">{t.contrib_text}</p>
      <label className="check"><input type="checkbox" checked={agree} onChange={(e) => setAgree(e.target.checked)} /><span>{t.contrib_agree}</span></label>
      <div className="row">
        <button className="ghost small" disabled={!agree} onClick={() => send("scam")}>{t.contrib_scam}</button>
        <button className="ghost small" disabled={!agree} onClick={() => send("genuine")}>{t.contrib_genuine}</button>
        <button className="ghost small" disabled={!agree} onClick={() => send("not_sure")}>{t.contrib_unsure}</button>
      </div>
    </section>
  );
}
