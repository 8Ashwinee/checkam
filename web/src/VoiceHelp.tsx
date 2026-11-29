import { Microphone } from "./voice";
import type { Dict } from "./i18n";

export type VoiceHelpState = { kind: "inapp" | "policy" | "site" | "phone" | "busy" | "service"; detail: string };

// The help shown when dictation cannot start: what is wrong, the steps that fix it on this kind of phone, a way to try again,
// and the technical detail a supporter needs.
export default function VoiceHelp({ t, help, retry, close }: { t: Dict; help: VoiceHelpState; retry: () => void; close: () => void }) {
  const env = Microphone.env();
  const pick = (a: string[], i: string[], d: string[]) => (env === "android" ? a : env === "ios" ? i : d);
  const parts: Record<VoiceHelpState["kind"], { title: string; text?: string; steps?: string[] }> = {
    inapp: { title: t.voice_inapp_title, text: t.voice_inapp },
    policy: { title: t.voice_policy_title, text: t.voice_policy },
    site: { title: t.voice_blocked_title, steps: pick(t.voice_steps_android, t.voice_steps_ios, t.voice_steps_desktop) },
    phone: { title: t.voice_phone_title, text: t.voice_phone_why, steps: pick(t.voice_steps_phone_android, t.voice_steps_phone_ios, t.voice_steps_phone_desktop) },
    busy: { title: t.voice_busy_title, text: t.voice_busy },
    service: { title: t.voice_service_title, text: t.voice_service },
  };
  const p = parts[help.kind];
  return (
    <div className="voice-help" role="alert">
      <b>{p.title}</b>
      {p.text && <p>{p.text}</p>}
      {p.steps && <ol>{p.steps.map((x, k) => <li key={k}>{x}</li>)}</ol>}
      {help.detail && <small className="muted">{t.voice_detail}: {help.detail}</small>}
      <div className="voice-help-actions">
        <button type="button" className="tool" onClick={retry}>{t.voice_retry}</button>
        <button type="button" className="tool" onClick={close}>{t.voice_close}</button>
      </div>
    </div>
  );
}
