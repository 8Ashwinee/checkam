// Dictation helpers. Phones differ a lot: some never show the microphone prompt, some block it at the phone level while the
// site setting still says "ask", some only reach the speech service inside Chrome. The Microphone class finds out which of
// these it is, so the person always gets the help that fits, and support gets the technical detail.

export type Speech = "en" | "fr" | "pcm";
export type Env = "android" | "ios" | "desktop";

// Pidgin has no recogniser of its own in any browser. Nigerian English is the closest locale browsers offer; it only
// changes how the sound is heard, and the person can correct the words before checking
export const SPEECH_LANG: Record<Speech, string> = { en: "en-GB", fr: "fr-FR", pcm: "en-NG" };

// what stands in the way of the microphone, from most to least specific
export type MicKind = "ok" | "inapp" | "policy" | "site" | "phone" | "nomic" | "busy" | "unknown";

export type MicReport = {
  kind: MicKind;
  error: string;      // the name the browser gave, for example NotAllowedError
  siteState: string;  // what the site setting says: prompt, granted, denied or unknown
  policyAllows: boolean | null;
};

type PermissionsPolicyLike = { allowsFeature?: (name: string) => boolean };

export class Microphone {
  static env(): Env {
    const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
    if (/Android/i.test(ua)) return "android";
    if (/iPhone|iPad|iPod/i.test(ua) || (/Macintosh/i.test(ua) && typeof navigator !== "undefined" && navigator.maxTouchPoints > 1)) return "ios";
    return "desktop";
  }

  // WhatsApp, Facebook, Instagram and similar open links in their own viewer, where the microphone prompt never appears
  static inApp(): boolean {
    const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
    return /FBAN|FBAV|FB_IAB|Instagram|WhatsApp|Line\/|MicroMessenger|TikTok|Snapchat|Telegram|; wv\)/i.test(ua);
  }

  // Does the page itself allow the microphone? False means the page was served with a header that forbids it.
  private static policyAllows(): boolean | null {
    const d = document as unknown as { permissionsPolicy?: PermissionsPolicyLike; featurePolicy?: PermissionsPolicyLike };
    const p = d.permissionsPolicy ?? d.featurePolicy;
    try { return p?.allowsFeature ? p.allowsFeature("microphone") : null; } catch { return null; }
  }

  // What the site setting says, without asking.
  private static async siteState(): Promise<string> {
    try {
      const nav = navigator as unknown as { permissions?: { query: (d: { name: string }) => Promise<{ state: string }> } };
      return nav.permissions ? (await nav.permissions.query({ name: "microphone" })).state : "unknown";
    } catch { return "unknown"; }
  }

  // Ask for the microphone from the tap itself, which is what makes the browser show its own prompt, and explain a refusal.
  static async probe(): Promise<MicReport> {
    if (Microphone.inApp()) return { kind: "inapp", error: "", siteState: "unknown", policyAllows: null };
    const policyAllows = Microphone.policyAllows();
    const md = navigator.mediaDevices;
    if (!md || !md.getUserMedia) return { kind: "unknown", error: "no mediaDevices", siteState: "unknown", policyAllows };
    try {
      const stream = await md.getUserMedia({ audio: true });
      stream.getTracks().forEach((t) => t.stop());
      return { kind: "ok", error: "", siteState: "granted", policyAllows };
    } catch (e) {
      const error = (e as { name?: string })?.name ?? "Error";
      const siteState = await Microphone.siteState();
      let kind: MicKind = "unknown";
      if (error === "NotAllowedError" || error === "SecurityError" || error === "PermissionDeniedError") {
        // the page forbids it, the person refused it for this site, or the phone does not let the browser use it at all
        kind = policyAllows === false ? "policy" : siteState === "denied" ? "site" : "phone";
      } else if (error === "NotFoundError" || error === "DevicesNotFoundError") kind = "nomic";
      else if (error === "NotReadableError" || error === "TrackStartError" || error === "AbortError") kind = "busy";
      return { kind, error, siteState, policyAllows };
    }
  }
}
