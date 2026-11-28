// Dictation helpers. Phones differ a lot: some never show the microphone prompt, some block it for good, some only reach
// the speech service inside Chrome. These helpers tell those cases apart so the person always gets the right help.

export type Speech = "en" | "fr" | "pcm";
export type Env = "android" | "ios" | "desktop";
export type MicState = "ok" | "denied" | "nomic" | "unknown";

// Pidgin has no recogniser of its own: Nigerian English is the closest one the browsers offer, and Pidgin is mostly heard right by it
export const SPEECH_LANG: Record<Speech, string> = { en: "en-GB", fr: "fr-FR", pcm: "en-NG" };

export function env(): Env {
  const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
  if (/Android/i.test(ua)) return "android";
  if (/iPhone|iPad|iPod/i.test(ua) || (/Macintosh/i.test(ua) && typeof navigator !== "undefined" && navigator.maxTouchPoints > 1)) return "ios";
  return "desktop";
}

// WhatsApp, Facebook, Instagram and similar open links in their own viewer, where the microphone prompt never appears
export function inApp(): boolean {
  const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
  return /FBAN|FBAV|FB_IAB|Instagram|WhatsApp|Line\/|MicroMessenger|TikTok|Snapchat|Telegram|; wv\)/i.test(ua);
}

// Ask for the microphone from the tap itself: this is what makes the browser show its prompt, and it tells a real "blocked" from every other failure
export async function askMic(): Promise<MicState> {
  try {
    const md = navigator.mediaDevices;
    if (!md || !md.getUserMedia) return "unknown";
    const stream = await md.getUserMedia({ audio: true });
    stream.getTracks().forEach((t) => t.stop());
    return "ok";
  } catch (e) {
    const name = (e as { name?: string })?.name ?? "";
    if (name === "NotAllowedError" || name === "SecurityError" || name === "PermissionDeniedError") return "denied";
    if (name === "NotFoundError" || name === "DevicesNotFoundError") return "nomic";
    return "unknown";
  }
}
