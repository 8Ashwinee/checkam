"""Telegram bot: forward a message or a screenshot and get the same verdict as the app; talk to it and it
answers like a person would. Webhook mode, so it runs inside the API process on Render with no extra worker."""
import base64
import html
import re
import sys
import threading
import time
import traceback
from urllib.parse import quote

import httpx

from . import agents, assistant, claims, config, security

TOKEN = config.env("TELEGRAM_BOT_TOKEN")
SECRET = config.env("TELEGRAM_WEBHOOK_SECRET")
API = f"https://api.telegram.org/bot{TOKEN}"
_client = httpx.Client(timeout=30)
SITE = config.env("CHECKAM_PUBLIC_URL", "https://checkam.me")

LABEL = {
    "en": {"scam": "🔴 SCAM", "suspicious": "🟠 BE CAREFUL", "looks_genuine": "🟢 LOOKS GENUINE", "cant_tell": "⚪ NEED MORE DETAILS", "quiet": "⚪ NOTHING TO CHECK YET"},
    "fr": {"scam": "🔴 ARNAQUE", "suspicious": "🟠 PRUDENCE", "looks_genuine": "🟢 SEMBLE AUTHENTIQUE", "cant_tell": "⚪ IL FAUT PLUS DE DÉTAILS", "quiet": "⚪ RIEN À VÉRIFIER POUR L'INSTANT"},
}
EVIDENCE = {
    "en": {"strong": "strong evidence", "positive": "positive signs", "limited": "limited evidence, confirm at the source", "none": "not enough to judge", "quiet": "nothing risky in it"},
    "fr": {"strong": "preuves solides", "positive": "signes positifs", "limited": "preuves limitées, confirmez à la source", "none": "pas assez d'éléments", "quiet": "rien de risqué dedans"},
}
TEXT = {
    "en": {"start": "Hi, I'm CheckAm 🛡️\n\nForward me anything that feels like fraud (a message, a link, a phone number, a job or scholarship offer, a prize, a seller, a romance, a threat), send screenshots, or write what happened on a call or in person. "
                    "I compare it with real scam reports and official messages, then tell you what it is, why, and what to do. There is no sign-up and I do not keep your number.\n\nTry it: forward the last suspicious message you got.",
           "wait": "🔎 Checking…", "busy": "Too many checks from this chat. Try again in {s} s.",
           "why": "Why", "do": "What to do", "dont": "Don't", "error": "The check failed. Please try again in a minute.",
           "web": "🔏 Signed answer", "warn": "📣 Warn a friend", "share": "I checked this message with CheckAm: {v}. Check yours before you send money:",
           "who": "Who sent it? Reply with the name or number shown at the top of the message on your phone, and I'll check again.",
           "ask": "To decide, I need to know:", "reply": "Just reply here in your own words and I'll check again with your answer.",
           "seconds": "checked in {s} s", "more": "(What I can add:", "unsupported": "I cannot listen to voice notes or open files yet. Type or paste what was said, or send a screenshot of the message, and I will check it.", "again": "Seen before: same answer as {n} earlier check(s)",
           "stage": {"Intake": "📖 Reading your message", "Planner": "🧭 Choosing what to check", "Investigator": "🔍 Checking it against known scams",
                     "Critic": "⚖️ Weighing the evidence", "Reporter": "✍️ Writing your answer"},
           "after_title": "What to do now, since you already {did}", "thanks": "Thank you. An analyst will look at this.", "gone": "I no longer have that check.",
           "did": {"money": "sent money", "code": "gave a code", "documents": "sent your ID", "clicked": "opened the link", "installed": "installed an app"},
           "paid": "💸 I paid", "gavecode": "🔑 I gave a code", "sentid": "🪪 I sent my ID", "right": "👍 Right answer", "wrong": "👎 Wrong answer"},
    "fr": {"start": "Bonjour, je suis CheckAm 🛡️\n\nTransférez-moi tout ce qui ressemble à une fraude (message, lien, numéro de téléphone, offre d'emploi ou de bourse, gain, vendeur, relation, menace), envoyez des captures d'écran, ou écrivez ce qui s'est passé lors d'un appel ou en personne. "
                    "Je le compare à de vrais signalements et de vrais messages officiels, puis je vous dis ce que c'est, pourquoi, et quoi faire. Aucune inscription, et je ne garde pas votre numéro.\n\nEssayez : transférez le dernier message suspect que vous avez reçu.",
           "wait": "🔎 Vérification…", "busy": "Trop de vérifications depuis ce chat. Réessayez dans {s} s.",
           "why": "Pourquoi", "do": "Que faire", "dont": "À ne pas faire", "error": "La vérification a échoué. Réessayez dans une minute.",
           "web": "🔏 Réponse signée", "warn": "📣 Prévenir un proche", "share": "J'ai vérifié ce message avec CheckAm : {v}. Vérifiez les vôtres avant d'envoyer de l'argent :",
           "who": "Qui l'a envoyé ? Répondez avec le nom ou le numéro affiché en haut du message sur votre téléphone, et je vérifie à nouveau.",
           "ask": "Pour trancher, j'ai besoin de savoir :", "reply": "Répondez simplement ici avec vos mots et je vérifie à nouveau avec votre réponse.",
           "more": "(Ce que je peux ajouter :",
           "seconds": "vérifié en {s} s", "unsupported": "Je ne peux pas encore écouter les messages vocaux ni ouvrir les fichiers. Écrivez ou collez ce qui a été dit, ou envoyez des captures d'écran du message, et je vérifie.", "again": "Déjà vu : même réponse que {n} vérification(s) précédente(s)",
           "stage": {"Intake": "📖 Lecture de votre message", "Planner": "🧭 Choix des vérifications", "Investigator": "🔍 Comparaison avec les arnaques connues",
                     "Critic": "⚖️ Pesée des preuves", "Reporter": "✍️ Rédaction de votre réponse"},
           "after_title": "Que faire maintenant, puisque vous avez déjà {did}", "thanks": "Merci. Un analyste va regarder cela.", "gone": "Je n'ai plus cette vérification.",
           "did": {"money": "envoyé de l'argent", "code": "donné un code", "documents": "envoyé votre pièce d'identité", "clicked": "ouvert le lien", "installed": "installé une application"},
           "paid": "💸 J'ai envoyé de l'argent", "gavecode": "🔑 J'ai donné un code", "sentid": "🪪 J'ai envoyé ma CNI", "right": "👍 Bonne réponse", "wrong": "👎 Mauvaise réponse"},
}
# a message worth checking carries something that can cost money: a link, a number, an amount, a code, a demand
SIGNALS = re.compile(r"(?i)https?://|www\.|\b[a-z0-9-]+\.(com|cm|net|org|me|xyz|top|online|site|link|info|app)\b|[*#]\d{2,4}|\b[26]\d{8}\b|\d[\d .,]*\s*(f|fcfa|xaf|frs?|francs?)\b|"
                     r"\b(pin|otp|code|momo|mobile money|orange money|transf|envoy|send|pay|pai|gagn|won|prize|visa|bourse|scholarship|recrut|job|emploi|loan|pr[êe]t|invest|bonus|cadeau|promo)\b")
# Conversations are threads: a person replies to a particular answer, and only then is the reply a follow-up to that case.
# (chat, id of one of our messages) -> (when, the message that was checked, the sender known so far)
_threads: dict[tuple[int, int], tuple[float, str, str]] = {}
THREAD_SECONDS = 24 * 3600


def _remember(chat_id: int, message_ids: list, held: str, sender: str) -> None:
    """Tie our messages about one check (the answer and its questions) to that check, so a reply to either continues it."""
    now = time.monotonic()
    for stale in [k for k, v in _threads.items() if now - v[0] > THREAD_SECONDS]:
        _threads.pop(stale, None)
    for mid in message_ids:
        if mid:
            _threads[(chat_id, mid)] = (now, held, sender)
_prefs: dict[int, str] = {}  # chat -> language chosen with /language

MORE = {
    "en": {"help": "<b>What I can do</b>\n• Forward me any message that feels off, send a link or a number, send screenshots, or write what happened. I tell you what it is, why, and what to do.\n"
                   "• Under an answer, tell me what you already did (paid, gave a code) and I give you the steps for that.\n"
                   "• /alerts the latest public alerts\n• /radar what is going round this week\n• /privacy how I treat your data\n• /language switch between English and French\n• /about what CheckAm is",
           "about": "<b>CheckAm</b> protects people in Cameroon from fraud before they lose money, whatever the channel: SMS, calls, WhatsApp, social media, email or in person. I compare what you send with real scam reports, public alerts and genuine operator messages, "
                    "and I explain every answer. Free, no sign-up, in English and French, and I understand Pidgin.\nOpen source: github.com/kadian-arch/checkam\nWebsite: checkam.me",
           "privacy": "<b>Your privacy</b>\nI never know or keep your own phone number. Numbers in the messages you send are replaced by codes before anything is saved. If a message is judged a scam, the number it asks you to call or pay is also kept encrypted so fraud teams can act on it; only the administrator can open it, for a written reason that is logged.  codes and PINs you type are removed, "
                      "and screenshots are never stored. The masked checks help spot scam campaigns and are kept in a compressed archive for up to {years} years. I do not publish or sell messages. "
                      "To have a check removed, write to groundtruth.cm@gmail.com with its signed link.",
           "alerts_title": "📣 Latest public alerts", "alerts_none": "There is no public alert right now.", "alerts_more": "All alerts and how to verify them:",
           "radar_title": "📊 This week in Cameroon", "radar_line": "{c} messages checked, {f} flagged.", "radar_none": "Not enough checks this week to show a trend yet.",
           "lang_now": "Language: English. I will answer in English.", "lang_hint": "Use /language to switch to French.",
           "noted": "Thank you, noted.", "to_analyst": "Thank you. An analyst will look at this answer.", "sent_steps": "✅ Steps sent below",
           "thanks_row": "✅ Thank you for your feedback", "waiting_hint": "(I am still waiting for the sender, or what the message asks, if you want me to look at it again.)",
           "m_alerts": "📣 Latest alerts", "m_radar": "📊 This week", "m_privacy": "🔒 Privacy", "m_lang": "🌍 Français", "m_help": "❔ Help",
           "unknown_cmd": "I do not know that command. /help shows what I can do."},
    "fr": {"help": "<b>Ce que je sais faire</b>\n• Transférez-moi tout message qui vous paraît louche, envoyez un lien ou un numéro, des captures d'écran, ou écrivez ce qui s'est passé. Je vous dis ce que c'est, pourquoi, et quoi faire.\n"
                   "• Sous une réponse, dites-moi ce que vous avez déjà fait (payé, donné un code) et je vous donne les étapes pour ce cas.\n"
                   "• /alerts les dernières alertes publiques\n• /radar ce qui circule cette semaine\n• /privacy comment je traite vos données\n• /language changer de langue (français ou anglais)\n• /about ce qu'est CheckAm",
           "about": "<b>CheckAm</b> protège les gens au Cameroun de la fraude avant qu'ils ne perdent de l'argent, quel que soit le canal : SMS, appels, WhatsApp, réseaux sociaux, e-mail ou en personne. Je compare ce que vous envoyez à de vrais signalements, aux alertes publiques et à de vrais messages d'opérateurs, "
                    "et j'explique chaque réponse. Gratuit, sans inscription, en français et en anglais, et je comprends le pidgin.\nCode source ouvert : github.com/kadian-arch/checkam\nSite : checkam.me",
           "privacy": "<b>Votre vie privée</b>\nJe ne connais ni ne garde jamais votre propre numéro. Les numéros des messages que vous envoyez sont remplacés par des codes avant toute sauvegarde. Si un message est jugé arnaque, le numéro qu'il demande d'appeler ou de payer est aussi conservé chiffré pour que les équipes anti-fraude puissent agir ; seul l'administrateur peut l'ouvrir, pour une raison écrite et enregistrée.  les codes et PIN que vous tapez sont supprimés, "
                      "et les captures d'écran ne sont jamais conservées. Les vérifications anonymisées aident à repérer les arnaques qui circulent. Elles sont gardées dans une archive compressée jusqu'à {years} ans. Je ne publie ni ne vends aucun message. "
                      "Pour faire supprimer une vérification, écrivez à groundtruth.cm@gmail.com avec son lien signé.",
           "alerts_title": "📣 Dernières alertes publiques", "alerts_none": "Il n'y a pas d'alerte publique pour le moment.", "alerts_more": "Toutes les alertes et comment les vérifier :",
           "radar_title": "📊 Cette semaine au Cameroun", "radar_line": "{c} messages vérifiés, {f} signalés.", "radar_none": "Pas assez de vérifications cette semaine pour montrer une tendance.",
           "lang_now": "Langue : français. Je répondrai en français.", "lang_hint": "Utilisez /language pour passer à l'anglais.",
           "noted": "Merci, c'est noté.", "to_analyst": "Merci. Un analyste va regarder cette réponse.", "sent_steps": "✅ Étapes envoyées ci-dessous",
           "thanks_row": "✅ Merci pour votre retour", "waiting_hint": "(J'attends toujours l'expéditeur, ou ce que le message demande, si vous voulez que je le regarde à nouveau.)",
           "m_alerts": "📣 Dernières alertes", "m_radar": "📊 Cette semaine", "m_privacy": "🔒 Vie privée", "m_lang": "🌍 English", "m_help": "❔ Aide",
           "unknown_cmd": "Je ne connais pas cette commande. /help montre ce que je sais faire."},
}
for _lang_code, _extra in MORE.items():
    TEXT[_lang_code].update(_extra)


def enabled() -> bool:
    return bool(TOKEN and SECRET)


def _lang(code: str) -> str:
    return "fr" if (code or "").lower().startswith("fr") else "en"


def _ui(chat_id: int, code: str) -> str:
    """The language chosen with /language, else the one the phone is set to."""
    return _prefs.get(chat_id) or _lang(code)


def menu(ui: str) -> list:
    t = TEXT[ui]
    return [[{"text": t["m_alerts"], "callback_data": "m:alerts"}, {"text": t["m_radar"], "callback_data": "m:radar"}],
            [{"text": t["m_privacy"], "callback_data": "m:privacy"}, {"text": t["m_lang"], "callback_data": "m:lang"}]]


def _privacy_text(ui: str) -> str:
    from . import store
    return TEXT[ui]["privacy"].format(years=round(store.settings()["archive_keep_days"] / 365))


def _alerts_text(ui: str) -> str:
    from . import store
    t = TEXT[ui]
    items = store.alerts(3, display=True)
    if not items:
        return t["alerts_none"]
    lines = [f"<b>{t['alerts_title']}</b>"]
    for a in items:
        title = (a.get("title_fr") if ui == "fr" and a.get("title_fr") else a.get("title")) or ""
        lines.append(f"• {html.escape(title, quote=False)} <i>({(a.get('created') or '')[:10]})</i>")
    lines.append(f"{t['alerts_more']} {SITE}/alerts")
    return "\n".join(lines)


def _radar_text(ui: str) -> str:
    from . import advice, store
    t = TEXT[ui]
    r = store.radar(7)
    if not r.get("checks"):
        return f"<b>{t['radar_title']}</b>\n{t['radar_none']}"
    lines = [f"<b>{t['radar_title']}</b>", t["radar_line"].format(c=r["checks"], f=r["flagged"])]
    for row in r.get("top", [])[:4]:
        meta = advice.SCHEMES.get(row["scheme"])
        lines.append(f"• {html.escape(meta[2 if ui == 'fr' else 1] if meta else row['scheme'], quote=False)}: {row['n']}")
    return "\n".join(lines)


def _call(method: str, **body) -> dict:
    try:
        out = _client.post(f"{API}/{method}", json=body).json()
    except (httpx.HTTPError, ValueError):
        print(f"telegram {method}: no answer", file=sys.stderr, flush=True)
        return {}
    if not out.get("ok"):
        print(f"telegram {method} refused: {out.get('description')}", file=sys.stderr, flush=True)  # visible in the host's logs
    return out


def _send(chat_id: int, text: str, buttons: list | None = None) -> int | None:
    body = {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
    if buttons:
        body["reply_markup"] = {"inline_keyboard": buttons}
    return ((_call("sendMessage", **body)).get("result") or {}).get("message_id")


def _edit(chat_id: int, message_id: int | None, text: str, buttons: list | None = None) -> None:
    if not message_id:
        _send(chat_id, text, buttons)
        return
    body = {"chat_id": chat_id, "message_id": message_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True}
    if buttons:
        body["reply_markup"] = {"inline_keyboard": buttons}
    _call("editMessageText", **body)


def render(card: dict, ui: str, seconds: float | None = None) -> str:
    lang = card.get("language") if card.get("language") in TEXT else ui
    t, e = TEXT[lang], (lambda s: html.escape(s, quote=False))  # Telegram needs only & < > escaped
    out = [f"<b>{LABEL[lang]['quiet'] if card.get('quiet') else LABEL[lang].get(card['verdict'], card['verdict'])}</b>  · {EVIDENCE[lang].get(card.get('evidence_level', 'limited'), '')}", f"<b>{e(card.get('headline', ''))}</b>"]
    if card.get("explain"):
        out.append(e(card["explain"]))
    if card.get("why"):
        out += ["", f"<b>{t['why']}</b>"] + [f"• {e(w['text'])}" for w in card["why"][:4]]
    if card.get("do_now"):
        out += ["", f"<b>{t['do']}</b>"] + [f"✅ {e(d)}" for d in card["do_now"]]
    if card.get("dont"):
        out += ["", f"<b>{t['dont']}</b>"] + [f"⛔ {e(d)}" for d in card["dont"][:3]]
    foot = []
    if card.get("cached"):
        foot.append(t["again"].format(n=card["cached"]))
    if seconds is not None:
        foot.append(t["seconds"].format(s=round(seconds)))
    if foot:
        out += ["", "<i>" + " · ".join(foot) + "</i>"]
    return "\n".join(out)[:4000]


def buttons(card: dict, ui: str) -> list:
    lang = card.get("language") if card.get("language") in TEXT else ui
    t = TEXT[lang]
    verdict = LABEL[lang].get(card["verdict"], "").split(" ", 1)[-1]
    # the signed answer travels with the warning, so whoever receives it can check it is real
    link = (card.get("receipt") or {}).get("url") or SITE
    share = f"https://t.me/share/url?url={quote(link)}&text={quote(t['share'].format(v=verdict))}"
    rows = [[{"text": t["web"], "url": link}, {"text": t["warn"], "url": share}]]
    cid = card.get("check_id")
    if cid and re.fullmatch(r"C-[0-9a-f]{8,16}", cid):
        if card["verdict"] != "looks_genuine" and not card.get("quiet"):
            rows.append([{"text": t["paid"], "callback_data": f"a:money:{cid}"}, {"text": t["gavecode"], "callback_data": f"a:code:{cid}"},
                         {"text": t["sentid"], "callback_data": f"a:documents:{cid}"}])
        rows.append([{"text": t["right"], "callback_data": f"f:right:{cid}"}, {"text": t["wrong"], "callback_data": f"f:wrong:{cid}"}])
    return rows


def _photo(file_id: str) -> tuple[str, str] | None:
    meta = _call("getFile", file_id=file_id)
    path = (meta.get("result") or {}).get("file_path")
    if not path or (meta["result"].get("file_size") or 0) > 6_000_000:
        return None
    raw = _client.get(f"https://api.telegram.org/file/bot{TOKEN}/{path}").content
    return base64.b64encode(raw).decode(), "image/jpeg"


def is_sender(text: str) -> bool:
    """A phone number, or a short name like "MTN" or "Customer Care": what the top of a message shows."""
    s = text.strip()
    return bool(re.fullmatch(r"[+\d\s().-]{6,20}", s)) or (len(s.split()) <= 3 and not re.search(r"(?i)\b(yes|no|oui|non|il|elle|he|she|they|asked|demand\w*|pay|code)\b", s))


def wants_check(msg: dict, text: str) -> bool:
    """Forwarded messages and screenshots are always checked; a sentence typed to the bot is a conversation
    unless it carries something that can cost money."""
    if msg.get("photo") or any(k in msg for k in ("forward_origin", "forward_from", "forward_sender_name", "forward_date")):
        return True
    words = len(text.split())
    if SIGNALS.search(text) and words >= 4:
        return True
    if words >= 25:
        return True
    if words <= 8:
        return False
    kind = assistant.classify(text)
    return kind == "check"


QUESTION_OPENERS = re.compile(r"(?i)^\W*(how|what|why|who|when|where|are|is|do|does|can|could|would|should|hi|hello|hey|salut|bonjour|thanks?|thank|merci|ok|okay|"
                              r"comment|quoi|pourquoi|qui|quand|[ou]u|peux|peut|est-ce)\b")
ANSWER = re.compile(r"(?i)\b(ask(?:s|ed|ing)?|demand\w*|wants?|told|said|send|sent|money|argent|code|pin|otp|call\w*|appel\w*|link|lien|click\w*|open\w*|nothing|rien|yes|no|oui|non|nobody|"
                    r"personne|friend|ami|stranger|inconnu|number|num[ée]ro|demande|veut)\b")
FRESH = re.compile(r"(?i)https?://|www\.|\d[\d .,]{3,}|[*#]\d{2,4}")


def follow_up_kind(text: str, known_sender: str) -> str:
    """What a reply means while the agents are waiting for an answer: the sender they asked for, an answer to their questions,
    a new message to check, or just conversation (which must never be checked as if it were the message)."""
    t = text.strip()
    n = len(t.split())
    if re.fullmatch(r"(?i)\W*(yes|no|oui|non|nothing|rien|nobody|personne)\W*", t):
        return "answer"  # a plain yes or no answers the questions asked
    if agents.GREETING.match(t) or (QUESTION_OPENERS.match(t) and not (n >= 6 and ANSWER.search(t))) or (t.endswith("?") and n <= 8):
        return "chat"
    if not known_sender and (re.fullmatch(r"[+\d\s().-]{6,20}", t) or (n <= 3 and not ANSWER.search(t) and re.fullmatch(r"[\w .&'’-]{2,40}", t))):
        return "sender"
    if n >= 25 or (FRESH.search(t) and n >= 8):
        return "new"
    if ANSWER.search(t):
        return "answer"
    return "chat"


def _progress(chat_id: int, message_id: int | None, lang: str):
    seen, last = set(), [0.0]

    def on_line(line: dict) -> None:
        agent = line.get("agent_name")
        if agent in seen or agent not in TEXT[lang]["stage"] or time.monotonic() - last[0] < 2.5:
            return
        seen.add(agent)
        last[0] = time.monotonic()
        _edit(chat_id, message_id, f"{TEXT[lang]['wait']}\n{TEXT[lang]['stage'][agent]}…")
    return on_line


def _check(chat_id: int, ui: str, text: str, photo_id: str | list[str], sender: str = "") -> None:
    lang = ui if not text else ("fr" if agents._guess_lang(text) == "fr" else ui)
    mid = _send(chat_id, TEXT[lang]["wait"])
    _call("sendChatAction", chat_id=chat_id, action="typing")
    started = time.monotonic()
    try:
        ids = [photo_id] if isinstance(photo_id, str) else list(photo_id)
        images = [p for p in (_photo(i) for i in ids[:agents.MAX_SHOTS] if i) if p]
        card = agents.run_check(text, images=images, sender=sender, echo=False, on_line=_progress(chat_id, mid, lang))
        if "verdict" not in card:
            _edit(chat_id, mid, html.escape(card.get("error", TEXT[lang]["error"]), quote=False))
            return
        _edit(chat_id, mid, render(card, ui, time.monotonic() - started), buttons(card, ui))
        thread = [mid]
        if card["verdict"] in ("cant_tell", "suspicious") and text and (card.get("questions") or card.get("ask_sender")):
            # the agents ask what they need to decide; a reply to this answer or to the questions goes back to them with the message
            lang_ = card.get("language") if card.get("language") in TEXT else ui
            t = TEXT[lang_]
            asked = ([claims.GENERAL["sender"][1 if lang_ == "fr" else 0]] if card.get("ask_sender") else []) + card.get("questions", [])
            thread.append(_send(chat_id, "\n".join([t["ask"]] + [f"❓ {html.escape(q, quote=False)}" for q in asked[:3]] + ["", t["reply"]])))
        if text:
            _remember(chat_id, thread, text, sender)
    except Exception:
        _edit(chat_id, mid, TEXT[lang]["error"])


def _chat(chat_id: int, ui: str, text: str, waiting: bool = False) -> None:
    _call("sendChatAction", chat_id=chat_id, action="typing")
    lang = "fr" if agents._guess_lang(text) == "fr" else ui
    body = html.escape(assistant.reply(text, lang) or TEXT[lang]["start"], quote=False)
    _send(chat_id, body + (f"\n\n<i>{TEXT[lang]['waiting_hint']}</i>" if waiting else ""))


ALBUM_WAIT = 1.5  # seconds: Telegram delivers an album as one update per photo, a moment apart
_albums: dict[tuple[int, str], dict] = {}
_albums_lock = threading.Lock()


def _album_add(chat_id: int, ui: str, msg: dict, text: str) -> None:
    """Screenshots sent together are one conversation: gather them, then check them once, in order."""
    key = (chat_id, str(msg["media_group_id"]))
    with _albums_lock:
        first = key not in _albums
        album = _albums.setdefault(key, {"shots": [], "text": ""})
        album["shots"].append((msg.get("message_id", 0), msg["photo"][-1]["file_id"]))
        album["text"] = album["text"] or text
    if first:
        threading.Timer(ALBUM_WAIT, _album_done, args=(key, ui)).start()


def _album_done(key: tuple[int, str], ui: str) -> None:
    with _albums_lock:
        album = _albums.pop(key, None)
    if not album:
        return
    chat_id = key[0]
    ok, wait = security.allowed(f"tg:{chat_id}", "check")  # an album is one check, not one per photo
    if not ok:
        _send(chat_id, TEXT[ui]["busy"].format(s=wait))
        return
    _check(chat_id, ui, album["text"], [fid for _, fid in sorted(album["shots"])])


def _mark(cq: dict, drop_prefix: str, new_row: list) -> None:
    """Replace the pressed row of buttons with a line that says it worked, so a press is never silent."""
    msg = cq.get("message") or {}
    rows = ((msg.get("reply_markup") or {}).get("inline_keyboard")) or []
    kept = [r for r in rows if not any(str(b.get("callback_data", "")).startswith(drop_prefix) for b in r)]
    if len(kept) == len(rows) or not msg.get("message_id"):
        return
    _call("editMessageReplyMarkup", chat_id=(msg.get("chat") or {}).get("id"), message_id=msg["message_id"], reply_markup={"inline_keyboard": kept + [new_row]})


def _callback(cq: dict) -> None:
    """A press on a button: the menu, what to do after what you already did, or whether the answer was right.
    Every press is answered on screen, even when something goes wrong."""
    from . import advice, store
    qid = cq.get("id")
    chat_id = ((cq.get("message") or {}).get("chat") or {}).get("id")
    ui = _ui(chat_id or 0, (cq.get("from") or {}).get("language_code", ""))
    t = TEXT[ui]
    m = re.fullmatch(r"([afm]):([a-z_]+)(?::(C-[0-9a-f]{8,16}))?", cq.get("data") or "")
    if not chat_id or not m:
        _call("answerCallbackQuery", callback_query_id=qid)
        return
    ok, _ = security.allowed(f"tgcb:{chat_id}", "default")
    if not ok:
        _call("answerCallbackQuery", callback_query_id=qid, text="…")
        return
    kind, what, check_id = m.groups()
    if kind == "m":
        _call("answerCallbackQuery", callback_query_id=qid)
        if what == "alerts":
            _send(chat_id, _alerts_text(ui))
        elif what == "radar":
            _send(chat_id, _radar_text(ui))
        elif what == "privacy":
            _send(chat_id, _privacy_text(ui))
        elif what == "help":
            _send(chat_id, t["help"], menu(ui))
        elif what == "lang":
            _prefs[chat_id] = "en" if ui == "fr" else "fr"
            _send(chat_id, TEXT[_prefs[chat_id]]["lang_now"], menu(_prefs[chat_id]))
        return
    row = store.get_check(check_id) if check_id else None
    lang = row.get("language") if row and row.get("language") in TEXT else ui
    t = TEXT[lang]
    if kind == "a" and what in advice.ACTED:
        # the steps go out even when the saved check is gone: what to do after paying never depends on the record
        steps = advice.after_action(what, [(row or {}).get("operator") or ""], lang)
        _call("answerCallbackQuery", callback_query_id=qid, text=t["noted"])
        _send(chat_id, f"<b>{html.escape(t['after_title'].format(did=t['did'].get(what, what)), quote=False)}</b>\n" + "\n".join(f"✅ {html.escape(x, quote=False)}" for x in steps))
        _mark(cq, "a:", [{"text": t["sent_steps"], "callback_data": "m:noop"}])
    elif kind == "f" and what in ("right", "wrong"):
        if what == "wrong" and row:
            store.add_flag(check_id, "", "via Telegram: the person says this answer is wrong")
        _call("answerCallbackQuery", callback_query_id=qid, text=t["to_analyst"] if what == "wrong" else t["noted"], show_alert=(what == "wrong"))
        _mark(cq, "f:", [{"text": t["thanks_row"], "callback_data": "m:noop"}])
    else:
        _call("answerCallbackQuery", callback_query_id=qid)


def handle(update: dict) -> None:
    try:
        _handle(update)
    except Exception:
        traceback.print_exc()  # a failure is logged, never raised: Telegram would only send the same update again


ALERTME = {
    "en": {"on": "Done. I will message you when CheckAm publishes a new public alert. I keep only this chat and your language, nothing else. /stopalerts turns it off.",
           "off": "Done. I will not send you alerts any more, and I have deleted this chat from the list.", "none": "You were not on the alert list.",
           "push": "📣 <b>New public alert</b>\n{title}\n\nRead it and see how to verify it: {site}/alerts\n\n/stopalerts to stop these messages."},
    "fr": {"on": "C'est fait. Je vous écrirai quand CheckAm publie une nouvelle alerte publique. Je ne garde que cette conversation et votre langue. /stopalerts l'arrête.",
           "off": "C'est fait. Je ne vous enverrai plus d'alertes et j'ai retiré cette conversation de la liste.", "none": "Vous n'étiez pas sur la liste des alertes.",
           "push": "📣 <b>Nouvelle alerte publique</b>\n{title}\n\nLisez-la et voyez comment la vérifier : {site}/alerts\n\n/stopalerts pour arrêter ces messages."},
}


def push_alert(title: str, title_fr: str = "") -> None:
    """Tell the people who asked for it. Runs in the background and never raises: a blocked chat is simply skipped."""
    def run():
        from . import store
        for s in store.tg_subs():
            fr = s["lang"] == "fr"
            try:
                _send(s["chat_id"], ALERTME["fr" if fr else "en"]["push"].format(title=html.escape((title_fr if fr and title_fr else title)[:200]), site=SITE))
            except Exception:
                pass
            time.sleep(0.05)   # stay under Telegram's sending limit
    threading.Thread(target=run, daemon=True).start()


def _command(chat_id: int, ui: str, text: str) -> bool:
    """The bot's own commands. Returns True when the text was one of them."""
    cmd = re.match(r"^/(\w+)(?:@\w+)?", text)
    if not cmd:
        return False
    name = cmd.group(1).lower()
    t = TEXT[ui]
    if name in ("start", "help"):
        _send(chat_id, t["start"] if name == "start" else t["help"], menu(ui))
    elif name == "about":
        _send(chat_id, t["about"], menu(ui))
    elif name == "privacy":
        _send(chat_id, _privacy_text(ui))
    elif name == "alerts":
        _send(chat_id, _alerts_text(ui))
    elif name == "radar":
        _send(chat_id, _radar_text(ui))
    elif name == "alertme":
        from . import store
        store.tg_sub_set(chat_id, ui)
        _send(chat_id, ALERTME[ui]["on"])
    elif name == "stopalerts":
        from . import store
        _send(chat_id, ALERTME[ui]["off" if store.tg_sub_del(chat_id) else "none"])
    elif name == "language":
        arg = text.split(None, 1)[1].strip().lower()[:2] if len(text.split(None, 1)) > 1 else ""
        _prefs[chat_id] = arg if arg in ("en", "fr") else ("en" if ui == "fr" else "fr")
        _send(chat_id, TEXT[_prefs[chat_id]]["lang_now"], menu(_prefs[chat_id]))
    elif name == "check":
        return False
    else:
        _send(chat_id, t["unknown_cmd"])
    return True


def _handle(update: dict) -> None:
    if update.get("callback_query"):
        _callback(update["callback_query"])
        return
    msg = update.get("message") or {}  # edits are ignored: a corrected message is not checked twice
    chat_id = (msg.get("chat") or {}).get("id")
    if not chat_id:
        return
    ui = _ui(chat_id, (msg.get("from") or {}).get("language_code", ""))
    text = (msg.get("text") or msg.get("caption") or "")[:4000]
    if (msg.get("chat") or {}).get("type") in ("group", "supergroup"):
        # in a group the bot speaks only when someone calls it: a mention, a reply to it, or /check
        me = config.env("TELEGRAM_BOT_USERNAME", "checkam_bot").lower()
        replied = ((msg.get("reply_to_message") or {}).get("from") or {}).get("username", "").lower() == me
        called = f"@{me}" in text.lower() or text.startswith("/check")
        if not (called or replied):
            return
        target = msg.get("reply_to_message") if called and msg.get("reply_to_message") else None
        if target:  # "@checkam_bot" in reply to a suspicious message: check that message
            msg, text = target, (target.get("text") or target.get("caption") or "")[:4000]
        text = re.sub(rf"(?i)@{re.escape(me)}|^/check\S*", "", text).strip()
    if text.startswith("/") and not text.startswith("/check") and _command(chat_id, ui, text):
        return
    if text.startswith("/check"):
        text = re.sub(r"^/check(@\w+)?", "", text).strip()  # "/check <message>" works anywhere
        if not text and not msg.get("photo"):
            _send(chat_id, TEXT[ui]["start"])
            return
    doc = msg.get("document") or {}
    if str(doc.get("mime_type", "")).startswith("image/"):
        msg = {**msg, "photo": [{"file_id": doc["file_id"]}]}  # a screenshot sent "as a file"
    if not text and not msg.get("photo") and not msg.get("text"):
        # stickers, voice notes, files, locations: say what works instead of guessing
        _send(chat_id, TEXT[ui]["unsupported"])
        return
    if msg.get("media_group_id") and msg.get("photo"):
        _album_add(chat_id, ui, msg, text)
        return
    photo_id = msg["photo"][-1]["file_id"] if msg.get("photo") else ""
    if not text and not photo_id:
        _send(chat_id, TEXT[ui]["start"], menu(ui))
        return
    # Only a reply to one of our answers can be a follow-up, and then to that very case. A message sent on its own is never one:
    # it is a new message to check, or conversation. A reply is judged by what it says: the sender we asked for, an answer, a new
    # message, or conversation, which is answered as conversation and never checked as if it were the message.
    replied_to = (msg.get("reply_to_message") or {}).get("message_id")
    waiting = _threads.get((chat_id, replied_to)) if replied_to else None
    if waiting and time.monotonic() - waiting[0] >= THREAD_SECONDS:
        _threads.pop((chat_id, replied_to), None)
        waiting = None
    kind = follow_up_kind(text, waiting[2]) if waiting and not photo_id and "forward_origin" not in msg else None
    if kind in ("sender", "answer"):
        when, held, known = waiting
        if kind == "sender":
            target, args = _check, (chat_id, ui, held, "", text.strip())
        else:
            more = f"{held}\n\n{TEXT['fr' if agents._guess_lang(held) == 'fr' else ui]['more']} {text.strip()})"
            target, args = _check, (chat_id, ui, more, "", known)
    elif kind == "new" or (kind is None and wants_check(msg, text)):
        target, args = _check, (chat_id, ui, text, photo_id)
    else:
        ok, wait = security.allowed(f"tgchat:{chat_id}", "default")
        if ok:
            threading.Thread(target=_chat, args=(chat_id, ui, text, bool(waiting)), daemon=True).start()
        return
    ok, wait = security.allowed(f"tg:{chat_id}", "check")  # per chat, since every update comes from Telegram's own IPs
    if not ok:
        _send(chat_id, TEXT[ui]["busy"].format(s=wait))
        return
    threading.Thread(target=target, args=args, daemon=True).start()

