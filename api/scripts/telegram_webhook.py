"""Point the Telegram bot at the live API and set its profile and menu. Run after a deploy that changes the bot:

    python api/scripts/telegram_webhook.py https://checkam.me          sets the webhook, name, descriptions, menu and picture
    python api/scripts/telegram_webhook.py --info                      shows what Telegram has registered and the last error

Reads TELEGRAM_BOT_TOKEN and TELEGRAM_WEBHOOK_SECRET from the environment or .env."""
import json
import os
import sys

import httpx

sys.path.insert(0, "api")
from checkam import telegram  # noqa: E402


def call(method: str, **body) -> dict:
    return httpx.post(f"{telegram.API}/{method}", timeout=30, json=body).json()


def say(method: str, r: dict) -> None:
    print(f"{method}: {'ok' if r.get('ok') else r.get('description')}")


if len(sys.argv) > 1 and sys.argv[1] == "--info":
    info = call("getWebhookInfo").get("result", {})
    print(json.dumps({k: info.get(k) for k in ("url", "allowed_updates", "pending_update_count", "last_error_date", "last_error_message", "max_connections")}, indent=2))
    print(json.dumps(call("getMe").get("result", {}), indent=2))
    sys.exit(0)

base = sys.argv[1].rstrip("/")
say("setWebhook", call("setWebhook", url=f"{base}/telegram/{telegram.SECRET}", secret_token=telegram.SECRET,
                       allowed_updates=["message", "callback_query"], drop_pending_updates=True, max_connections=20))

PROFILE = {
    "": {
        "name": "CheckAm",
        "short": "Forward me a suspicious message. I tell you if it is a scam, why, and what to do. Free, no sign-up.",
        "long": "CheckAm protects people in Cameroon from scams before they lose money. Forward a message or send a screenshot: "
                "I compare it with real scam reports and genuine operator messages, then tell you what it is, why, and what to do. "
                "English, French and Pidgin. Your number is never kept.",
        "commands": [("start", "Start and see what I can do"), ("check", "Check a message (in groups, reply to it)"), ("alerts", "Latest public scam alerts"),
                     ("radar", "What scams are going round this week"), ("privacy", "How I treat your data"), ("language", "Switch English or French"), ("about", "About CheckAm")],
    },
    "fr": {
        "name": "CheckAm",
        "short": "Transférez-moi un message suspect. Je vous dis si c'est une arnaque, pourquoi, et quoi faire. Gratuit, sans inscription.",
        "long": "CheckAm protège les gens au Cameroun des arnaques avant qu'ils ne perdent de l'argent. Transférez un message ou envoyez une capture : "
                "je le compare à de vrais signalements et à de vrais messages d'opérateurs, puis je vous dis ce que c'est, pourquoi, et quoi faire. "
                "Français, anglais et pidgin. Votre numéro n'est jamais conservé.",
        "commands": [("start", "Démarrer et voir ce que je sais faire"), ("check", "Vérifier un message (en groupe, répondez-y)"), ("alerts", "Dernières alertes publiques"),
                     ("radar", "Les arnaques de la semaine"), ("privacy", "Comment je traite vos données"), ("language", "Passer en anglais ou en français"), ("about", "À propos de CheckAm")],
    },
}
for lang, p in PROFILE.items():
    extra = {"language_code": lang} if lang else {}
    say(f"setMyName[{lang or 'default'}]", call("setMyName", name=p["name"], **extra))
    say(f"setMyShortDescription[{lang or 'default'}]", call("setMyShortDescription", short_description=p["short"], **extra))
    say(f"setMyDescription[{lang or 'default'}]", call("setMyDescription", description=p["long"], **extra))
    say(f"setMyCommands[{lang or 'default'}]", call("setMyCommands", commands=[{"command": c, "description": d} for c, d in p["commands"]], **extra))
say("setChatMenuButton", call("setChatMenuButton", menu_button={"type": "commands"}))

# the profile picture: newer Bot API versions accept it here; otherwise BotFather does it in two taps
picture = os.path.join("web", "public", "icon-512.png")
try:
    with open(picture, "rb") as fh:
        r = httpx.post(f"{telegram.API}/setMyProfilePhoto", timeout=60,
                       data={"photo": json.dumps({"type": "static", "photo": "attach://pic"})}, files={"pic": ("icon-512.png", fh, "image/png")}).json()
    say("setMyProfilePhoto", r)
    if not r.get("ok"):
        print("Picture not set from here. In Telegram open @BotFather, send /setuserpic, choose the bot, then send web/public/icon-512.png as a photo.")
except OSError:
    print("Picture file not found: run this from the 05_build folder.")
