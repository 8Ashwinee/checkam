"""Tells the right people by email when something needs them.

The in-app bell (store.notify) is always written. This module adds email on top and never gets in the way of the request that
caused it: sending runs in a background thread, a failed channel is logged and skipped, and with nothing configured it does nothing.

Channels, each switched on by its own settings:
  Huawei Cloud SMN (Simple Message Notification)  HUAWEI_SMN_PROJECT_ID, HUAWEI_SMN_REGION, HUAWEI_SMN_USER, HUAWEI_SMN_PASSWORD,
                                                  HUAWEI_SMN_DOMAIN, and one topic URN per audience in HUAWEI_SMN_TOPICS (JSON).
  SMTP (any mail provider)                        CHECKAM_SMTP_HOST, CHECKAM_SMTP_PORT, CHECKAM_SMTP_USER, CHECKAM_SMTP_PASSWORD, CHECKAM_MAIL_FROM.

The email carries only a short line and a link to sign in. It never carries a phone number, a message text or any personal detail."""
from __future__ import annotations

import html
import json
import logging
import smtplib
import ssl
import threading
import urllib.request
from email.message import EmailMessage
from email.utils import formataddr

from . import access, config, store

log = logging.getLogger("checkam.notifier")
SITE = config.env("CHECKAM_PUBLIC_URL", "https://checkam.me")
SUBJECT_PREFIX = "CheckAm"


def recipients(audience: str) -> list[str]:
    """Emails of the accounts that hear about this audience: the desk side for "desk", one operator's team for "operator:<key>"."""
    out = []
    for a in store.list_analysts():
        acc = access.Account(a["email"], a["role"], a["org"])
        if audience == "desk" and not acc.operator:
            out.append(acc.email)
        elif audience == "admin" and acc.role == "admin" and not acc.operator:
            out.append(acc.email)
        elif audience.startswith("operator:") and acc.operator == audience.split(":", 1)[1]:
            out.append(acc.email)
    return out


def render(text: str, link: str = "") -> tuple[str, str]:
    """The same message as plain text and as a branded HTML page, so a mail client that cannot show HTML still reads it."""
    url = f"{SITE}/analyst" + (f"?alert={link}" if link else "")
    plain = f"CheckAm\n\n{text}\n\nSign in to read it: {url}\n\nYou receive this because your CheckAm desk account is on this list. CheckAm never sends a link that asks for your password."
    safe = html.escape(text)
    page = f"""<!doctype html><html><body style="margin:0;background:#f5f3ee;font-family:Segoe UI,Arial,sans-serif;color:#0f1620">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;width:100%;background:#ffffff;border:1px solid #e0dbd0;border-radius:10px">
<tr><td style="background:#0f1620;padding:18px 24px;border-radius:10px 10px 0 0"><span style="color:#f5a524;font-size:20px;font-weight:700;letter-spacing:.3px">CheckAm</span>
<span style="color:#8693a6;font-size:13px;margin-left:10px">Check before you send</span></td></tr>
<tr><td style="padding:24px"><p style="margin:0 0 6px;color:#586373;font-size:12px;text-transform:uppercase;letter-spacing:.8px">Desk notification</p>
<p style="margin:0 0 20px;font-size:17px;line-height:1.5">{safe}</p>
<a href="{html.escape(url)}" style="display:inline-block;background:#f5a524;color:#1d1203;text-decoration:none;font-weight:600;padding:11px 20px;border-radius:7px">Open in CheckAm</a></td></tr>
<tr><td style="padding:14px 24px 20px;border-top:1px solid #e0dbd0;color:#586373;font-size:12px;line-height:1.5">You receive this because your CheckAm desk account is on this list. CheckAm never sends a link that asks for your password: if in doubt, go to {html.escape(SITE)} yourself and sign in there.</td></tr>
</table></td></tr></table></body></html>"""
    return plain, page


class Channel:
    name = "channel"

    def enabled(self) -> bool:
        return False

    def send(self, audience: str, emails: list[str], subject: str, plain: str, page: str) -> None:
        raise NotImplementedError


class Smtp(Channel):
    name = "smtp"

    def enabled(self) -> bool:
        return bool(config.env("CHECKAM_SMTP_HOST") and config.env("CHECKAM_MAIL_FROM"))

    def send(self, audience, emails, subject, plain, page):
        host, port = config.env("CHECKAM_SMTP_HOST"), int(config.env("CHECKAM_SMTP_PORT", "587"))
        sender = config.env("CHECKAM_MAIL_FROM")
        with smtplib.SMTP(host, port, timeout=15) as s:
            s.starttls(context=ssl.create_default_context())
            if config.env("CHECKAM_SMTP_USER"):
                s.login(config.env("CHECKAM_SMTP_USER"), config.env("CHECKAM_SMTP_PASSWORD"))
            for to in emails:   # one message each, so nobody sees who else is on the list
                m = EmailMessage()
                m["Subject"], m["From"], m["To"] = subject, formataddr(("CheckAm", sender)), to
                m.set_content(plain)
                m.add_alternative(page, subtype="html")
                s.send_message(m)


class HuaweiSmn(Channel):
    """Huawei Cloud Simple Message Notification: publishes to the topic that holds the audience's subscribers. SMN delivers the email
    and, if people subscribe a phone number too, an SMS. The people on a topic are managed in the Huawei console, so this class sends
    the message and the console decides who receives it. SMN mail is plain text."""
    name = "huawei-smn"

    def enabled(self) -> bool:
        return all(config.env(k) for k in ("HUAWEI_SMN_PROJECT_ID", "HUAWEI_SMN_REGION", "HUAWEI_SMN_USER", "HUAWEI_SMN_PASSWORD", "HUAWEI_SMN_DOMAIN", "HUAWEI_SMN_TOPICS"))

    def _call(self, url: str, body: dict, token: str = "") -> tuple[int, dict, str]:
        req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json;charset=utf8", **({"X-Auth-Token": token} if token else {})})
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read()
            return r.status, json.loads(raw or b"{}"), r.headers.get("X-Subject-Token", "")

    def token(self) -> str:
        region = config.env("HUAWEI_SMN_REGION")
        body = {"auth": {"identity": {"methods": ["password"], "password": {"user": {"name": config.env("HUAWEI_SMN_USER"), "password": config.env("HUAWEI_SMN_PASSWORD"),
                "domain": {"name": config.env("HUAWEI_SMN_DOMAIN")}}}}, "scope": {"project": {"id": config.env("HUAWEI_SMN_PROJECT_ID")}}}}
        return self._call(f"https://iam.{region}.myhuaweicloud.com/v3/auth/tokens", body)[2]

    def send(self, audience, emails, subject, plain, page):
        urn = json.loads(config.env("HUAWEI_SMN_TOPICS")).get(audience) or json.loads(config.env("HUAWEI_SMN_TOPICS")).get("default")
        if not urn:
            return
        region, project = config.env("HUAWEI_SMN_REGION"), config.env("HUAWEI_SMN_PROJECT_ID")
        self._call(f"https://smn.{region}.myhuaweicloud.com/v2/{project}/notifications/topics/{urn}/publish", {"subject": subject[:100], "message": plain}, self.token())


CHANNELS: list[Channel] = [HuaweiSmn(), Smtp()]


def _deliver(audience: str, text: str, link: str) -> None:
    channels = [c for c in CHANNELS if c.enabled()]
    if not channels:
        return
    emails = recipients(audience)
    subject = f"{SUBJECT_PREFIX}: {text}"[:120]
    plain, page = render(text, link)
    for c in channels:
        try:
            c.send(audience, emails, subject, plain, page)
        except Exception as e:   # a failed channel must never stop the others or the request
            log.warning("notification by %s failed: %s", c.name, type(e).__name__)


def dispatch(audience: str, text: str, link: str = "", wait: bool = False) -> None:
    """Fire and forget. wait=True is for tests."""
    t = threading.Thread(target=_deliver, args=(audience, text, link), daemon=True)
    t.start()
    if wait:
        t.join()
