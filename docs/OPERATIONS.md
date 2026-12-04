# Running CheckAm

Notes for whoever runs the live site. Everything here is enforced by the code and covered by tests.

## Accounts

- **Citizens** need no account.
- **Analysts** sign in at `/analyst`. They see campaigns, checks and the review desk, and can publish alerts.
- **The administrator** is one account whose email and password come from two secrets on the host:
  `CHECKAM_ADMIN_EMAIL` and `CHECKAM_ADMIN_PASSWORD`. It is created or refreshed at every start. It has an extra
  "Administration" tab. The server checks the role on every administrator call, not only in the screen.
- The administrator creates and removes analyst accounts from the Administration tab (password of at least 12
  characters). The administrator account cannot be created or removed from the screen.

### Two-step sign-in (administrator)

The administrator signs in with the password and then a 6-digit code from an authenticator app (Google Authenticator,
Microsoft Authenticator, Authy, 1Password). The first sign-in after this was added walks through the set-up: add the key
to the app, type the first code, then save the 8 one-time recovery codes, which are shown only once. A code works once,
and sign-in is limited to 5 tries a minute.

If the phone and the recovery codes are both lost: on the host (Render, Environment) add `CHECKAM_ADMIN_RESET_2FA` with the
value `true`, let it redeploy, sign in with the password and set up a new phone, then delete the variable again. The
variable only clears the set-up; it never lets anyone in without the password. `CHECKAM_ADMIN_2FA=false` turns the second
step off entirely (for local development only).

Use a long passphrase from a password manager, a login email nobody else knows, and never reuse them elsewhere. Sign-in is
limited to 5 tries a minute per address, and a session lasts 12 hours.

## What is kept and for how long

| Record | Default | Then |
|---|---|---|
| Saved check (message with numbers as codes, verdict, kind of scam) | 24 months | Counted into anonymous monthly totals, written to a compressed archive, removed from the database and from the campaign graph |
| Compressed archive (`checks-YYYY-MM.jsonl.gz`) | Up to 6 years after the live period | Deleted |
| Cache of finished answers | 30 days | Deleted |
| Review flags | Until an analyst reads them, then 24 months | Deleted |
| Monthly totals | Kept | They keep the public counter correct |
| Published alerts | Public page shows 90 days | Older alerts leave the page and stay in the signed log |

The periods can be changed in the Administration tab (Retention). The cleanup runs by itself every 24 hours and can be
previewed (dry run) or run on demand. The archive is stored beside the database, so on Render it lives on the
persistent disk (`/var/data/archive`) and survives a redeploy.

To read an archive: download it from the Administration tab, then `gzip -dc checks-2026-01.jsonl.gz` gives one JSON
record per line.

## Taking things down

- **An alert**: "Take down" hides it from the public page and keeps its signed record, so the chain of signatures still
  verifies. "Restore" brings it back. The public alerts list is cached for up to a minute.
- **One check**: "Delete one check" removes it from the database, its signed answer, review flags and the campaign graph.
- Every administrator action is written to the log at the bottom of the tab.

## French alert titles

A French title sits beside the signed record, not inside it, so old signed alerts are untouched. When an analyst leaves
the French title empty it is translated at publish time, and every day any alert without one gets a translation.

## Campaign graph

`POST /forget` on the campaign engine (port 8790, local to the service) removes old citizen-check observations, the links
from them and entities nothing refers to any more. The open dataset is never touched.

## Backups and long-term data

The masked checks are the project's long-term asset: they are kept live for 24 months, then in a compressed archive for up to 6 years (both periods can be changed by the administrator; a longer archive needs legal review and a clear notice first). A copy must also live somewhere other than the server.

| What | How |
|---|---|
| Database, archive, campaign graph, analyst memory and signing key | `python api/scripts/backup_data.py <folder> <how many to keep>` writes one zip; copy it to a second place (another disk, a private cloud drive, or Huawei Cloud OBS) |
| Case store in PostgreSQL | Use the cloud database's own automatic backups (for example RDS); the script then saves the files around it |
| How often | Weekly at the start, daily once the service has real users |

Shared cache and database: set `CHECKAM_REDIS_URL` (for example `redis://:password@host:6379/0`) to share repeat answers and request limits across instances, and `CHECKAM_DATABASE_URL` (for example `postgresql://user:password@host:5432/checkam`) to keep the case store in PostgreSQL. Both are optional. On Render, add them under Environment for the service and redeploy.

## WhatsApp channel

CheckAm answers on WhatsApp through Meta's WhatsApp Cloud API: a person forwards a message or sends a screenshot and gets the same verdict as in the app and on Telegram, in English or French, in a short format with the reasons, what to do and the signed link. The channel is off until all three settings below exist. `GET /health/channels` shows `"whatsapp": "on"` or `"off"` (and Telegram the same way).

| Setting (Render, Environment) | What it is |
|---|---|
| `WHATSAPP_VERIFY_TOKEN` | Any long random text you choose. You type the same text in Meta when you register the webhook |
| `WHATSAPP_APP_SECRET` | The app secret of the Meta app (App settings, Basic). Every delivery is checked with it: `X-Hub-Signature-256` is the HMAC-SHA256 of the body, and a delivery that does not match is refused with 403 |
| `WHATSAPP_TOKEN` | A permanent access token of a system user that has the WhatsApp Business account. It sends replies and downloads screenshots |

The reply goes to the phone number id that received the message, taken from the delivery itself, so no phone number id setting is needed.

Meta setup (done once by the owner):
1. In the Meta app, add the WhatsApp product, and create or pick the business number.
2. WhatsApp, Configuration, Webhook: callback URL `https://checkam.me/whatsapp/webhook`, verify token the same text as `WHATSAPP_VERIFY_TOKEN`. Meta calls `GET /whatsapp/webhook` with `hub.challenge`; the service answers it only for the right token.
3. Subscribe the webhook to the `messages` field.
4. Set the three settings on Render and redeploy. Open `/health/channels` to see `on`.

How it treats people, the same rules as Telegram: the sender's number is used to send the reply and, as a one-way hash held only in memory, to count requests (8 checks a minute and 60 an hour for each person; chat is limited separately). It is never written to the database, a log or a trace. A message id is answered once, so Meta's repeat deliveries do nothing. Status callbacks (sent, delivered, read) and reactions are ignored. Voice notes and files get a short explanation. A reply to one of CheckAm's questions goes back to the same case. Screenshots are read and never stored.

## Merchant and fintech risk API

A shop, a wallet or a bank asks CheckAm whether what a customer showed them is risky, and gets one word, the reasons and a signature.

Keys. Only an administrator issues and revokes keys, with the existing admin session (Authorization: Bearer token). Keys belong to the `api_client` role in `access.py`, which holds one permission (`risk_api`) and cannot sign in or read anything else.

| Call | What it does |
|---|---|
| `POST /admin/api-clients` with `{"name": "Boutique Mboa", "per_minute": 60}` | Creates a key. The answer holds `id`, `name`, `per_minute` and `key` (starts with `ck_`). The key is shown this once; only its hash is kept |
| `GET /admin/api-clients` | Lists the clients: id, name, first 7 characters of the key, created, created by, revoked at, number of calls, last used |
| `POST /admin/api-clients/{id}/revoke` | Stops the key at once |

Request: `POST /api/v1/risk`, header `X-Api-Key: ck_...`, JSON body, at least one of `message`, `number` and `link`:

```json
{"message": "Congratulations you won 500000 FCFA, send 5000 to 677000123", "number": "677000123", "link": "mtn-win.xyz", "amount_fcfa": 5000, "channel": "sms"}
```

`message` up to 4000 characters, `number` and `link` as the customer wrote them, `amount_fcfa` a whole number from 0 to 50 000 000, `channel` one lowercase word (sms, whatsapp, call, web, ussd, email, other).

Response (200):

```json
{"risk": "high", "verdict": "scam", "reasons": ["It makes a claim you cannot see behind, the kind scams are built on. ..."],
 "evidence_ids": ["message:claim"], "signed": true, "issued_at": "2026-12-04T17:02:11+00:00",
 "algorithm": "Ed25519 over SHA-256 of canonical JSON of risk, verdict, reasons, evidence_ids, issued_at",
 "hash": "<sha256 hex>", "signature": "<base64>", "public_key": "<base64>"}
```

`risk` is `low`, `medium`, `high` or `unknown`. `verdict` is the app's own word (looks_genuine, suspicious, scam, cant_tell). The mapping: scam is high, suspicious is medium, looks_genuine is low, cant_tell (not enough to decide, or nothing to check) is unknown. `high` is only given when the verdict is scam with strong evidence, and the pipeline gives that verdict only for hard evidence (what a message does or what CheckAm's records show, never how it looks). A message that only looks like a scam is `medium`. `evidence_ids` are `table:id` references to the records behind the reasons (reported numbers, campaigns, message facts).

Verifying the signature: take the five fields `risk`, `verdict`, `reasons`, `evidence_ids`, `issued_at`; write them as JSON with keys sorted, no spaces after `:` or `,` and non-ASCII characters left as they are; the SHA-256 of that text in hex must equal `hash`; the Ed25519 `signature` (base64) must verify over those hex characters with `public_key` (the same key as the alerts and receipts, also at `GET /alerts`). Keep the signed answer with the order: it proves what CheckAm said and when.

Errors: 401 missing, unknown or revoked key; 400 none of message, number or link; 422 a field out of range; 429 over the key's allowance (the `Retry-After` header says how many seconds). Each key has its own allowance: `per_minute` calls a minute and 100 times that a day.

Privacy: the check runs without saving. No message, number, link or amount is written to the database, so a customer's number never enters CheckAm's history by being asked about. Only the key's call count and last use are kept. The merchant should send only what it needs: the customer's own phone number is not needed.
