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
