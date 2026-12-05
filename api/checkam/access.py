"""Who may do what.

Four kinds of account sign in to the desk. What each may do is written here once, as data, and every route asks this module instead
of comparing role names by itself:

  admin      runs the service: everything, including accounts, settings and retention.
  analyst    the CheckAm desk: reads everything, reviews, publishes alerts and keeps the memory.
  regulator  an authority such as ANTIC or MINPOSTEL: reads everything across all operators, can compare operators and
             download reports, and changes nothing.
  operator   the fraud team of one operator (MTN, Orange, Camtel): reads only the checks of its own operator and keeps
             that operator's own case files.

A new kind of account is one more entry in ROLES, not a new comparison in a route."""
from dataclasses import dataclass
from enum import Enum


class Perm(str, Enum):
    READ_CHECKS = "read_checks"          # the checks list, one check, number histories
    READ_CAMPAIGNS = "read_campaigns"    # the campaign graph: it joins numbers across operators, so it is never scoped
    OVERSIGHT = "oversight"              # the comparison of operators
    WATCH_READ = "watch_read"
    WATCH_WRITE = "watch_write"
    REPORTS = "reports"                  # signed PDF reports
    REVIEW = "review"                    # confirm or dismiss what people flag, correct a check
    PUBLISH = "publish"                  # public alerts, on any subject
    PUBLISH_OWN = "publish_own"          # public alerts that concern only the account's own operator
    MEMORY = "memory"
    CONTRIBUTIONS = "contributions"
    ADMIN = "admin"
    RISK_API = "risk_api"                # the merchant and fintech risk API, by API key (merchant.py)


ALL = frozenset(Perm)
ROLES: dict[str, frozenset[Perm]] = {
    "admin": ALL,
    "analyst": ALL - {Perm.ADMIN},
    # an authority reads everything and issues alerts for the public in its own name; case files stay with operators and the desk
    "regulator": frozenset({Perm.READ_CHECKS, Perm.READ_CAMPAIGNS, Perm.OVERSIGHT, Perm.WATCH_READ, Perm.REPORTS, Perm.PUBLISH}),
    "operator": frozenset({Perm.READ_CHECKS, Perm.WATCH_READ, Perm.WATCH_WRITE, Perm.REPORTS, Perm.PUBLISH_OWN}),
    # the public judge account: looks at everything a reviewer needs and changes nothing on the live site
    "judge": frozenset({Perm.READ_CHECKS, Perm.READ_CAMPAIGNS, Perm.OVERSIGHT, Perm.WATCH_READ, Perm.REPORTS}),
    # a merchant or fintech system calling the risk API with a key. It never signs in: only the administrator issues and revokes its keys
    "api_client": frozenset({Perm.RISK_API}),
}
# accounts that belong to another organisation and so always sign in with a second step
EXTERNAL = ("regulator", "operator")
LABEL = {"admin": "Administrator", "analyst": "CheckAm desk", "regulator": "Authority", "operator": "Operator fraud team", "judge": "Judge (view only)", "api_client": "API client (risk API)"}
OPERATORS = ("mtn", "orange", "nexttel", "camtel", "other")
OPERATOR_NAMES = {"mtn": "MTN", "orange": "Orange", "nexttel": "Nexttel", "camtel": "Camtel", "other": "Other operator"}
# the bodies that may hold an authority account; "Other" lets the administrator name one that is not listed
AUTHORITIES = ("ANTIC", "MINPOSTEL", "ART", "ANIF", "COBAC", "MINCOMMERCE", "DGSN", "Gendarmerie nationale", "MINJUSTICE")


@dataclass(frozen=True)
class Account:
    email: str
    role: str
    org: str = ""

    def can(self, perm: Perm) -> bool:
        return perm in ROLES.get(self.role, frozenset())

    @property
    def operator(self) -> str:
        """The operator this account is limited to, or "" when it may see every operator."""
        if self.role != "operator":
            return ""
        org = self.org.strip().lower()
        return org if org in OPERATORS else "other"

    def sees(self, operator: str | None) -> bool:
        """May this account see a record that belongs to this operator?"""
        return not self.operator or (operator or "other") == self.operator

    def permissions(self) -> list[str]:
        return sorted(p.value for p in ROLES.get(self.role, frozenset()))


def valid_org(role: str, org: str) -> bool:
    """An operator account must name one of the listed operators, or "Other operator: <name>". Any other kind needs a name."""
    o = org.strip().lower()
    if role == "operator":
        return o in OPERATORS or o.startswith("other")
    return bool(o)


def valid_role(role: str) -> bool:
    return role in ROLES
