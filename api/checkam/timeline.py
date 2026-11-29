"""When a number or a link was seen, and whether it is being seen more and more.

A number reported once last year and a number reported five times this week are different threats, and the second is the one a
fraud team must act on first. A Timeline holds the dates at which something was seen (reports, public alerts, earlier checks)
and says, in plain words, how old it is, how often it is seen now, and whether that is rising."""
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone


def _day(value) -> date | None:
    """A date from an ISO string, a date or a datetime; None when there is nothing usable."""
    if not value:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value).strip()
    if len(text) == 7 and text[4] == "-":  # a month, as the reports carry it: the first of that month
        try:
            return date(int(text[:4]), int(text[5:7]), 1)
        except ValueError:
            return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")[:19]).date()
    except ValueError:
        try:
            return date.fromisoformat(str(value)[:10])
        except ValueError:
            return None


@dataclass(frozen=True)
class Timeline:
    days: tuple[date, ...]

    @classmethod
    def of(cls, *sources) -> "Timeline":
        """Every date from any number of lists of dates, ignoring what cannot be read."""
        found = [d for source in sources for d in (_day(v) for v in source) if d]
        return cls(tuple(sorted(found)))

    @property
    def count(self) -> int:
        return len(self.days)

    @property
    def first_seen(self) -> date | None:
        return self.days[0] if self.days else None

    @property
    def last_seen(self) -> date | None:
        return self.days[-1] if self.days else None

    def within(self, start: date, end: date) -> int:
        return sum(1 for d in self.days if start <= d <= end)

    def recent(self, window: int = 7, today: date | None = None) -> int:
        today = today or datetime.now(timezone.utc).date()
        return self.within(today - timedelta(days=window - 1), today)

    def before_that(self, window: int = 7, today: date | None = None) -> int:
        today = today or datetime.now(timezone.utc).date()
        return self.within(today - timedelta(days=2 * window - 1), today - timedelta(days=window))

    def rising(self, window: int = 7, today: date | None = None) -> bool:
        return self.recent(window, today) >= 2 and self.recent(window, today) > self.before_that(window, today)

    def sentence(self, lang: str = "en", today: date | None = None) -> str | None:
        """How long this has been going on and whether it is picking up, or None when there is nothing to say."""
        if not self.days:
            return None
        today = today or datetime.now(timezone.utc).date()
        age = (today - self.days[0]).days
        recent, earlier = self.recent(7, today), self.before_that(7, today)
        fr = lang == "fr"
        if age <= 0:
            start = "vu pour la première fois aujourd'hui" if fr else "first seen today"
        elif age == 1:
            start = "vu pour la première fois hier" if fr else "first seen yesterday"
        else:
            start = f"vu pour la première fois il y a {age} jours" if fr else f"first seen {age} days ago"
        if self.rising(7, today):
            tail = (f"{recent} fois ces 7 derniers jours contre {earlier} la semaine d'avant" if fr else f"{recent} times in the last 7 days, against {earlier} the week before")
        elif recent:
            tail = (f"{recent} fois ces 7 derniers jours" if fr else f"{recent} time{'s' if recent != 1 else ''} in the last 7 days")
        else:
            quiet = (today - self.days[-1]).days
            tail = (f"pas revu depuis {quiet} jours" if fr else f"not seen for {quiet} days") if quiet > 14 else ""
        return start + (", " + tail if tail else "")
