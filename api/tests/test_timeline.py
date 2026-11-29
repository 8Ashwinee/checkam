from datetime import date

from checkam.timeline import Timeline

TODAY = date(2026, 11, 29)


def test_a_new_thing_says_when_it_was_first_seen():
    t = Timeline.of(["2026-11-29"])
    assert t.first_seen == TODAY and t.sentence("en", TODAY) == "first seen today, 1 time in the last 7 days"
    assert Timeline.of(["2026-11-28T10:00:00+00:00"]).sentence("en", TODAY).startswith("first seen yesterday")


def test_a_rising_number_is_called_rising_with_the_figures():
    t = Timeline.of(["2026-11-10", "2026-11-22", "2026-11-27", "2026-11-28", "2026-11-29"])
    assert t.rising(7, TODAY) and t.recent(7, TODAY) == 3 and t.before_that(7, TODAY) == 1
    assert t.sentence("en", TODAY) == "first seen 19 days ago, 3 times in the last 7 days, against 1 the week before"
    assert "3 fois ces 7 derniers jours contre 1 la semaine d'avant" in t.sentence("fr", TODAY)


def test_an_old_quiet_thing_says_it_has_not_been_seen_for_a_while_and_nothing_gives_nothing():
    t = Timeline.of(["2026-09-01", "garbage", None, ""])
    assert t.count == 1 and t.sentence("en", TODAY) == "first seen 89 days ago, not seen for 89 days"
    assert Timeline.of([]).sentence("en", TODAY) is None
