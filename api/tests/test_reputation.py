"""Crowd reputation: a number is 'reported' only through the threshold rule, and abuse scenarios do not get through."""
import sqlite3

from checkam import reputation as rep
from checkam.reputation import DAY, Report, evaluate, fingerprint

NOW = 1_800_000_000.0
FP = [fingerprint("salt", f"user{i}") for i in range(40)]


def R(i, ago_days=0.0, ago_min=0.0, analyst=""):
    return Report("number", "671172400", FP[i], NOW - ago_days * DAY - ago_min * 60, analyst)


def test_fingerprint_hides_the_raw_value_and_is_stable():
    a = fingerprint("s", "1.2.3.4")
    assert a == fingerprint("s", "1.2.3.4") and "1.2.3.4" not in a and a != fingerprint("t", "1.2.3.4")


def test_subject_key_one_spelling():
    assert rep.subject_key("number", "+237 6 71 17 24 00") == rep.subject_key("number", "671172400") == "671172400"
    assert rep.subject_key("link", "https://www.Foo.cm/x/") == "foo.cm/x"


def test_three_reporters_over_two_days_is_reported():
    s = evaluate([R(0, 2), R(1, 1), R(2, 0)], NOW)
    assert s.reported and s.status == "reported" and s.reporters == 3 and s.days >= 2


def test_one_person_spamming_never_reaches_reported():
    s = evaluate([R(0, ago_min=m) for m in range(0, 600, 5)], NOW)
    assert not s.reported and s.reporters <= 1


def test_one_person_spamming_across_days_still_one_reporter():
    s = evaluate([R(0, ago_days=d) for d in range(10)], NOW)
    assert not s.reported and s.reporters == 1


def test_two_reporters_are_not_enough_even_with_an_analyst():
    s = evaluate([R(0, 3), R(1, 1), R(2, 0, analyst="confirm")], NOW)
    assert not s.reported  # the analyst row is not a crowd reporter


def test_same_day_trickle_needs_two_days():
    s = evaluate([R(0, ago_min=300), R(1, ago_min=200), R(2, ago_min=100)], NOW)
    assert not s.reported and s.status == "building"


def test_same_day_with_analyst_confirmation_passes():
    s = evaluate([R(0, ago_min=300), R(1, ago_min=200), R(2, ago_min=100), Report("number", "671172400", "analyst", NOW, "confirm")], NOW)
    assert s.reported and s.analyst_confirmed


def test_rival_flood_from_few_fingerprints_is_quarantined():
    flood = [R(i % 3, ago_min=k * 0.5) for k, i in enumerate(range(20))]
    s = evaluate(flood, NOW)
    assert not s.reported and s.quarantined == 20 and s.reporters == 0


def test_flood_does_not_hide_honest_later_reports():
    flood = [R(i % 2, ago_days=3, ago_min=k * 0.5) for k, i in enumerate(range(20))]
    honest = [R(5, 2), R(6, 1), R(7, 0)]
    s = evaluate(flood + honest, NOW)
    assert s.reported and s.reporters == 3


def test_rate_limited_reporter_burst_is_set_aside():
    # one reporter files 10 times in an hour (limit 6), plus two honest reporters on other days
    spam = [R(0, ago_min=k) for k in range(10)]
    s = evaluate(spam + [R(1, 2), R(2, 1)], NOW)
    assert not s.reported and s.reporters == 2
    assert any("too many" in r for r in s.reasons)


def test_slow_trickle_over_weeks_decays_below_the_weight_floor():
    s = evaluate([R(0, 140), R(1, 135), R(2, 130)], NOW)
    assert not s.reported and "too old" in " ".join(s.reasons)


def test_slow_trickle_that_stays_fresh_is_reported():
    s = evaluate([R(0, 20), R(1, 10), R(2, 1)], NOW)
    assert s.reported


def test_reports_older_than_max_age_are_ignored():
    s = evaluate([R(0, 200), R(1, 190), R(2, 185)], NOW)
    assert s.status == "none" and s.reporters == 0


def test_mixed_crowd_and_one_spammer_counts_honest_ones_only_once_each():
    reports = [R(0, 3), R(0, 2), R(0, 1), R(0, 0), R(1, 2)]
    s = evaluate(reports, NOW)
    assert not s.reported and s.reporters == 2


def test_protected_numbers_and_codes_cannot_become_reported():
    for kind, v in (("number", "*126#"), ("number", "#150#"), ("number", "8787"), ("number", "650528787"), ("number", "+237 698 717 171"), ("link", "https://mtn.cm/x"), ("link", "pay.orange.cm")):
        assert rep.is_protected(kind, v), v
    assert not rep.is_protected("number", "671172400")
    assert not rep.is_protected("link", "mtn-cm-prize.xyz")  # a lookalike is not the operator
    s = evaluate([R(0, 3), R(1, 2), R(2, 1), Report("number", "8787", "analyst", NOW, "confirm")], NOW, protected=True)
    assert s.status == "protected" and not s.reported


def test_extra_protected_list():
    assert rep.is_protected("number", "677000111", extra=("677 000 111",))


def test_analyst_rejection_clears_and_sticks():
    s = evaluate([R(0, 3), R(1, 2), R(2, 1), Report("number", "671172400", "analyst", NOW - 100, "reject")], NOW)
    assert s.status == "cleared" and not s.reported
    # a later confirmation reopens it
    s = evaluate([R(0, 3), R(1, 2), R(2, 1), Report("number", "671172400", "a", NOW - 100, "reject"), Report("number", "671172400", "a", NOW - 10, "confirm")], NOW)
    assert s.reported


def test_sql_helper_roundtrip_and_protection():
    c = sqlite3.connect(":memory:")
    rep.ensure_schema(c)
    for i, d in ((0, 2), (1, 1), (2, 0)):
        rep.record(c, "number", "+237 671 172 400", FP[i], NOW - d * DAY)
    assert rep.standing(c, "number", "671172400", now=NOW).reported
    assert not rep.standing(c, "number", "699999999", now=NOW).reported
    for i, d in ((0, 2), (1, 1), (2, 0)):
        rep.record(c, "number", "8787", FP[i], NOW - d * DAY)
    assert rep.standing(c, "number", "8787", now=NOW).status == "protected"


def test_sql_helper_rejects_bad_decision():
    c = sqlite3.connect(":memory:")
    rep.ensure_schema(c)
    try:
        rep.record(c, "number", "671172400", "x", analyst="maybe")
    except ValueError:
        return
    raise AssertionError("expected ValueError")
