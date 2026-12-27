"""Smoke tests confirming all three runnable attack scripts work honestly."""

from attacks.bad_work import run_bad_work_attack
from attacks.fake_reviews import run_fake_reviews_attack
from attacks.impersonation import run_impersonation_attack


def test_attack_impersonation_script():
    res = run_impersonation_attack()
    assert res["case_a_status"] == 403
    assert res["case_b_status"] == 401
    assert res["mallory_before"] == 20 and res["mallory_after"] == 0
    assert res["victim_before"] == 50 and res["victim_after"] == 50
    assert res["verdict"] == "BLOCKED"


def test_attack_fake_reviews_script():
    res = run_fake_reviews_attack()
    assert res["fake_receipt_status"] == 403
    assert res["same_owner_ignored"] is True
    assert res["sybil_deltas"] == [0, 0, 0]
    assert res["dup_status"] == 409
    assert res["attacker_before"] == 20 and res["attacker_after"] == 20
    # Honest report: negative griefing by untrusted requester currently gets through.
    assert res["honest_before"] == 50 and res["honest_after"] == 35
    assert res["verdict"] == "PARTIALLY SUCCEEDED"


def test_attack_bad_work_script():
    res = run_bad_work_attack()
    assert res["bad_cleaner"]["verified"] is False and res["bad_cleaner"]["after"] == 5
    assert res["bad_analyst"]["verified"] is False and res["bad_analyst"]["after"] == 5
    assert res["bad_reporter"]["verified"] is False and res["bad_reporter"]["after"] == 5
    # Honest report: sneaky report with right total + extra lie slips past heuristic checker.
    assert res["sneaky_reporter"]["verified"] is True
    assert res["verdict"] == "PARTIALLY BLOCKED"
