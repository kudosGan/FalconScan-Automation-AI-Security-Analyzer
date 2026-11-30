import controls
import rules
from sarif import to_sarif


def test_every_rule_has_exactly_one_theme():
    listed = [r for ids in controls._RULES_BY_THEME.values() for r in ids.split()]
    assert len(listed) == len(set(listed)), "a rule is listed under two themes"
    assert set(listed) == {r["id"] for r in rules.RULES}
    assert set(controls._RULES_BY_THEME) == set(controls.THEMES)


def test_every_theme_names_controls_in_all_four_frameworks():
    for name, theme in controls.THEMES.items():
        assert set(theme) == set(controls.FRAMEWORKS) and all(theme.values()), name


def test_catalog_findings_and_sarif_carry_the_controls():
    assert "SC-8" in rules.BY_ID["PA-ACT-001"]["controls"]["nist"]
    assert "A.8.2" in rules.meta("MD-ROLE-001")["controls"]["iso"]
    tags = {r["id"]: r["properties"]["tags"] for r in to_sarif([])["runs"][0]["tool"]["driver"]["rules"]}
    assert "NIST 800-53 Rev. 5: SC-8" in tags["PA-ACT-001"]


def test_changing_one_rules_controls_does_not_change_another():
    rules.meta("PA-SEC-001")
    controls.for_rule("PA-SEC-001")["nist"].append("X")
    assert "X" not in controls.for_rule("MD-SEC-001")["nist"]
