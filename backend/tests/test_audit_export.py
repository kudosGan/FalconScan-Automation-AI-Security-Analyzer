import audit


def test_export_holds_every_entry_not_only_one_screen_page():
    for n in range(1005):
        audit.log("tester", "export.test", f"entry-{n}")
    lines = audit.to_csv().lstrip("\ufeff").strip().split("\r\n")
    rows = [x for x in lines[1:] if not x.startswith("#")]
    head = audit.verify()["head"]
    assert len(rows) == audit.verify()["checked"] >= 1005
    assert any('"entry-0"' in x for x in rows) and '"entry-1004"' in rows[-1]      # oldest kept, newest last
    assert lines[-1] == "# head hash: " + head and rows[-1].endswith('"' + head + '"')
    assert len(audit.entries(limit=5000)) == 1000                                  # the screen is still read a page at a time
