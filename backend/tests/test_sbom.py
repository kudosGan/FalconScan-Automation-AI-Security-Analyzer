"""The software parts list. Built from uploaded code on this computer; nothing is sent anywhere."""
import pytest

import sbom
from test_enterprise import secure, signin  # noqa: F401  (secure is a fixture)
from test_vulnlib import LOCK_V3, project


def test_libraries_are_listed_once_with_private_ones_marked():
    content = project({"package-lock.json": LOCK_V3})
    got = sbom.build("Panda Test Shop", [content, content])
    bom = got["bom"]
    assert (bom["bomFormat"], bom["specVersion"], got["components"]) == ("CycloneDX", "1.5", 3)
    assert [c.get("purl") for c in bom["components"]] == ["pkg:npm/%40scope/deep@2.1.0", "pkg:npm/left-lib@1.0.0", None]
    scoped, _, private = bom["components"]
    assert (scoped["group"], scoped["name"]) == ("@scope", "deep")
    assert private["name"] == "inside-only" and "private" in private["properties"][0]["value"]
    assert bom["compositions"] == [{"aggregate": "incomplete"}]
    assert len({c["bom-ref"] for c in bom["components"]}) == 3


def test_older_saved_code_says_what_is_missing():
    content = project({"package-lock.json": LOCK_V3})
    del content["privateList"]
    got = sbom.build("x", [content])
    assert got["components"] == 2 and "missing" in got["notes"][0]


@pytest.mark.parametrize("documents", [[], [{}], [{"packages": [["npm", "bad name!", "1.0.0"], ["pip", "x", "1.0"], "x"]}], ["text"]])
def test_nothing_to_list_is_an_error_not_an_empty_list(documents):
    with pytest.raises(ValueError, match="No libraries"):
        sbom.build("x", documents)


def test_a_viewer_can_download_it_and_a_visitor_cannot(secure):  # noqa: F811
    from fastapi.testclient import TestClient
    import main
    body = {"name": "Panda Test Shop", "documents": [project({"package-lock.json": LOCK_V3})]}
    assert TestClient(main.app).post("/sbom", json=body).status_code in (401, 403)
    answer = signin("vera", "viewer").post("/sbom", json=body)
    assert answer.status_code == 200 and answer.json()["components"] == 3
