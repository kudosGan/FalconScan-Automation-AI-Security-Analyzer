"""The Python lock files: every package pinned to one version with hashes, and nothing in the direct lists left out."""
import re
from pathlib import Path

import pkgfiles

HERE = Path(__file__).resolve().parent.parent
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)==([^\s;\\]+)")


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def direct(name):
    """Package names in a requirements .in file, following -r lines."""
    out = set()
    for raw in (HERE / name).read_text().splitlines():
        line = raw.split("#")[0].strip()
        if line.startswith("-r "):
            out |= direct(line[3:].strip())
        elif line:
            out.add(norm(re.match(r"[A-Za-z0-9._\-]+", line).group(0)))
    return out


def locked(name):
    """{package: version} from a lock file, checking that each package has at least one hash."""
    pins, current = {}, None
    for raw in (HERE / name).read_text().splitlines():
        m = PIN.match(raw)
        if m:
            current = norm(m.group(1))
            assert current not in pins, f"{name}: {current} listed twice"
            pins[current] = m.group(2)
        elif raw.strip().startswith("--hash=sha256:") and current:
            pins[current] = pins[current] if isinstance(pins[current], tuple) else (pins[current], True)
        elif raw.strip() and not raw.lstrip().startswith("#"):
            raise AssertionError(f"{name}: unexpected line {raw!r} (edit requirements.in and rebuild the lock instead)")
    missing = [p for p, v in pins.items() if not isinstance(v, tuple)]
    assert not missing, f"{name}: no hash for {missing}"
    return {p: v[0] for p, v in pins.items()}


def test_every_direct_package_is_locked():
    for src, lock in (("requirements.in", "requirements.txt"), ("requirements-dev.in", "requirements-dev.txt")):
        pins = locked(lock)
        assert direct(src) - set(pins) == set(), f"{lock} is out of date with {src}"


def test_dev_lock_matches_the_main_lock():
    main, dev = locked("requirements.txt"), locked("requirements-dev.txt")
    assert {p: v for p, v in dev.items() if p in main} == main
    assert "pytest" in dev and "pytest" not in main


def test_falcon_scan_reads_its_own_lock_file():
    found = {norm(n): v for n, v, _ in pkgfiles.requirements((HERE / "requirements.txt").read_text())}
    assert found == locked("requirements.txt")
