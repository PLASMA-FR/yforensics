import hashlib

import pytest

from yforensics.store import Case, regular


def test_custody(tmp_path):
    src = tmp_path / "a"
    src.write_text("sample")
    c = Case.create(tmp_path / "case", src)
    assert c.jobs()[0]["sha512"] == hashlib.sha512(b"sample").hexdigest()
    assert c.check() == c.audit()[-1]["hash"]
    c.close()
    c = Case(tmp_path / "case")
    assert c.jobs()[0]["state"] == "queued"
    c.db.execute("UPDATE jobs SET size=9")
    with pytest.raises(ValueError, match="Manifest"):
        c.check()
    c.db.rollback()
    c.db.execute("UPDATE audit SET hash='bad'")
    with pytest.raises(ValueError, match="Audit"):
        c.check()


def test_links(tmp_path):
    src = tmp_path / "a"
    src.touch()
    (tmp_path / "sym").symlink_to(src)
    (tmp_path / "hard").hardlink_to(src)
    for name in ("sym", "hard", "a"):
        with pytest.raises((ValueError, OSError)), regular(tmp_path / name):
            pass
    with pytest.raises(ValueError, match="outside"):
        Case.create(tmp_path / "case", tmp_path)
