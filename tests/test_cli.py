

def test_demo_rebuild_survives_readonly_folders(tmp_path):
    import os, stat
    from blastradius.cli import build_demo
    db = tmp_path / "g"
    build_demo(str(db))
    for d, dirs, _ in os.walk(db):
        for x in dirs:
            os.chmod(os.path.join(d, x), stat.S_IREAD)
    build_demo(str(db))  # must not raise PermissionError
    assert (db / "graph.json").exists()
