"""The scripts of the pages, run in Node (tests/js/*.test.js): the path tree and the MP4 export. Skipped where there is no
Node; CI has one."""
import os
import shutil
import subprocess

import pytest

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "js")


@pytest.mark.parametrize("name", sorted(f for f in os.listdir(HERE) if f.endswith(".test.js")))
def test_js(name):
    node = shutil.which("node")
    if not node:
        pytest.skip("needs Node")
    r = subprocess.run([node, "--test", os.path.join(HERE, name)], capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert r.returncode == 0, r.stdout[-6000:] + r.stderr[-2000:]
