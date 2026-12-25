"""examples/: every configuration loads, and the agent there does what it says."""
import subprocess
import sys

import pytest

import lab
from lab import pattern

EX = lab.ROOT / "examples"
AGENT = [sys.executable, EX / "agent.py", "unix:{sock}"]


@pytest.mark.parametrize("cfg", sorted(EX.glob("*.cfg")), ids=lambda p: p.stem)
def test_configuration_loads(cfg, certs, tmp_path):
    f = tmp_path / cfg.name
    f.write_text(cfg.read_text().replace("/etc/haproxy/certs", str(certs)))
    p = subprocess.run([lab.HAPROXY, "-c", "-f", f], capture_output=True, text=True)
    assert p.returncode == 0 and "WARNING" not in p.stderr, p.stderr


def test_agent(stack):
    s = stack(agent_cmd=AGENT, flt="request-body hold request-body-max 4m response hold response-body-max 4m",
              front="http-after-response set-header X-Var %[var(txn.xngin.rule)]")
    s.up.pages["/leak"] = ((), b"a" * 50000 + b"SECRET")
    r = s.get("/echo")
    assert r.status == 200 and r.get("x-checked") == "yes" and r.get("x-var") == "default"
    assert b'"x-agent"' in r.body.lower()
    r = s.get("/blocked/x")
    assert (r.status, r.body) == (403, b"Blocked by the agent.\n")
    r = s.get("/old")
    assert (r.status, r.get("location")) == (301, "/new")
    assert s.get("/echo", method="POST", body=pattern(300000)).status == 200
    assert s.get("/echo", method="POST", body=pattern(300000) + b"<SCRIPT>").status == 403
    assert s.get("/bytes/300000").body == pattern(300000)
    r = s.get("/leak")
    assert (r.status, r.body) == (502, b"Withheld.\n")


def test_agent_with_a_tap(stack):
    s = stack(agent_cmd=AGENT, flt="response tap")
    for _ in range(3):
        assert s.get("/bytes/300000").body == pattern(300000)
