import os

import pytest

import lab


@pytest.fixture
def stack(tmp_path_factory):
    made = []

    def make(**kw):
        # AF_UNIX paths are short: do not nest under the test's long name
        s = lab.Stack(tmp_path_factory.mktemp("s"), **kw)
        made.append(s)
        return s
    yield make
    errs = []
    for s in made:
        try:
            s.stop()
        except AssertionError as e:
            errs.append(str(e))
    assert not errs, "\n".join(errs)


def pytest_report_header(config):
    return f"haproxy: {lab.HAPROXY}, harness: {lab.HARNESS}"


@pytest.fixture(scope="session")
def certs(tmp_path_factory):
    """two certificates in one directory: a.example (the default), b.example"""
    d = tmp_path_factory.mktemp("certs")
    for i, name in enumerate(("a.example", "b.example")):
        pem = d / f"{i}.pem"
        assert os.system(
            f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 "
            f"-subj /CN={name} -addext subjectAltName=DNS:{name} "
            f"-keyout {d}/k -out {d}/c 2>/dev/null && cat {d}/c {d}/k > {pem} && rm {d}/c {d}/k") == 0
    return d
