import os
import sys

import pytest

from netaudit.collector import collect_all, load_inventory, main, safe_filename

GOOD_CONFIG = "hostname R1\nline vty 0 4\n transport input telnet\n" + "!\n" * 10


class FakeConn:
    def __init__(self, text):
        self.text, self.sent, self.closed, self.enabled = text, [], False, False

    def enable(self):
        self.enabled = True

    def send_command(self, cmd):
        self.sent.append(cmd)
        return self.text

    def disconnect(self):
        self.closed = True


def make_connect(texts, conns=None):
    def connect(row):
        if row["host"] not in texts:
            raise TimeoutError("connection timed out")
        conn = FakeConn(texts[row["host"]])
        if conns is not None:
            conns.append(conn)
        return conn
    return connect


def write_inventory(tmp_path, body):
    p = tmp_path / "inv.csv"
    p.write_text(body)
    return str(p)


def test_inventory_defaults_and_comments(tmp_path):
    inv = write_inventory(tmp_path, "# note\nhost,username\n10.0.0.1,ops\n\n10.0.0.2,ops\n")
    rows = load_inventory(inv)
    assert [r["name"] for r in rows] == ["10.0.0.1", "10.0.0.2"]
    assert rows[0]["device_type"] == "cisco_ios"


def test_inventory_missing_columns(tmp_path):
    with pytest.raises(ValueError):
        load_inventory(write_inventory(tmp_path, "name,host\nR1,10.0.0.1\n"))


def test_safe_filename_blocks_traversal():
    assert "/" not in safe_filename("../../etc/passwd")
    assert not safe_filename("../evil").startswith(".")
    assert safe_filename("R1 EDGE") == "R1_EDGE.cfg"
    assert safe_filename("...") == "device.cfg"


def test_collect_all_isolates_failures_and_only_sends_show(tmp_path):
    rows = [{"name": "R1", "host": "10.0.0.1", "device_type": "cisco_ios", "username": "u"},
            {"name": "R2", "host": "10.0.0.2", "device_type": "cisco_ios", "username": "u"}]
    conns = []
    written, failed = collect_all(rows, make_connect({"10.0.0.1": GOOD_CONFIG}, conns), tmp_path / "out")
    assert [p.name for p in written] == ["R1.cfg"]
    assert failed and failed[0][0] == "R2" and "TimeoutError" in failed[0][1]
    assert conns[0].sent == ["show running-config"] and conns[0].closed


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_saved_configs_are_owner_only(tmp_path):
    rows = [{"name": "R1", "host": "10.0.0.1", "device_type": "cisco_ios", "username": "u"}]
    written, _ = collect_all(rows, make_connect({"10.0.0.1": GOOD_CONFIG}), tmp_path)
    assert (written[0].stat().st_mode & 0o777) == 0o600


def test_bad_device_output_is_a_failure(tmp_path):
    rows = [{"name": "R1", "host": "10.0.0.1", "device_type": "cisco_ios", "username": "u"}]
    written, failed = collect_all(
        rows, make_connect({"10.0.0.1": "% Invalid input detected at '^' marker."}), tmp_path)
    assert written == [] and len(failed) == 1


def test_enable_mode_used_when_requested(tmp_path):
    rows = [{"name": "R1", "host": "10.0.0.1", "device_type": "cisco_ios", "username": "u"}]
    conns = []
    collect_all(rows, make_connect({"10.0.0.1": GOOD_CONFIG}, conns), tmp_path, use_enable=True)
    assert conns[0].enabled


def test_main_collects_and_audits(tmp_path, capsys):
    inv = write_inventory(tmp_path, "host,username,name\n10.0.0.1,ops,R1\n")
    code = main([inv, "-o", str(tmp_path / "cfgs"), "--audit"],
                connect=make_connect({"10.0.0.1": GOOD_CONFIG}))
    out = capsys.readouterr().out
    assert (tmp_path / "cfgs" / "R1.cfg").exists()
    assert "NET-001" in out  # telnet finding from the audit step
    assert code == 1  # audit found HIGH issues


def test_main_reports_failure_exit_code(tmp_path, capsys):
    inv = write_inventory(tmp_path, "host,username\n10.0.0.9,ops\n")
    assert main([inv, "-o", str(tmp_path / "c")], connect=make_connect({})) == 1


def test_main_without_netmiko_exits_two(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "netmiko", None)  # makes `import netmiko` fail
    inv = write_inventory(tmp_path, "host,username\n10.0.0.1,ops\n")
    assert main([inv]) == 2
    assert "netmiko is not installed" in capsys.readouterr().err