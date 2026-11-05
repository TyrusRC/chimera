"""Tests for Sigma/Suricata rule authoring from IOCs (detection_engineering.rule_author)."""
from __future__ import annotations

import json
import shutil
import subprocess

import pytest
import yaml

from chimera.detection_engineering.rule_author import (
    author, sigma_rules, sigma_yaml, suricata_rules,
)

IOCS = {
    "domains": ["evil.example.com", "evil.example.com", "c2.bad.net"],  # dup on purpose
    "ipv4": ["203.0.113.7"],
    "urls": ["http://evil.example.com/gate.php?id=1"],
    "user_agents": ['Mozilla/4.0 (compatible; "MSIE")'],   # has a quote to escape
    "registry_keys": ["HKCU\\Software\\Evil\\Run"],
    "hashes": {"md5": [], "sha1": [], "sha256": ["a" * 64]},
}


def test_sigma_rules_are_valid_yaml_and_deduped():
    docs = list(yaml.safe_load_all(sigma_yaml(IOCS)))
    assert docs, "expected at least one Sigma rule"
    for d in docs:
        assert {"title", "logsource", "detection"} <= set(d)
        assert d["detection"]["condition"] == "selection"
    # domain dedupe: the dns rule lists each domain once
    dns = next(d for d in docs if d["logsource"]["category"] == "dns_query")
    assert dns["detection"]["selection"]["QueryName"] == ["evil.example.com", "c2.bad.net"]


def test_sigma_covers_each_populated_class():
    cats = {r["logsource"]["category"] for r in sigma_rules(IOCS)}
    assert {"dns_query", "network_connection", "proxy", "registry_set",
            "process_creation"} <= cats


def test_suricata_rules_well_formed_and_sids_unique():
    rules = suricata_rules(IOCS, sid_start=2000000)
    assert rules
    sids = []
    for r in rules:
        assert r.startswith("alert ") and r.rstrip().endswith(")")
        assert 'msg:"CHIMERA' in r and "sid:" in r and "rev:1;" in r
        sids.append(int(r.split("sid:")[1].split(";")[0]))
    assert sids == sorted(sids) and len(sids) == len(set(sids))   # unique + increasing
    assert any('dns.query; content:"evil.example.com"' in r for r in rules)
    assert any("alert ip $HOME_NET any -> 203.0.113.7 any" in r for r in rules)


def test_suricata_content_escaping():
    # the quote in the user-agent must be backslash-escaped inside content:
    rules = suricata_rules({"user_agents": ['bad"; drop']})
    ua = next(r for r in rules if "http.user_agent" in r)
    assert '\\"' in ua and '\\;' in ua


def test_empty_iocs_yields_no_rules():
    out = author({"domains": [], "ipv4": []}, fmt="both")
    assert out["sigma_count"] == 0 and out["suricata_count"] == 0


def test_author_bad_format_raises():
    with pytest.raises(ValueError):
        author(IOCS, fmt="snort")


@pytest.mark.asyncio
async def test_author_detections_tool_from_strings():
    from chimera.mcp_handlers import exploit
    strings = ["connect http://evil.example.com/gate.php", "203.0.113.7", "c2.bad.net"]
    reply = await exploit.dispatch("author_detections", {"strings": strings, "format": "both"})
    data = json.loads(reply[0].text)
    assert data["sigma_count"] >= 1 and data["suricata_count"] >= 1
    assert "evil.example.com" in data["sigma"]


@pytest.mark.skipif(not shutil.which("suricata"), reason="suricata not installed")
def test_suricata_rules_pass_suricata_T(tmp_path):
    rf = tmp_path / "chimera.rules"
    rf.write_text("\n".join(suricata_rules(IOCS)) + "\n")
    proc = subprocess.run(["suricata", "-T", "-S", str(rf), "-l", str(tmp_path)],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr + proc.stdout
