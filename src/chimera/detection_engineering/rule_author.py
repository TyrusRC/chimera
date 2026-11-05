"""Author Sigma (host/log) and Suricata (network) detection rules from IOCs.

chimera could author YARA (file/memory) rules but had nothing for the log- and
network-detection side. This turns the indicators ``extract_iocs`` recovers —
domains, IPs, URLs, user-agents, registry keys, file hashes — into ready-to-drop
Sigma and Suricata rules. Deterministic and offline: Sigma rules are emitted as
valid YAML (one document per IOC class that has data) and Suricata rules as
IDS rule text with sequential SIDs. Inputs are de-duplicated; nothing is
invented — a rule is produced only for a class that actually has indicators.
"""
from __future__ import annotations

import yaml


def _dedupe(seq) -> list[str]:
    out, seen = [], set()
    for s in seq or []:
        s = str(s)
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _hash_list(iocs: dict) -> list[str]:
    h = iocs.get("hashes") or {}
    return _dedupe([*h.get("sha256", []), *h.get("md5", []), *h.get("sha1", [])])


def sigma_rules(iocs: dict, *, title_prefix: str = "chimera IOC",
                level: str = "high", author: str = "chimera") -> list[dict]:
    """Build a list of Sigma rule dicts (one per populated IOC class)."""
    rules: list[dict] = []

    def _rule(name: str, category: str, field: str, values: list[str], product: str | None = None):
        logsource = {"category": category}
        if product:
            logsource["product"] = product
        rules.append({
            "title": f"{title_prefix}: {name}",
            "status": "experimental",
            "description": f"Auto-generated from recovered IOCs ({name}).",
            "author": author,
            "logsource": logsource,
            "detection": {"selection": {field: values}, "condition": "selection"},
            "level": level,
        })

    if (v := _dedupe(iocs.get("domains"))):
        _rule("DNS query to known domain", "dns_query", "QueryName", v)
    if (v := _dedupe(iocs.get("ipv4"))):
        _rule("Network connection to known IP", "network_connection", "DestinationIp", v)
    if (v := _dedupe(iocs.get("user_agents"))):
        _rule("Suspicious HTTP user-agent", "proxy", "c-useragent", v)
    if (v := _dedupe(iocs.get("urls"))):
        _rule("Request to known URL", "proxy", "c-uri", v)
    if (v := _dedupe(iocs.get("registry_keys"))):
        _rule("Known registry key touched", "registry_set", "TargetObject", v, product="windows")
    if (v := _hash_list(iocs)):
        _rule("Known-bad file hash", "process_creation", "Hashes|contains", v, product="windows")
    return rules


def sigma_yaml(iocs: dict, **kw) -> str:
    """Sigma rules as a multi-document YAML string (''---''-separated)."""
    docs = sigma_rules(iocs, **kw)
    return "\n---\n".join(yaml.safe_dump(d, sort_keys=False).strip() for d in docs)


def _sc(s: str) -> str:
    """Escape a value for a Suricata ``content:`` string (\\, ", ; and |)."""
    out = []
    for ch in s:
        if ch in '\\";':
            out.append("\\" + ch)
        elif ch == "|":              # | delimits hex in content → escape as hex
            out.append("|7c|")
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:                        # non-printable → Suricata hex block
            out.append(f"|{ord(ch):02x}|")
    return "".join(out)


def suricata_rules(iocs: dict, *, sid_start: int = 1000000,
                   msg_prefix: str = "CHIMERA") -> list[str]:
    """Build Suricata rule strings (sequential SIDs) from the network IOCs."""
    rules: list[str] = []
    sid = sid_start

    def _add(rule_head: str, body: str, msg: str):
        nonlocal sid
        rules.append(f'{rule_head} (msg:"{msg_prefix} {msg}"; {body} sid:{sid}; rev:1;)')
        sid += 1

    for d in _dedupe(iocs.get("domains")):
        _add("alert dns any any -> any any",
             f'dns.query; content:"{_sc(d)}"; nocase;', f"DNS lookup {d}")
        _add("alert http any any -> any any",
             f'http.host; content:"{_sc(d)}"; nocase;', f"HTTP host {d}")
    for ip in _dedupe(iocs.get("ipv4")):
        _add(f"alert ip $HOME_NET any -> {ip} any", "", f"traffic to {ip}")
    for ua in _dedupe(iocs.get("user_agents")):
        _add("alert http any any -> any any",
             f'http.user_agent; content:"{_sc(ua)}";', f"user-agent {ua[:40]}")
    for u in _dedupe(iocs.get("urls")):
        # match on the path portion (after the host) as an http.uri content
        path = u.split("//", 1)[-1]
        path = path[path.find("/"):] if "/" in path else "/"
        _add("alert http any any -> any any",
             f'http.uri; content:"{_sc(path)}";', f"URI {path[:40]}")
    return rules


def author(iocs: dict, *, fmt: str = "both", sid_start: int = 1000000,
           title_prefix: str = "chimera IOC") -> dict:
    """Author detection rules in the requested format(s): sigma | suricata | both."""
    if fmt not in ("sigma", "suricata", "both"):
        raise ValueError("fmt must be 'sigma', 'suricata', or 'both'")
    out: dict = {}
    if fmt in ("sigma", "both"):
        rules = sigma_rules(iocs, title_prefix=title_prefix)
        out["sigma_count"] = len(rules)
        out["sigma"] = sigma_yaml(iocs, title_prefix=title_prefix)
    if fmt in ("suricata", "both"):
        sr = suricata_rules(iocs, sid_start=sid_start)
        out["suricata_count"] = len(sr)
        out["suricata"] = sr
    return out
