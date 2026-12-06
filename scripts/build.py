#!/usr/bin/env python3
"""Build a deduplicated Surge rule set from the configured upstream lists."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


OUTPUT = Path("rules/IPLeak.list")
REVIEWED = Path(__file__).resolve().parents[1] / "supplements"
IPV6_PROBES_URL = (
    "https://raw.githubusercontent.com/falling-sky/source/master/sites/sites.json"
)
USER_AGENT = "Surge-IP-Leak/1.0 (+https://github.com/Shennai1/Surge-IP-Leak)"
HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True)
class Rule:
    kind: str
    domain: str


def fetch(url: str, attempts: int = 3) -> str:
    """Fetch UTF-8 text with a small retry window for transient upstream errors."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read().decode("utf-8-sig")
        except (urllib.error.URLError, TimeoutError, UnicodeDecodeError):
            if attempt == attempts:
                raise
            time.sleep(2 ** (attempt - 1))
    raise AssertionError("unreachable")


def normalize_domain(value: str) -> str | None:
    """Lowercase a hostname, remove a trailing dot and convert Unicode to IDNA."""
    value = value.strip().strip("'\"")
    if "://" in value:
        value = urlsplit(value).hostname or ""
    value = value.removeprefix("+.").removeprefix("*.").lstrip(".")
    value = value.rstrip(".").lower()
    if not value or any(char.isspace() for char in value) or "/" in value:
        return None
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if (
        len(value) > 253
        or "." not in value
        or any(not label or len(label) > 63 for label in value.split("."))
    ):
        return None
    return value


def suffix_covers(domain: str, suffixes: set[str]) -> bool:
    labels = domain.split(".")
    return any(".".join(labels[index:]) in suffixes for index in range(len(labels)))


def validated_hostname(value: str) -> str:
    """Accept a DNS hostname, never an IP literal, URL, wildcard or policy."""
    domain = normalize_domain(value)
    if (
        not domain
        or value.strip().rstrip(".").lower() != domain
        or any(not HOST_LABEL_RE.fullmatch(label) for label in domain.split("."))
    ):
        raise ValueError(f"invalid hostname: {value!r}")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ValueError(f"IP literals are not domain rules: {value!r}")


def parse_supplement(text: str) -> list[Rule]:
    """Fail on malformed curated rules instead of silently losing coverage."""
    rules: list[Rule] = []
    for number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = [field.strip() for field in line.split(",")]
        if len(fields) != 2 or fields[0] not in {"DOMAIN", "DOMAIN-SUFFIX"}:
            raise ValueError(f"invalid supplement rule on line {number}: {line!r}")
        rules.append(Rule(fields[0], validated_hostname(fields[1])))
    if not rules:
        raise ValueError("refusing an empty supplement")
    return rules


def parse_ipv6_probes(text: str) -> list[Rule]:
    """Extract only v4/v6 probe hosts, not providers' unrelated parent domains."""
    payload = json.loads(text)
    sites = payload.get("sites") if isinstance(payload, dict) else None
    if not isinstance(sites, dict) or not sites:
        raise ValueError("invalid or empty test-ipv6 sites manifest")
    rules: list[Rule] = []
    for name, site in sites.items():
        if not isinstance(site, dict) or not isinstance(site.get("hide", False), bool):
            raise ValueError(f"invalid test-ipv6 site: {name!r}")
        if site.get("hide", False):
            continue
        for family in ("v4", "v6"):
            value = site.get(family)
            if not isinstance(value, str) or any(char.isspace() for char in value):
                raise ValueError(f"missing or invalid {family} probe for {name!r}")
            endpoint = urlsplit(value)
            if (
                endpoint.scheme not in {"http", "https"}
                or not endpoint.hostname
                or endpoint.username is not None
                or endpoint.password is not None
            ):
                raise ValueError(f"invalid probe URL: {value!r}")
            # Accessing port also validates its syntax and range.
            endpoint.port
            rules.append(Rule("DOMAIN", validated_hostname(endpoint.hostname)))
    if not rules:
        raise ValueError("refusing a manifest without visible test-ipv6 probes")
    return rules


def semantic_deduplicate(rules: list[Rule]) -> tuple[list[str], list[str]]:
    """Remove exact duplicates and rules covered by a parent suffix."""
    suffix_candidates = {rule.domain for rule in rules if rule.kind == "DOMAIN-SUFFIX"}
    exact_candidates = {rule.domain for rule in rules if rule.kind == "DOMAIN"}

    kept_suffixes: set[str] = set()
    for domain in sorted(suffix_candidates, key=lambda item: (item.count("."), item)):
        if not suffix_covers(domain, kept_suffixes):
            kept_suffixes.add(domain)

    kept_domains = {
        domain for domain in exact_candidates if not suffix_covers(domain, kept_suffixes)
    }
    return sorted(kept_domains), sorted(kept_suffixes)


def render(domains: list[str], suffixes: list[str]) -> str:
    total = len(domains) + len(suffixes)
    header = [
        "# Surge IP / DNS / IPv6 leak detection rules",
        "# Generated by scripts/build.py; do not edit manually.",
        f"# Rules: {total} (DOMAIN: {len(domains)}, DOMAIN-SUFFIX: {len(suffixes)})",
        "# Sources:",
        "# - supplements/IPLeak.list: reviewed sites and dedicated endpoints",
        "# - falling-sky/source: visible v4/v6 probe hostnames (exact matches)",
        "# - supplements/exclusions.list: shared and out-of-scope hosts",
        "",
    ]
    body = [*(f"DOMAIN,{domain}" for domain in domains)]
    if domains and suffixes:
        body.append("")
    body.extend(f"DOMAIN-SUFFIX,{domain}" for domain in suffixes)
    return "\n".join((*header, *body, ""))


def rules_overlap(first: Rule, second: Rule) -> bool:
    """A suffix can match both its own hostname and descendants."""
    return (
        first.domain == second.domain
        or (first.kind == "DOMAIN-SUFFIX" and second.domain.endswith("." + first.domain))
        or (second.kind == "DOMAIN-SUFFIX" and first.domain.endswith("." + second.domain))
    )


def build() -> str:
    rules = parse_supplement((REVIEWED / "IPLeak.list").read_text(encoding="utf-8"))
    exclusions = parse_supplement((REVIEWED / "exclusions.list").read_text(encoding="utf-8"))
    for rule in rules:
        for excluded in exclusions:
            if rules_overlap(rule, excluded):
                raise ValueError(f"reviewed rule overlaps an excluded host: {rule.domain}, {excluded.domain}")

    probes = parse_ipv6_probes(fetch(IPV6_PROBES_URL))
    rules.extend(probe for probe in probes if not any(rules_overlap(probe, ex) for ex in exclusions))
    return render(*semantic_deduplicate(rules))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()

    content = build()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8", newline="\n")
    print(f"Wrote {args.output} ({content.count(chr(10))} lines)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"build failed: {error}", file=sys.stderr)
        raise
