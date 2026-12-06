"""Offline regression tests for normalization, source parsing and publication."""

import ipaddress
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import build


def manifest(**sites):
    return json.dumps({"sites": sites})


class RuleTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(build.normalize_domain("IPINFO.IO."), "ipinfo.io")
        self.assertEqual(build.normalize_domain("例子.测试"), "xn--fsqu00a.xn--0zwm56d")
        rules = build.parse_supplement("DOMAIN,IP.EXAMPLE.COM.\n")
        self.assertEqual(rules, [build.Rule("DOMAIN", "ip.example.com")])

    def test_semantic_deduplication_and_label_boundaries(self):
        rules = build.parse_supplement(
            "DOMAIN-SUFFIX,aapq.net\n"
            "DOMAIN-SUFFIX,aapq.net\n"
            "DOMAIN-SUFFIX,child.aapq.net\n"
            "DOMAIN,fcd09628a76x.aapq.net\n"
            "DOMAIN,aapq.net\n"
            "DOMAIN,not-aapq.net\n"
            "DOMAIN,ip.example.com\n"
        )
        self.assertEqual(
            build.semantic_deduplicate(rules),
            (["ip.example.com", "not-aapq.net"], ["aapq.net"], []),
        )
        self.assertFalse(build.suffix_covers("aapq.net.attacker.example", {"aapq.net"}))

    def test_supplement_rejects_invalid_rows(self):
        for row in (
            "", "# only comments", "aapq.net", "DOMAIN-SUFFIX,.aapq.net",
            "DOMAIN,*.example.com", "DOMAIN,example.com,Proxy", "IP-CIDR,1.2.3.0/24",
            "DOMAIN,https://example.com", "DOMAIN,1.2.3.4", "DOMAIN,foo..example",
            "DOMAIN,-foo.example", "DOMAIN,foo_bar.example", "DOMAIN,foo:443.example",
            "DOMAIN-WILDCARD,*.example.com", "DOMAIN-WILDCARD,[0-9].example",
            "DOMAIN-WILDCARD,a[0-9]*.example.com", "DOMAIN-WILDCARD,foo.-bad.example",
            "DOMAIN-WILDCARD,[0-9]-foo-.example.com",
            "DOMAIN-WILDCARD,[0-9]x[0-9].example.com",
            "DOMAIN-WILDCARD,*-.example.com", "DOMAIN-WILDCARD,*-foo*.example.com",
            "DOMAIN-WILDCARD,*-foo.*.example.com",
        ):
            with self.subTest(row=row), self.assertRaises(ValueError):
                build.parse_supplement(row)

    def test_numeric_wildcard_coverage_and_exclusions(self):
        rule, exact, business = build.parse_supplement(
            "DOMAIN-WILDCARD,[0-9][0-9][0-9][0-9].ip138.com\n"
            "DOMAIN,2026.ip138.com\n"
            "DOMAIN,bifen.ip138.com\n"
        )
        self.assertEqual(
            build.semantic_deduplicate([rule, exact, business, rule]),
            (["bifen.ip138.com"], [], [rule.domain]),
        )
        for kind, host in (
            ("DOMAIN", "2027.ip138.com"),
            ("DOMAIN-SUFFIX", "ip138.com"),
            ("DOMAIN-SUFFIX", "2027.ip138.com"),
        ):
            self.assertTrue(build.rules_overlap(rule, build.Rule(kind, host)))
        for host in ("bifen.ip138.com", "x.2027.ip138.com", "2027.ip138.com.example"):
            self.assertFalse(build.rules_overlap(rule, build.Rule("DOMAIN", host)))
        self.assertEqual(
            build.semantic_deduplicate([rule, build.Rule("DOMAIN-SUFFIX", "ip138.com")]),
            ([], ["ip138.com"], []),
        )


    def test_numeric_wildcard_accepts_literal_hostname_ending(self):
        pattern = "[0-9]" * 6 + "-ipv6test.ds.metric.gstatic.com"
        [rule] = build.parse_supplement(f"DOMAIN-WILDCARD,{pattern}\n")
        exact = build.Rule("DOMAIN", "814332-ipv6test.ds.metric.gstatic.com")
        self.assertTrue(build.rules_overlap(rule, exact))
        self.assertTrue(build.rules_overlap(rule, build.Rule("DOMAIN-SUFFIX", exact.domain)))
        self.assertTrue(build.rules_overlap(rule, build.Rule("DOMAIN-SUFFIX", "gstatic.com")))
        self.assertEqual(build.semantic_deduplicate([rule, exact]), ([], [], [pattern]))

    def test_probe_prefix_wildcard_respects_the_fixed_ending_and_exclusions(self):
        pattern = "*-ipv6test.ds.metric.gstatic.com"
        [rule] = build.parse_supplement(f"DOMAIN-WILDCARD,{pattern}\n")
        exact = build.Rule("DOMAIN", "1234567-ipv6test.ds.metric.gstatic.com")
        zone = build.Rule("DOMAIN-SUFFIX", "ds.metric.gstatic.com")
        unrelated = build.Rule("DOMAIN-SUFFIX", "other.ds.metric.gstatic.com")
        self.assertTrue(build.rules_overlap(rule, exact))
        self.assertTrue(build.rules_overlap(rule, zone))
        self.assertFalse(build.rules_overlap(rule, unrelated))
        self.assertEqual(build.semantic_deduplicate([rule, exact]), ([], [], [pattern]))
        self.assertEqual(build.semantic_deduplicate([rule, zone]), ([], [zone.domain], []))


class ProbeTests(unittest.TestCase):
    def test_only_visible_probe_hosts_are_collected(self):
        text = manifest(
            active={"site": "provider.example", "provider": "ignored.example",
                    "v4": "https://V4.provider.example./image.png",
                    "v6": "http://v6.provider.example:8080/image.png"},
            hidden={"hide": True, "v4": "https://hidden.example/a",
                    "v6": "https://hidden6.example/a"},
        )
        self.assertEqual(
            build.parse_ipv6_probes(text),
            [build.Rule("DOMAIN", "v4.provider.example"),
             build.Rule("DOMAIN", "v6.provider.example")],
        )

    def test_invalid_manifest_fails_closed(self):
        for text in ("not json", "[]", "{}", '{"sites": []}', manifest(),
                     manifest(hidden={"hide": True}), manifest(bad={"hide": "false"}),
                     manifest(bad=[]), manifest(bad={"v4": "https://v4.example/"})):
            with self.subTest(text=text), self.assertRaises(ValueError):
                build.parse_ipv6_probes(text)

    def test_invalid_probe_urls_are_rejected(self):
        for url in ("ftp://probe.example/a", "https://1.2.3.4/a", "https://[::1]/a",
                    "https://user:secret@probe.example/a", "https://bad_host.example/a",
                    "https://probe.example:bad/a", "https://probe.example:99999/a",
                    "https://probe.example/white space", "//probe.example/a", ""):
            with self.subTest(url=url), self.assertRaises(ValueError):
                build.parse_ipv6_probes(manifest(bad={"v4": url, "v6": "https://v6.example/"}))

    def test_parent_suffix_removes_redundant_probes(self):
        probes = build.parse_ipv6_probes(manifest(
            mirror={"v4": "https://v4.test-ipv6.example/a", "v6": "https://v6.test-ipv6.example/a"}
        ))
        self.assertEqual(probes, [build.Rule("DOMAIN-SUFFIX", "test-ipv6.example")])

    def test_mirror_collapses_only_dedicated_paired_hosts(self):
        text = manifest(
            dedicated={"site": "provider.example",
                       "v4": "https://v4.test-ipv6.provider.example/a",
                       "v6": "https://v6.test-ipv6.provider.example/a"},
            provider={"site": "test-ipv6.example",
                      "v4": "https://ipv4.provider.example/a",
                      "v6": "https://ipv6.provider.example/a"},
            mismatched={"v4": "https://ipv4.test-ipv6.mirror.example/a",
                        "v6": "https://ipv6.other.example/a"},
        )
        self.assertEqual(build.parse_ipv6_probes(text), [
            build.Rule("DOMAIN-SUFFIX", "test-ipv6.provider.example"),
            build.Rule("DOMAIN", "ipv4.provider.example"),
            build.Rule("DOMAIN", "ipv6.provider.example"),
            build.Rule("DOMAIN", "ipv4.test-ipv6.mirror.example"),
            build.Rule("DOMAIN", "ipv6.other.example"),
        ])
        exclusion = build.Rule("DOMAIN", "shared.test-ipv6.provider.example")
        self.assertEqual(build.parse_ipv6_probes(text, (exclusion,))[:2], [
            build.Rule("DOMAIN", "v4.test-ipv6.provider.example"),
            build.Rule("DOMAIN", "v6.test-ipv6.provider.example"),
        ])


class BuildTests(unittest.TestCase):
    def fake_fetch(self, url):
        self.assertEqual(url, build.IPV6_PROBES_URL)
        return manifest(probe={"v4": "https://v4.probe.example/a", "v6": "https://v6.probe.example/a"})

    def test_build_preserves_curated_additions_and_is_stable(self):
        with patch.object(build, "fetch", side_effect=self.fake_fetch):
            first = build.build()
            second = build.build()
        self.assertEqual(first, second)
        self.assertIn("DOMAIN-SUFFIX,aapq.net\n", first)
        self.assertNotIn("DOMAIN,cdnperf-rum.cdnetworks.net\n", first)
        self.assertIn("DOMAIN,v4.probe.example\n", first)

    def test_supplement_path_is_independent_of_working_directory(self):
        original = Path.cwd()
        with tempfile.TemporaryDirectory() as temporary:
            try:
                os.chdir(temporary)
                with patch.object(build, "fetch", side_effect=self.fake_fetch):
                    self.assertIn("DOMAIN-SUFFIX,aapq.net\n", build.build())
            finally:
                os.chdir(original)

    def test_missing_supplement_is_not_silently_ignored(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(build, "REVIEWED", Path(temporary)), \
                 patch.object(build, "fetch", side_effect=self.fake_fetch), \
                 self.assertRaises(FileNotFoundError):
                build.build()

    def test_failed_source_does_not_overwrite_published_rules(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "IPLeak.list"
            output.write_text("previous good output\n", encoding="utf-8")
            with patch.object(build.sys, "argv", ["build.py", "--output", str(output)]), \
                 patch.object(build, "fetch", side_effect=ValueError("malformed upstream")), \
                 self.assertRaises(ValueError):
                build.main()
            self.assertEqual(output.read_text(encoding="utf-8"), "previous good output\n")

    def test_do_not_publish_shared_hosts_from_manifest(self):
        probe = manifest(
            visible={"v4": "https://ipv4.ddnspod.com/ip", "v6": "https://v6.example/ip"}
        )
        with patch.object(build, "fetch", return_value=probe):
            result = build.build()
        self.assertNotIn("DOMAIN,ipv4.ddnspod.com\n", result)
        self.assertIn("DOMAIN,v6.example\n", result)

    def test_curated_suffix_cannot_cover_an_exclusion(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "IPLeak.list").write_text("DOMAIN-SUFFIX,ip138.com\n")
            (directory / "exclusions.list").write_text("DOMAIN,bifen.ip138.com\n")
            with (
                patch.object(build, "REVIEWED", directory),
                patch.object(build, "fetch") as fetch,
            ):
                with self.assertRaisesRegex(ValueError, "overlaps an excluded host"):
                    build.build()
                fetch.assert_not_called()

    def test_curated_output_matches_probes_and_avoids_business_hosts(self):
        with patch.object(build, "fetch", side_effect=self.fake_fetch):
            rules = build.parse_supplement(build.build())

        def matches(host):
            return any(build.rules_overlap(rule, build.Rule("DOMAIN", host)) for rule in rules)

        for host in (
            "iplark.com", "session.aapq.net", "ip.skk.moe", "ipv4-ip.api.skk.moe",
            "4.ipcheck.ing", "6.ipcheck.ing", "64.ipcheck.ing", "ipv6-leak.astrill.com",
            "my.ip.cn", "2026.ip138.com", "ip.chinaz.com", "ip.huzhihui.com", "ipfinal.com",
            "id.dns.myipstack.com", "id.map.help.every1dns.net",
            "id.ipv4.surfsharkdns.com", "id.t.dnsleakscan.com", "id.nstool.netease.com",
            "v6.ipgg.cn",
            "bscan.info", "deviceinfo.io", "ipleaks.io", "chaipip.com", "ip.gs",
            "api.ipquery.io", "api.iplocate.io", "free.freeipapi.com", "ip233.cn",
            "2027.ip138.com", "api13.scamalytics.com", "api6.ipbot.net",
            "dns-session.doileak.com", "api.ipfinal.com", "probe.ip.api.skk.moe",
            "nipw.cn", "4.wsmdn.top", "6.wsmdn.top", "test.wsmdn.top",
            "ipv6test.google.com", "525040-ipv6test.ds.metric.gstatic.com",
            "814332-ipv6test.ds.metric.gstatic.com", "365013-ipv6test.v4.metric.gstatic.com",
            "7-ipv6test.v4.metric.gstatic.com", "50217-ipv6test.ds.metric.gstatic.com",
            "1234567-ipv6test.v4.metric.gstatic.com", "123456789-ipv6test.ds.metric.gstatic.com",
            "am.i.mullvad.net", "ipv4.am.i.mullvad.net", "ipv6.am.i.mullvad.net",
            "ipchicken.com", "www.ipchicken.com", "myip.wtf", "www.geolocation.com",
            "check.labs.greynoise.io",
        ):
            with self.subTest(host=host):
                self.assertTrue(matches(host))

        for host in (
            "openai-api.immersivetranslate.com", "detail.tmall.com", "taobao.com",
            "www.bilibili.com", "api.cz88.net", "random.ip.cn", "bifen.ip138.com",
            "github.com", "cloudflare.com", "speed.cloudflare.com", "login.nordvpn.com",
            "ipv4.ddnspod.com", "ipv6.ddnspod.com", "necaptcha.nosdn.127.net",
            "perfops.byte-test.com", "pubstatic.b0.upaiyun.com",
            "www.netease.com", "blog.quzei.com",
            "dns.surfsharkdns.com", "api.bigdatacloud.net", "support.skk.moe",
            "app.ip2geo.dev", "cdn.geospoof.com", "ipgg.cn", "myip.dnsomatic.com",
            "static.wsmdn.top", "umami.wsmdn.top", "boce-api.api-ipw.wsmdn.top",
            "viz.greynoise.io", "sspanel.net", "tools.keycdn.com",
            "fonts.gstatic.com", "www.google.com", "ipv6.google.com",
            "123456-other.ds.metric.gstatic.com", "123456-ipv6test.v6.metric.gstatic.com",
            "123456-ipv6test.ds.metric.gstatic.com.example", "api.mullvad.net", "www.mullvad.net",
        ):
            with self.subTest(host=host):
                self.assertFalse(matches(host))

    def test_optional_literal_probe_entries_are_global_single_ip_no_resolve(self):
        path = build.REVIEWED.parent / "rules" / "IPLeak-IP.list"
        seen = set()
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            kind, cidr, flag = line.split(",")
            entry = ipaddress.ip_network(cidr)
            self.assertEqual(kind, {4: "IP-CIDR", 6: "IP-CIDR6"}[entry.version])
            self.assertEqual(entry.prefixlen, entry.max_prefixlen)
            self.assertTrue(entry.is_global and not entry.is_multicast)
            self.assertEqual(flag, "no-resolve")
            self.assertNotIn(entry, seen)
            seen.add(entry)
        self.assertTrue(seen)

    def test_order_does_not_change_output(self):
        rules = [build.Rule("DOMAIN", "exact.example"),
                 build.Rule("DOMAIN-SUFFIX", "suffix.example"),
                 build.Rule("DOMAIN", "sub.suffix.example")]
        self.assertEqual(
            build.render(*build.semantic_deduplicate(rules)),
            build.render(*build.semantic_deduplicate(list(reversed(rules)) + rules)),
        )


if __name__ == "__main__":
    unittest.main()
