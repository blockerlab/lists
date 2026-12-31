import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aggregate_lists as agg  # noqa: E402


class AggregateListsTests(unittest.TestCase):
    def test_parse_domain_formats(self) -> None:
        self.assertEqual(agg.parse_domain_line("0.0.0.0 ads.example.com # comment"), "ads.example.com")
        self.assertEqual(agg.parse_domain_line("127.0.0.1 tracker.example.org"), "tracker.example.org")
        self.assertEqual(agg.parse_domain_line("||evil.example.net^$third-party"), "evil.example.net")
        self.assertEqual(agg.parse_domain_line("*.cdn.bad.example."), "cdn.bad.example")
        self.assertIsNone(agg.parse_domain_line("# comment"))
        self.assertIsNone(agg.parse_domain_line("! adblock header"))
        self.assertIsNone(agg.parse_domain_line("@@||allow.example.com^"))
        self.assertIsNone(agg.parse_domain_line("1.2.3.4"))
        self.assertIsNone(agg.parse_domain_line("localhost"))

    def test_collapse_subdomains(self) -> None:
        raw = [
            "example.com",
            "sub.example.com",
            "a.b.example.com",
            "other.co.uk",
            "www.other.co.uk",
            "unique.example.org",
        ]
        self.assertEqual(
            agg.collapse_subdomains(raw),
            ["example.com", "other.co.uk", "unique.example.org"],
        )

    def test_parse_and_collapse_cidrs_filters_unsafe_ranges(self) -> None:
        lines = [
            "# VPN ranges",
            "185.107.47.0/24",
            "185.107.48.0/24",
            "185.107.49.0/24",
            "198.51.100.1/32",
            "198.51.100.2/32",
            "10.0.0.0/8",          # RFC1918 -> reject
            "17.0.0.0/8",          # Apple APNs -> reject
            "17.5.0.0/16",         # Overlaps Apple APNs -> reject
            "127.0.0.1/32",        # Loopback -> reject
            "192.168.1.0/24",      # RFC1918 -> reject
            "0.0.0.0/0",           # Too broad -> reject
            "1.0.0.0/4",           # Prefix < /8 -> reject
            "::/0",                # Too broad -> reject
            "fe80::/10",           # Link-local -> reject
            "2001:db8::/32",       # Valid IPv6 CIDR -> keep
            "2001:db8:1::/48",     # Covered by 2001:db8::/32 -> collapse
        ]
        collapsed = agg.parse_and_collapse_cidrs(lines)
        self.assertIn("185.107.48.0/23", collapsed)
        self.assertIn("185.107.47.0/24", collapsed)
        self.assertIn("198.51.100.1", collapsed)
        self.assertIn("198.51.100.2", collapsed)
        self.assertIn("2001:db8::/32", collapsed)
        self.assertNotIn("2001:db8:1::/48", collapsed)
        for unsafe in ("10.0.0.0/8", "17.0.0.0/8", "17.5.0.0/16", "127.0.0.1", "192.168.1.0/24", "0.0.0.0/0", "fe80::/10"):
            self.assertNotIn(unsafe, collapsed)

    def test_sanity_gate_refuses_zero_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "in"
            out = Path(tmp) / "out"
            inp.mkdir()
            (inp / "empty_src.txt").write_text("# only comments\n\n", encoding="utf-8")
            spec = agg.FeedSpec(
                filename="test_empty.txt",
                kind="domains",
                license="Apache-2.0",
                attribution="Test",
                min_lines=1,
                sources=(agg.FeedSource("empty_src", "https://example.invalid/empty.txt"),),
            )
            with self.assertRaises(RuntimeError):
                agg.aggregate_all(out, specs=(spec,), input_dir=inp)
            self.assertFalse((out / "feeds" / "test_empty.txt").exists())

    def test_sanity_gate_refuses_sudden_drop_over_50_percent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "in"
            out = Path(tmp) / "out"
            feeds_dir = out / "feeds"
            inp.mkdir()
            feeds_dir.mkdir(parents=True)
            (feeds_dir / "test_drop.txt").write_text("# old\nalpha.example\n", encoding="utf-8")
            (feeds_dir / "manifest.json").write_text(
                json.dumps({"schemaVersion": 1, "feeds": {"test_drop.txt": {"sha256": "abc", "lineCount": 100}}}),
                encoding="utf-8",
            )
            (inp / "small_src.txt").write_text("\n".join(f"d{i}.example.com" for i in range(20)), encoding="utf-8")
            spec = agg.FeedSpec(
                filename="test_drop.txt",
                kind="domains",
                license="Apache-2.0",
                attribution="Test",
                min_lines=5,
                sources=(agg.FeedSource("small_src", "https://example.invalid/small.txt"),),
            )
            with self.assertRaises(RuntimeError):
                agg.aggregate_all(out, specs=(spec,), input_dir=inp)
            # Previous file must remain untouched.
            self.assertEqual((feeds_dir / "test_drop.txt").read_text(encoding="utf-8"), "# old\nalpha.example\n")

    def test_manifest_sha256_matches_written_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inp = Path(tmp) / "in"
            out = Path(tmp) / "out"
            inp.mkdir()
            (inp / "sample_src.txt").write_text(
                "0.0.0.0 bad.example.com\n0.0.0.0 sub.bad.example.com\ngood-catch.example.org\n",
                encoding="utf-8",
            )
            spec = agg.FeedSpec(
                filename="sample_feed.txt",
                kind="domains",
                license="MIT",
                attribution="Sample Upstream",
                min_lines=2,
                sources=(agg.FeedSource("sample_src", "https://example.invalid/sample.txt"),),
            )
            manifest = agg.aggregate_all(out, specs=(spec,), input_dir=inp)
            feed_path = out / "feeds" / "sample_feed.txt"
            payload = feed_path.read_bytes()
            expected_sha = hashlib.sha256(payload).hexdigest()

            entry = manifest["feeds"]["sample_feed.txt"]
            self.assertEqual(entry["sha256"], expected_sha)
            self.assertEqual(entry["lineCount"], 2)
            self.assertEqual(entry["license"], "MIT")
            text = payload.decode("utf-8")
            self.assertIn("# License: MIT", text)
            self.assertIn("# Attribution: Sample Upstream", text)
            self.assertIn("bad.example.com", text)
            self.assertNotIn("sub.bad.example.com", text)

    def test_fetch_source_falls_back_to_mirrors_and_hagezi_specs_have_fallbacks(self) -> None:
        from unittest import mock
        import urllib.error

        hagezi_sources = [
            src
            for spec in agg.DEFAULT_FEED_SPECS
            for src in spec.sources
            if src.key.startswith("hagezi_")
        ]
        self.assertGreaterEqual(len(hagezi_sources), 7)
        for src in hagezi_sources:
            self.assertGreaterEqual(len(src.fallback_urls), 2, f"{src.key} missing mirror fallbacks")

        class _FakeResp:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self): return b"example.org\n"

        attempted = []

        def fake_urlopen(req, timeout=30):
            url = req.full_url if hasattr(req, "full_url") else req
            attempted.append(url)
            if "primary.invalid" in url:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            return _FakeResp()

        src = agg.FeedSource(
            key="test_fb",
            url="https://primary.invalid/list.txt",
            fallback_urls=("https://mirror.invalid/list.txt",),
        )
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            text = agg.fetch_source_text(src)
        self.assertEqual(text, "example.org\n")
        self.assertEqual(attempted, ["https://primary.invalid/list.txt", "https://mirror.invalid/list.txt"])

        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with self.assertRaises(RuntimeError) as ctx:
                agg.fetch_source_text(src)
        self.assertIn("primary.invalid", str(ctx.exception))
        self.assertIn("mirror.invalid", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
