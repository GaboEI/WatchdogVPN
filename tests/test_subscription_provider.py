from __future__ import annotations

import base64
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from config.profile_store import ProfileStore
from config.provider_store import DuplicateProviderError, ProviderLimitError, ProviderStore
from models.profile import Profile, ProfileSource, ProtocolType
from models.provider import Provider
from parsers import ParseError
from parsers.subscription import DEFAULT_SUBSCRIPTION_USER_AGENT, SubscriptionFetchResult
from providers.subscription_provider import ProviderNotFoundError, SubscriptionProvider


def _profile(profile_id: str, name: str, host: str, protocol: ProtocolType = ProtocolType.VLESS) -> Profile:
    config = {"host": host, "port": 443}
    if protocol in {ProtocolType.VLESS, ProtocolType.VMESS}:
        config["uuid"] = "test-uuid"
    elif protocol in {ProtocolType.TROJAN, ProtocolType.HYSTERIA2}:
        config["password"] = "test-password"
    elif protocol is ProtocolType.TUIC:
        config.update({"uuid": "test-uuid", "password": "test-password"})
    elif protocol is ProtocolType.SHADOWSOCKS:
        config.update({"method": "chacha20-ietf-poly1305", "password": "test-password"})
    return Profile(
        id=profile_id,
        name=name,
        protocol=protocol,
        config=config,
        source=ProfileSource.MANUAL,
    )


class SubscriptionProviderTests(unittest.TestCase):
    def _provider(self, tmp: str, fetcher) -> SubscriptionProvider:
        return SubscriptionProvider(
            provider_store=ProviderStore(Path(tmp) / "providers.json"),
            profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            fetcher=fetcher,
        )

    def test_add_fetches_profiles_and_stores_provider_nodes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(
                tmp,
                lambda _url: [
                    _profile("fr-1", "France 1", "fr.example.com"),
                    _profile("de-1", "Germany 1", "de.example.com", ProtocolType.TROJAN),
                ],
            )

            stored_provider = provider.add("https://provider.example/sub", "Example Provider")

            profiles = ProfileStore(Path(tmp) / "profiles.json").list()
            self.assertEqual(stored_provider.id, "example-provider")
            self.assertEqual(stored_provider.profiles, ["example-provider:fr-1", "example-provider:de-1"])
            self.assertEqual([p.source for p in profiles], [ProfileSource.SUBSCRIPTION, ProfileSource.SUBSCRIPTION])
            self.assertEqual([p.provider_id for p in profiles], ["example-provider", "example-provider"])
            self.assertTrue(all(p.in_rotation_pool for p in profiles))

    def test_add_enforces_max_two_external_providers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            provider.add("https://a.example/sub", "A")
            provider.add("https://b.example/sub", "B")

            with self.assertRaises(ProviderLimitError):
                provider.add("https://c.example/sub", "C")

    def test_add_rejects_duplicate_subscription_url_without_leaking_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            provider.add(" https://provider.example/private-token ", "First")

            with self.assertRaises(DuplicateProviderError) as captured:
                provider.add("https://provider.example/private-token", "Second")

            self.assertEqual(str(captured.exception), "provider already exists: first")
            self.assertNotIn("private-token", str(captured.exception))

    def test_add_without_name_does_not_leak_subscription_token_to_provider_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])

            stored_provider = provider.add("https://netz.tg/private-token-value", "")

            self.assertEqual(stored_provider.id, "netz.tg")
            self.assertNotIn("private-token-value", stored_provider.id)

    def test_add_provider_write_failure_leaves_no_orphan_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])

            with patch.object(provider.provider_store, "_save_raw", side_effect=OSError("provider disk full")):
                with self.assertRaisesRegex(OSError, "provider disk full"):
                    provider.add("https://provider.example/sub", "Provider")

            self.assertEqual(ProviderStore(Path(tmp) / "providers.json").list(), [])
            self.assertEqual(ProfileStore(Path(tmp) / "profiles.json").list(), [])

    def test_add_profile_write_failure_restores_provider_and_profile_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            profile_path = Path(tmp) / "profiles.json"
            manual = _profile("manual", "Manual", "manual.example.com")
            ProfileStore(profile_path).add(manual)
            profile_before = profile_path.read_bytes()

            with patch.object(provider.profile_store, "_save_raw", side_effect=OSError("profile disk full")):
                with self.assertRaisesRegex(OSError, "profile disk full"):
                    provider.add("https://provider.example/sub", "Provider")

            self.assertEqual(ProviderStore(Path(tmp) / "providers.json").list(), [])
            self.assertEqual(profile_path.read_bytes(), profile_before)

    def test_parser_failure_mutates_neither_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(
                tmp,
                lambda _url: (_ for _ in ()).throw(ParseError("invalid subscription payload")),
            )

            with self.assertRaisesRegex(ParseError, "invalid subscription payload"):
                provider.add("https://provider.example/sub", "Provider")

            self.assertEqual(ProviderStore(Path(tmp) / "providers.json").list(), [])
            self.assertEqual(ProfileStore(Path(tmp) / "profiles.json").list(), [])

    def test_add_sip008_provider_persists_servers_with_plugins(self) -> None:
        body = json.dumps(
            {
                "version": 1,
                "servers": [
                    {
                        "remarks": "SIP008 Plain",
                        "server": "one.example.com",
                        "server_port": 8388,
                        "method": "aes-256-gcm",
                        "password": "pw-1",
                    },
                    {
                        "remarks": "SIP008 Plugin",
                        "server": "two.example.com",
                        "server_port": 8389,
                        "method": "chacha20-ietf-poly1305",
                        "password": "pw-2",
                        "plugin": "v2ray-plugin",
                        "plugin_opts": "mode=websocket;tls;host=cdn.example.com;path=/ws",
                    },
                ],
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            with patch("parsers.subscription._fetch", return_value=(body, {})):
                stored = provider.add("https://provider.example/sub", "SIP008 Provider")

            profiles = ProfileStore(Path(tmp) / "profiles.json").list()
            self.assertEqual(stored.profiles, [profile.id for profile in profiles])
            self.assertEqual(
                [profile.name for profile in profiles], ["SIP008 Plain", "SIP008 Plugin"]
            )
            self.assertEqual(
                [profile.source for profile in profiles],
                [ProfileSource.SUBSCRIPTION, ProfileSource.SUBSCRIPTION],
            )
            self.assertNotIn("plugin", profiles[0].config)
            self.assertEqual(profiles[1].config["plugin"], "v2ray-plugin")
            self.assertEqual(
                profiles[1].config["plugin_opts"],
                "mode=websocket;tls;host=cdn.example.com;path=/ws",
            )

    def test_add_invalid_sip008_plugin_mutates_neither_store(self) -> None:
        body = json.dumps(
            {
                "version": 1,
                "servers": [
                    {
                        "remarks": "SIP008 Plain",
                        "server": "one.example.com",
                        "server_port": 8388,
                        "method": "aes-256-gcm",
                        "password": "pw-1",
                    },
                    {
                        "remarks": "SIP008 Bad Plugin",
                        "server": "two.example.com",
                        "server_port": 8389,
                        "method": "aes-256-gcm",
                        "password": "pw-secret",
                        "plugin": "simple-obfs",
                        "plugin_opts": "obfs=http;obfs-host=secret.example.com",
                    },
                ],
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            with patch("parsers.subscription._fetch", return_value=(body, {})):
                with self.assertRaises(ParseError) as captured:
                    provider.add("https://provider.example/private-token", "SIP008 Provider")

            message = str(captured.exception)
            self.assertIn("SIP008", message)
            self.assertNotIn("private-token", message)
            self.assertNotIn("pw-secret", message)
            self.assertNotIn("secret.example.com", message)
            self.assertEqual(ProviderStore(Path(tmp) / "providers.json").list(), [])
            self.assertEqual(ProfileStore(Path(tmp) / "profiles.json").list(), [])

    def test_invalid_sip008_update_preserves_stores_byte_exact(self) -> None:
        valid = json.dumps(
            {
                "version": 1,
                "servers": [
                    {
                        "remarks": "SIP008 One",
                        "server": "one.example.com",
                        "server_port": 8388,
                        "method": "aes-256-gcm",
                        "password": "pw-1",
                    }
                ],
            }
        )
        invalid = json.dumps(
            {
                "version": 1,
                "servers": [
                    {
                        "remarks": "SIP008 One",
                        "server": "one.example.com",
                        "server_port": 8388,
                        "method": "aes-256-gcm",
                        "password": "pw-1",
                    },
                    {
                        "remarks": "SIP008 Incomplete Plugin",
                        "server": "two.example.com",
                        "server_port": 8389,
                        "method": "aes-256-gcm",
                        "password": "pw-secret",
                        "plugin": "v2ray-plugin",
                    },
                ],
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            with patch("parsers.subscription._fetch", return_value=(valid, {})):
                stored = provider.add(
                    "https://provider.example/private-token", "SIP008 Provider"
                )
            provider_before = provider_path.read_bytes()
            profile_before = profile_path.read_bytes()

            with patch("parsers.subscription._fetch", return_value=(invalid, {})):
                with self.assertRaises(ParseError) as captured:
                    provider.update(stored.id)

            message = str(captured.exception)
            self.assertIn("SIP008", message)
            self.assertNotIn("private-token", message)
            self.assertNotIn("pw-secret", message)
            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)

    def test_update_preserves_sip008_node_id_and_state_when_remarks_change(self) -> None:
        def sip008(remarks: str) -> str:
            return json.dumps(
                {
                    "version": 1,
                    "servers": [
                        {
                            "id": "stable-node",
                            "remarks": remarks,
                            "server": "ss.example.com",
                            "server_port": 8388,
                            "method": "aes-256-gcm",
                            "password": "pw-1",
                        }
                    ],
                }
            )

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            profile_store = ProfileStore(Path(tmp) / "profiles.json")
            with patch("parsers.subscription._fetch", return_value=(sip008("Before"), {})):
                stored = provider.add("https://provider.example/sub", "SIP008 Provider")

            self.assertEqual(len(stored.profiles), 1)
            old_id = stored.profiles[0]
            existing = profile_store.get(old_id)
            self.assertIsNotNone(existing)
            assert existing is not None
            existing.enabled = False
            existing.in_rotation_pool = False
            profile_store.update(existing)

            with patch("parsers.subscription._fetch", return_value=(sip008("After"), {})):
                changes = provider.update(stored.id)

            profiles = profile_store.list()
            self.assertEqual(changes, 1)
            self.assertEqual([profile.id for profile in profiles], [old_id])
            self.assertEqual(profiles[0].name, "After")
            self.assertEqual(profiles[0].config["remarks"], "After")
            self.assertEqual(profiles[0].config["raw"]["remarks"], "After")
            self.assertFalse(profiles[0].enabled)
            self.assertFalse(profiles[0].in_rotation_pool)
            updated_provider = ProviderStore(Path(tmp) / "providers.json").get(stored.id)
            assert updated_provider is not None
            self.assertEqual(updated_provider.profiles, [old_id])

    def test_update_adds_removes_and_updates_profiles(self) -> None:
        calls = {"count": 0}

        def fetcher(_url: str) -> list[Profile]:
            calls["count"] += 1
            if calls["count"] == 1:
                return [
                    _profile("fr-1", "France 1", "fr.example.com"),
                    _profile("de-1", "Germany 1", "de.example.com"),
                ]
            return [
                _profile("fr-1", "France Updated", "fr-new.example.com"),
                _profile("nl-1", "Netherlands 1", "nl.example.com"),
            ]

        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, fetcher)
            stored_provider = provider.add("https://provider.example/sub", "Example Provider")

            profile_store = ProfileStore(Path(tmp) / "profiles.json")
            existing = profile_store.get("example-provider:fr-1")
            self.assertIsNotNone(existing)
            assert existing is not None
            existing.enabled = False
            existing.in_rotation_pool = False
            existing.health_status = "ok"
            profile_store.update(existing)

            changes = provider.update(stored_provider.id)

            profiles = {profile.id: profile for profile in profile_store.list()}
            updated_provider = ProviderStore(Path(tmp) / "providers.json").get(stored_provider.id)
            self.assertEqual(changes, 3)
            self.assertEqual(set(profiles), {"example-provider:fr-1", "example-provider:nl-1"})
            self.assertEqual(profiles["example-provider:fr-1"].name, "France Updated")
            self.assertEqual(profiles["example-provider:fr-1"].config["host"], "fr-new.example.com")
            self.assertFalse(profiles["example-provider:fr-1"].enabled)
            self.assertFalse(profiles["example-provider:fr-1"].in_rotation_pool)
            self.assertEqual(profiles["example-provider:fr-1"].health_status, "ok")
            self.assertIsNotNone(updated_provider)
            assert updated_provider is not None
            self.assertEqual(updated_provider.profiles, ["example-provider:fr-1", "example-provider:nl-1"])

    def test_update_without_changes_returns_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            stored_provider = provider.add("https://provider.example/sub", "Provider")

            self.assertEqual(provider.update(stored_provider.id), 0)

    def test_update_profile_write_failure_restores_both_documents(self) -> None:
        calls = {"count": 0}

        def fetcher(_url: str) -> list[Profile]:
            calls["count"] += 1
            host = "before.example.com" if calls["count"] == 1 else "after.example.com"
            return [_profile("node", "Node", host)]

        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, fetcher)
            stored = provider.add("https://provider.example/sub", "Provider")
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            provider_before = provider_path.read_bytes()
            profile_before = profile_path.read_bytes()

            with patch.object(provider.profile_store, "_save_raw", side_effect=OSError("profile disk full")):
                with self.assertRaisesRegex(OSError, "profile disk full"):
                    provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)

    def test_update_parse_failure_preserves_existing_provider_profiles(self) -> None:
        calls = {"count": 0}

        def fetcher(_url: str) -> list[Profile]:
            calls["count"] += 1
            if calls["count"] == 1:
                return [_profile("node", "Node", "provider.example.com")]
            raise ParseError("subscription contains no supported profiles")

        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, fetcher)
            stored = provider.add("https://provider.example/sub", "Provider")
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            provider_before = provider_path.read_bytes()
            profile_before = profile_path.read_bytes()

            with self.assertRaisesRegex(ParseError, "no supported profiles"):
                provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)

    def test_update_incomplete_negotiated_response_preserves_existing_profiles(self) -> None:
        results = [
            SubscriptionFetchResult(
                profiles=[
                    _profile("one", "One", "one.example.com"),
                    _profile("two", "Two", "two.example.com"),
                ]
            ),
            SubscriptionFetchResult(
                profiles=[_profile("one", "One", "one.example.com")],
                rejected_profiles=1,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            with patch("providers.subscription_provider.fetch_subscription", side_effect=results):
                stored = provider.add("https://provider.example/sub", "Provider")
                with self.assertRaisesRegex(ParseError, "incomplete profile set"):
                    provider.update(stored.id)

            profiles = ProfileStore(Path(tmp) / "profiles.json").list()
            self.assertEqual({profile.name for profile in profiles}, {"One", "Two"})

    def test_update_partial_refresh_equal_count_preserves_existing_byte_exact(self) -> None:
        # T-PR23-04: a refresh reporting rejected profiles must never act as an
        # exact replacement, even when the accepted count equals the existing
        # count. `one,three` (rejected=1) must not delete `two`.
        results = [
            SubscriptionFetchResult(
                profiles=[
                    _profile("one", "One", "one.example.com"),
                    _profile("two", "Two", "two.example.com"),
                ]
            ),
            SubscriptionFetchResult(
                profiles=[
                    _profile("one", "One", "one.example.com"),
                    _profile("three", "Three", "three.example.com"),
                ],
                rejected_profiles=1,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            with patch("providers.subscription_provider.fetch_subscription", side_effect=results):
                stored = provider.add("https://provider.example/sub", "Provider")
                provider_before = provider_path.read_bytes()
                profile_before = profile_path.read_bytes()

                with self.assertRaisesRegex(ParseError, "incomplete profile set"):
                    provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)
            names = {profile.name for profile in ProfileStore(profile_path).list()}
            self.assertEqual(names, {"One", "Two"})

    def test_update_uses_cleaner_tied_candidate_and_succeeds(self) -> None:
        # S-04 end-to-end: patched only at the network boundary, so the real
        # parsers.fetch_subscription tie-break runs. The provider must select
        # the cleaner complete candidate and perform the supported update
        # instead of rejecting an incomplete first-seen candidate.
        def uri(host: str) -> bytes:
            return f"vless://test-uuid@{host}:443?encryption=none".encode("utf-8")

        def encoded(*lines: bytes) -> str:
            return base64.b64encode(b"\n".join(lines)).decode("ascii")

        last_known_good = SubscriptionFetchResult(
            profiles=[
                _profile("one", "One", "one.example.com"),
                _profile("two", "Two", "two.example.com"),
            ]
        )
        dirty = encoded(uri("one.example.com"), uri("two.example.com"), b"not-a-supported-uri")
        clean = encoded(uri("one.example.com"), uri("three.example.com"))

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return dirty, {}
            if user_agent == "Karing":
                return clean, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            with patch(
                "providers.subscription_provider.fetch_subscription", side_effect=[last_known_good]
            ):
                stored = provider.add("https://provider.example/sub", "Provider")

            with patch("parsers.subscription._fetch", side_effect=fetch_response):
                changes = provider.update(stored.id)

            self.assertGreater(changes, 0)
            profiles = ProfileStore(Path(tmp) / "profiles.json").list()
            self.assertEqual(
                {profile.name for profile in profiles}, {"one.example.com", "three.example.com"}
            )
            self.assertEqual(
                {profile.id for profile in profiles},
                {"provider:one.example.com", "provider:three.example.com"},
            )

    def test_update_keeps_byte_exact_state_when_only_dirty_candidates_exist(self) -> None:
        # S-04 boundary: without a cleaner tied candidate the provider still
        # refuses the incomplete set and preserves last-known-good provider and
        # profile state byte-for-byte.
        last_known_good = SubscriptionFetchResult(
            profiles=[
                _profile("one", "One", "one.example.com"),
                _profile("two", "Two", "two.example.com"),
            ]
        )

        def uri(host: str) -> bytes:
            return f"vless://test-uuid@{host}:443?encryption=none".encode("utf-8")

        def encoded(*lines: bytes) -> str:
            return base64.b64encode(b"\n".join(lines)).decode("ascii")

        dirtier = encoded(uri("one.example.com"), b"not-a-supported-uri", b"also-not-supported")
        dirty = encoded(uri("one.example.com"), uri("three.example.com"), b"not-a-supported-uri")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return dirty, {}
            if user_agent == "Karing":
                return dirtier, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            with patch(
                "providers.subscription_provider.fetch_subscription", side_effect=[last_known_good]
            ):
                stored = provider.add("https://provider.example/sub", "Provider")
            provider_before = provider_path.read_bytes()
            profile_before = profile_path.read_bytes()

            with patch("parsers.subscription._fetch", side_effect=fetch_response):
                with self.assertRaisesRegex(ParseError, "incomplete profile set"):
                    provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)
            names = {profile.name for profile in ProfileStore(profile_path).list()}
            self.assertEqual(names, {"One", "Two"})

    def test_incomplete_structured_candidate_cannot_replace_last_known_good(self) -> None:
        # PR25-F6: a structured response that silently skips a node must not
        # replace the last known-good provider state, even when it wins on
        # accepted-profile count.
        last_known_good = SubscriptionFetchResult(
            profiles=[
                _profile("one", "One", "one.example.com"),
                _profile("two", "Two", "two.example.com"),
            ]
        )
        structured_with_skipped_node = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "one.example.com", "server_port": 443, "uuid": "u1"},
                    {"type": "vmess", "tag": "b", "server": "two.example.com", "server_port": 443, "uuid": "u2"},
                    {"type": "vless", "tag": "c", "server": "three.example.com", "server_port": 443, "uuid": "u3"},
                    {"type": "ssr", "tag": "d", "server": "four.example.com", "server_port": 443, "password": "p"},
                ]
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return structured_with_skipped_node, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            with patch(
                "providers.subscription_provider.fetch_subscription", side_effect=[last_known_good]
            ):
                stored = provider.add("https://provider.example/sub", "Provider")
            provider_before = provider_path.read_bytes()
            profile_before = profile_path.read_bytes()

            with patch("parsers.subscription._fetch", side_effect=fetch_response):
                with self.assertRaisesRegex(ParseError, "incomplete profile set"):
                    provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)
            names = {profile.name for profile in ProfileStore(profile_path).list()}
            self.assertEqual(names, {"One", "Two"})

    def test_unimportable_structured_objects_cannot_replace_last_known_good(self) -> None:
        # PR25-F8: outbound objects that are not importable profiles are
        # incompleteness even when they are syntactically valid objects. A known
        # control outbound such as DNS is ignored, but empty, unknown-tag and
        # unsupported-type objects make the refresh fail closed and preserve the
        # last known-good provider state byte-for-byte.
        last_known_good = SubscriptionFetchResult(
            profiles=[
                _profile("one", "One", "one.example.com"),
                _profile("two", "Two", "two.example.com"),
            ]
        )
        structured_with_unimportable_objects = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "one.example.com", "server_port": 443, "uuid": "u1"},
                    {"type": "vmess", "tag": "b", "server": "two.example.com", "server_port": 443, "uuid": "u2"},
                    {"type": "dns", "tag": "dns-out"},
                    {},
                    {"tag": "mystery"},
                    {"type": "tor", "tag": "tor-node"},
                ]
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return structured_with_unimportable_objects, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            with patch(
                "providers.subscription_provider.fetch_subscription", side_effect=[last_known_good]
            ):
                stored = provider.add("https://provider.example/sub", "Provider")
            provider_before = provider_path.read_bytes()
            profile_before = profile_path.read_bytes()

            with patch("parsers.subscription._fetch", side_effect=fetch_response):
                with self.assertRaisesRegex(ParseError, "incomplete profile set"):
                    provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)
            names = {profile.name for profile in ProfileStore(profile_path).list()}
            self.assertEqual(names, {"One", "Two"})

    def test_complete_structured_candidate_updates_successfully(self) -> None:
        # PR25-F6 boundary: a structured response with no skipped nodes remains a
        # valid complete replacement.
        last_known_good = SubscriptionFetchResult(
            profiles=[
                _profile("one", "One", "one.example.com"),
                _profile("two", "Two", "two.example.com"),
            ]
        )
        complete_structured = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "one.example.com", "server_port": 443, "uuid": "u1"},
                    {"type": "vmess", "tag": "b", "server": "four.example.com", "server_port": 443, "uuid": "u4"},
                    {"type": "direct", "tag": "direct"},
                ]
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return complete_structured, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            with patch(
                "providers.subscription_provider.fetch_subscription", side_effect=[last_known_good]
            ):
                stored = provider.add("https://provider.example/sub", "Provider")

            with patch("parsers.subscription._fetch", side_effect=fetch_response):
                changes = provider.update(stored.id)

            self.assertGreater(changes, 0)
            profiles = ProfileStore(Path(tmp) / "profiles.json").list()
            self.assertEqual(
                {profile.config.get("server") for profile in profiles},
                {"one.example.com", "four.example.com"},
            )

    def test_update_incomplete_xray_root_array_preserves_state_byte_exact(self) -> None:
        # Task 23.7.6.5: an unrecognized Xray protocol inside a mixed root array
        # must surface a rejected count that blocks the partial replacement.
        last_known_good = SubscriptionFetchResult(
            profiles=[
                _profile("one", "One", "one.example.com"),
                _profile("two", "Two", "two.example.com"),
            ]
        )
        incomplete_root_array = json.dumps(
            [
                {
                    "protocol": "vmess",
                    "tag": "xr-1",
                    "settings": {
                        "vnext": [
                            {
                                "address": "one.example.com",
                                "port": 443,
                                "users": [{"id": "u1"}],
                            }
                        ]
                    },
                },
                {
                    "protocol": "vmess",
                    "tag": "xr-2",
                    "settings": {
                        "vnext": [
                            {
                                "address": "two.example.com",
                                "port": 443,
                                "users": [{"id": "u2"}],
                            }
                        ]
                    },
                },
                {"protocol": "ssr", "tag": "legacy"},
            ]
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return incomplete_root_array, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            with patch(
                "providers.subscription_provider.fetch_subscription",
                side_effect=[last_known_good],
            ):
                stored = provider.add("https://provider.example/sub", "Provider")
            provider_before = provider_path.read_bytes()
            profile_before = profile_path.read_bytes()

            with patch("parsers.subscription._fetch", side_effect=fetch_response):
                with self.assertRaisesRegex(
                    ParseError, r"incomplete profile set \(1 profile\(s\) rejected\)"
                ):
                    provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)
            names = {profile.name for profile in ProfileStore(profile_path).list()}
            self.assertEqual(names, {"One", "Two"})

    def test_update_incomplete_singbox_endpoints_preserves_state_byte_exact(self) -> None:
        # Task 23.7.6.5: an unsupported endpoint type must count as a rejected
        # node and fail closed instead of replacing the last-known-good state.
        last_known_good = SubscriptionFetchResult(
            profiles=[
                _profile("one", "One", "one.example.com"),
                _profile("two", "Two", "two.example.com"),
            ]
        )
        incomplete_endpoints = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "one.example.com", "server_port": 443, "uuid": "u1"},
                    {"type": "vmess", "tag": "b", "server": "two.example.com", "server_port": 443, "uuid": "u2"},
                ],
                "endpoints": [
                    {
                        "type": "wireguard",
                        "tag": "wg-1",
                        "server": "wg.example.com",
                        "server_port": 51820,
                        "private_key": "private",
                        "public_key": "public",
                    },
                    {"type": "tailscale", "tag": "ts-1"},
                ],
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return incomplete_endpoints, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            with patch(
                "providers.subscription_provider.fetch_subscription",
                side_effect=[last_known_good],
            ):
                stored = provider.add("https://provider.example/sub", "Provider")
            provider_before = provider_path.read_bytes()
            profile_before = profile_path.read_bytes()

            with patch("parsers.subscription._fetch", side_effect=fetch_response):
                with self.assertRaisesRegex(
                    ParseError, r"incomplete profile set \(1 profile\(s\) rejected\)"
                ):
                    provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)
            names = {profile.name for profile in ProfileStore(profile_path).list()}
            self.assertEqual(names, {"One", "Two"})

    def test_update_partial_refresh_preserves_manual_and_other_provider_profiles(self) -> None:
        results = [
            SubscriptionFetchResult(
                profiles=[
                    _profile("one", "One", "one.example.com"),
                    _profile("two", "Two", "two.example.com"),
                ]
            ),
            SubscriptionFetchResult(
                profiles=[
                    _profile("one", "One", "one.example.com"),
                    _profile("three", "Three", "three.example.com"),
                ],
                rejected_profiles=1,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            with patch("providers.subscription_provider.fetch_subscription", side_effect=results):
                stored = provider.add("https://provider.example/sub", "Provider")
                manual = _profile("manual-1", "Manual", "manual.example.com")
                ProfileStore(Path(tmp) / "profiles.json").add(manual)

                with self.assertRaisesRegex(ParseError, "incomplete profile set"):
                    provider.update(stored.id)

            ids = {profile.id for profile in ProfileStore(Path(tmp) / "profiles.json").list()}
            self.assertEqual(ids, {"manual-1", "provider:one", "provider:two"})

    def test_update_validation_failure_preserves_stores_byte_exact(self) -> None:
        # A rejected endpoint (non-global literal address) must abort the
        # refresh before either document is written.
        results = [
            SubscriptionFetchResult(profiles=[_profile("one", "One", "one.example.com")]),
            SubscriptionFetchResult(profiles=[_profile("bad", "Bad", "127.0.0.1")]),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            provider_path = Path(tmp) / "providers.json"
            profile_path = Path(tmp) / "profiles.json"
            with patch("providers.subscription_provider.fetch_subscription", side_effect=results):
                stored = provider.add("https://provider.example/sub", "Provider")
                provider_before = provider_path.read_bytes()
                profile_before = profile_path.read_bytes()

                with self.assertRaises(ParseError):
                    provider.update(stored.id)

            self.assertEqual(provider_path.read_bytes(), provider_before)
            self.assertEqual(profile_path.read_bytes(), profile_before)

    def test_update_complete_refresh_removes_retired_profile(self) -> None:
        # A complete, fully accepted refresh (rejected=0) is still an exact
        # replacement: an intentionally retired node is removed.
        results = [
            SubscriptionFetchResult(
                profiles=[
                    _profile("one", "One", "one.example.com"),
                    _profile("two", "Two", "two.example.com"),
                ]
            ),
            SubscriptionFetchResult(
                profiles=[_profile("one", "One", "one.example.com")],
                rejected_profiles=0,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            with patch("providers.subscription_provider.fetch_subscription", side_effect=results):
                stored = provider.add("https://provider.example/sub", "Provider")
                provider.update(stored.id)

            ids = {profile.id for profile in ProfileStore(Path(tmp) / "profiles.json").list()}
            self.assertEqual(ids, {"provider:one"})

    def test_update_matches_existing_nodes_by_fingerprint_not_new_id(self) -> None:
        calls = {"count": 0}

        def fetcher(_url: str) -> list[Profile]:
            calls["count"] += 1
            if calls["count"] == 1:
                return [_profile("old-node", "Old Name", "node.example.com")]
            return [_profile("new-node", "New Name", "node.example.com")]

        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, fetcher)
            stored_provider = provider.add("https://provider.example/sub", "Provider")

            changes = provider.update(stored_provider.id)

            profiles = ProfileStore(Path(tmp) / "profiles.json").list()
            updated_provider = ProviderStore(Path(tmp) / "providers.json").get(stored_provider.id)
            self.assertEqual(changes, 1)
            self.assertEqual([profile.id for profile in profiles], ["provider:old-node"])
            self.assertEqual(profiles[0].name, "New Name")
            self.assertIsNotNone(updated_provider)
            assert updated_provider is not None
            self.assertEqual(updated_provider.profiles, ["provider:old-node"])

    def test_update_replaces_membership_exactly_and_canonicalizes_reference_order(self) -> None:
        calls = {"count": 0}

        def fetcher(_url: str) -> list[Profile]:
            calls["count"] += 1
            if calls["count"] == 1:
                return [
                    _profile("first", "First", "first.example.com"),
                    _profile("second", "Second", "second.example.com"),
                    _profile("stale", "Stale", "stale.example.com"),
                ]
            return [
                _profile("second", "Second", "second.example.com"),
                _profile("first", "First", "first.example.com"),
                _profile("fresh", "Fresh", "fresh.example.com"),
            ]

        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, fetcher)
            stored = provider.add("https://provider.example/sub", "Provider")
            provider_store = ProviderStore(Path(tmp) / "providers.json")
            historical = provider_store.get(stored.id)
            assert historical is not None
            historical.profiles.reverse()
            provider_store.update(historical)

            changes = provider.update(stored.id)

            updated = provider_store.get(stored.id)
            assert updated is not None
            self.assertEqual(changes, 2)
            self.assertEqual(
                updated.profiles,
                ["provider:second", "provider:first", "provider:fresh"],
            )
            self.assertEqual(
                {profile.id for profile in ProfileStore(Path(tmp) / "profiles.json").list()},
                {"provider:second", "provider:first", "provider:fresh"},
            )

    def test_historical_manual_owned_profile_does_not_block_other_provider_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            provider_store = ProviderStore(Path(tmp) / "providers.json")
            profile_store = ProfileStore(Path(tmp) / "profiles.json")
            legacy = _profile("legacy:node", "Legacy node", "legacy.example.com")
            legacy.provider_id = "legacy-provider"
            profile_store.add(legacy)
            provider_store.add(
                Provider(
                    id="legacy-provider",
                    name="Legacy provider",
                    url="https://legacy.example/sub",
                    profiles=[legacy.id],
                )
            )
            stored = provider.add("https://provider.example/sub", "Provider")

            self.assertEqual(provider.update(stored.id), 0)
            preserved = profile_store.get(legacy.id)
            assert preserved is not None
            self.assertEqual(preserved.source, ProfileSource.MANUAL)
            self.assertEqual(preserved.provider_id, "legacy-provider")

    def test_add_skips_duplicate_nodes_in_same_provider_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(
                tmp,
                lambda _url: [
                    _profile("node-a", "Node A", "node.example.com"),
                    _profile("node-b", "Node B", "node.example.com"),
                ],
            )

            stored_provider = provider.add("https://provider.example/sub", "Provider")

            profiles = ProfileStore(Path(tmp) / "profiles.json").list()
            self.assertEqual(stored_provider.profiles, ["provider:node-a"])
            self.assertEqual([profile.id for profile in profiles], ["provider:node-a"])

    def test_update_missing_provider_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])

            with self.assertRaises(ProviderNotFoundError):
                provider.update("missing")

    def test_update_all_reports_each_provider(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            first = provider.add("https://a.example/sub", "A")
            second = provider.add("https://b.example/sub", "B")

            result = provider.update_all()

            self.assertEqual(result, {first.id: 0, second.id: 0})

    def test_concurrent_provider_limit_race_leaves_no_orphan_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            initial = self._provider(tmp, lambda _url: [_profile("initial", "Initial", "initial.example.com")])
            initial.add("https://initial.example/sub", "Initial")
            barrier = Barrier(2)

            def fetcher(_url: str) -> list[Profile]:
                barrier.wait(timeout=5)
                return [_profile("node", "Node", "node.example.com")]

            first = self._provider(tmp, fetcher)
            second = self._provider(tmp, fetcher)
            with ThreadPoolExecutor(max_workers=2) as executor:
                futures = [
                    executor.submit(first.add, "https://one.example/sub", "One"),
                    executor.submit(second.add, "https://two.example/sub", "Two"),
                ]
                outcomes = []
                for future in futures:
                    try:
                        outcomes.append(future.result())
                    except ProviderLimitError as exc:
                        outcomes.append(exc)

            self.assertEqual(sum(isinstance(item, ProviderLimitError) for item in outcomes), 1)
            providers = ProviderStore(Path(tmp) / "providers.json").list()
            profiles = ProfileStore(Path(tmp) / "profiles.json").list()
            provider_ids = {provider.id for provider in providers}
            self.assertEqual(len(providers), 2)
            self.assertTrue(all(profile.provider_id in provider_ids for profile in profiles))
            for stored_provider in providers:
                owned = [profile.id for profile in profiles if profile.provider_id == stored_provider.id]
                self.assertEqual(stored_provider.profiles, owned)

    def test_remove_deletes_provider_and_owned_profiles_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            stored_provider = provider.add("https://provider.example/sub", "Provider")
            profile_store = ProfileStore(Path(tmp) / "profiles.json")
            manual = _profile("manual-1", "Manual", "manual.example.com")
            manual.source = ProfileSource.MANUAL
            profile_store.add(manual)

            provider.remove(stored_provider.id)

            self.assertIsNone(ProviderStore(Path(tmp) / "providers.json").get(stored_provider.id))
            self.assertEqual([profile.id for profile in profile_store.list()], ["manual-1"])

    def test_status_reports_provider_and_profile_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            provider.add("https://provider.example/sub", "Provider")

            status = provider.status()

            self.assertEqual(status["provider"], "subscription")
            self.assertEqual(status["providers"], 1)
            self.assertEqual(status["profiles"], 1)

    def test_provider_metadata_round_trips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])
            stored_provider = provider.add("https://provider.example/sub", "Provider")
            stored_provider.metadata = {
                "traffic_used": "51.6 GB",
                "traffic_limit": "1000.0 GB",
                "expires_at": "2026-09-17",
            }
            ProviderStore(Path(tmp) / "providers.json").update(stored_provider)

            restored = ProviderStore(Path(tmp) / "providers.json").get(stored_provider.id)

            self.assertIsNotNone(restored)
            assert restored is not None
            self.assertEqual(restored.metadata["traffic_used"], "51.6 GB")

    def test_add_with_only_profile_fetcher_injected_reports_no_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(tmp, lambda _url: [_profile("node", "Node", "node.example.com")])

            stored_provider = provider.add("https://provider.example/sub", "Provider")

            self.assertEqual(stored_provider.metadata, {})

    def test_add_populates_metadata_from_injected_metadata_fetcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
                fetcher=lambda _url: [_profile("node", "Node", "node.example.com")],
                metadata_fetcher=lambda _url: {
                    "traffic_used": "12.0 GB",
                    "traffic_limit": "100.0 GB",
                    "expires_at": "2026-12-01",
                },
            )

            stored_provider = provider.add("https://provider.example/sub", "Provider")

            self.assertEqual(stored_provider.metadata["traffic_used"], "12.0 GB")
            self.assertEqual(stored_provider.metadata["expires_at"], "2026-12-01")

    def test_update_populates_metadata_from_injected_metadata_fetcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
                fetcher=lambda _url: [_profile("node", "Node", "node.example.com")],
                metadata_fetcher=lambda _url: {"traffic_used": "1.0 GB"},
            )
            stored_provider = provider.add("https://provider.example/sub", "Provider")
            self.assertEqual(stored_provider.metadata, {"traffic_used": "1.0 GB"})

            provider.metadata_fetcher = lambda _url: {"traffic_used": "2.0 GB"}
            provider.update(stored_provider.id)

            updated = ProviderStore(Path(tmp) / "providers.json").get(stored_provider.id)
            assert updated is not None
            self.assertEqual(updated.metadata, {"traffic_used": "2.0 GB"})

    def test_default_fetcher_uses_fetch_subscription_for_single_network_call(self) -> None:
        # Regression guard: the default (non-overridden) fetch path must go
        # through parsers.fetch_subscription exactly once per add()/update(),
        # not one call for profiles and a second for metadata headers.
        from unittest.mock import patch

        from parsers.subscription import SubscriptionFetchResult

        with tempfile.TemporaryDirectory() as tmp:
            provider = SubscriptionProvider(
                provider_store=ProviderStore(Path(tmp) / "providers.json"),
                profile_store=ProfileStore(Path(tmp) / "profiles.json"),
            )
            result = SubscriptionFetchResult(
                profiles=[_profile("node", "Node", "node.example.com")],
                metadata={"traffic_used": "5.0 GB"},
            )
            with patch(
                "providers.subscription_provider.fetch_subscription", return_value=result
            ) as fetch_mock:
                stored_provider = provider.add("https://provider.example/sub", "Provider")

            fetch_mock.assert_called_once_with("https://provider.example/sub")
            self.assertEqual(stored_provider.metadata, {"traffic_used": "5.0 GB"})


if __name__ == "__main__":
    unittest.main()
