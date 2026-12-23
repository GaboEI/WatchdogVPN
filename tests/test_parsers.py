from __future__ import annotations

import base64
import json
import socket
import unittest
from contextlib import ExitStack
from email.message import Message
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import Request

from parsers import (
    ParseError,
    detect_scheme,
    fetch_and_parse,
    fetch_subscription,
    parse_clash_yaml,
    parse_hysteria2_yaml,
    parse_openvpn_config,
    parse_singbox_json,
    parse_uri,
    parse_wg_config,
)
from parsers.clash_yaml import parse_clash_yaml_detailed
from parsers.singbox_json import parse_singbox_json_detailed


from parsers.subscription import (
    DEFAULT_SUBSCRIPTION_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_SUBSCRIPTION_USER_AGENT,
    AmbiguousFormat,
    IdentifiedFormat,
    SubscriptionFormat,
    UnrecognizedFormat,
    _extract_plaintext_link_list,
    _parse_profiles_detailed,
    _parse_subscription_userinfo,
    classify_subscription_text,
    validate_subscription_url,
)
from models.profile import Profile, ProfileSource, ProtocolType, profile_fingerprint


def _mock_subscription_response(urlopen_mock, payload: bytes, headers: list[tuple[str, str]] | None = None):
    response = urlopen_mock.return_value.__enter__.return_value
    reads = {"count": 0}

    def read_response(_size: int) -> bytes:
        value = payload if reads["count"] % 2 == 0 else b""
        reads["count"] += 1
        return value

    response.read.side_effect = read_response
    response.headers.items.return_value = headers or []
    return response


class UriParserTests(unittest.TestCase):
    def test_detect_scheme(self) -> None:
        self.assertEqual(detect_scheme("vless://uuid@example.com:443?encryption=none"), "vless")
        with self.assertRaises(ParseError):
            detect_scheme("mailto:test@example.com")

    def test_parse_vless(self) -> None:
        profile = parse_uri("vless://uuid@example.com:443?encryption=none&security=reality")
        self.assertEqual(profile.protocol, ProtocolType.VLESS)
        self.assertEqual(profile.config["host"], "example.com")
        self.assertEqual(profile.config["port"], 443)
        self.assertEqual(profile.config["uuid"], "uuid")

    def test_invalid_uri_port_raises_parse_error(self) -> None:
        with self.assertRaisesRegex(ParseError, "invalid port"):
            parse_uri("vless://uuid@example.com:notaport?encryption=none")
        with self.assertRaisesRegex(ParseError, "invalid port"):
            parse_uri("vless://uuid@example.com:99999?encryption=none")

    def test_malformed_ipv6_uri_raises_controlled_parse_error(self) -> None:
        for uri in (
            "vless://uuid@[broken:443",
            "trojan://secret@[broken:443",
            "wg://publickey@[broken:51820?private_key=secret",
        ):
            with self.subTest(uri=uri):
                with self.assertRaises(ParseError) as captured:
                    parse_uri(uri)
                self.assertNotIn("Invalid IPv6 URL", str(captured.exception))
        with self.assertRaises(ParseError):
            detect_scheme("vless://uuid@[broken:443")

    def test_uri_parse_does_not_swallow_unexpected_errors(self) -> None:
        with patch("parsers.uri.urlparse", side_effect=RuntimeError("unexpected bug")):
            with self.assertRaises(RuntimeError):
                parse_uri("vless://uuid@example.com:443?encryption=none")

    def test_remote_uri_rejects_loopback_endpoint(self) -> None:
        with self.assertRaisesRegex(ParseError, "globally routable"):
            parse_uri("vless://uuid@127.0.0.1:443?encryption=none")
        with self.assertRaisesRegex(ParseError, "globally routable"):
            parse_uri("trojan://secret@localhost:443?security=tls")

    def test_remote_uri_does_not_trust_untrusted_allow_local(self) -> None:
        with self.assertRaisesRegex(ParseError, "globally routable"):
            parse_uri("vless://uuid@127.0.0.1:443?encryption=none&allow_local=true")

    def test_remote_uri_import_does_not_resolve_hostname(self) -> None:
        with patch("parsers.endpoint_policy.socket.getaddrinfo", side_effect=socket.gaierror("private answer")):
            profile = parse_uri("vless://uuid@provider.example:443?encryption=none")

        self.assertEqual(profile.config["host"], "provider.example")

    def test_parse_uri_decodes_fragment_name(self) -> None:
        profile = parse_uri("vless://uuid@example.com:443?encryption=none#Austria%2C%20Vienna%20%5B3GBIT%5D")
        self.assertEqual(profile.name, "Austria, Vienna [3GBIT]")
        self.assertEqual(profile.config["fragment"], "Austria, Vienna [3GBIT]")

    def test_parse_vmess(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "v": "2",
                    "ps": "demo",
                    "add": "vmess.example.com",
                    "port": "443",
                    "id": "uuid-1234",
                    "aid": "0",
                    "scy": "auto",
                    "net": "ws",
                    "tls": "tls",
                    "sni": "sni.example.com",
                    "host": "cdn.example.com",
                    "path": "/ws",
                    "fp": "firefox",
                }
            ).encode("utf-8")
        ).decode("utf-8")
        profile = parse_uri(f"vmess://{payload}")
        self.assertEqual(profile.protocol, ProtocolType.VMESS)
        self.assertEqual(profile.name, "demo")
        self.assertEqual(profile.config["host"], "vmess.example.com")
        self.assertEqual(profile.config["port"], 443)
        self.assertEqual(profile.config["uuid"], "uuid-1234")
        self.assertEqual(profile.config["alter_id"], "0")
        self.assertEqual(profile.config["security"], "auto")
        self.assertEqual(profile.config["network"], "ws")
        self.assertEqual(profile.config["tls"], "tls")
        self.assertEqual(profile.config["sni"], "sni.example.com")
        self.assertEqual(profile.config["transport_host"], "cdn.example.com")
        self.assertEqual(profile.config["path"], "/ws")
        self.assertEqual(profile.config["fingerprint"], "firefox")

    def test_parse_trojan(self) -> None:
        profile = parse_uri("trojan://secret@example.com:443?security=tls")
        self.assertEqual(profile.protocol, ProtocolType.TROJAN)
        self.assertEqual(profile.config["host"], "example.com")
        self.assertEqual(profile.config["password"], "secret")

    def test_parse_trojan_path_authority_variant(self) -> None:
        profile = parse_uri("trojan:///secret@example.com:443?security=tls#demo")
        self.assertEqual(profile.protocol, ProtocolType.TROJAN)
        self.assertEqual(profile.name, "demo")
        self.assertEqual(profile.config["host"], "example.com")
        self.assertEqual(profile.config["port"], 443)
        self.assertEqual(profile.config["password"], "/secret")

    def test_parse_trojan_unescaped_slash_in_password(self) -> None:
        profile = parse_uri("trojan://sec/ret/value@example.com:443?security=tls#demo")
        self.assertEqual(profile.protocol, ProtocolType.TROJAN)
        self.assertEqual(profile.name, "demo")
        self.assertEqual(profile.config["host"], "example.com")
        self.assertEqual(profile.config["port"], 443)
        self.assertEqual(profile.config["password"], "sec/ret/value")

    def test_parse_hysteria2_alias(self) -> None:
        profile = parse_uri("hy2://password@example.com:443?sni=example.com")
        self.assertEqual(profile.protocol, ProtocolType.HYSTERIA2)
        self.assertEqual(profile.config["host"], "example.com")
        self.assertEqual(profile.config["password"], "password")

    def test_parse_hysteria2_user_password_keeps_full_auth(self) -> None:
        profile = parse_uri("hy2://user:secret@example.com:443?sni=example.com")
        self.assertEqual(profile.protocol, ProtocolType.HYSTERIA2)
        self.assertEqual(profile.config["password"], "user:secret")

    def test_parse_shadowsocks_base64(self) -> None:
        payload = base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:secret@example.com:8388").decode("utf-8")
        profile = parse_uri(f"ss://{payload}#ss-demo")
        self.assertEqual(profile.protocol, ProtocolType.SHADOWSOCKS)
        self.assertEqual(profile.name, "ss-demo")
        self.assertEqual(profile.config["method"], "chacha20-ietf-poly1305")
        self.assertEqual(profile.config["host"], "example.com")
        self.assertEqual(profile.config["port"], 8388)

    def test_parse_tuic(self) -> None:
        profile = parse_uri("tuic://uuid:secret@example.com:443?sni=example.com")
        self.assertEqual(profile.protocol, ProtocolType.TUIC)
        self.assertEqual(profile.config["uuid"], "uuid")
        self.assertEqual(profile.config["password"], "secret")

    def test_parse_wireguard(self) -> None:
        profile = parse_uri("wg://publickey@example.com:51820?private_key=secret&allowed_ips=0.0.0.0/0")
        self.assertEqual(profile.protocol, ProtocolType.WIREGUARD)
        self.assertEqual(profile.config["public_key"], "publickey")
        self.assertEqual(profile.config["private_key"], "secret")
        self.assertEqual(profile.config["port"], 51820)

    def test_invalid_uri_raises(self) -> None:
        with self.assertRaises(ParseError):
            parse_uri("vless://example.com")
        with self.assertRaises(ParseError):
            parse_uri("vmess://not-base64")
        with self.assertRaises(ParseError):
            parse_uri("ss://badpayload")
        with self.assertRaises(ParseError):
            parse_uri("ftp://example.com")

    def test_uri_rejects_invalid_semantic_fields(self) -> None:
        with self.assertRaisesRegex(ParseError, "between 1 and 65535"):
            parse_uri("vless://uuid@example.com:0?encryption=none")
        with self.assertRaisesRegex(ParseError, "non-empty uuid"):
            parse_uri("vless://@example.com:443?encryption=none")
        with self.assertRaisesRegex(ParseError, "non-empty password"):
            parse_uri("trojan://@example.com:443?security=tls")

    def test_parse_wireguard_config(self) -> None:
        profile = parse_wg_config(
            """
            [Interface]
            PrivateKey = private-key
            Address = 10.0.0.2/32
            DNS = 1.1.1.1
            MTU = 1420

            [Peer]
            PublicKey = public-key
            Endpoint = wg.example.com:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
            """
        )
        self.assertEqual(profile.protocol, ProtocolType.WIREGUARD)
        self.assertEqual(profile.config["private_key"], "private-key")
        self.assertEqual(profile.config["public_key"], "public-key")
        self.assertEqual(profile.config["endpoint"], "wg.example.com:51820")
        self.assertEqual(profile.config["allowed_ips"], "0.0.0.0/0, ::/0")
        self.assertEqual(profile.config["mtu"], "1420")
        self.assertEqual(profile.config["runtime_validation"]["private_key_reuse"], "checked_at_connect_time")

    def test_parse_amneziawg_config(self) -> None:
        profile = parse_wg_config(
            """
            [Interface]
            PrivateKey = private-key
            Address = 10.0.0.2/32
            Jc = 4
            Jmin = 10
            Jmax = 20

            [Peer]
            PublicKey = public-key
            Endpoint = awg.example.com:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            """
        )
        self.assertEqual(profile.protocol, ProtocolType.AMNEZIAWG)
        self.assertEqual(profile.config["private_key"], "private-key")
        self.assertEqual(profile.config["public_key"], "public-key")
        self.assertEqual(profile.config["endpoint"], "awg.example.com:51820")

    def test_parse_wireguard_config_errors(self) -> None:
        with self.assertRaises(ParseError):
            parse_wg_config("[Interface]\nPrivateKey = x\n")
        with self.assertRaises(ParseError):
            parse_wg_config("[Peer]\nPublicKey = x\nEndpoint = y\n")
        with self.assertRaises(ParseError):
            parse_wg_config(
                """
                [Interface]
                PrivateKey = private-key

                [Peer]
                Endpoint = wg.example.com:51820
                """
            )
        with self.assertRaisesRegex(ParseError, "endpoint must include a port"):
            parse_wg_config(
                """
                [Interface]
                PrivateKey = private-key

                [Peer]
                PublicKey = public-key
                Endpoint = wg.example.com
                """
            )

    def test_hysteria2_yaml_requires_a_valid_server_port(self) -> None:
        with self.assertRaisesRegex(ParseError, "requires a port"):
            parse_hysteria2_yaml("server: hy.example.com\nauth: secret\n")
        with self.assertRaisesRegex(ParseError, "between 1 and 65535"):
            parse_hysteria2_yaml("server: hy.example.com:70000\nauth: secret\n")


class SingboxJsonParserTests(unittest.TestCase):
    def test_parse_single_outbound_dict(self) -> None:
        profiles = parse_singbox_json(
            {
                "type": "vless",
                "tag": "primary",
                "server": "sb.example.com",
                "server_port": 443,
                "uuid": "uuid-1",
            }
        )
        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].protocol, ProtocolType.VLESS)
        self.assertEqual(profiles[0].name, "primary")
        self.assertEqual(profiles[0].config["server"], "sb.example.com")
        self.assertEqual(profiles[0].config["server_port"], 443)

    def test_parse_multi_outbound_json(self) -> None:
        profiles = parse_singbox_json(
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vmess", "tag": "vm1", "server": "vmess.example.com", "server_port": 443, "uuid": "uuid-1"},
                        {"type": "trojan", "tag": "tr1", "server": "trojan.example.com", "server_port": 443, "password": "secret"},
                        {"type": "direct", "tag": "bypass"},
                    ]
                }
            )
        )
        self.assertEqual([profile.protocol for profile in profiles], [ProtocolType.VMESS, ProtocolType.TROJAN])
        self.assertEqual([profile.name for profile in profiles], ["vm1", "tr1"])

    def test_parse_singbox_json_errors(self) -> None:
        with self.assertRaises(ParseError):
            parse_singbox_json("not json")
        with self.assertRaises(ParseError):
            parse_singbox_json(json.dumps(["invalid", "shape"]))
        with self.assertRaisesRegex(ParseError, "no supported profiles"):
            parse_singbox_json(json.dumps({"outbounds": [{"type": "direct", "tag": "bypass"}]}))

    def test_parse_singbox_json_rejects_invalid_port_and_missing_secret(self) -> None:
        with self.assertRaisesRegex(ParseError, "between 1 and 65535"):
            parse_singbox_json(
                {"type": "vless", "tag": "primary", "server": "sb.example.com", "server_port": 70000, "uuid": "uuid-1"}
            )
        with self.assertRaisesRegex(ParseError, "non-empty password"):
            parse_singbox_json(
                {"type": "trojan", "tag": "primary", "server": "sb.example.com", "server_port": 443}
            )

    def test_parse_singbox_json_flattens_nested_tls_reality(self) -> None:
        profiles = parse_singbox_json(
            {
                "type": "vless",
                "tag": "reality-profile",
                "server": "sb.example.com",
                "server_port": 443,
                "uuid": "uuid-1",
                "flow": "xtls-rprx-vision",
                "packet_encoding": "xudp",
                "tls": {
                    "enabled": True,
                    "server_name": "www.yahoo.com",
                    "utls": {"enabled": True, "fingerprint": "firefox"},
                    "reality": {
                        "enabled": True,
                        "public_key": "pbk-value",
                        "short_id": "sid-value",
                    },
                },
            }
        )
        self.assertEqual(len(profiles), 1)
        cfg = profiles[0].config
        self.assertEqual(cfg["pbk"], "pbk-value")
        self.assertEqual(cfg["sid"], "sid-value")
        self.assertEqual(cfg["sni"], "www.yahoo.com")
        self.assertEqual(cfg["fp"], "firefox")

    def test_parse_singbox_json_reality_flatten_does_not_override_explicit(self) -> None:
        profiles = parse_singbox_json(
            {
                "type": "vless",
                "tag": "explicit",
                "server": "sb.example.com",
                "server_port": 443,
                "uuid": "uuid-1",
                "pbk": "explicit-pbk",
                "sid": "explicit-sid",
                "sni": "explicit.example.com",
                "fp": "chrome",
                "tls": {
                    "enabled": True,
                    "server_name": "www.yahoo.com",
                    "utls": {"enabled": True, "fingerprint": "firefox"},
                    "reality": {
                        "enabled": True,
                        "public_key": "nested-pbk",
                        "short_id": "nested-sid",
                    },
                },
            }
        )
        cfg = profiles[0].config
        self.assertEqual(cfg["pbk"], "explicit-pbk")
        self.assertEqual(cfg["sid"], "explicit-sid")
        self.assertEqual(cfg["sni"], "explicit.example.com")
        self.assertEqual(cfg["fp"], "chrome")


class OpenVPNConfigParserTests(unittest.TestCase):
    def test_parse_openvpn_config(self) -> None:
        profile = parse_openvpn_config(
            """
            client
            dev tun
            proto udp
            remote 138.124.91.224 1194
            auth-user-pass

            <ca>
            certificate body ignored by directive parser
            </ca>
            """
        )
        self.assertEqual(profile.protocol, ProtocolType.OPENVPN)
        self.assertEqual(profile.name, "openvpn-138.124.91.224-1194")
        self.assertEqual(profile.config["host"], "138.124.91.224")
        self.assertEqual(profile.config["port"], 1194)
        self.assertEqual(profile.config["proto"], "udp")
        self.assertEqual(profile.config["dev"], "tun")
        self.assertEqual(profile.config["compatibility_category"], "standard")
        self.assertIn("raw_config", profile.config)

    def test_parse_openvpn_config_errors(self) -> None:
        with self.assertRaises(ParseError):
            parse_openvpn_config("")
        with self.assertRaises(ParseError):
            parse_openvpn_config("client\ndev tun\n")


class ClashYamlParserTests(unittest.TestCase):
    def test_parse_clash_yaml(self) -> None:
        profiles = parse_clash_yaml(
            """
            proxies:
              - name: vless-1
                type: vless
                server: vless.example.com
                port: 443
                uuid: uuid-1
              - name: trojan-1
                type: trojan
                server: trojan.example.com
                port: 443
                password: secret
              - name: bypass
                type: direct
            """
        )
        self.assertEqual([profile.protocol for profile in profiles], [ProtocolType.VLESS, ProtocolType.TROJAN])
        self.assertEqual([profile.name for profile in profiles], ["vless-1", "trojan-1"])
        self.assertEqual(profiles[0].config["server"], "vless.example.com")
        self.assertEqual(profiles[1].config["password"], "secret")

    def test_parse_clash_yaml_errors(self) -> None:
        with self.assertRaises(ParseError):
            parse_clash_yaml("foo: bar")
        with self.assertRaises(ParseError):
            parse_clash_yaml("proxies:\n  name: bad")
        with self.assertRaisesRegex(ParseError, "no supported profiles"):
            parse_clash_yaml("proxies:\n  - name: bypass\n    type: direct\n")
        with self.assertRaisesRegex(ParseError, "non-empty password"):
            parse_clash_yaml(
                "proxies:\n  - name: trojan\n    type: trojan\n    server: trojan.example.com\n    port: 443\n"
            )


class SubscriptionParserTests(unittest.TestCase):
    def test_fetch_and_parse_invalid_url_raises_parse_error(self) -> None:
        with self.assertRaisesRegex(ParseError, "invalid subscription URL"):
            fetch_and_parse("TU_URL_REAL_DEL_PROVIDER")

    def test_fetch_and_parse_rejects_non_https_schemes(self) -> None:
        for url in ("http://example.com/sub", "file:///etc/passwd", "ftp://example.com/sub"):
            with self.subTest(url=url), self.assertRaisesRegex(ParseError, "https required"):
                fetch_and_parse(url)

    def test_malformed_subscription_url_raises_controlled_parse_error(self) -> None:
        with self.assertRaisesRegex(ParseError, "invalid subscription URL scheme"):
            validate_subscription_url("https://[broken")
        with self.assertRaises(ParseError) as captured:
            fetch_and_parse("https://[broken")
        self.assertNotIn("Invalid IPv6 URL", str(captured.exception))

    @patch("parsers.subscription.urlopen")
    def test_fetch_uses_subscription_user_agent(self, urlopen_mock) -> None:
        _mock_subscription_response(
            urlopen_mock,
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vless", "tag": "sb1", "server": "vless.example.com", "server_port": 443, "uuid": "uuid-1"}
                    ]
                }
            ).encode("utf-8"),
        )

        with patch.dict(
            "os.environ",
            {"WATCHDOGVPN_SUBSCRIPTION_USER_AGENT": "watchdog-test-agent"},
            clear=False,
        ):
            fetch_and_parse("https://example.com/sub")

        request = urlopen_mock.call_args_list[0].args[0]
        self.assertIsInstance(request, Request)
        self.assertEqual(request.get_header("User-agent"), "watchdog-test-agent")
        self.assertEqual(
            urlopen_mock.call_args_list[0].kwargs["timeout"],
            DEFAULT_SUBSCRIPTION_CONNECT_TIMEOUT_SECONDS,
        )

    @patch("parsers.subscription._fetch")
    def test_fetch_negotiates_provider_format_without_user_intervention(self, fetch_mock) -> None:
        invalid = base64.b64encode(b"vless://uuid@0.0.0.0:443?encryption=none").decode("ascii")
        valid = """proxies:\n  - name: karing-node\n    type: vless\n    server: node.example.com\n    port: 443\n    uuid: uuid-1\n"""

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return invalid, {}
            if user_agent == "Karing":
                return valid, {}
            return invalid, {}

        fetch_mock.side_effect = fetch_response
        with patch.dict("os.environ", {}, clear=True):
            profiles = fetch_and_parse("https://example.com/sub")

        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].name, "karing-node")
        self.assertEqual(fetch_mock.call_count, 5)
        self.assertEqual(fetch_mock.call_args_list[0].kwargs["user_agent"], DEFAULT_SUBSCRIPTION_USER_AGENT)
        self.assertEqual(fetch_mock.call_args_list[1].kwargs["user_agent"], "Karing")

    @patch("parsers.subscription._fetch")
    def test_fetch_keeps_valid_candidate_after_malformed_plaintext_and_base64_candidates(
        self, fetch_mock
    ) -> None:
        malformed_uri = "vless://uuid@[broken:443"
        malformed_plaintext = f"{malformed_uri}\n"
        malformed_base64 = base64.b64encode(malformed_uri.encode("utf-8")).decode("ascii")
        valid = base64.b64encode(
            b"vless://uuid@node.example.com:443?encryption=none"
        ).decode("ascii")

        for label, invalid in (
            ("malformed_plaintext", malformed_plaintext),
            ("malformed_base64", malformed_base64),
        ):
            with self.subTest(case=label):

                def fetch_response(_url: str, *, user_agent: str, invalid=invalid):
                    if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                        return invalid, {}
                    if user_agent == "Karing":
                        return valid, {}
                    raise ParseError("subscription request rejected with HTTP status 403")

                fetch_mock.reset_mock(side_effect=True)
                fetch_mock.side_effect = fetch_response

                with patch.dict("os.environ", {}, clear=True):
                    result = fetch_subscription("https://example.com/sub")

                self.assertEqual(result.user_agent, "Karing")
                self.assertEqual(len(result.profiles), 1)
                self.assertEqual(result.profiles[0].config["host"], "node.example.com")

    @patch("parsers.subscription._fetch")
    def test_fetch_does_not_swallow_unexpected_exceptions(self, fetch_mock) -> None:
        fetch_mock.side_effect = RuntimeError("unexpected bug")

        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(RuntimeError):
                fetch_subscription("https://example.com/sub")

    @patch("parsers.subscription._fetch")
    def test_fetch_keeps_valid_candidate_after_later_format_error(self, fetch_mock) -> None:
        valid = base64.b64encode(
            b"vless://uuid@node.example.com:443?encryption=none"
        ).decode("ascii")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return valid, {}
            return "proxies:\n  - malformed", {}

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            profiles = fetch_and_parse("https://example.com/sub")

        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].config["host"], "node.example.com")
        self.assertEqual(fetch_mock.call_count, 5)

    @patch("parsers.subscription._fetch")
    def test_fetch_keeps_valid_candidate_after_later_fetch_timeout(self, fetch_mock) -> None:
        # T-PR23-01: a valid candidate parsed from one User-Agent must survive
        # a later User-Agent whose fetch fails with a non-HTTP ParseError
        # (for example a timeout), instead of aborting the whole negotiation.
        valid = base64.b64encode(
            b"vless://uuid@node.example.com:443?encryption=none"
        ).decode("ascii")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return valid, {}
            raise ParseError("subscription fetch timed out")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(len(result.profiles), 1)
        self.assertEqual(result.profiles[0].config["host"], "node.example.com")
        self.assertEqual(result.user_agent, DEFAULT_SUBSCRIPTION_USER_AGENT)
        self.assertEqual(fetch_mock.call_count, 5)

    @patch("parsers.subscription._fetch")
    def test_fetch_returns_best_valid_candidate_across_user_agents(self, fetch_mock) -> None:
        # T-PR23-01: among several valid candidates the best one (most
        # profiles) is returned; ties fall back to fewer rejected profiles and
        # then to first-seen order (S-04).
        small = base64.b64encode(
            b"vless://uuid@one.example.com:443?encryption=none"
        ).decode("ascii")
        large = base64.b64encode(
            b"vless://uuid@one.example.com:443?encryption=none\n"
            b"vless://uuid@two.example.com:443?encryption=none"
        ).decode("ascii")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return small, {}
            if user_agent == "Karing":
                return large, {}
            raise ParseError("subscription fetch timed out")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(len(result.profiles), 2)
        self.assertEqual(result.user_agent, "Karing")

    @patch("parsers.subscription._fetch")
    def test_fetch_without_valid_candidate_fails_without_leaking_secret(self, fetch_mock) -> None:
        # T-PR23-01: when no User-Agent yields a valid candidate the failure
        # is explicit and must not echo the subscription URL/token.

        def fetch_response(url: str, *, user_agent: str):
            raise ParseError(f"invalid subscription URL: {url}")

        fetch_mock.side_effect = fetch_response

        with self.assertRaises(ParseError) as captured:
            fetch_subscription("https://example.com/sub/private-token-value")

        message = str(captured.exception)
        self.assertIn("invalid subscription URL", message)
        self.assertNotIn("private-token-value", message)
        self.assertNotIn("https://example.com", message)

    @patch("parsers.subscription._fetch")
    def test_fetch_prefers_cleaner_candidate_when_accepted_counts_tie(self, fetch_mock) -> None:
        # S-04: on an accepted-profile tie the candidate with fewer rejected
        # profiles wins, so a cleaner complete response is not discarded.
        cleaner = base64.b64encode(
            b"vless://uuid@clean.example.com:443?encryption=none\n"
            b"vless://uuid2@clean.example.com:8443?encryption=none"
        ).decode("ascii")
        dirty = base64.b64encode(
            b"vless://uuid@clean.example.com:443?encryption=none\n"
            b"vless://uuid2@clean.example.com:8443?encryption=none\n"
            b"not-a-supported-uri"
        ).decode("ascii")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return dirty, {}
            if user_agent == "Karing":
                return cleaner, {"subscription-userinfo": "upload=1; download=2; total=3"}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, "Karing")
        self.assertEqual(len(result.profiles), 2)
        self.assertEqual(result.rejected_profiles, 0)
        self.assertEqual(
            sorted(profile.config["host"] for profile in result.profiles),
            ["clean.example.com", "clean.example.com"],
        )
        # The returned metadata belongs to the selected candidate, not to the
        # discarded first one (which sent no subscription-userinfo header).
        self.assertEqual(result.metadata.get("traffic_used"), "3.0 B")
        self.assertEqual(result.metadata.get("traffic_limit"), "3.0 B")
        self.assertEqual(fetch_mock.call_count, 5)

    @patch("parsers.subscription._fetch")
    def test_fetch_keeps_accepted_count_priority_over_fewer_rejections(self, fetch_mock) -> None:
        # S-04 boundary: a candidate with MORE accepted profiles still wins even
        # when the smaller candidate rejects nothing.
        fewer_clean = base64.b64encode(
            b"vless://uuid@one.example.com:443?encryption=none"
        ).decode("ascii")
        more_dirty = base64.b64encode(
            b"vless://uuid@one.example.com:443?encryption=none\n"
            b"vless://uuid2@two.example.com:443?encryption=none\n"
            b"not-a-supported-uri"
        ).decode("ascii")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return more_dirty, {}
            if user_agent == "Karing":
                return fewer_clean, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, DEFAULT_SUBSCRIPTION_USER_AGENT)
        self.assertEqual(len(result.profiles), 2)
        self.assertEqual(result.rejected_profiles, 1)

    @patch("parsers.subscription._fetch")
    def test_fetch_exact_tie_preserves_first_candidate_order(self, fetch_mock) -> None:
        # S-04 boundary: when accepted AND rejected counts are equal the
        # established first-seen candidate order is preserved.
        first = base64.b64encode(
            b"vless://uuid@first.example.com:443?encryption=none"
        ).decode("ascii")
        second = base64.b64encode(
            b"vless://uuid@second.example.com:443?encryption=none"
        ).decode("ascii")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return first, {}
            if user_agent == "Karing":
                return second, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, DEFAULT_SUBSCRIPTION_USER_AGENT)
        self.assertEqual(result.profiles[0].config["host"], "first.example.com")

    @patch("parsers.subscription._fetch")
    def test_fetch_tie_break_ignores_rejected_and_failed_candidates(self, fetch_mock) -> None:
        # S-04: malformed or failed responses can never become winners, so the
        # cleaner tied candidate is selected even when every other User-Agent
        # fails or returns nothing usable.
        clean = base64.b64encode(
            b"vless://uuid@only.example.com:443?encryption=none"
        ).decode("ascii")
        all_rejected = base64.b64encode(b"not-a-supported-uri").decode("ascii")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return all_rejected, {}
            if user_agent == "Karing":
                return clean, {}
            raise ParseError("subscription fetch timed out")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, "Karing")
        self.assertEqual(len(result.profiles), 1)
        self.assertEqual(result.rejected_profiles, 0)

    @patch("parsers.subscription._fetch")
    def test_structured_candidates_report_unimportable_nodes(self, fetch_mock) -> None:
        # PR25-F6: a structured candidate must not look complete while nodes were
        # silently skipped. sing-box control-flow entries are not nodes and are
        # therefore not counted.
        payload = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "a.example.com", "server_port": 443, "uuid": "u1"},
                    {"type": "vmess", "tag": "b", "server": "b.example.com", "server_port": 443, "uuid": "u2"},
                    {"type": "ssr", "tag": "c", "server": "c.example.com", "server_port": 443, "password": "p"},
                    {"type": "direct", "tag": "direct"},
                ]
            }
        )
        profiles, skipped_nodes = parse_singbox_json_detailed(payload)
        self.assertEqual(len(profiles), 2)
        self.assertEqual(skipped_nodes, 1)

        # A malformed (non-object) outbounds entry is dropped by the loader and
        # must still be counted so the candidate is not reported as complete.
        malformed = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "a.example.com", "server_port": 443, "uuid": "u1"},
                    "malformed-node",
                ]
            }
        )
        malformed_profiles, malformed_skipped = parse_singbox_json_detailed(malformed)
        self.assertEqual(len(malformed_profiles), 1)
        self.assertEqual(malformed_skipped, 1)

        clash = "proxies:\n  - name: a\n    type: vless\n    server: a.example.com\n    port: 443\n    uuid: u1\n  - name: b\n    type: ssr\n    server: b.example.com\n    port: 443\n"
        clash_profiles, clash_skipped = parse_clash_yaml_detailed(clash)
        self.assertEqual(len(clash_profiles), 1)
        self.assertEqual(clash_skipped, 1)

    def test_singbox_counts_unimportable_objects_but_not_control_outbounds(self) -> None:
        # PR25-F8: every structured sing-box outbound object that cannot become
        # an importable profile is incompleteness, even if it is empty, has only
        # a tag, or names an unsupported type. Established non-node control
        # outbounds remain excluded from the rejected/skipped count.
        base_node = {"type": "vless", "tag": "a", "server": "a.example.com", "server_port": 443, "uuid": "u1"}
        cases = (
            ("empty object", {}, 1),
            ("unknown-tag object", {"tag": "mystery"}, 1),
            ("unsupported type", {"type": "tor", "tag": "tor-node"}, 1),
            ("dns control", {"type": "dns", "tag": "dns-out"}, 0),
            ("direct control", {"type": "direct", "tag": "direct"}, 0),
            ("selector control", {"type": "selector", "tag": "selector", "outbounds": ["a"]}, 0),
        )
        for label, outbound, expected_skipped in cases:
            with self.subTest(label=label):
                payload = json.dumps({"outbounds": [base_node, outbound]})
                profiles, skipped_nodes = parse_singbox_json_detailed(payload)
                self.assertEqual(len(profiles), 1)
                self.assertEqual(skipped_nodes, expected_skipped)

    @patch("parsers.subscription._fetch")
    def test_incomplete_structured_candidate_is_not_ranked_as_cleaner(self, fetch_mock) -> None:
        # PR25-F6: base64 candidate (2 accepted, 1 rejected) versus a structured
        # candidate with the same accepted count and one unimportable node. The
        # structured response must not win the tie as the "cleaner" candidate.
        base64_candidate = base64.b64encode(
            b"vless://uuid@one.example.com:443?encryption=none\n"
            b"vless://uuid2@two.example.com:443?encryption=none\n"
            b"not-a-supported-uri"
        ).decode("ascii")
        structured_candidate = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "one.example.com", "server_port": 443, "uuid": "u1"},
                    {"type": "vmess", "tag": "b", "server": "two.example.com", "server_port": 443, "uuid": "u2"},
                    {"type": "ssr", "tag": "c", "server": "three.example.com", "server_port": 443, "password": "p"},
                ]
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return base64_candidate, {}
            if user_agent == "Karing":
                return structured_candidate, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, DEFAULT_SUBSCRIPTION_USER_AGENT)
        self.assertEqual(len(result.profiles), 2)
        self.assertEqual(result.rejected_profiles, 1)

    @patch("parsers.subscription._fetch")
    def test_complete_structured_candidate_still_wins_when_genuinely_cleaner(self, fetch_mock) -> None:
        # PR25-F6 boundary: the discriminator is incompleteness, not the format.
        # A structured candidate with no skipped nodes still wins a tie against a
        # base64 candidate that rejects lines.
        base64_candidate = base64.b64encode(
            b"vless://uuid@one.example.com:443?encryption=none\n"
            b"vless://uuid2@two.example.com:443?encryption=none\n"
            b"not-a-supported-uri"
        ).decode("ascii")
        structured_candidate = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "one.example.com", "server_port": 443, "uuid": "u1"},
                    {"type": "vmess", "tag": "b", "server": "two.example.com", "server_port": 443, "uuid": "u2"},
                    {"type": "direct", "tag": "direct"},
                ]
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return base64_candidate, {}
            if user_agent == "Karing":
                return structured_candidate, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, "Karing")
        self.assertEqual(len(result.profiles), 2)
        self.assertEqual(result.rejected_profiles, 0)

    @patch("parsers.subscription._fetch")
    def test_malformed_structured_entry_is_not_treated_as_complete(self, fetch_mock) -> None:
        # Codex follow-up on the PR25-F6 fix: a malformed (non-object) outbounds
        # entry is dropped by the loader, so it must still count as incompleteness
        # and must not let the structured candidate win a tie as "cleaner".
        base64_candidate = base64.b64encode(
            b"vless://uuid@one.example.com:443?encryption=none\n"
            b"vless://uuid2@two.example.com:443?encryption=none\n"
            b"not-a-supported-uri"
        ).decode("ascii")
        structured_candidate = json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "server": "one.example.com", "server_port": 443, "uuid": "u1"},
                    {"type": "vmess", "tag": "b", "server": "two.example.com", "server_port": 443, "uuid": "u2"},
                    "malformed-node",
                ]
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return base64_candidate, {}
            if user_agent == "Karing":
                return structured_candidate, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, DEFAULT_SUBSCRIPTION_USER_AGENT)
        self.assertEqual(result.rejected_profiles, 1)

    @patch("parsers.subscription._fetch")
    def test_unimportable_object_structured_entry_is_not_treated_as_complete(self, fetch_mock) -> None:
        # PR25-F8: unimportable outbound objects are counted even when they are
        # syntactically valid JSON objects, so a structured candidate with the
        # same accepted-profile count cannot beat a cleaner base64 candidate.
        base64_candidate = base64.b64encode(
            b"vless://uuid@one.example.com:443?encryption=none\n"
            b"vless://uuid2@two.example.com:443?encryption=none\n"
            b"not-a-supported-uri"
        ).decode("ascii")
        unimportable_objects = (
            {},
            {"tag": "mystery"},
            {"type": "tor", "tag": "tor-node"},
        )
        for unimportable in unimportable_objects:
            with self.subTest(unimportable=unimportable):
                structured_candidate = json.dumps(
                    {
                        "outbounds": [
                            {"type": "vless", "tag": "a", "server": "one.example.com", "server_port": 443, "uuid": "u1"},
                            {"type": "vmess", "tag": "b", "server": "two.example.com", "server_port": 443, "uuid": "u2"},
                            unimportable,
                        ]
                    }
                )

                def fetch_response(_url: str, *, user_agent: str):
                    if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                        return base64_candidate, {}
                    if user_agent == "Karing":
                        return structured_candidate, {}
                    raise ParseError("subscription request rejected with HTTP status 403")

                fetch_mock.reset_mock(side_effect=True)
                fetch_mock.side_effect = fetch_response

                with patch.dict("os.environ", {}, clear=True):
                    result = fetch_subscription("https://example.com/sub")

                self.assertEqual(result.user_agent, DEFAULT_SUBSCRIPTION_USER_AGENT)
                self.assertEqual(result.rejected_profiles, 1)

    @patch("parsers.subscription.urlopen")
    def test_fetch_retries_user_agent_after_403(self, urlopen_mock) -> None:
        valid = b"proxies:\n  - name: karing-node\n    type: vless\n    server: node.example.com\n    port: 443\n    uuid: uuid-1\n"
        _mock_subscription_response(urlopen_mock, valid)
        urlopen_mock.side_effect = [
            HTTPError("https://example.com/sub", 403, "Forbidden", Message(), None),
            *([urlopen_mock.return_value] * 4),
        ]

        result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, "Karing")
        self.assertEqual(len(result.profiles), 1)
        self.assertEqual(urlopen_mock.call_count, 5)

    @patch("parsers.subscription.urlopen")
    def test_fetch_rejects_oversized_response(self, urlopen_mock) -> None:
        _mock_subscription_response(urlopen_mock, b"12345")

        with patch.dict(
            "os.environ",
            {"WATCHDOGVPN_SUBSCRIPTION_MAX_RESPONSE_BYTES": "4"},
            clear=False,
        ):
            with self.assertRaisesRegex(ParseError, "exceeds maximum size"):
                fetch_and_parse("https://example.com/sub")

    @patch("parsers.subscription.urlopen")
    def test_fetch_rejects_slow_response_after_total_timeout(self, urlopen_mock) -> None:
        response = urlopen_mock.return_value.__enter__.return_value
        response.read.return_value = b"x"

        with patch.dict(
            "os.environ",
            {"WATCHDOGVPN_SUBSCRIPTION_TOTAL_TIMEOUT_SECONDS": "1"},
            clear=False,
        ):
            with patch("parsers.subscription.time.monotonic", side_effect=[0.0, 2.0] * 6):
                with self.assertRaisesRegex(ParseError, "timed out after 1 seconds"):
                    fetch_and_parse("https://example.com/sub")

    @patch("parsers.subscription.urlopen")
    def test_fetch_maps_socket_timeout_to_parse_error(self, urlopen_mock) -> None:
        urlopen_mock.return_value.__enter__.return_value.read.side_effect = socket.timeout("timed out")

        with self.assertRaisesRegex(ParseError, "timed out"):
            fetch_and_parse("https://example.com/sub")

    @patch("parsers.subscription.urlopen")
    def test_fetch_maps_urlopen_timeout_to_parse_error(self, urlopen_mock) -> None:
        urlopen_mock.side_effect = URLError(socket.timeout("timed out"))

        with self.assertRaisesRegex(ParseError, "timed out"):
            fetch_and_parse("https://example.com/sub")

    @patch("parsers.subscription.urlopen")
    def test_fetch_and_parse_base64_lines(self, urlopen_mock) -> None:
        payload = "\n".join(
            [
                "vless://uuid@example.com:443?encryption=none",
                "trojan://secret@example.com:443",
            ]
        ).encode("utf-8")
        encoded = base64.b64encode(payload).decode("utf-8")
        _mock_subscription_response(urlopen_mock, encoded.encode("utf-8"))

        profiles = fetch_and_parse("https://example.com/sub")

        self.assertEqual([profile.protocol for profile in profiles], [ProtocolType.VLESS, ProtocolType.TROJAN])
        self.assertEqual(profiles[0].config["host"], "example.com")
        self.assertEqual(profiles[1].config["password"], "secret")

    @patch("parsers.subscription.urlopen")
    def test_fetch_and_parse_json(self, urlopen_mock) -> None:
        _mock_subscription_response(
            urlopen_mock,
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vless", "tag": "sb1", "server": "vless.example.com", "server_port": 443, "uuid": "uuid-1"}
                    ]
                }
            ).encode("utf-8"),
        )

        profiles = fetch_and_parse("https://example.com/sub")

        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].name, "sb1")
        self.assertEqual(profiles[0].protocol, ProtocolType.VLESS)

    @patch("parsers.subscription.urlopen")
    def test_fetch_and_parse_yaml(self, urlopen_mock) -> None:
        _mock_subscription_response(
            urlopen_mock,
            (
                """
                proxies:
                  - name: clash1
                    type: trojan
                    server: clash.example.com
                    port: 443
                    password: secret
                """
            ).encode("utf-8"),
        )

        profiles = fetch_and_parse("https://example.com/sub")

        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].name, "clash1")
        self.assertEqual(profiles[0].protocol, ProtocolType.TROJAN)

    @patch("parsers.subscription.urlopen")
    def test_fetch_and_parse_rejects_html_response(self, urlopen_mock) -> None:
        _mock_subscription_response(
            urlopen_mock,
            b"<!doctype html><html><body>login required</body></html>",
        )

        with self.assertRaisesRegex(ParseError, "looks like HTML"):
            fetch_and_parse("https://example.com/sub")

    @patch("parsers.subscription.urlopen")
    def test_fetch_and_parse_base64_without_supported_profiles(self, urlopen_mock) -> None:
        encoded = base64.b64encode(b"ftp://example.com\nnot-a-profile").decode("utf-8")
        _mock_subscription_response(urlopen_mock, encoded.encode("utf-8"))

        with self.assertRaisesRegex(ParseError, "no supported profiles"):
            fetch_and_parse("https://example.com/sub")

    @patch("parsers.subscription.urlopen")
    def test_fetch_and_parse_errors(self, urlopen_mock) -> None:
        from urllib.error import URLError

        urlopen_mock.side_effect = URLError("boom")
        with self.assertRaises(ParseError):
            fetch_and_parse("https://example.com/sub")

        urlopen_mock.side_effect = None
        _mock_subscription_response(urlopen_mock, b"")
        with self.assertRaises(ParseError):
            fetch_and_parse("https://example.com/sub")

        _mock_subscription_response(urlopen_mock, b"@@@")
        with self.assertRaises(ParseError):
            fetch_and_parse("https://example.com/sub")


class SubscriptionClassificationTests(unittest.TestCase):
    """Positive classify-then-extract contract for subscription payloads."""

    CLASH_YAML = (
        "proxies:\n"
        "  - name: clash1\n"
        "    type: trojan\n"
        "    server: clash.example.com\n"
        "    port: 443\n"
        "    password: secret\n"
    )
    SINGBOX_JSON = json.dumps(
        {
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "sb1",
                    "server": "sb.example.com",
                    "server_port": 443,
                    "uuid": "uuid-1",
                }
            ]
        }
    )
    XRAY_ROOT_JSON = json.dumps(
        {
            "protocol": "vmess",
            "tag": "xray-root",
            "settings": {
                "vnext": [
                    {
                        "address": "xray.example.com",
                        "port": 443,
                        "users": [{"id": "uuid-2"}],
                    }
                ]
            },
        }
    )
    XRAY_OUTBOUNDS_JSON = json.dumps(
        {
            "outbounds": [
                {
                    "protocol": "vmess",
                    "tag": "xray-node",
                    "settings": {
                        "vnext": [
                            {
                                "address": "xray.example.com",
                                "port": 443,
                                "users": [{"id": "uuid-2"}],
                            }
                        ]
                    },
                }
            ]
        }
    )
    SIP008_JSON = json.dumps(
        {
            "version": 1,
            "servers": [
                {
                    "server": "ss.example.com",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": "secret",
                }
            ],
        }
    )

    @staticmethod
    def _base64(text: str) -> str:
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    def test_each_supported_format_is_positively_identified(self) -> None:
        cases = (
            (
                "plaintext",
                "vless://uuid@plain.example.com:443?encryption=none",
                SubscriptionFormat.PLAINTEXT_LINK_LIST,
            ),
            (
                "base64",
                self._base64("vless://uuid@base64.example.com:443?encryption=none"),
                SubscriptionFormat.BASE64_LINK_LIST,
            ),
            ("clash", self.CLASH_YAML, SubscriptionFormat.CLASH_YAML),
            ("singbox", self.SINGBOX_JSON, SubscriptionFormat.SINGBOX_JSON),
            ("xray_root", self.XRAY_ROOT_JSON, SubscriptionFormat.XRAY_JSON),
            ("xray_outbounds", self.XRAY_OUTBOUNDS_JSON, SubscriptionFormat.XRAY_JSON),
            ("sip008", self.SIP008_JSON, SubscriptionFormat.SIP008_JSON),
        )
        for label, payload, expected_format in cases:
            with self.subTest(format=label):
                result = classify_subscription_text(payload)
                self.assertIsInstance(result, IdentifiedFormat)
                self.assertIs(result.match.format, expected_format)
                self.assertTrue(result.match.signature)
                self.assertTrue(result.match.evidence)

    def test_identified_format_dispatches_only_to_its_extractor(self) -> None:
        with ExitStack() as stack:
            clash_extractor = stack.enter_context(
                patch(
                    "parsers.subscription.parse_clash_yaml_detailed",
                    return_value=(["clash-profile"], 0),
                )
            )
            json_extractor = stack.enter_context(
                patch(
                    "parsers.subscription.parse_singbox_json_detailed",
                    return_value=(["json-profile"], 0),
                )
            )
            uri_extractor = stack.enter_context(
                patch("parsers.subscription.parse_uri", return_value="uri-profile")
            )
            sip008_extractor = stack.enter_context(
                patch(
                    "parsers.subscription.parse_sip008_json_detailed",
                    return_value=(["sip008-profile"], 0),
                )
            )

            self.assertEqual(
                _parse_profiles_detailed(self.CLASH_YAML), (["clash-profile"], 0)
            )
            clash_extractor.assert_called_once_with(self.CLASH_YAML)
            json_extractor.assert_not_called()

            self.assertEqual(
                _parse_profiles_detailed(self.SINGBOX_JSON), (["json-profile"], 0)
            )
            json_extractor.assert_called_once_with(self.SINGBOX_JSON)

            self.assertEqual(
                _parse_profiles_detailed(self.XRAY_ROOT_JSON), (["json-profile"], 0)
            )
            self.assertEqual(json_extractor.call_count, 2)
            uri_extractor.assert_not_called()

            profiles, rejected = _parse_profiles_detailed(
                self._base64("vless://uuid@base64.example.com:443")
            )
            self.assertEqual((profiles, rejected), (["uri-profile"], 0))
            uri_extractor.assert_called_once_with(
                "vless://uuid@base64.example.com:443"
            )

            profiles, rejected = _parse_profiles_detailed(self.SIP008_JSON)
            self.assertEqual((profiles, rejected), (["sip008-profile"], 0))
            sip008_extractor.assert_called_once_with(self.SIP008_JSON)
            self.assertEqual(json_extractor.call_count, 2)

    def test_classification_does_not_extract_or_build_profiles(self) -> None:
        with ExitStack() as stack:
            uri_extractor = stack.enter_context(
                patch("parsers.subscription.parse_uri")
            )
            clash_extractor = stack.enter_context(
                patch("parsers.subscription.parse_clash_yaml_detailed")
            )
            json_extractor = stack.enter_context(
                patch("parsers.subscription.parse_singbox_json_detailed")
            )
            sip008_extractor = stack.enter_context(
                patch("parsers.subscription.parse_sip008_json_detailed")
            )
            payloads = (
                self._base64("vless://uuid@base64.example.com:443"),
                self.CLASH_YAML,
                self.SINGBOX_JSON,
                self.XRAY_ROOT_JSON,
                self.SIP008_JSON,
            )
            for payload in payloads:
                result = classify_subscription_text(payload)
                self.assertIsInstance(result, IdentifiedFormat)
        uri_extractor.assert_not_called()
        clash_extractor.assert_not_called()
        json_extractor.assert_not_called()
        sip008_extractor.assert_not_called()

    def test_multiple_positive_signatures_are_explicit_ambiguity(self) -> None:
        ambiguous_payload = json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "protocol": "vmess",
                        "tag": "both",
                        "server": "both.example.com",
                        "server_port": 443,
                        "uuid": "uuid-1",
                    }
                ]
            }
        )

        result = classify_subscription_text(ambiguous_payload)

        self.assertIsInstance(result, AmbiguousFormat)
        self.assertEqual(
            {match.format for match in result.matches},
            {SubscriptionFormat.SINGBOX_JSON, SubscriptionFormat.XRAY_JSON},
        )
        with patch(
            "parsers.subscription.parse_singbox_json_detailed"
        ) as json_extractor:
            with self.assertRaises(ParseError) as captured:
                _parse_profiles_detailed(ambiguous_payload)
        json_extractor.assert_not_called()
        message = str(captured.exception)
        self.assertIn("ambiguous", message)
        self.assertIn(SubscriptionFormat.SINGBOX_JSON.value, message)
        self.assertIn(SubscriptionFormat.XRAY_JSON.value, message)

    def test_unrecognized_result_enumerates_checked_formats_and_reasons(self) -> None:
        payload = "this body is not a subscription in any supported format"

        result = classify_subscription_text(payload)

        self.assertIsInstance(result, UnrecognizedFormat)
        self.assertFalse(result.html_response)
        checked = {check.format: check.reason for check in result.checked}
        self.assertEqual(set(checked), set(SubscriptionFormat))
        for fmt, reason in checked.items():
            with self.subTest(format=fmt.value):
                self.assertTrue(reason.strip())

        with self.assertRaises(ParseError) as captured:
            _parse_profiles_detailed(payload)
        message = str(captured.exception)
        for fmt in SubscriptionFormat:
            with self.subTest(format=fmt.value):
                self.assertIn(fmt.value, message)

    def test_html_response_stays_a_controlled_rejection(self) -> None:
        html_payload = "<!doctype html><html><body>login required</body></html>"

        result = classify_subscription_text(html_payload)

        self.assertIsInstance(result, UnrecognizedFormat)
        self.assertTrue(result.html_response)
        with self.assertRaisesRegex(ParseError, "looks like HTML"):
            _parse_profiles_detailed(html_payload)

    def test_base64_permissive_imports_valid_uri_and_counts_invalid_line(self) -> None:
        payload = self._base64(
            "vless://uuid@valid.example.com:443?encryption=none\nnot-a-supported-uri"
        )

        profiles, rejected = _parse_profiles_detailed(payload)

        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].config["host"], "valid.example.com")
        self.assertEqual(rejected, 1)

    PLAINTEXT_LINKS = (
        "vless://uuid@plain.example.com:443?encryption=none",
        "trojan://secret@plain.example.com:443?security=tls",
        "hy2://password@plain.example.com:443?sni=plain.example.com",
    )

    def test_plain_text_link_list_is_positively_identified_and_extracted(self) -> None:
        payload = "\n".join(self.PLAINTEXT_LINKS)

        result = classify_subscription_text(payload)

        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.PLAINTEXT_LINK_LIST)
        self.assertEqual(result.match.evidence["lines"], len(self.PLAINTEXT_LINKS))

        profiles, rejected = _parse_profiles_detailed(payload)

        self.assertEqual(rejected, 0)
        self.assertEqual(
            [profile.protocol for profile in profiles],
            [ProtocolType.VLESS, ProtocolType.TROJAN, ProtocolType.HYSTERIA2],
        )
        self.assertEqual(
            [profile.config["host"] for profile in profiles],
            ["plain.example.com"] * len(self.PLAINTEXT_LINKS),
        )

    def test_plain_text_blank_lines_around_and_between_links_are_accepted(self) -> None:
        payload = (
            "\n"
            "   \n"
            f"{self.PLAINTEXT_LINKS[0]}\n"
            "\n"
            "\t\n"
            f"{self.PLAINTEXT_LINKS[1]}\n"
            "  \n"
        )

        result = classify_subscription_text(payload)

        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.PLAINTEXT_LINK_LIST)
        self.assertEqual(result.match.evidence["lines"], 2)
        profiles, rejected = _parse_profiles_detailed(payload)
        self.assertEqual(rejected, 0)
        self.assertEqual(len(profiles), 2)

    def test_plain_text_unrecognized_line_is_not_classified_and_names_only_its_line(self) -> None:
        secret_marker = "TOKEN-SHOULD-NOT-LEAK"
        payload = f"{self.PLAINTEXT_LINKS[0]}\n{secret_marker}\n"

        result = classify_subscription_text(payload)

        self.assertIsInstance(result, UnrecognizedFormat)
        plaintext_checks = [
            check
            for check in result.checked
            if check.format is SubscriptionFormat.PLAINTEXT_LINK_LIST
        ]
        self.assertEqual(len(plaintext_checks), 1)
        self.assertIn("line 2", plaintext_checks[0].reason)
        self.assertNotIn(secret_marker, plaintext_checks[0].reason)

        with patch("parsers.subscription.parse_uri") as uri_extractor:
            with self.assertRaises(ParseError) as captured:
                _parse_profiles_detailed(payload)
        uri_extractor.assert_not_called()
        self.assertIn("line 2", str(captured.exception))
        self.assertNotIn(secret_marker, str(captured.exception))

    def test_plain_text_uri_failing_semantic_validation_fails_closed_with_line_number(self) -> None:
        payload = f"{self.PLAINTEXT_LINKS[0]}\nvless://example.com\n"

        self.assertIsInstance(classify_subscription_text(payload), IdentifiedFormat)

        with self.assertRaises(ParseError) as captured:
            _parse_profiles_detailed(payload)

        self.assertIn("line 2", str(captured.exception))
        self.assertNotIn("plain.example.com", str(captured.exception))

        with patch(
            "parsers.subscription.parse_uri",
            side_effect=["first-profile", ParseError("invalid endpoint")],
        ) as uri_extractor:
            with self.assertRaisesRegex(ParseError, "line 2"):
                _parse_profiles_detailed(payload)
        self.assertEqual(uri_extractor.call_count, 2)

    def test_malformed_uri_plain_text_fails_with_line_number_not_raw_value_error(self) -> None:
        payload = f"{self.PLAINTEXT_LINKS[0]}\nvless://uuid@[broken:443\n"

        result = classify_subscription_text(payload)
        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.PLAINTEXT_LINK_LIST)

        with self.assertRaises(ParseError) as captured:
            _extract_plaintext_link_list(payload)
        self.assertIn("line 2", str(captured.exception))
        self.assertNotIn("Invalid IPv6 URL", str(captured.exception))
        self.assertNotIn("plain.example.com", str(captured.exception))

        with self.assertRaises(ParseError) as parsed:
            _parse_profiles_detailed(payload)
        self.assertIn("line 2", str(parsed.exception))

    def test_malformed_uri_base64_payload_is_controlled_classification_rejection(self) -> None:
        encoded = self._base64("vless://uuid@[broken:443")

        result = classify_subscription_text(encoded)
        self.assertIsInstance(result, UnrecognizedFormat)
        with self.assertRaises(ParseError):
            _parse_profiles_detailed(encoded)

    def test_malformed_uri_wrapping_does_not_swallow_unexpected_errors(self) -> None:
        with patch("parsers.subscription.parse_uri", side_effect=RuntimeError("unexpected bug")):
            with self.assertRaises(RuntimeError):
                _parse_profiles_detailed(self.PLAINTEXT_LINKS[0])

    def test_empty_or_whitespace_only_plain_text_is_not_accepted(self) -> None:
        cases = (("empty", ""), ("spaces", "   \n \t\n"))
        for label, payload in cases:
            with self.subTest(case=label):
                result = classify_subscription_text(payload)
                self.assertIsInstance(result, UnrecognizedFormat)
                reasons = [
                    check.reason
                    for check in result.checked
                    if check.format is SubscriptionFormat.PLAINTEXT_LINK_LIST
                ]
                self.assertEqual(len(reasons), 1)
                self.assertIn("no non-empty lines", reasons[0])

    def test_strict_plain_text_and_permissive_base64_are_asymmetric(self) -> None:
        body = (
            "vless://uuid@valid.example.com:443?encryption=none\n"
            "not-a-supported-uri"
        )

        self.assertIsInstance(classify_subscription_text(body), UnrecognizedFormat)

        encoded = self._base64(body)
        result = classify_subscription_text(encoded)

        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.BASE64_LINK_LIST)
        profiles, rejected = _parse_profiles_detailed(encoded)
        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].config["host"], "valid.example.com")
        self.assertEqual(rejected, 1)

    def test_root_clash_yaml_section_is_still_identified_and_extracted(self) -> None:
        result = classify_subscription_text(self.CLASH_YAML)

        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.CLASH_YAML)

        profiles, rejected = _parse_profiles_detailed(self.CLASH_YAML)

        self.assertEqual(rejected, 0)
        self.assertEqual([profile.name for profile in profiles], ["clash1"])
        self.assertIs(profiles[0].protocol, ProtocolType.TROJAN)

    def test_nested_proxies_key_is_not_a_clash_signature(self) -> None:
        nested = (
            "wrapper:\n"
            "  proxies:\n"
            "    - name: nested\n"
            "      type: vless\n"
            "      server: nested.example.com\n"
            "      port: 443\n"
            "      uuid: u\n"
        )

        self.assertIsInstance(classify_subscription_text(nested), UnrecognizedFormat)
        with patch(
            "parsers.subscription.parse_clash_yaml_detailed"
        ) as clash_extractor:
            with self.assertRaises(ParseError):
                _parse_profiles_detailed(nested)
        clash_extractor.assert_not_called()

    def test_proxies_lookalike_and_inline_values_are_not_clash_signatures(self) -> None:
        cases = (
            ("lookalike_key", "proxies:evil\n  - name: evil\n    type: vless\n"),
            ("inline_empty_list", "proxies: []\n"),
            ("inline_comment", "proxies: # nodes\n  - name: a\n    type: vless\n"),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                self.assertIsInstance(
                    classify_subscription_text(payload), UnrecognizedFormat
                )
                with patch(
                    "parsers.subscription.parse_clash_yaml_detailed"
                ) as clash_extractor:
                    with self.assertRaises(ParseError):
                        _parse_profiles_detailed(payload)
                clash_extractor.assert_not_called()

    def test_indented_proxies_key_is_not_a_clash_signature(self) -> None:
        cases = (
            ("spaces", "  proxies:\n    - name: a\n      type: vless\n"),
            ("tab", "\tproxies:\n\t\t- name: a\n"),
        )
        for label, payload in cases:
            with self.subTest(indent=label):
                self.assertIsInstance(
                    classify_subscription_text(payload), UnrecognizedFormat
                )
                with patch(
                    "parsers.subscription.parse_clash_yaml_detailed"
                ) as clash_extractor:
                    with self.assertRaises(ParseError):
                        _parse_profiles_detailed(payload)
                clash_extractor.assert_not_called()

    def test_existing_formats_keep_their_results_and_rejected_counts(self) -> None:
        clash_with_unsupported = self.CLASH_YAML + (
            "  - name: unsupported\n"
            "    type: ssr\n"
            "    server: legacy.example.com\n"
            "    port: 443\n"
        )
        cases = (
            ("clash", self.CLASH_YAML, 1, 0),
            ("clash_with_unsupported", clash_with_unsupported, 1, 1),
            ("singbox", self.SINGBOX_JSON, 1, 0),
            ("xray_root", self.XRAY_ROOT_JSON, 1, 0),
            ("xray_outbounds", self.XRAY_OUTBOUNDS_JSON, 1, 0),
        )
        for label, payload, expected_profiles, expected_rejected in cases:
            with self.subTest(format=label):
                profiles, rejected = _parse_profiles_detailed(payload)
                self.assertEqual(len(profiles), expected_profiles)
                self.assertEqual(rejected, expected_rejected)


class SingboxEndpointsAndXrayArrayTests(unittest.TestCase):
    """Task 23.7.6.3: sing-box ``endpoints`` and root-level Xray JSON arrays."""

    @staticmethod
    def _singbox_node(tag: str, host: str, kind: str = "vless") -> dict:
        node = {"type": kind, "tag": tag, "server": host, "server_port": 443}
        if kind == "vless":
            node["uuid"] = f"uuid-{tag}"
        elif kind == "trojan":
            node["password"] = f"secret-{tag}"
        return node

    @staticmethod
    def _wireguard_endpoint(tag: str, host: str) -> dict:
        return {
            "type": "wireguard",
            "tag": tag,
            "server": host,
            "server_port": 51820,
            "private_key": f"private-{tag}",
            "public_key": f"public-{tag}",
        }

    @staticmethod
    def _xray_outbound(tag: str, host: str) -> dict:
        return {
            "protocol": "vmess",
            "tag": tag,
            "settings": {
                "vnext": [
                    {"address": host, "port": 443, "users": [{"id": f"uuid-{tag}"}]}
                ]
            },
        }

    def _names(self, payload) -> tuple[list[str], int]:
        profiles, rejected = _parse_profiles_detailed(json.dumps(payload))
        return [profile.name for profile in profiles], rejected

    @staticmethod
    def _converted(profile) -> tuple:
        # Everything the converter derives, without the creation timestamps.
        return (profile.id, profile.name, profile.protocol, profile.config, profile.source)

    # 1 / 5 -- endpoints only: classification and extraction.
    def test_endpoints_only_object_is_classified_as_singbox_and_extracted(self) -> None:
        payload = {
            "endpoints": [
                self._wireguard_endpoint("wg-1", "wg1.example.com"),
                self._singbox_node("tr-1", "tr1.example.com", "trojan"),
            ]
        }

        result = classify_subscription_text(json.dumps(payload))

        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.SINGBOX_JSON)
        self.assertEqual(result.match.evidence["arrays"], ["endpoints"])
        profiles, rejected = _parse_profiles_detailed(json.dumps(payload))
        self.assertEqual(
            [(profile.name, profile.protocol) for profile in profiles],
            [("wg-1", ProtocolType.WIREGUARD), ("tr-1", ProtocolType.TROJAN)],
        )
        self.assertEqual(rejected, 0)

    def test_endpoints_without_typed_entries_are_not_a_singbox_signature(self) -> None:
        cases = (
            ("untyped entries", {"endpoints": [{"tag": "x", "server": "x.example.com"}]}),
            ("not a list", {"endpoints": {"type": "wireguard"}}),
            ("empty list", {"endpoints": []}),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                result = classify_subscription_text(json.dumps(payload))
                self.assertIsInstance(result, UnrecognizedFormat)
                with self.assertRaises(ParseError):
                    _parse_profiles_detailed(json.dumps(payload))

    # 2 -- outbounds and endpoints combined, deterministic order.
    def test_outbounds_and_endpoints_are_combined_outbounds_first(self) -> None:
        # ``endpoints`` is written first in the document on purpose: the order
        # is the contract (outbounds, then endpoints), not the key order.
        payload = {
            "endpoints": [
                self._wireguard_endpoint("wg-1", "wg1.example.com"),
                self._wireguard_endpoint("wg-2", "wg2.example.com"),
            ],
            "outbounds": [
                self._singbox_node("vl-1", "vl1.example.com"),
                {"type": "direct", "tag": "direct"},
                self._singbox_node("tr-1", "tr1.example.com", "trojan"),
            ],
        }

        result = classify_subscription_text(json.dumps(payload))

        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.SINGBOX_JSON)
        self.assertEqual(result.match.evidence["arrays"], ["outbounds", "endpoints"])
        self.assertEqual(
            self._names(payload),
            (["vl-1", "tr-1", "wg-1", "wg-2"], 0),
        )

    def test_neither_array_is_discarded_when_the_other_has_no_importable_node(self) -> None:
        only_control_outbounds = {
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "endpoints": [self._wireguard_endpoint("wg-1", "wg1.example.com")],
        }
        only_unusable_endpoints = {
            "outbounds": [self._singbox_node("vl-1", "vl1.example.com")],
            "endpoints": [{"type": "tailscale", "tag": "ts"}],
        }

        self.assertEqual(self._names(only_control_outbounds), (["wg-1"], 0))
        self.assertEqual(self._names(only_unusable_endpoints), (["vl-1"], 1))

    def test_non_list_array_in_a_combined_object_fails_closed(self) -> None:
        for key in ("outbounds", "endpoints"):
            with self.subTest(array=key):
                payload = {
                    "outbounds": [self._singbox_node("vl-1", "vl1.example.com")],
                    "endpoints": [self._wireguard_endpoint("wg-1", "wg1.example.com")],
                }
                payload[key] = {"type": "vless"}
                with self.assertRaises(ParseError):
                    parse_singbox_json_detailed(json.dumps(payload))

    # 3 -- an endpoint entry is never hidden as a clean candidate.
    def test_endpoint_entries_follow_the_same_semantics_as_outbound_entries(self) -> None:
        good = self._singbox_node("good", "good.example.com")
        cases = (
            ("unsupported type", {"type": "tailscale", "tag": "ts"}, 1),
            ("unknown tag only", {"tag": "mystery"}, 1),
            ("empty object", {}, 1),
            ("non-object entry", "malformed-node", 1),
            ("direct control", {"type": "direct", "tag": "direct"}, 0),
            ("selector control", {"type": "selector", "tag": "sel", "outbounds": ["a"]}, 0),
            ("valid node", self._singbox_node("extra", "extra.example.com"), 0),
        )
        for label, entry, expected_skipped in cases:
            with self.subTest(entry=label):
                via_outbounds = parse_singbox_json_detailed(
                    json.dumps({"outbounds": [good, entry]})
                )
                via_endpoints = parse_singbox_json_detailed(
                    json.dumps({"outbounds": [good], "endpoints": [entry]})
                )
                self.assertEqual(via_outbounds[1], expected_skipped)
                self.assertEqual(via_endpoints[1], expected_skipped)
                self.assertEqual(
                    [p.name for p in via_endpoints[0]],
                    [p.name for p in via_outbounds[0]],
                )

    def test_identical_entry_converts_identically_in_outbounds_and_endpoints(self) -> None:
        entry = self._wireguard_endpoint("wg-1", "wg1.example.com")

        (from_outbounds,), _ = parse_singbox_json_detailed({"outbounds": [entry]})
        (from_endpoints,), _ = parse_singbox_json_detailed({"endpoints": [entry]})

        self.assertEqual(self._converted(from_endpoints), self._converted(from_outbounds))

    @staticmethod
    def _native_wireguard_endpoint(
        tag: str,
        peer_address: str,
        *,
        port: int = 51820,
        public_key: str | None = None,
        extra_peer: dict | None = None,
    ) -> dict:
        peer = {
            "address": peer_address,
            "port": port,
            "public_key": public_key or f"public-{tag}",
        }
        if extra_peer is not None:
            peer.update(extra_peer)
        return {
            "type": "wireguard",
            "tag": tag,
            "private_key": f"private-{tag}",
            "address": ["10.0.0.2/32"],
            "peers": [peer],
        }

    def test_native_wireguard_endpoint_peers_are_normalized(self) -> None:
        payload = {
            "endpoints": [
                self._native_wireguard_endpoint(
                    "native-wg",
                    "1.1.1.1",
                    public_key="peer-public",
                    extra_peer={
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                        "reserved": [1, 2, 3],
                        "pre_shared_key": "peer-preshared",
                    },
                )
            ]
        }

        classification = classify_subscription_text(json.dumps(payload))
        self.assertIsInstance(classification, IdentifiedFormat)
        self.assertIs(classification.match.format, SubscriptionFormat.SINGBOX_JSON)

        profiles, rejected = _parse_profiles_detailed(json.dumps(payload))
        self.assertEqual(rejected, 0)
        self.assertEqual(len(profiles), 1)
        profile = profiles[0]
        self.assertEqual(profile.name, "native-wg")
        self.assertIs(profile.protocol, ProtocolType.WIREGUARD)
        self.assertEqual(profile.config["host"], "1.1.1.1")
        self.assertEqual(profile.config["server"], "1.1.1.1")
        self.assertEqual(profile.config["port"], 51820)
        self.assertEqual(profile.config["server_port"], 51820)
        self.assertEqual(profile.config["public_key"], "peer-public")
        self.assertEqual(profile.config["private_key"], "private-native-wg")
        self.assertEqual(profile.config["address"], ["10.0.0.2/32"])
        self.assertEqual(profile.config["allowed_ips"], ["0.0.0.0/0", "::/0"])
        self.assertEqual(profile.config["reserved"], [1, 2, 3])
        self.assertEqual(profile.config["pre_shared_key"], "peer-preshared")

        direct_profiles, direct_rejected = parse_singbox_json_detailed(payload)
        self.assertEqual(direct_rejected, 0)
        self.assertEqual([p.name for p in direct_profiles], ["native-wg"])

    def test_native_wireguard_endpoints_extract_in_order_and_count_unsupported(self) -> None:
        payload = {
            "outbounds": [self._singbox_node("vl-1", "vl1.example.com")],
            "endpoints": [
                self._native_wireguard_endpoint("wg-1", "wg1.example.com"),
                {"type": "tailscale", "tag": "ts-1"},
                self._native_wireguard_endpoint("wg-2", "wg2.example.com", port=51821),
            ],
        }

        profiles, rejected = _parse_profiles_detailed(json.dumps(payload))

        self.assertEqual([profile.name for profile in profiles], ["vl-1", "wg-1", "wg-2"])
        self.assertEqual(
            [profile.config.get("server") for profile in profiles[1:]],
            ["wg1.example.com", "wg2.example.com"],
        )
        self.assertEqual(rejected, 1)

    def test_native_wireguard_endpoint_rejects_malformed_or_multi_peer_shapes(self) -> None:
        peer = {"address": "1.1.1.1", "port": 51820, "public_key": "peer-public"}
        base = {
            "type": "wireguard",
            "tag": "wg-bad",
            "private_key": "private",
            "address": ["10.0.0.2/32"],
        }
        cases = (
            ("missing peers", base),
            ("empty peers", {**base, "peers": []}),
            ("non-list peers", {**base, "peers": "not-a-list"}),
            ("non-object peer", {**base, "peers": ["not-an-object"]}),
            ("multi-peer", {**base, "peers": [peer, {**peer, "port": 51821}]}),
            ("missing peer address", {**base, "peers": [{"port": 51820, "public_key": "k"}]}),
            ("missing peer port", {**base, "peers": [{"address": "1.1.1.1", "public_key": "k"}]}),
            ("missing peer public key", {**base, "peers": [{"address": "1.1.1.1", "port": 51820}]}),
            (
                "loopback peer address",
                {**base, "peers": [{**peer, "address": "127.0.0.1"}]},
            ),
            ("invalid peer port", {**base, "peers": [{**peer, "port": 70000}]}),
            (
                "empty peer pre_shared_key",
                {**base, "peers": [{**peer, "pre_shared_key": ""}]},
            ),
            (
                "non-string peer pre_shared_key",
                {**base, "peers": [{**peer, "pre_shared_key": 123}]},
            ),
        )
        for label, endpoint in cases:
            with self.subTest(case=label):
                with self.assertRaises(ParseError):
                    parse_singbox_json_detailed({"endpoints": [endpoint]})

        mixed_payload = {
            "outbounds": [self._singbox_node("vl-ok", "vl-ok.example.com")],
            "endpoints": [{**base, "peers": [peer, {**peer, "port": 51821}]}],
        }
        with self.assertRaises(ParseError):
            parse_singbox_json_detailed(mixed_payload)

    @patch("parsers.subscription._fetch")
    def test_incomplete_endpoints_candidate_is_reported_and_not_ranked_clean(
        self, fetch_mock
    ) -> None:
        incomplete = json.dumps(
            {
                "outbounds": [self._singbox_node("vl-1", "vl1.example.com")],
                "endpoints": [
                    self._wireguard_endpoint("wg-1", "wg1.example.com"),
                    {"type": "tailscale", "tag": "ts"},
                ],
            }
        )
        base64_clean_tie = base64.b64encode(
            b"vless://uuid-a@a.example.com:443?encryption=none\n"
            b"vless://uuid-b@b.example.com:443?encryption=none"
        ).decode("ascii")

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return incomplete, {}
            if user_agent == "Karing":
                return base64_clean_tie, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        # Both candidates accept two profiles; the incomplete structured one
        # reports its skipped endpoint and therefore loses the tie.
        self.assertEqual(len(result.profiles), 2)
        self.assertEqual(result.rejected_profiles, 0)
        self.assertEqual(result.user_agent, "Karing")
        self.assertEqual(_parse_profiles_detailed(incomplete)[1], 1)

    # 4 -- an outbounds-only sing-box object keeps its behavior and counts.
    def test_outbounds_only_singbox_keeps_behavior_and_counts(self) -> None:
        payload = {
            "outbounds": [
                self._singbox_node("a", "a.example.com"),
                self._singbox_node("b", "b.example.com", "trojan"),
                {"type": "ssr", "tag": "c", "server": "c.example.com", "server_port": 443},
                {"type": "direct", "tag": "direct"},
                "malformed-node",
            ]
        }

        result = classify_subscription_text(json.dumps(payload))

        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.SINGBOX_JSON)
        self.assertEqual(result.match.evidence["arrays"], ["outbounds"])
        self.assertEqual(self._names(payload), (["a", "b"], 2))

    def test_typed_endpoints_beside_xray_outbounds_are_explicit_ambiguity(self) -> None:
        payload = {
            "outbounds": [self._xray_outbound("xr-1", "xr1.example.com")],
            "endpoints": [self._wireguard_endpoint("wg-1", "wg1.example.com")],
        }

        result = classify_subscription_text(json.dumps(payload))

        self.assertIsInstance(result, AmbiguousFormat)
        self.assertEqual(
            {match.format for match in result.matches},
            {SubscriptionFormat.SINGBOX_JSON, SubscriptionFormat.XRAY_JSON},
        )
        with patch("parsers.subscription.parse_singbox_json_detailed") as extractor:
            with self.assertRaisesRegex(ParseError, "ambiguous"):
                _parse_profiles_detailed(json.dumps(payload))
        extractor.assert_not_called()

    # 6 -- a root JSON array is positively Xray, with no required key.
    def test_root_json_array_is_classified_as_xray_without_a_required_key(self) -> None:
        payloads = (
            [self._xray_outbound("xr-1", "xr1.example.com")],
            [{"outbounds": [self._xray_outbound("xr-1", "xr1.example.com")]}],
            [{"unrelated": 1}],
            ["not-an-object"],
            [],
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                result = classify_subscription_text(json.dumps(payload))
                self.assertIsInstance(result, IdentifiedFormat)
                self.assertIs(result.match.format, SubscriptionFormat.XRAY_JSON)
                self.assertEqual(result.match.evidence["form"], "root_array")

    def test_root_json_array_dispatches_to_the_structured_extractor_only(self) -> None:
        text = json.dumps([self._xray_outbound("xr-1", "xr1.example.com")])
        with ExitStack() as stack:
            json_extractor = stack.enter_context(
                patch(
                    "parsers.subscription.parse_singbox_json_detailed",
                    return_value=(["json-profile"], 0),
                )
            )
            clash_extractor = stack.enter_context(
                patch("parsers.subscription.parse_clash_yaml_detailed")
            )
            uri_extractor = stack.enter_context(patch("parsers.subscription.parse_uri"))
            self.assertEqual(_parse_profiles_detailed(text), (["json-profile"], 0))
        json_extractor.assert_called_once_with(text)
        clash_extractor.assert_not_called()
        uri_extractor.assert_not_called()

    # 7 -- mixed element shapes in one root array.
    def test_root_xray_array_mixes_outbounds_objects_and_bare_outbounds(self) -> None:
        payload = [
            {
                "outbounds": [
                    self._xray_outbound("xr-1", "xr1.example.com"),
                    self._xray_outbound("xr-2", "xr2.example.com"),
                ]
            },
            self._xray_outbound("xr-3", "xr3.example.com"),
            {"outbounds": [self._xray_outbound("xr-4", "xr4.example.com")]},
            self._xray_outbound("xr-5", "xr5.example.com"),
        ]

        self.assertEqual(
            self._names(payload),
            (["xr-1", "xr-2", "xr-3", "xr-4", "xr-5"], 0),
        )

    def test_root_xray_array_converts_like_the_existing_xray_object_forms(self) -> None:
        outbound = self._xray_outbound("xr-1", "xr1.example.com")
        (from_object,), _ = _parse_profiles_detailed(json.dumps({"outbounds": [outbound]}))
        (from_bare,), _ = _parse_profiles_detailed(json.dumps(outbound))
        (from_array_bare,), _ = _parse_profiles_detailed(json.dumps([outbound]))
        (from_array_object,), _ = _parse_profiles_detailed(
            json.dumps([{"outbounds": [outbound]}])
        )

        self.assertEqual(self._converted(from_array_bare), self._converted(from_object))
        self.assertEqual(self._converted(from_array_object), self._converted(from_object))
        self.assertEqual(self._converted(from_array_bare), self._converted(from_bare))

    def test_root_xray_array_counts_skipped_elements_instead_of_hiding_them(self) -> None:
        payload = [
            self._xray_outbound("xr-1", "xr1.example.com"),
            {"unrelated": True},
            "not-an-object",
            {"outbounds": [self._xray_outbound("xr-2", "xr2.example.com"), "bad"]},
            {"protocol": "freedom", "tag": "direct"},
        ]

        # Skipped: the unrelated element, the string element, the non-object
        # inside an element's outbounds, and the Xray ``freedom`` outbound,
        # which the converter already counted for the object form.
        self.assertEqual(self._names(payload), (["xr-1", "xr-2"], 4))

    # 8 -- an array without any importable profile fails in a controlled way.
    def test_root_array_without_importable_profiles_fails_in_a_controlled_way(self) -> None:
        payloads = (
            [],
            ["not-an-object"],
            [{"unrelated": True}],
            [{"outbounds": []}],
            [{"outbounds": [{"protocol": "freedom"}]}],
            [{"protocol": "ssr", "tag": "unsupported"}],
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ParseError, "Xray JSON array contains no supported"):
                    _parse_profiles_detailed(json.dumps(payload))

    def test_root_array_element_with_non_list_outbounds_fails_closed(self) -> None:
        payload = [
            self._xray_outbound("xr-1", "xr1.example.com"),
            {"outbounds": {"protocol": "vmess"}},
        ]

        with self.assertRaises(ParseError):
            _parse_profiles_detailed(json.dumps(payload))

    # 9 -- hostile or semantically invalid structured entries still fail safely.
    def test_invalid_structured_entries_fail_the_whole_response(self) -> None:
        good_xray = self._xray_outbound("xr-good", "xr-good.example.com")
        bad_port = self._xray_outbound("xr-bad", "xr-bad.example.com")
        bad_port["settings"]["vnext"][0]["port"] = 70000
        loopback = self._xray_outbound("xr-loop", "127.0.0.1")
        no_uuid = self._xray_outbound("xr-nouuid", "xr-nouuid.example.com")
        no_uuid["settings"]["vnext"][0]["users"] = [{}]
        wg_no_key = self._wireguard_endpoint("wg-bad", "wg.example.com")
        del wg_no_key["private_key"]
        wg_loopback = self._wireguard_endpoint("wg-loop", "127.0.0.1")
        good_node = self._singbox_node("good", "good.example.com")
        cases = (
            ("xray array bare, bad port", [good_xray, bad_port]),
            ("xray array bare, loopback host", [good_xray, loopback]),
            ("xray array bare, missing uuid", [good_xray, no_uuid]),
            ("xray array outbounds, bad port", [{"outbounds": [good_xray, bad_port]}]),
            ("endpoint, missing private key", {"outbounds": [good_node], "endpoints": [wg_no_key]}),
            ("endpoint, loopback host", {"outbounds": [good_node], "endpoints": [wg_loopback]}),
            ("endpoints only, missing private key", {"endpoints": [wg_no_key]}),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                with self.assertRaises(ParseError) as captured:
                    _parse_profiles_detailed(json.dumps(payload))
                # The valid sibling entry was importable, so the failure is the
                # invalid entry's own validation error, not "nothing to import".
                self.assertNotIn("no supported profiles", str(captured.exception))

    def test_root_array_of_singbox_objects_is_not_a_supported_form(self) -> None:
        node = self._singbox_node("sb-1", "sb1.example.com")
        payloads = (
            [node],
            [{"outbounds": [node]}],
            [{"endpoints": [self._wireguard_endpoint("wg-1", "wg1.example.com")]}],
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ParseError, "Xray JSON array contains no supported"):
                    _parse_profiles_detailed(json.dumps(payload))

    def test_xray_object_forms_ignore_an_unrelated_endpoints_key(self) -> None:
        # Existing Xray documents keep their results and counts even when they
        # carry a top-level ``endpoints`` key that is not a sing-box array.
        outbound = self._xray_outbound("xr-1", "xr1.example.com")
        cases = (
            ("outbounds form, non-list endpoints", {"outbounds": [outbound], "endpoints": "n/a"}),
            ("outbounds form, untyped endpoints", {"outbounds": [outbound], "endpoints": [{"a": 1}]}),
            ("root outbound form, endpoints", {**outbound, "endpoints": [{"a": 1}]}),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                self.assertEqual(self._names(payload), (["xr-1"], 0))

    # 10 -- previously supported formats keep their results and counts.
    def test_previously_supported_formats_are_unchanged(self) -> None:
        plain = (
            "vless://uuid@plain.example.com:443?encryption=none\n"
            "\n"
            "trojan://secret@plain2.example.com:443"
        )
        base64_text = base64.b64encode(
            b"vless://uuid@b64.example.com:443?encryption=none\nnot-a-supported-uri"
        ).decode("ascii")
        cases = (
            ("plaintext", plain, SubscriptionFormat.PLAINTEXT_LINK_LIST, 2, 0),
            ("base64", base64_text, SubscriptionFormat.BASE64_LINK_LIST, 1, 1),
            (
                "clash",
                SubscriptionClassificationTests.CLASH_YAML,
                SubscriptionFormat.CLASH_YAML,
                1,
                0,
            ),
            (
                "singbox outbounds",
                SubscriptionClassificationTests.SINGBOX_JSON,
                SubscriptionFormat.SINGBOX_JSON,
                1,
                0,
            ),
            (
                "xray root object",
                SubscriptionClassificationTests.XRAY_ROOT_JSON,
                SubscriptionFormat.XRAY_JSON,
                1,
                0,
            ),
            (
                "xray outbounds object",
                SubscriptionClassificationTests.XRAY_OUTBOUNDS_JSON,
                SubscriptionFormat.XRAY_JSON,
                1,
                0,
            ),
        )
        for label, text, expected_format, expected_profiles, expected_rejected in cases:
            with self.subTest(format=label):
                result = classify_subscription_text(text)
                self.assertIsInstance(result, IdentifiedFormat)
                self.assertIs(result.match.format, expected_format)
                profiles, rejected = _parse_profiles_detailed(text)
                self.assertEqual(len(profiles), expected_profiles)
                self.assertEqual(rejected, expected_rejected)

    def test_json_array_of_uri_strings_is_never_a_link_list(self) -> None:
        # A JSON array of URI strings is an Xray-array signature with no
        # importable element, never a plain-text or base64 link list.
        text = json.dumps(["vless://uuid@plain.example.com:443?encryption=none"])

        result = classify_subscription_text(text)

        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.XRAY_JSON)
        with self.assertRaisesRegex(ParseError, "Xray JSON array contains no supported"):
            _parse_profiles_detailed(text)

    # SIP008 is classified only as SIP008 and never parsed as another format.
    def test_sip008_is_not_claimed_as_singbox_xray_or_uri(self) -> None:
        sip008 = json.dumps(
            {
                "version": 1,
                "servers": [
                    {
                        "server": "ss.example.com",
                        "server_port": 8388,
                        "password": "secret",
                        "method": "aes-256-gcm",
                    }
                ],
            }
        )
        wrapped = json.dumps([json.loads(sip008)])

        result = classify_subscription_text(sip008)
        self.assertIsInstance(result, IdentifiedFormat)
        self.assertIs(result.match.format, SubscriptionFormat.SIP008_JSON)
        with self.assertRaises(ParseError):
            parse_singbox_json(sip008)
        with self.assertRaises(ParseError):
            parse_uri(sip008)
        # Inside a root array the element has no Xray shape: controlled failure,
        # never an accidental SIP008 import through the Xray array path.
        with self.assertRaisesRegex(ParseError, "Xray JSON array contains no supported"):
            _parse_profiles_detailed(wrapped)

    # Negotiation: an array body is accepted end-to-end and redaction stays.
    @patch("parsers.subscription._fetch")
    def test_fetch_subscription_imports_a_root_xray_array(self, fetch_mock) -> None:
        body = json.dumps(
            [
                {"outbounds": [self._xray_outbound("xr-1", "xr1.example.com")]},
                self._xray_outbound("xr-2", "xr2.example.com"),
            ]
        )
        fetch_mock.return_value = (body, {})

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual([profile.name for profile in result.profiles], ["xr-1", "xr-2"])
        self.assertEqual(result.rejected_profiles, 0)
        self.assertEqual(result.user_agent, DEFAULT_SUBSCRIPTION_USER_AGENT)

    @patch("parsers.subscription._fetch")
    def test_fetch_subscription_rejects_an_empty_array_in_a_controlled_way(
        self, fetch_mock
    ) -> None:
        fetch_mock.return_value = ("[]", {})

        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(ParseError) as captured:
                fetch_subscription("https://example.com/secret-token")

        self.assertIn("subscription negotiation failed", str(captured.exception))
        self.assertIn("Xray JSON array contains no supported profiles", str(captured.exception))
        self.assertNotIn("secret-token", str(captured.exception))


class Sip008ParserTests(unittest.TestCase):
    """Task 23.7.6.4: Shadowsocks SIP008 classification, extraction and plugins."""

    @staticmethod
    def _server(**overrides):
        server = {
            "server": "ss.example.com",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "secret",
        }
        server.update(overrides)
        return server

    @staticmethod
    def _payload(servers, *, version=1):
        return json.dumps({"version": version, "servers": servers})

    @staticmethod
    def _base64(text: str) -> str:
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    def test_sip008_v1_servers_classify_and_extract_in_order(self) -> None:
        payload = self._payload(
            [
                self._server(
                    id="srv-1",
                    remarks="First Node",
                    server="first.example.com",
                    server_port=8388,
                    method="aes-256-gcm",
                    password="pw-1",
                ),
                self._server(
                    id="srv-2",
                    remarks="Second Node",
                    server="second.example.com",
                    server_port=8389,
                    method="chacha20-ietf-poly1305",
                    password="pw-2",
                ),
            ]
        )

        classification = classify_subscription_text(payload)
        self.assertIsInstance(classification, IdentifiedFormat)
        self.assertIs(classification.match.format, SubscriptionFormat.SIP008_JSON)
        self.assertEqual(classification.match.evidence["version"], 1)
        self.assertEqual(classification.match.evidence["servers"], 2)

        profiles, rejected = _parse_profiles_detailed(payload)
        self.assertEqual(rejected, 0)
        self.assertEqual(
            [profile.protocol for profile in profiles],
            [ProtocolType.SHADOWSOCKS, ProtocolType.SHADOWSOCKS],
        )
        self.assertEqual([profile.name for profile in profiles], ["First Node", "Second Node"])
        self.assertEqual([profile.id for profile in profiles], ["First Node", "Second Node"])
        self.assertEqual(
            [profile.config["host"] for profile in profiles],
            ["first.example.com", "second.example.com"],
        )
        self.assertEqual([profile.config["port"] for profile in profiles], [8388, 8389])
        self.assertEqual(
            [profile.config["method"] for profile in profiles],
            ["aes-256-gcm", "chacha20-ietf-poly1305"],
        )
        self.assertEqual([profile.config["password"] for profile in profiles], ["pw-1", "pw-2"])

        from parsers import parse_sip008_json

        direct = parse_sip008_json(payload)
        self.assertEqual([profile.name for profile in direct], ["First Node", "Second Node"])

    def test_sip008_name_prefers_remarks_then_stable_id_then_host(self) -> None:
        payload = self._payload(
            [
                self._server(remarks="Remark Name", id="stable-id"),
                self._server(id="stable-second"),
                self._server(server="host-only.example.com"),
            ]
        )

        profiles, rejected = _parse_profiles_detailed(payload)

        self.assertEqual(rejected, 0)
        self.assertEqual(
            [profile.name for profile in profiles],
            ["Remark Name", "stable-second", "host-only.example.com"],
        )

    def test_sip008_remarks_are_display_only_for_fingerprint_identity(self) -> None:
        before = self._payload(
            [self._server(id="stable", remarks="Before", server="ss.example.com")]
        )
        after = self._payload(
            [self._server(id="stable", remarks="After", server="ss.example.com")]
        )
        changed_port = self._payload(
            [
                self._server(
                    id="stable",
                    remarks="After",
                    server="ss.example.com",
                    server_port=8389,
                )
            ]
        )

        before_profiles, _ = _parse_profiles_detailed(before)
        after_profiles, _ = _parse_profiles_detailed(after)
        changed_profiles, _ = _parse_profiles_detailed(changed_port)
        before_profile = before_profiles[0]
        after_profile = after_profiles[0]

        self.assertEqual(before_profile.name, "Before")
        self.assertEqual(after_profile.name, "After")
        self.assertEqual(before_profile.config["remarks"], "Before")
        self.assertEqual(before_profile.config["raw"]["remarks"], "Before")
        self.assertEqual(after_profile.config["remarks"], "After")
        self.assertEqual(after_profile.config["raw"]["remarks"], "After")
        self.assertEqual(
            profile_fingerprint(before_profile), profile_fingerprint(after_profile)
        )
        self.assertNotEqual(
            profile_fingerprint(after_profile),
            profile_fingerprint(changed_profiles[0]),
        )

        generic_before = Profile(
            id="generic",
            name="generic",
            protocol=ProtocolType.SHADOWSOCKS,
            config={
                "host": "ss.example.com",
                "port": 8388,
                "method": "aes-256-gcm",
                "password": "secret",
                "remarks": "Before",
            },
            source=ProfileSource.MANUAL,
        )
        generic_after = Profile(
            id="generic",
            name="generic",
            protocol=ProtocolType.SHADOWSOCKS,
            config={
                "host": "ss.example.com",
                "port": 8388,
                "method": "aes-256-gcm",
                "password": "secret",
                "remarks": "After",
            },
            source=ProfileSource.MANUAL,
        )
        self.assertNotEqual(
            profile_fingerprint(generic_before), profile_fingerprint(generic_after)
        )

    def test_sip008_version_2_is_identified_but_rejected_without_partial_profiles(self) -> None:
        payload = self._payload(
            [self._server(remarks="one"), self._server(remarks="two", server="two.example.com")],
            version=2,
        )

        classification = classify_subscription_text(payload)

        self.assertIsInstance(classification, IdentifiedFormat)
        self.assertIs(classification.match.format, SubscriptionFormat.SIP008_JSON)
        with self.assertRaisesRegex(ParseError, "unsupported SIP008 version: 2"):
            _parse_profiles_detailed(payload)

    def test_sip008_signature_requires_integer_version_and_servers_array(self) -> None:
        invalid_documents = (
            json.dumps({"servers": [self._server()]}),
            json.dumps({"version": "1", "servers": [self._server()]}),
            json.dumps({"version": 1.0, "servers": [self._server()]}),
            json.dumps({"version": True, "servers": [self._server()]}),
            json.dumps({"version": 1}),
            json.dumps({"version": 1, "servers": {"0": self._server()}}),
            json.dumps({"version": 1, "servers": "nope"}),
        )
        for payload in invalid_documents:
            with self.subTest(payload=payload):
                result = classify_subscription_text(payload)
                self.assertIsInstance(result, UnrecognizedFormat)
                checks = {check.format: check.reason for check in result.checked}
                self.assertIn(SubscriptionFormat.SIP008_JSON, checks)
                self.assertTrue(checks[SubscriptionFormat.SIP008_JSON].strip())
                with self.assertRaises(ParseError):
                    _parse_profiles_detailed(payload)

    def test_sip008_invalid_entries_fail_the_whole_document(self) -> None:
        valid = self._server(
            remarks="valid", server="valid.example.com", password="valid-secret"
        )
        cases = (
            ("loopback ipv4", self._server(server="127.0.0.1", password="top-secret")),
            ("localhost", self._server(server="localhost", password="top-secret")),
            ("port zero", self._server(server_port=0)),
            ("port above range", self._server(server_port=65536)),
            ("port not numeric", self._server(server_port="not-a-port")),
            ("empty method", self._server(method="")),
            ("empty password", self._server(password="")),
            ("non-object entry", "not-a-server"),
        )
        for label, bad in cases:
            payload = self._payload([valid, bad])
            with self.subTest(case=label):
                self.assertIsInstance(
                    classify_subscription_text(payload), IdentifiedFormat
                )
                with self.assertRaises(ParseError) as captured:
                    _parse_profiles_detailed(payload)
                message = str(captured.exception)
                self.assertIn("SIP008 server entry 2", message)
                self.assertNotIn("top-secret", message)
                self.assertNotIn("valid-secret", message)

    def test_sip008_document_with_no_importable_profiles_fails_controlled(self) -> None:
        payload = self._payload([])

        classification = classify_subscription_text(payload)

        self.assertIsInstance(classification, IdentifiedFormat)
        self.assertIs(classification.match.format, SubscriptionFormat.SIP008_JSON)
        with self.assertRaisesRegex(ParseError, "SIP008 JSON contains no supported profiles"):
            _parse_profiles_detailed(payload)

    def test_sip008_valid_plugin_fields_are_preserved_exactly(self) -> None:
        obfs_opts = "obfs=http;obfs-host=cdn.example.com"
        v2ray_opts = "mode=websocket;tls;host=cdn.example.com;path=/ws"
        payload = self._payload(
            [
                self._server(remarks="obfs", plugin="obfs-local", plugin_opts=obfs_opts),
                self._server(
                    remarks="v2ray", plugin="v2ray-plugin", plugin_opts=v2ray_opts
                ),
            ]
        )

        profiles, rejected = _parse_profiles_detailed(payload)

        self.assertEqual(rejected, 0)
        self.assertEqual(profiles[0].config["plugin"], "obfs-local")
        self.assertEqual(profiles[0].config["plugin_opts"], obfs_opts)
        self.assertEqual(profiles[1].config["plugin"], "v2ray-plugin")
        self.assertEqual(profiles[1].config["plugin_opts"], v2ray_opts)

    def test_sip008_invalid_plugins_fail_without_partial_profiles(self) -> None:
        valid = self._server(remarks="valid")
        cases = (
            (
                "unsupported plugin",
                self._server(plugin="simple-obfs", plugin_opts="obfs=http"),
            ),
            ("plugin not string", self._server(plugin=1, plugin_opts="obfs=http")),
            (
                "plugin_opts not string",
                self._server(plugin="obfs-local", plugin_opts=None),
            ),
            (
                "plugin_opts list",
                self._server(plugin="v2ray-plugin", plugin_opts=["mode=websocket"]),
            ),
            ("missing plugin_opts", self._server(plugin="obfs-local")),
            ("missing plugin", self._server(plugin_opts="obfs=http")),
            (
                "blank plugin_opts",
                self._server(plugin="obfs-local", plugin_opts="   "),
            ),
        )
        for label, bad in cases:
            payload = self._payload([valid, bad])
            with self.subTest(case=label):
                with self.assertRaises(ParseError) as captured:
                    _parse_profiles_detailed(payload)
                message = str(captured.exception)
                self.assertIn("SIP008 server entry 2", message)
                self.assertNotIn("simple-obfs", message)
                self.assertNotIn("mode=websocket", message)
                self.assertNotIn("secret", message)

    def test_sip008_negative_and_existing_formats_do_not_regress(self) -> None:
        cases = (
            (
                "plaintext",
                "vless://uuid@plain.example.com:443?encryption=none",
                SubscriptionFormat.PLAINTEXT_LINK_LIST,
            ),
            (
                "base64",
                self._base64("vless://uuid@base64.example.com:443?encryption=none"),
                SubscriptionFormat.BASE64_LINK_LIST,
            ),
            (
                "clash",
                "proxies:\n  - name: clash1\n    type: trojan\n    server: clash.example.com\n    port: 443\n    password: secret\n",
                SubscriptionFormat.CLASH_YAML,
            ),
            (
                "singbox",
                json.dumps(
                    {
                        "outbounds": [
                            {
                                "type": "vless",
                                "tag": "sb1",
                                "server": "sb.example.com",
                                "server_port": 443,
                                "uuid": "uuid-1",
                            }
                        ]
                    }
                ),
                SubscriptionFormat.SINGBOX_JSON,
            ),
            (
                "xray_root_array",
                json.dumps(
                    [
                        {
                            "protocol": "vmess",
                            "tag": "xr1",
                            "settings": {
                                "vnext": [
                                    {
                                        "address": "xr.example.com",
                                        "port": 443,
                                        "users": [{"id": "uuid-2"}],
                                    }
                                ]
                            },
                        }
                    ]
                ),
                SubscriptionFormat.XRAY_JSON,
            ),
        )
        for label, payload, expected_format in cases:
            with self.subTest(format=label):
                classification = classify_subscription_text(payload)
                self.assertIsInstance(classification, IdentifiedFormat)
                self.assertIs(classification.match.format, expected_format)
                profiles, rejected = _parse_profiles_detailed(payload)
                self.assertGreaterEqual(len(profiles), 1)
                self.assertEqual(rejected, 0)
        for negative in (
            json.dumps({"servers": []}),
            json.dumps({"version": "1", "servers": []}),
            json.dumps({"version": True, "servers": []}),
        ):
            with self.subTest(negative=negative):
                self.assertIsInstance(
                    classify_subscription_text(negative), UnrecognizedFormat
                )
                with self.assertRaises(ParseError):
                    _parse_profiles_detailed(negative)

    @patch("parsers.subscription._fetch")
    def test_fetch_subscription_selects_valid_sip008_candidate(self, fetch_mock) -> None:
        valid = self._payload(
            [self._server(remarks="valid-node", server="valid.example.com")]
        )
        invalid = self._payload(
            [
                self._server(remarks="valid-node", server="valid.example.com"),
                self._server(
                    remarks="bad-plugin",
                    server="bad.example.com",
                    plugin="simple-obfs",
                    plugin_opts="obfs=http",
                ),
            ]
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return invalid, {}
            if user_agent == "Karing":
                return valid, {}
            raise ParseError("subscription fetch timed out")

        fetch_mock.side_effect = fetch_response
        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual([profile.name for profile in result.profiles], ["valid-node"])
        self.assertEqual(result.rejected_profiles, 0)
        self.assertEqual(result.user_agent, "Karing")

    @patch("parsers.subscription._fetch")
    def test_fetch_subscription_redacts_invalid_sip008_failure(self, fetch_mock) -> None:
        invalid = self._payload(
            [
                self._server(
                    remarks="bad-plugin",
                    password="pw-secret",
                    plugin="simple-obfs",
                    plugin_opts="host=secret.example.com",
                )
            ]
        )
        fetch_mock.return_value = (invalid, {})

        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(ParseError) as captured:
                fetch_subscription("https://example.com/sub/private-token")

        message = str(captured.exception)
        self.assertIn("subscription negotiation failed", message)
        self.assertIn("SIP008", message)
        self.assertNotIn("private-token", message)
        self.assertNotIn("https://example.com", message)
        self.assertNotIn("pw-secret", message)
        self.assertNotIn("secret.example.com", message)


class UnifiedRejectedCountRegressionTests(unittest.TestCase):
    """Task 23.7.6.5: unified rejected-count reporting across every format."""

    @staticmethod
    def _base64(text: str) -> str:
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    @staticmethod
    def _singbox_node(tag: str, host: str, kind: str = "vless") -> dict:
        node = {"type": kind, "tag": tag, "server": host, "server_port": 443}
        if kind == "vless":
            node["uuid"] = f"uuid-{tag}"
        elif kind == "trojan":
            node["password"] = f"secret-{tag}"
        return node

    @staticmethod
    def _wireguard_endpoint(tag: str, host: str) -> dict:
        return {
            "type": "wireguard",
            "tag": tag,
            "server": host,
            "server_port": 51820,
            "private_key": f"private-{tag}",
            "public_key": f"public-{tag}",
        }

    @staticmethod
    def _xray_outbound(tag: str, host: str, protocol: str = "vmess") -> dict:
        if protocol in {"vmess", "vless"}:
            return {
                "protocol": protocol,
                "tag": tag,
                "settings": {
                    "vnext": [
                        {"address": host, "port": 443, "users": [{"id": f"uuid-{tag}"}]}
                    ]
                },
            }
        return {
            "protocol": protocol,
            "tag": tag,
            "settings": {
                "servers": [{"address": host, "port": 443, "password": f"secret-{tag}"}]
            },
        }

    @staticmethod
    def _sip008_server(remarks: str, host: str) -> dict:
        return {
            "remarks": remarks,
            "server": host,
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": f"secret-{remarks}",
        }

    def _assert_parsed(
        self,
        payload: str,
        *,
        expected_format: SubscriptionFormat,
        expected_names: list[str],
        expected_rejected: int,
    ) -> None:
        classification = classify_subscription_text(payload)
        self.assertIsInstance(classification, IdentifiedFormat)
        self.assertIs(classification.match.format, expected_format)
        profiles, rejected = _parse_profiles_detailed(payload)
        self.assertEqual([profile.name for profile in profiles], expected_names)
        self.assertEqual(rejected, expected_rejected)

    def test_plain_uri_list_reports_zero_and_bad_line_is_rejected_whole(self) -> None:
        payload = "\n".join(
            (
                "vless://uuid@plain.example.com:443?encryption=none",
                "trojan://secret@plain.example.com:443?security=tls",
                "hy2://password@plain.example.com:443?sni=plain.example.com",
            )
        )
        self._assert_parsed(
            payload,
            expected_format=SubscriptionFormat.PLAINTEXT_LINK_LIST,
            expected_names=["plain.example.com", "plain.example.com", "plain.example.com"],
            expected_rejected=0,
        )

        bad_payload = payload + "\nnot-a-supported-uri"
        self.assertIsInstance(
            classify_subscription_text(bad_payload), UnrecognizedFormat
        )
        with self.assertRaises(ParseError) as captured:
            _parse_profiles_detailed(bad_payload)
        self.assertIn("line 4", str(captured.exception))
        self.assertNotIn("plain.example.com", str(captured.exception))

    def test_base64_permissive_list_counts_each_invalid_line(self) -> None:
        payload = self._base64(
            "vless://uuid@b64.example.com:443?encryption=none\n"
            "not-a-supported-uri\n"
            "also-not-a-supported-uri"
        )
        self._assert_parsed(
            payload,
            expected_format=SubscriptionFormat.BASE64_LINK_LIST,
            expected_names=["b64.example.com"],
            expected_rejected=2,
        )

    def test_clash_yaml_counts_supported_and_unsupported_proxies(self) -> None:
        clean = (
            "proxies:\n"
            "  - name: clash-1\n"
            "    type: trojan\n"
            "    server: clash.example.com\n"
            "    port: 443\n"
            "    password: secret\n"
        )
        mixed = clean + (
            "  - name: clash-legacy\n"
            "    type: ssr\n"
            "    server: legacy.example.com\n"
            "    port: 8388\n"
        )
        self._assert_parsed(
            clean,
            expected_format=SubscriptionFormat.CLASH_YAML,
            expected_names=["clash-1"],
            expected_rejected=0,
        )
        self._assert_parsed(
            mixed,
            expected_format=SubscriptionFormat.CLASH_YAML,
            expected_names=["clash-1"],
            expected_rejected=1,
        )

    def test_singbox_outbounds_counts_unsupported_types_and_excludes_control(self) -> None:
        payload = json.dumps(
            {
                "outbounds": [
                    self._singbox_node("sb-vless", "vless.example.com"),
                    self._singbox_node("sb-trojan", "trojan.example.com", "trojan"),
                    {"type": "ssr", "tag": "sb-legacy", "server": "legacy.example.com", "server_port": 443},
                    {"type": "tor", "tag": "sb-tor"},
                    {"type": "direct", "tag": "direct"},
                    "malformed-node",
                ]
            }
        )
        self._assert_parsed(
            payload,
            expected_format=SubscriptionFormat.SINGBOX_JSON,
            expected_names=["sb-vless", "sb-trojan"],
            expected_rejected=3,
        )

    def test_singbox_endpoints_only_counts_unsupported_types(self) -> None:
        payload = json.dumps(
            {
                "endpoints": [
                    self._wireguard_endpoint("wg-1", "wg1.example.com"),
                    {"type": "tailscale", "tag": "ts-1"},
                    "malformed-endpoint",
                    {"type": "direct", "tag": "direct"},
                ]
            }
        )
        self._assert_parsed(
            payload,
            expected_format=SubscriptionFormat.SINGBOX_JSON,
            expected_names=["wg-1"],
            expected_rejected=2,
        )

    def test_singbox_combined_arrays_keep_outbounds_first_and_count_both(self) -> None:
        payload = json.dumps(
            {
                "endpoints": [
                    self._wireguard_endpoint("wg-1", "wg1.example.com"),
                    {"type": "tailscale", "tag": "ts-1"},
                ],
                "outbounds": [
                    self._singbox_node("vl-1", "vl1.example.com"),
                    {"type": "ssr", "tag": "legacy-1", "server": "legacy.example.com", "server_port": 443},
                    {"type": "direct", "tag": "direct"},
                    self._singbox_node("tr-1", "tr1.example.com", "trojan"),
                ],
            }
        )
        self._assert_parsed(
            payload,
            expected_format=SubscriptionFormat.SINGBOX_JSON,
            expected_names=["vl-1", "tr-1", "wg-1"],
            expected_rejected=2,
        )

    def test_xray_root_and_outbounds_objects_report_counts(self) -> None:
        root_payload = json.dumps(self._xray_outbound("xr-root", "root.example.com"))
        self._assert_parsed(
            root_payload,
            expected_format=SubscriptionFormat.XRAY_JSON,
            expected_names=["xr-root"],
            expected_rejected=0,
        )

        outbounds_payload = json.dumps(
            {
                "outbounds": [
                    self._xray_outbound("xr-1", "xr1.example.com"),
                    {"protocol": "ssr", "tag": "xr-legacy"},
                    {"protocol": "freedom", "tag": "xr-direct"},
                    "malformed-outbound",
                ]
            }
        )
        self._assert_parsed(
            outbounds_payload,
            expected_format=SubscriptionFormat.XRAY_JSON,
            expected_names=["xr-1"],
            expected_rejected=3,
        )

    def test_xray_root_array_mixed_shapes_counts_and_preserves_order(self) -> None:
        payload = json.dumps(
            [
                {
                    "outbounds": [
                        self._xray_outbound("xr-1", "xr1.example.com"),
                        {"protocol": "ssr", "tag": "xr-legacy"},
                    ]
                },
                self._xray_outbound("xr-2", "xr2.example.com"),
                {"unrelated": True},
                "not-an-object",
                {
                    "outbounds": [
                        self._xray_outbound("xr-3", "xr3.example.com"),
                        "malformed-inner",
                    ]
                },
                {"protocol": "freedom", "tag": "xr-direct"},
            ]
        )
        self._assert_parsed(
            payload,
            expected_format=SubscriptionFormat.XRAY_JSON,
            expected_names=["xr-1", "xr-2", "xr-3"],
            expected_rejected=5,
        )

    def test_sip008_v1_reports_zero_rejected_for_strict_document(self) -> None:
        payload = json.dumps(
            {
                "version": 1,
                "servers": [
                    self._sip008_server("first", "first.example.com"),
                    self._sip008_server("second", "second.example.com"),
                ],
            }
        )
        self._assert_parsed(
            payload,
            expected_format=SubscriptionFormat.SIP008_JSON,
            expected_names=["first", "second"],
            expected_rejected=0,
        )

    def test_singbox_control_types_excluded_while_xray_protocols_are_counted(self) -> None:
        singbox_payload = json.dumps(
            {
                "outbounds": [
                    self._singbox_node("ok", "ok.example.com"),
                    {"type": "direct", "tag": "direct"},
                    {"type": "block", "tag": "block"},
                    {"type": "dns", "tag": "dns"},
                    {"type": "selector", "tag": "selector", "outbounds": ["ok"]},
                    {"type": "urltest", "tag": "urltest", "outbounds": ["ok"]},
                ]
            }
        )
        self._assert_parsed(
            singbox_payload,
            expected_format=SubscriptionFormat.SINGBOX_JSON,
            expected_names=["ok"],
            expected_rejected=0,
        )

        xray_payload = json.dumps(
            {
                "outbounds": [
                    self._xray_outbound("xr-ok", "xr.example.com"),
                    {"protocol": "freedom", "tag": "direct"},
                    {"protocol": "blackhole", "tag": "block"},
                    {"protocol": "dns", "tag": "dns"},
                ]
            }
        )
        self._assert_parsed(
            xray_payload,
            expected_format=SubscriptionFormat.XRAY_JSON,
            expected_names=["xr-ok"],
            expected_rejected=3,
        )

    @patch("parsers.subscription._fetch")
    def test_structured_rejected_count_breaks_tie_for_cleaner_candidate(self, fetch_mock) -> None:
        dirty_xray_array = json.dumps(
            [
                self._xray_outbound("xr-1", "one.example.com"),
                self._xray_outbound("xr-2", "two.example.com"),
                {"protocol": "ssr", "tag": "legacy"},
            ]
        )
        clean_singbox = json.dumps(
            {
                "outbounds": [
                    self._singbox_node("sb-1", "one.example.com"),
                    self._singbox_node("sb-2", "two.example.com"),
                ]
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return dirty_xray_array, {}
            if user_agent == "Karing":
                return clean_singbox, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, "Karing")
        self.assertEqual([profile.name for profile in result.profiles], ["sb-1", "sb-2"])
        self.assertEqual(result.rejected_profiles, 0)

    @patch("parsers.subscription._fetch")
    def test_structured_more_accepted_profiles_wins_over_clean_fewer(self, fetch_mock) -> None:
        clean_single = json.dumps(
            {"outbounds": [self._singbox_node("sb-only", "only.example.com")]}
        )
        dirty_larger = json.dumps(
            {
                "endpoints": [
                    self._wireguard_endpoint("wg-1", "wg1.example.com"),
                    {"type": "tailscale", "tag": "ts-1"},
                ],
                "outbounds": [
                    self._singbox_node("sb-1", "sb1.example.com"),
                    {"type": "ssr", "tag": "legacy"},
                ],
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return clean_single, {}
            if user_agent == "Karing":
                return dirty_larger, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, "Karing")
        self.assertEqual(
            [profile.name for profile in result.profiles], ["sb-1", "wg-1"]
        )
        self.assertEqual(result.rejected_profiles, 2)

    @patch("parsers.subscription._fetch")
    def test_structured_exact_tie_preserves_first_seen_candidate(self, fetch_mock) -> None:
        first = json.dumps(
            {
                "outbounds": [
                    self._singbox_node("first", "first.example.com"),
                    {"type": "ssr", "tag": "legacy-first"},
                ]
            }
        )
        second = json.dumps(
            [
                self._xray_outbound("second", "second.example.com"),
                {"protocol": "ssr", "tag": "legacy-second"},
            ]
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return first, {}
            if user_agent == "Karing":
                return second, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.user_agent, DEFAULT_SUBSCRIPTION_USER_AGENT)
        self.assertEqual([profile.name for profile in result.profiles], ["first"])
        self.assertEqual(result.rejected_profiles, 1)

    @patch("parsers.subscription._fetch")
    def test_structured_selected_result_exposes_exact_rejected_count(self, fetch_mock) -> None:
        payload = json.dumps(
            {
                "endpoints": [
                    self._wireguard_endpoint("wg-1", "wg1.example.com"),
                    {"type": "tailscale", "tag": "ts-1"},
                ],
                "outbounds": [
                    self._singbox_node("sb-1", "sb1.example.com"),
                    {"type": "ssr", "tag": "legacy"},
                    {"type": "direct", "tag": "direct"},
                ],
            }
        )

        def fetch_response(_url: str, *, user_agent: str):
            if user_agent == DEFAULT_SUBSCRIPTION_USER_AGENT:
                return payload, {}
            raise ParseError("subscription request rejected with HTTP status 403")

        fetch_mock.side_effect = fetch_response

        with patch.dict("os.environ", {}, clear=True):
            result = fetch_subscription("https://example.com/sub")

        self.assertEqual(
            [profile.name for profile in result.profiles], ["sb-1", "wg-1"]
        )
        self.assertEqual(result.rejected_profiles, 2)


class SubscriptionUserinfoTests(unittest.TestCase):
    def test_parse_subscription_userinfo_computes_used_and_limit(self) -> None:
        metadata = _parse_subscription_userinfo(
            "upload=805306368; download=268435456; total=10737418240; expire=1893456000"
        )

        self.assertEqual(metadata["traffic_used"], "1.0 GB")
        self.assertEqual(metadata["traffic_limit"], "10.0 GB")
        self.assertEqual(metadata["expires_at"], "2030-01-01")

    def test_parse_subscription_userinfo_handles_missing_header(self) -> None:
        self.assertEqual(_parse_subscription_userinfo(None), {})
        self.assertEqual(_parse_subscription_userinfo(""), {})

    def test_parse_subscription_userinfo_ignores_malformed_pairs(self) -> None:
        metadata = _parse_subscription_userinfo("upload=notanumber; total=5000000000")

        self.assertNotIn("traffic_used", metadata)
        self.assertEqual(metadata["traffic_limit"], "4.7 GB")

    @patch("parsers.subscription.urlopen")
    def test_fetch_subscription_reads_userinfo_header(self, urlopen_mock) -> None:
        _mock_subscription_response(
            urlopen_mock,
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vless", "tag": "sb1", "server": "vless.example.com", "server_port": 443, "uuid": "uuid-1"}
                    ]
                }
            ).encode("utf-8"),
            [
                ("Subscription-Userinfo", "upload=100; download=100; total=1000; expire=1893456000"),
                ("Content-Type", "application/json"),
            ],
        )

        result = fetch_subscription("https://example.com/sub")

        self.assertEqual(len(result.profiles), 1)
        self.assertEqual(result.metadata["traffic_used"], "200.0 B")
        self.assertEqual(result.metadata["traffic_limit"], "1000.0 B")
        self.assertEqual(result.metadata["expires_at"], "2030-01-01")

    @patch("parsers.subscription.urlopen")
    def test_fetch_subscription_without_header_reports_no_metadata(self, urlopen_mock) -> None:
        _mock_subscription_response(
            urlopen_mock,
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vless", "tag": "sb1", "server": "vless.example.com", "server_port": 443, "uuid": "uuid-1"}
                    ]
                }
            ).encode("utf-8"),
        )

        result = fetch_subscription("https://example.com/sub")

        self.assertEqual(result.metadata, {})

    @patch("parsers.subscription.urlopen")
    def test_fetch_and_parse_is_unaffected_by_headers(self, urlopen_mock) -> None:
        # fetch_and_parse's return shape/behavior must stay list[Profile],
        # unchanged by the header-capturing refactor.
        _mock_subscription_response(
            urlopen_mock,
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vless", "tag": "sb1", "server": "vless.example.com", "server_port": 443, "uuid": "uuid-1"}
                    ]
                }
            ).encode("utf-8"),
            [("Subscription-Userinfo", "upload=100; download=100; total=1000")],
        )

        profiles = fetch_and_parse("https://example.com/sub")

        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0].protocol, ProtocolType.VLESS)


if __name__ == "__main__":
    unittest.main()
