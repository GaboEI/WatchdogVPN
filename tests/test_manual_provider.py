from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

from config.profile_store import ProfileStore
from models.profile import Profile, ProfileSource, ProtocolType
from parsers.uri import ParseError
from providers.manual_provider import (
    CLIPBOARD_HELPERS,
    ClipboardHelperCleanupError,
    ClipboardHelperTimeout,
    ManualProvider,
)


class ManualProviderTests(unittest.TestCase):
    def _provider(self, path: Path, rotation: bool = False) -> ManualProvider:
        return ManualProvider(ProfileStore(path), rotation_prompt=lambda _profile: rotation)

    def test_from_uri_saves_profile_and_rotation_choice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path, rotation=True)

            profile = provider.from_uri("vless://uuid@example.com:443?encryption=none&security=reality")

            stored = ProfileStore(store_path).get(profile.id)
            self.assertIsNotNone(stored)
            self.assertEqual(profile.protocol, ProtocolType.VLESS)
            self.assertTrue(profile.in_rotation_pool)
            self.assertEqual(stored, profile)

    def test_from_text_parses_wireguard_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")

            profile = provider.from_text(
                """
                [Interface]
                PrivateKey = private-key
                Address = 10.0.0.2/32

                [Peer]
                PublicKey = public-key
                Endpoint = wg.example.com:51820
                AllowedIPs = 0.0.0.0/0
                """
            )

            self.assertEqual(profile.protocol, ProtocolType.WIREGUARD)
            self.assertEqual(profile.config["endpoint"], "wg.example.com:51820")

    def test_from_text_parses_openvpn_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")

            profile = provider.from_text(
                """
                client
                dev tun
                proto udp
                remote 138.124.91.224 1194
                """
            )

            self.assertEqual(profile.protocol, ProtocolType.OPENVPN)
            self.assertEqual(profile.config["host"], "138.124.91.224")

    def test_from_text_saves_all_singbox_profiles_and_returns_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path, rotation=True)

            profile = provider.from_text(
                json.dumps(
                    {
                        "outbounds": [
                            {
                                "type": "vless",
                                "tag": "vless-1",
                                "server": "vless.example.com",
                                "server_port": 443,
                                "uuid": "uuid-1",
                            },
                            {
                                "type": "trojan",
                                "tag": "trojan-1",
                                "server": "trojan.example.com",
                                "server_port": 443,
                                "password": "secret",
                            },
                        ]
                    }
                )
            )

            stored = ProfileStore(store_path).list()
            self.assertEqual(profile.id, "vless-1")
            self.assertEqual([p.id for p in stored], ["vless-1", "trojan-1"])
            self.assertTrue(all(p.in_rotation_pool for p in stored))

    def test_from_text_imports_watchdog_profile_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)
            source_profile = Profile(
                id="wg-json",
                name="WireGuard JSON",
                protocol=ProtocolType.WIREGUARD,
                config={
                    "server": "wg.example.com",
                    "server_port": 51820,
                    "private_key": "private",
                    "public_key": "public",
                    "local_address": "10.0.0.2/32",
                },
                source=ProfileSource.MANUAL,
            )

            profile = provider.from_text(json.dumps(source_profile.to_dict()))

            self.assertEqual(profile.id, "wg-json")
            self.assertEqual(profile.protocol, ProtocolType.WIREGUARD)
            self.assertEqual(ProfileStore(store_path).get("wg-json"), profile)

    def test_from_text_normalizes_watchdog_vmess_id_to_uuid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            source_profile = Profile(
                id="vmess-json",
                name="VMess JSON",
                protocol=ProtocolType.VMESS,
                config={
                    "host": "vmess.example.com",
                    "port": 8880,
                    "id": "vmess-uuid",
                    "tls": True,
                },
                source=ProfileSource.MANUAL,
            )

            profile = provider.from_text(json.dumps(source_profile.to_dict()))

            self.assertEqual(profile.config["uuid"], "vmess-uuid")

    def test_watchdog_profile_json_missing_secret_is_not_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)
            source_profile = Profile(
                id="visible-label",
                name="Visible label",
                protocol=ProtocolType.TROJAN,
                config={"host": "trojan.example.com", "port": 443},
                source=ProfileSource.MANUAL,
            )

            with self.assertRaisesRegex(ParseError, "non-empty password"):
                provider.from_text(json.dumps(source_profile.to_dict()))
            self.assertEqual(ProfileStore(store_path).list(), [])

    def test_from_text_normalizes_watchdog_wireguard_raw_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            source_profile = Profile(
                id="wg-json",
                name="WireGuard JSON",
                protocol=ProtocolType.WIREGUARD,
                config={
                    "raw_config": (
                        "[Interface]\nPrivateKey = private-key\nAddress = 10.0.0.2/32\n"
                        "[Peer]\nPublicKey = public-key\nEndpoint = wg.example.com:51820\n"
                        "AllowedIPs = 0.0.0.0/0\n"
                    )
                },
                source=ProfileSource.MANUAL,
            )

            profile = provider.from_text(json.dumps(source_profile.to_dict()))

            self.assertEqual(profile.config["private_key"], "private-key")
            self.assertEqual(profile.config["public_key"], "public-key")
            self.assertEqual(profile.config["endpoint"], "wg.example.com:51820")

    def test_from_text_imports_v2ray_trojan_outbound(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")

            profile = provider.from_text(
                json.dumps(
                    {
                        "outbounds": [
                            {
                                "protocol": "trojan",
                                "settings": {
                                    "servers": [
                                        {
                                            "address": "trojan.example.com",
                                            "port": 5222,
                                            "password": "secret",
                                        }
                                    ]
                                },
                                "streamSettings": {
                                    "network": "tcp",
                                    "security": "tls",
                                    "tlsSettings": {"serverName": "trojan.example.com"},
                                },
                            }
                        ]
                    }
                )
            )

            self.assertEqual(profile.protocol, ProtocolType.TROJAN)
            self.assertEqual(profile.config["server"], "trojan.example.com")
            self.assertEqual(profile.config["server_port"], 5222)

    def test_from_text_imports_hysteria2_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")

            profile = provider.from_text(
                """
                server: hy.example.com:44333
                auth: password
                tls:
                  sni: hy.example.com
                  insecure: true
                obfs:
                  type: salamander
                  salamander:
                    password: obfs-secret
                bandwidth:
                  up: 100 mbps
                  down: 100 mbps
                """
            )

            self.assertEqual(profile.protocol, ProtocolType.HYSTERIA2)
            self.assertEqual(profile.config["server"], "hy.example.com")
            self.assertEqual(profile.config["server_port"], 44333)
            self.assertEqual(profile.config["obfs_password"], "obfs-secret")

    def test_from_text_saves_all_clash_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)

            provider.from_text(
                """
                proxies:
                  - name: ss-1
                    type: ss
                    server: ss.example.com
                    port: 8388
                    cipher: chacha20-ietf-poly1305
                    password: secret
                  - name: http-1
                    type: http
                    server: http.example.com
                    port: 8080
                """
            )

            stored = ProfileStore(store_path).list()
            self.assertEqual([p.protocol for p in stored], [ProtocolType.SHADOWSOCKS, ProtocolType.HTTP])
            self.assertEqual([p.id for p in stored], ["ss-1", "http-1"])

    def test_multi_profile_duplicate_later_item_leaves_store_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)
            ProfileStore(store_path).add(
                Profile(
                    id="existing",
                    name="existing",
                    protocol=ProtocolType.VLESS,
                    config={"host": "example.com", "port": 443, "uuid": "existing-uuid"},
                    source=ProfileSource.MANUAL,
                )
            )
            before = store_path.read_bytes()

            with self.assertRaisesRegex(ParseError, "manual import contains duplicate profiles"):
                provider.from_text(
                    "\n".join(
                        (
                            "vless://duplicate-uuid@duplicate.example.com:443?encryption=none#duplicate",
                            "vless://duplicate-uuid@duplicate.example.com:443?encryption=none#duplicate",
                        )
                    )
                )

            self.assertEqual(store_path.read_bytes(), before)
            self.assertEqual([profile.id for profile in ProfileStore(store_path).list()], ["existing"])
            self.assertEqual(provider.last_imported, [])

    def test_multi_profile_storage_failure_leaves_store_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            store = ProfileStore(store_path)
            provider = ManualProvider(store, rotation_prompt=lambda _profile: False)
            store.add(
                Profile(
                    id="existing",
                    name="existing",
                    protocol=ProtocolType.VLESS,
                    config={"host": "example.com", "port": 443, "uuid": "existing-uuid"},
                    source=ProfileSource.MANUAL,
                )
            )
            before = store_path.read_bytes()

            with patch.object(store, "_save_raw", side_effect=OSError("injected storage failure")):
                with self.assertRaisesRegex(OSError, "injected storage failure"):
                    provider.from_text(
                        "\n".join(
                            (
                                "vless://first-uuid@first.example.com:443?encryption=none#first",
                                "vless://second-uuid@second.example.com:443?encryption=none#second",
                            )
                        )
                    )

            self.assertEqual(store_path.read_bytes(), before)
            self.assertEqual([profile.id for profile in ProfileStore(store_path).list()], ["existing"])
            self.assertEqual(provider.last_imported, [])

    def test_concurrent_multi_profile_imports_keep_each_batch_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            barrier = Barrier(2)

            def import_batch(prefix: str) -> list[str]:
                provider = self._provider(store_path)
                barrier.wait()
                provider.from_text(
                    "\n".join(
                        (
                            f"vless://{prefix}-one@example.com:443?encryption=none#shared",
                            f"vless://{prefix}-two@example.com:443?encryption=none#shared",
                        )
                    )
                )
                return [profile.config["uuid"] for profile in provider.last_imported]

            with ThreadPoolExecutor(max_workers=2) as executor:
                imported = list(executor.map(import_batch, ("alpha", "beta")))

            stored = ProfileStore(store_path).list()
            stored_uuids = [profile.config["uuid"] for profile in stored]
            self.assertEqual(len(stored), 4)
            self.assertEqual(set(stored_uuids), {"alpha-one", "alpha-two", "beta-one", "beta-two"})
            self.assertEqual({tuple(batch) for batch in imported}, {
                ("alpha-one", "alpha-two"),
                ("beta-one", "beta-two"),
            })
            for batch in imported:
                positions = sorted(stored_uuids.index(uuid) for uuid in batch)
                self.assertEqual(positions[1] - positions[0], 1)

    def test_from_file_reads_and_saves_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            input_path = Path(tmp) / "profile.txt"
            input_path.write_text("trojan://secret@example.com:443?security=tls#trojan-demo", encoding="utf-8")
            provider = self._provider(Path(tmp) / "profiles.json")

            profile = provider.from_file(str(input_path))

            self.assertEqual(profile.id, "trojan-demo")
            self.assertEqual(profile.protocol, ProtocolType.TROJAN)

    def test_from_clipboard_returns_none_when_clipboard_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            with patch.object(provider, "_read_clipboard_text", return_value=None):
                self.assertIsNone(provider.from_clipboard())

    def test_from_clipboard_imports_text_when_available(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            with patch.object(
                provider,
                "_read_clipboard_text",
                return_value="hy2://password@example.com:443?sni=example.com#hy2-demo",
            ):
                profile = provider.from_clipboard()

            self.assertIsNotNone(profile)
            self.assertEqual(profile.protocol, ProtocolType.HYSTERIA2)

    def test_every_clipboard_helper_success_and_nonzero_exit_are_handled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            for binary, command in CLIPBOARD_HELPERS:
                which = lambda candidate, selected=binary: (
                    f"/test/{selected}" if candidate == selected else None
                )
                with self.subTest(helper=binary, outcome="success"), \
                     patch("providers.manual_provider.shutil.which", side_effect=which), \
                     patch.object(
                         provider,
                         "_run_clipboard_helper",
                         return_value=subprocess.CompletedProcess(
                             command,
                             0,
                             " vless://uuid@example.com:443 ",
                             "",
                         ),
                     ) as runner:
                    self.assertEqual(
                        provider._read_clipboard_text(),
                        "vless://uuid@example.com:443",
                    )
                    runner.assert_called_once_with(command)

                with self.subTest(helper=binary, outcome="nonzero"), \
                     patch("providers.manual_provider.shutil.which", side_effect=which), \
                     patch.object(
                         provider,
                         "_run_clipboard_helper",
                         return_value=subprocess.CompletedProcess(command, 9, "", "secret"),
                     ), self.assertRaises(ParseError) as captured:
                    provider._read_clipboard_text()
                self.assertIn(f"{binary}=exit-9", str(captured.exception))
                self.assertNotIn("secret", str(captured.exception))

    def test_every_clipboard_helper_timeout_is_actionable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            for binary, _command in CLIPBOARD_HELPERS:
                which = lambda candidate, selected=binary: (
                    f"/test/{selected}" if candidate == selected else None
                )
                with self.subTest(helper=binary), \
                     patch("providers.manual_provider.shutil.which", side_effect=which), \
                     patch.object(
                         provider,
                         "_run_clipboard_helper",
                         side_effect=ClipboardHelperTimeout(binary),
                     ), self.assertRaises(ParseError) as captured:
                    provider._read_clipboard_text()
                message = str(captured.exception)
                self.assertIn(binary, message)
                self.assertIn("timeout", message)
                self.assertIn("process groups were terminated", message)
                self.assertIn("--file or --text", message)

    def test_every_clipboard_helper_timeout_reaps_its_child_process_group(self) -> None:
        child_code = (
            "import signal,time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "time.sleep(60)"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            provider = self._provider(tmp_path / "profiles.json")
            for binary, _command in CLIPBOARD_HELPERS:
                helper = tmp_path / binary
                pid_file = tmp_path / f"{binary}.child.pid"
                helper.write_text(
                    f"#!{sys.executable}\n"
                    "import os, signal, subprocess, sys, time\n"
                    f"child = subprocess.Popen([sys.executable, '-c', {child_code!r}])\n"
                    "with open(os.environ['WDVPN_CLIPBOARD_CHILD_PID'], 'w', encoding='utf-8') as handle:\n"
                    "    handle.write(str(child.pid))\n"
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                    "time.sleep(60)\n",
                    encoding="utf-8",
                )
                helper.chmod(0o755)
                which = lambda candidate, selected=binary, path=helper: (
                    str(path) if candidate == selected else None
                )
                child_pid = 0
                started_at = time.monotonic()
                try:
                    with self.subTest(helper=binary), \
                         patch.dict(
                             os.environ,
                             {
                                 "PATH": f"{tmp}{os.pathsep}{os.environ.get('PATH', '')}",
                                 "WDVPN_CLIPBOARD_CHILD_PID": str(pid_file),
                             },
                         ), patch(
                             "providers.manual_provider.shutil.which",
                             side_effect=which,
                         ), patch(
                             "providers.manual_provider.CLIPBOARD_TIMEOUT_SECONDS",
                             0.5,
                         ), patch(
                             "providers.manual_provider.CLIPBOARD_TERMINATION_GRACE_SECONDS",
                             0.1,
                         ), patch(
                             "providers.manual_provider.CLIPBOARD_KILL_GRACE_SECONDS",
                             1.0,
                         ), self.assertRaises(ParseError) as captured:
                        provider._read_clipboard_text()

                    self.assertIn("process groups were terminated", str(captured.exception))
                    self.assertTrue(pid_file.is_file(), f"{binary} did not publish child PID")
                    child_pid = int(pid_file.read_text(encoding="utf-8"))
                    deadline = time.monotonic() + 2.0
                    while self._process_is_running(child_pid) and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertFalse(
                        self._process_is_running(child_pid),
                        f"{binary} child survived clipboard timeout cleanup",
                    )
                    self.assertLess(
                        time.monotonic() - started_at,
                        3.0,
                        f"{binary} timeout path was not bounded",
                    )
                finally:
                    if child_pid and self._process_is_running(child_pid):
                        os.kill(child_pid, signal.SIGKILL)

    def test_clipboard_cleanup_uncertainty_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            with patch(
                "providers.manual_provider.shutil.which",
                side_effect=lambda binary: "/test/wl-paste" if binary == "wl-paste" else None,
            ), patch.object(
                provider,
                "_run_clipboard_helper",
                side_effect=ClipboardHelperCleanupError("still alive"),
            ), self.assertRaises(ParseError) as captured:
                provider._read_clipboard_text()

            message = str(captured.exception)
            self.assertIn("cleanup could not be verified", message)
            self.assertIn("inspect local processes", message)

    def test_missing_clipboard_helpers_returns_actionable_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            with patch("providers.manual_provider.shutil.which", return_value=None), \
                 self.assertRaises(ParseError) as captured:
                provider._read_clipboard_text()

            self.assertIn("no supported helper found", str(captured.exception))
            self.assertIn("--file/--text", str(captured.exception))

    def test_linux_group_observation_treats_zombies_as_terminated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp)
            provider = self._provider(proc_root / "profiles.json")
            zombie = proc_root / "101"
            zombie.mkdir()
            (zombie / "stat").write_text(
                "101 (clipboard child) Z 1 700 700 0 0 0 0\n",
                encoding="utf-8",
            )
            with patch("providers.manual_provider.PROC_ROOT", proc_root):
                self.assertFalse(provider._linux_process_group_has_live_members(700))

            live = proc_root / "102"
            live.mkdir()
            (live / "stat").write_text(
                "102 (clipboard child) S 1 700 700 0 0 0 0\n",
                encoding="utf-8",
            )
            with patch("providers.manual_provider.PROC_ROOT", proc_root):
                self.assertTrue(provider._linux_process_group_has_live_members(700))

    def test_linux_group_observation_keeps_uncertainty_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp)
            provider = self._provider(proc_root / "profiles.json")
            malformed = proc_root / "101"
            malformed.mkdir()
            (malformed / "stat").write_text("malformed\n", encoding="utf-8")
            with patch("providers.manual_provider.PROC_ROOT", proc_root):
                self.assertIsNone(provider._linux_process_group_has_live_members(700))

            zombie = proc_root / "102"
            zombie.mkdir()
            (zombie / "stat").write_text(
                "102 (clipboard child) Z 1 700 700 0 0 0 0\n",
                encoding="utf-8",
            )
            with patch("providers.manual_provider.PROC_ROOT", proc_root):
                self.assertIsNone(provider._linux_process_group_has_live_members(700))

    def _process_is_running(self, pid: int) -> bool:
        stat_path = Path("/proc") / str(pid) / "stat"
        try:
            stat_line = stat_path.read_text(encoding="utf-8")
            closing_parenthesis = stat_line.rfind(")")
            fields = stat_line[closing_parenthesis + 2 :].split()
            return bool(fields) and fields[0] not in {"Z", "X", "x"}
        except FileNotFoundError:
            return False
        except OSError:
            pass
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True

    def test_duplicate_profile_import_is_rejected_without_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)

            first = provider.from_uri("vless://uuid@example.com:443?encryption=none")

            with self.assertRaises(ParseError) as captured:
                provider.from_uri("vless://uuid@example.com:443?encryption=none")

            self.assertEqual(first.id, "example.com")
            self.assertEqual(str(captured.exception), "profile already exists: example.com")
            self.assertNotIn("uuid", str(captured.exception))
            self.assertEqual([p.id for p in ProfileStore(store_path).list()], ["example.com"])

    def test_same_name_different_endpoint_is_allowed_with_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)

            first = provider.from_uri("vless://uuid-a@first.example.com:443?encryption=none#demo")
            second = provider.from_uri("vless://uuid-b@second.example.com:443?encryption=none#demo")

            self.assertEqual(first.id, "demo")
            self.assertEqual(second.id, "demo-2")
            self.assertEqual([p.id for p in ProfileStore(store_path).list()], ["demo", "demo-2"])

    def test_invalid_input_raises_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            with self.assertRaises(ParseError):
                provider.from_text("not a supported profile")

    def test_provider_subscription_url_is_not_manual_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            with self.assertRaises(ParseError):
                provider.from_uri("https://netz.tg/u22aygmb7uPC68W3")

    def test_status_reports_manual_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            provider = self._provider(Path(tmp) / "profiles.json")
            provider.from_uri("vless://uuid@example.com:443?encryption=none")

            status = provider.status()

            self.assertEqual(status["provider"], "manual")
            self.assertEqual(status["profiles"], 1)
            self.assertEqual(status["last_imported"], 1)


class ManualProviderRootXrayArrayTests(unittest.TestCase):
    """Task 23.7.6.3: manual import supports root-level Xray JSON arrays."""

    @staticmethod
    def _xray_outbound(tag: str, host: str) -> dict:
        return {
            "protocol": "vmess",
            "tag": tag,
            "settings": {
                "vnext": [
                    {
                        "address": host,
                        "port": 443,
                        "users": [{"id": f"uuid-{tag}"}],
                    }
                ]
            },
        }

    def _mixed_array(self) -> list[dict]:
        return [
            {
                "outbounds": [
                    self._xray_outbound("xr-1", "xr1.example.com"),
                    self._xray_outbound("xr-2", "xr2.example.com"),
                ]
            },
            self._xray_outbound("xr-3", "xr3.example.com"),
        ]

    def _provider(self, path: Path, rotation: bool = False) -> ManualProvider:
        return ManualProvider(ProfileStore(path), rotation_prompt=lambda _profile: rotation)

    def test_from_text_imports_mixed_root_xray_array_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path, rotation=True)

            first = provider.from_text(json.dumps(self._mixed_array()))

            stored = ProfileStore(store_path).list()
            self.assertEqual(first.id, "xr-1")
            self.assertEqual([p.id for p in stored], ["xr-1", "xr-2", "xr-3"])
            self.assertEqual([p.name for p in stored], ["xr-1", "xr-2", "xr-3"])
            self.assertTrue(all(p.protocol is ProtocolType.VMESS for p in stored))
            self.assertTrue(all(p.source is ProfileSource.MANUAL for p in stored))
            self.assertTrue(all(p.provider_id is None for p in stored))
            self.assertTrue(all(p.in_rotation_pool for p in stored))
            self.assertEqual(
                [p.config["server"] for p in stored],
                ["xr1.example.com", "xr2.example.com", "xr3.example.com"],
            )
            self.assertEqual(
                [p.id for p in provider.last_imported],
                ["xr-1", "xr-2", "xr-3"],
            )

    def test_preview_file_reads_root_xray_array_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            source = Path(tmp) / "subscription.json"
            source.write_text(json.dumps(self._mixed_array()), encoding="utf-8")
            provider = self._provider(store_path)

            previewed = provider.preview_file(str(source))

            self.assertFalse(store_path.exists())
            self.assertEqual(provider.last_imported, [])
            self.assertEqual([p.id for p in previewed], ["xr-1", "xr-2", "xr-3"])
            self.assertTrue(all(p.source is ProfileSource.MANUAL for p in previewed))

    def test_root_xray_array_is_not_hijacked_by_wireguard_text_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)
            payload = [
                self._xray_outbound("[Interface]", "first.example.com"),
                self._xray_outbound("[Peer]", "second.example.com"),
            ]

            first = provider.from_text(json.dumps(payload))

            self.assertEqual(first.id, "[Interface]")
            self.assertEqual(
                [p.id for p in ProfileStore(store_path).list()],
                ["[Interface]", "[Peer]"],
            )

    def test_from_file_imports_root_xray_array(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            source = Path(tmp) / "subscription.json"
            source.write_text(json.dumps(self._mixed_array()), encoding="utf-8")
            provider = self._provider(store_path)

            first = provider.from_file(str(source))

            self.assertEqual(first.id, "xr-1")
            self.assertEqual(
                [p.id for p in ProfileStore(store_path).list()],
                ["xr-1", "xr-2", "xr-3"],
            )

    def test_invalid_root_xray_array_is_rejected_without_partial_save(self) -> None:
        valid = self._xray_outbound("xr-1", "xr1.example.com")
        bad_port = self._xray_outbound("xr-2", "xr2.example.com")
        bad_port["settings"]["vnext"][0]["port"] = 70000
        missing_uuid = {
            "protocol": "vmess",
            "tag": "xr-2",
            "settings": {
                "vnext": [
                    {
                        "address": "xr2.example.com",
                        "port": 443,
                        "users": [{}],
                    }
                ]
            },
        }
        cases = (
            ("invalid port", [valid, bad_port]),
            ("loopback endpoint", [valid, self._xray_outbound("xr-2", "127.0.0.1")]),
            ("missing uuid", [valid, missing_uuid]),
            ("non-list outbounds", [valid, {"outbounds": {"protocol": "vmess"}}]),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    store_path = Path(tmp) / "profiles.json"
                    source = Path(tmp) / "invalid.json"
                    source.write_text(json.dumps(payload), encoding="utf-8")
                    provider = self._provider(store_path)

                    with self.assertRaises(ParseError):
                        provider.preview_file(str(source))
                    with self.assertRaises(ParseError):
                        provider.from_text(json.dumps(payload))

                    self.assertFalse(store_path.exists())
                    self.assertEqual(provider.last_imported, [])

    def test_duplicate_root_xray_array_import_is_rejected_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)
            provider.from_text(json.dumps(self._mixed_array()))
            before = store_path.read_bytes()

            with self.assertRaisesRegex(ParseError, "profile already exists: xr-1"):
                provider.from_text(json.dumps(self._mixed_array()))

            self.assertEqual(store_path.read_bytes(), before)
            self.assertEqual(
                [p.id for p in ProfileStore(store_path).list()],
                ["xr-1", "xr-2", "xr-3"],
            )
            self.assertEqual(
                [p.id for p in provider.last_imported],
                ["xr-1", "xr-2", "xr-3"],
            )

    def test_duplicate_profiles_inside_one_root_array_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)
            payload = [
                self._xray_outbound("dup", "dup.example.com"),
                self._xray_outbound("dup", "dup.example.com"),
            ]

            with self.assertRaisesRegex(ParseError, "manual import contains duplicate profiles"):
                provider.from_text(json.dumps(payload))

            self.assertFalse(store_path.exists())
            self.assertEqual(provider.last_imported, [])

    def test_rejected_root_arrays_do_not_publish_profiles(self) -> None:
        singbox_node = {
            "type": "vless",
            "tag": "sb-1",
            "server": "sb.example.com",
            "server_port": 443,
            "uuid": "uuid-sb",
        }
        sip008 = {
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
        cases = (
            ("singbox root array", [singbox_node]),
            ("singbox outbounds in root array", [{"outbounds": [singbox_node]}]),
            (
                "singbox endpoints in root array",
                [{"endpoints": [{"type": "wireguard", "tag": "wg", "server": "wg.example.com"}]}],
            ),
            ("uri string list", ["vless://uuid@example.com:443?encryption=none"]),
            ("sip008 object", sip008),
            ("sip008 inside root array", [sip008]),
            ("empty array", []),
            ("unrelated element", [{"unrelated": True}]),
            ("unsupported xray protocol", [{"protocol": "freedom", "tag": "direct"}]),
            ("non-list outbounds element", [{"outbounds": {"protocol": "vmess"}}]),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    store_path = Path(tmp) / "profiles.json"
                    provider = self._provider(store_path)

                    with self.assertRaises(ParseError):
                        provider.from_text(json.dumps(payload))

                    self.assertFalse(store_path.exists())
                    self.assertEqual(provider.last_imported, [])


class ManualProviderStructuredRejectionTests(unittest.TestCase):
    """Task 23.7.6.5: invalid/unsupported structured input persists nothing."""

    @staticmethod
    def _provider(store_path: Path) -> ManualProvider:
        return ManualProvider(ProfileStore(store_path), rotation_prompt=lambda _profile: False)

    @staticmethod
    def _singbox_node(tag: str, host: str, port: int = 443) -> dict:
        return {
            "type": "vless",
            "tag": tag,
            "server": host,
            "server_port": port,
            "uuid": f"uuid-{tag}",
        }

    @staticmethod
    def _xray_outbound(tag: str, host: str, user_id: str | None = None) -> dict:
        user = {} if user_id is None else {"id": user_id}
        return {
            "protocol": "vmess",
            "tag": tag,
            "settings": {
                "vnext": [
                    {"address": host, "port": 443, "users": [user]}
                ]
            },
        }

    def test_invalid_structured_documents_do_not_persist_partial_profiles(self) -> None:
        good_singbox = self._singbox_node("good", "good.example.com")
        good_xray = self._xray_outbound("xr-good", "xr-good.example.com", "uuid-good")
        cases = (
            (
                "singbox outbounds with invalid port sibling",
                {
                    "outbounds": [
                        good_singbox,
                        self._singbox_node("bad-port", "bad.example.com", port=70000),
                    ]
                },
            ),
            (
                "singbox endpoints with invalid sibling",
                {
                    "outbounds": [good_singbox],
                    "endpoints": [
                        {
                            "type": "wireguard",
                            "tag": "wg-missing-key",
                            "server": "wg.example.com",
                            "server_port": 51820,
                            "public_key": "public",
                        }
                    ],
                },
            ),
            (
                "xray outbounds with missing uuid sibling",
                {
                    "outbounds": [
                        good_xray,
                        self._xray_outbound("xr-missing", "xr-missing.example.com", user_id=None),
                    ]
                },
            ),
            (
                "xray root outbound with loopback endpoint",
                self._xray_outbound("xr-loop", "127.0.0.1", "uuid-loop"),
            ),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    store_path = Path(tmp) / "profiles.json"
                    provider = self._provider(store_path)

                    with self.assertRaises(ParseError):
                        provider.preview_file(
                            self._write_payload(Path(tmp), payload)
                        )
                    with self.assertRaises(ParseError):
                        provider.from_text(json.dumps(payload))

                    self.assertFalse(store_path.exists())
                    self.assertEqual(provider.last_imported, [])

    def test_unsupported_structured_documents_publish_nothing(self) -> None:
        cases = (
            ("singbox unsupported type", {"outbounds": [{"type": "ssr", "tag": "legacy"}]}),
            (
                "singbox endpoints unsupported type",
                {"endpoints": [{"type": "tailscale", "tag": "ts"}]},
            ),
            ("xray outbounds unsupported protocol", {"outbounds": [{"protocol": "ssr", "tag": "xr"}]}),
            ("xray root unsupported protocol", {"protocol": "freedom", "tag": "direct"}),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    store_path = Path(tmp) / "profiles.json"
                    provider = self._provider(store_path)

                    with self.assertRaises(ParseError):
                        provider.from_text(json.dumps(payload))

                    self.assertFalse(store_path.exists())
                    self.assertEqual(provider.last_imported, [])

    def test_failed_structured_import_preserves_existing_store_byte_exact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "profiles.json"
            provider = self._provider(store_path)
            provider.from_uri("vless://uuid-existing@existing.example.com:443?encryption=none")
            before = store_path.read_bytes()
            imported_before = [profile.id for profile in provider.last_imported]

            invalid_singbox = json.dumps(
                {
                    "outbounds": [
                        self._singbox_node("good", "good.example.com"),
                        self._singbox_node("bad-port", "bad.example.com", port=70000),
                    ]
                }
            )
            with self.assertRaises(ParseError):
                provider.from_text(invalid_singbox)

            self.assertEqual(store_path.read_bytes(), before)
            self.assertEqual([profile.id for profile in provider.last_imported], imported_before)
            self.assertEqual(
                [profile.id for profile in ProfileStore(store_path).list()],
                ["existing.example.com"],
            )

    @staticmethod
    def _write_payload(directory: Path, payload) -> str:
        path = directory / "structured.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return str(path)


if __name__ == "__main__":
    unittest.main()
