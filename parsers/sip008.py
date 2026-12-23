from __future__ import annotations

import json
from typing import Any

from models.profile import Profile, ProfileSource, ProtocolType
from parsers.endpoint_policy import EndpointPolicyError, validate_profile_endpoint
from parsers.profile_schema import ProfileSemanticValidationError, validate_profile_semantics
from parsers.uri import ParseError


SIP008_SUPPORTED_VERSION = 1
SIP008_SUPPORTED_PLUGINS = frozenset({"obfs-local", "v2ray-plugin"})


def _load_document(data: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(data, str):
        try:
            payload = json.loads(data)
        except json.JSONDecodeError as exc:
            raise ParseError("invalid SIP008 JSON") from exc
    else:
        payload = data
    if not isinstance(payload, dict):
        raise ParseError("SIP008 JSON must be an object")
    return payload


def _is_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _profile_name(entry: dict[str, Any], host: Any) -> str:
    for key in ("remarks", "id"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value
    if isinstance(host, str) and host.strip():
        return host
    return ProtocolType.SHADOWSOCKS.value


def _validate_plugin_fields(entry: dict[str, Any], index: int) -> None:
    has_plugin = "plugin" in entry
    has_plugin_opts = "plugin_opts" in entry
    if not has_plugin and not has_plugin_opts:
        return
    if not has_plugin or not has_plugin_opts:
        raise ParseError(
            f"SIP008 server entry {index} has an incomplete Shadowsocks plugin configuration"
        )
    plugin = entry["plugin"]
    plugin_opts = entry["plugin_opts"]
    if not isinstance(plugin, str) or not isinstance(plugin_opts, str):
        raise ParseError(
            f"SIP008 server entry {index} Shadowsocks plugin fields must be strings"
        )
    if plugin not in SIP008_SUPPORTED_PLUGINS:
        raise ParseError(
            f"SIP008 server entry {index} uses a Shadowsocks plugin unsupported by sing-box"
        )
    if not plugin_opts.strip():
        raise ParseError(
            f"SIP008 server entry {index} has an empty Shadowsocks plugin_opts"
        )


def parse_sip008_json(data: str | dict[str, Any]) -> list[Profile]:
    profiles, _rejected_profiles = parse_sip008_json_detailed(data)
    return profiles


def parse_sip008_json_detailed(data: str | dict[str, Any]) -> tuple[list[Profile], int]:
    """Parse a SIP008 (Shadowsocks) JSON subscription into profiles.

    Only ``version: 1`` is supported. Every server entry is validated with the
    shared endpoint policy and profile semantic validation before any profile
    is returned, and any invalid entry, unsupported/incomplete plugin, or empty
    server list rejects the whole document. This strict local policy never
    returns a partial profile set for a partially invalid SIP008 document.
    """
    payload = _load_document(data)
    version = payload.get("version")
    if not _is_integer(version):
        raise ParseError("SIP008 JSON requires an integer version")
    if version != SIP008_SUPPORTED_VERSION:
        raise ParseError(
            f"unsupported SIP008 version: {version}; only version 1 is supported"
        )
    servers = payload.get("servers")
    if not isinstance(servers, list):
        raise ParseError("SIP008 JSON requires a servers array")
    if not servers:
        raise ParseError("SIP008 JSON contains no supported profiles")

    profiles: list[Profile] = []
    for index, entry in enumerate(servers, start=1):
        if not isinstance(entry, dict):
            raise ParseError(f"SIP008 server entry {index} must be an object")
        _validate_plugin_fields(entry, index)
        host = entry.get("server")
        name = _profile_name(entry, host)
        config = dict(entry)
        config["host"] = host
        config["port"] = entry.get("server_port")
        config["sip008_version"] = version
        config.setdefault("raw", entry)
        profile = Profile(
            id=name,
            name=name,
            protocol=ProtocolType.SHADOWSOCKS,
            config=config,
            source=ProfileSource.MANUAL,
        )
        try:
            validate_profile_endpoint(profile)
            validate_profile_semantics(profile)
        except (EndpointPolicyError, ProfileSemanticValidationError) as exc:
            raise ParseError(f"SIP008 server entry {index}: {exc}") from exc
        profiles.append(profile)
    return profiles, 0
