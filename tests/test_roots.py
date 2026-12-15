"""Roots sandbox tests — unified with Filesystem Pro (docs/ROOTS-CONTRACT.md).

No network calls. Filesystem tests use tmp_path fixtures; the roots manager
policy is replaced per-test (never the module singleton's internals directly).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from core.roots import (
    RootsManager,
    RootsPolicy,
    cached_realpath,
    load_roots_config_file,
    parse_root_uri,
    resolve_roots_policy,
)


def make_manager(**policy_kwargs) -> RootsManager:
    return RootsManager(RootsPolicy(**policy_kwargs))


class TestParseRootUri:
    def test_parses_file_uris_and_rejects_other_schemes(self):
        assert parse_root_uri("file:///tmp/x") == "/tmp/x"
        assert parse_root_uri("http://example.com") is None
        assert parse_root_uri("not-a-uri") is None
        assert parse_root_uri("file://") is None

    def test_rejects_non_string(self):
        assert parse_root_uri(None) is None
        assert parse_root_uri(123) is None

    def test_accepts_pydantic_url_objects(self):
        class FakeFileUrl:
            def __init__(self, s: str) -> None:
                self._s = s

            def __str__(self) -> str:
                return self._s

        assert parse_root_uri(FakeFileUrl("file:///tmp/x")) == "/tmp/x"
        assert parse_root_uri(FakeFileUrl("http://example.com")) is None


class TestResolveRootsPolicy:
    def test_defaults_are_fail_closed(self):
        policy = resolve_roots_policy({}, None)
        assert policy == RootsPolicy()

    def test_mcp_allowed_roots_splits_and_expands_tilde(self):
        policy = resolve_roots_policy({"MCP_ALLOWED_ROOTS": "/a:~/b"}, None)
        assert policy.allowed_roots == ["/a", os.path.expanduser("~/b")]

    def test_primary_env_wins_over_legacy_alias(self):
        policy = resolve_roots_policy({"MCP_ALLOWED_ROOTS": "/p", "BACKUP_ALLOWED_ROOTS": "/legacy"}, None)
        assert policy.allowed_roots == ["/p"]

    def test_legacy_star_disables_the_sandbox(self):
        policy = resolve_roots_policy({"BACKUP_ALLOWED_ROOTS": "*"}, None)
        assert policy.is_unrestricted is True

    def test_mcp_roots_restriction_switch(self):
        assert resolve_roots_policy({"MCP_ROOTS_RESTRICTION": "false"}, None).is_unrestricted is True
        assert resolve_roots_policy({"MCP_ROOTS_RESTRICTION": "true"}, None).is_unrestricted is False
        assert resolve_roots_policy({"MCP_ROOTS_RESTRICTION": "maybe"}, None).is_unrestricted is False

    def test_config_file_sets_roots_and_security(self):
        file_config = {
            "roots": {"enabled": False, "allowedRoots": ["/from-file"]},
            "security": {"denyPaths": ["**/.env"], "unrestrictedAck": True, "logOutsideCwd": False},
        }
        policy = resolve_roots_policy({}, file_config)
        assert policy.is_unrestricted is True
        assert policy.allowed_roots == ["/from-file"]
        assert policy.deny_paths == ["**/.env"]
        assert policy.unrestricted_ack is True
        assert policy.log_outside_cwd is False

    def test_env_overrides_config_file(self):
        file_config = {"roots": {"enabled": False, "allowedRoots": ["/from-file"]}, "security": {"unrestrictedAck": True}}
        policy = resolve_roots_policy({"MCP_ROOTS_RESTRICTION": "true", "MCP_ALLOWED_ROOTS": "/from-env"}, file_config)
        assert policy.is_unrestricted is False
        assert policy.allowed_roots == ["/from-env"]
        assert policy.unrestricted_ack is True

    def test_ignores_invalid_config_file_shapes(self):
        file_config = {"roots": {"allowedRoots": "not-an-array"}, "security": {"denyPaths": 42}}
        policy = resolve_roots_policy({}, file_config)
        assert policy.allowed_roots == []
        assert policy.deny_paths == []

    def test_mcp_deny_paths_and_ack_from_env(self):
        policy = resolve_roots_policy({"MCP_DENY_PATHS": " **/.env , /secret ", "MCP_UNRESTRICTED_ACK": "true"}, None)
        assert policy.deny_paths == ["**/.env", "/secret"]
        assert policy.unrestricted_ack is True


class TestLoadRootsConfigFile:
    def test_loads_valid_file(self, tmp_path):
        config_file = tmp_path / "policy.json"
        config_file.write_text(json.dumps({"roots": {"allowedRoots": ["/x"]}}))
        assert load_roots_config_file(str(config_file)) == {"roots": {"allowedRoots": ["/x"]}}

    def test_none_and_missing_and_broken_return_none(self, tmp_path):
        assert load_roots_config_file(None) is None
        assert load_roots_config_file(str(tmp_path / "missing.json")) is None
        broken = tmp_path / "broken.json"
        broken.write_text("{not json")
        assert load_roots_config_file(str(broken)) is None

    def test_non_object_and_bad_sections_are_ignored(self, tmp_path):
        as_list = tmp_path / "list.json"
        as_list.write_text("[1, 2]")
        assert load_roots_config_file(str(as_list)) is None
        bad_section = tmp_path / "bad.json"
        bad_section.write_text(json.dumps({"roots": "nope", "security": {"denyPaths": []}}))
        loaded = load_roots_config_file(str(bad_section))
        assert loaded == {"security": {"denyPaths": []}}


class TestRootsManager:
    def test_configured_roots_allow_inside_deny_outside(self, tmp_path):
        inside = tmp_path / "inside"
        outside = tmp_path / "outside"
        inside.mkdir()
        outside.mkdir()
        manager = make_manager(allowed_roots=[str(inside)])
        manager.set_roots([])
        assert manager.is_restricted() is True
        assert manager.is_path_allowed(str(inside / "a.txt")) is True
        assert manager.is_path_allowed(str(outside / "b.txt")) is False

    def test_is_boundary_aware(self, tmp_path):
        root = tmp_path / "inside"
        root.mkdir()
        manager = make_manager(allowed_roots=[str(root)])
        manager.set_roots([])
        assert manager.is_path_allowed(str(tmp_path / "inside-sibling")) is False

    def test_client_roots_union_configured(self, tmp_path):
        inside = tmp_path / "inside"
        outside = tmp_path / "outside"
        inside.mkdir()
        outside.mkdir()
        manager = make_manager(allowed_roots=[str(inside)])
        manager.set_roots([f"file://{outside}"])
        assert manager.is_path_allowed(str(inside / "a.txt")) is True
        assert manager.is_path_allowed(str(outside / "b.txt")) is True
        described = dict(manager.describe_roots())
        assert described[str(outside)] == "client"
        assert described[str(inside)] == "configured"

    def test_symlink_escape_is_denied(self, tmp_path):
        inside = tmp_path / "inside"
        outside = tmp_path / "outside"
        inside.mkdir()
        outside.mkdir()
        link = inside / "escape"
        link.symlink_to(outside)
        manager = make_manager(allowed_roots=[str(inside)])
        manager.set_roots([])
        assert manager.is_path_allowed(str(link / "file.txt")) is False

    def test_fail_closed_denies_all_without_any_roots(self, tmp_path):
        manager = make_manager()
        manager.set_roots([])
        assert manager.is_restricted() is True
        assert manager.effective_roots() == []
        assert manager.is_path_allowed(str(tmp_path)) is False

    def test_unrestricted_allows_everything(self, tmp_path):
        manager = make_manager(is_unrestricted=True)
        manager.set_roots([])
        assert manager.is_path_allowed(str(tmp_path)) is True
        assert manager.is_restricted() is False

    def test_refresh_from_client_sets_and_fails_closed(self):
        manager = make_manager(allowed_roots=["/cfg"])

        class FakeSession:
            def __init__(self, roots):
                self._roots = roots

            async def list_roots(self):
                return type("R", (), {"roots": [type("Root", (), {"uri": u}) for u in self._roots]})()

        import asyncio

        asyncio.run(manager.refresh_from_client(FakeSession(["file:///c1", "file:///c2"])))
        assert manager.effective_roots() == ["/c1", "/c2", "/cfg"]
        assert manager.has_client_roots() is True

        asyncio.run(manager.refresh_from_client(FakeSession([])))
        assert manager.effective_roots() == ["/cfg"]
        assert manager.has_client_roots() is False

        class BrokenSession:
            async def list_roots(self):
                raise RuntimeError("no roots support")

        asyncio.run(manager.refresh_from_client(BrokenSession()))
        assert manager.effective_roots() == ["/cfg"]

    def test_destructive_guard_matrix(self):
        manager = make_manager()  # sandboxed
        manager.assert_destructive_allowed("delete_backup")
        unrestricted = make_manager(is_unrestricted=True)
        with pytest.raises(ValueError, match="MCP_UNRESTRICTED_ACK"):
            unrestricted.assert_destructive_allowed("delete_backup")
        acknowledged = make_manager(is_unrestricted=True, unrestricted_ack=True)
        acknowledged.assert_destructive_allowed("delete_backup")


class TestDenyPaths:
    def test_denies_globs_in_every_mode(self, tmp_path):
        manager = make_manager(deny_paths=["**/.env"], is_unrestricted=True)
        assert manager.is_path_denied(str(tmp_path / ".env")) is True
        assert manager.is_path_denied(str(tmp_path / ".envrc")) is False
        empty = make_manager()
        assert empty.is_path_denied(str(tmp_path / ".env")) is False


class TestValidateDirectoryIntegration:
    def test_validate_directory_enforces_roots(self, tmp_path, monkeypatch):
        from core.validation import validate_directory

        outside = tmp_path / "outside"
        outside.mkdir()
        manager = make_manager(allowed_roots=[str(tmp_path / "inside")])
        manager.set_roots([])
        monkeypatch.setattr("core.validation.roots_manager", manager)
        with pytest.raises(ValueError, match="outside allowed roots"):
            validate_directory(str(outside))

        unrestricted = make_manager(is_unrestricted=True)
        monkeypatch.setattr("core.validation.roots_manager", unrestricted)
        assert validate_directory(str(outside)) == str(outside.resolve())

    def test_validate_directory_enforces_deny_list(self, tmp_path, monkeypatch):
        from core.validation import validate_directory

        target = tmp_path / "secrets"
        target.mkdir()
        manager = make_manager(deny_paths=[f"{tmp_path}/**"])
        monkeypatch.setattr("core.validation.roots_manager", manager)
        with pytest.raises(ValueError, match="denied by policy"):
            validate_directory(str(target))


class TestCachedRealpath:
    def test_resolves_symlinks_and_caches(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        link.symlink_to(real)
        first = cached_realpath(str(link))
        assert first == str(real)
        assert cached_realpath(str(link)) == first
