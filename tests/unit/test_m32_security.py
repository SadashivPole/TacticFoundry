"""Unit tests for M3.2 security features — no database required."""

from __future__ import annotations

import pytest

from tacticfoundry.auth.rate_limiter import (
    BUCKET_TYPE_IP,
    BUCKET_TYPE_ACCOUNT,
    BUCKET_TYPE_IP_ACCOUNT,
    _bucket_key,
    _hash_identifier,
)
from tacticfoundry.auth.service import (
    compute_csrf_token_digest,
    compute_secret_digest,
    generate_csrf_token,
    hash_password,
    rotate_sessions_on_pepper_change,
    validate_csrf_token,
    verify_password,
)
from tacticfoundry.core.config import settings
from tacticfoundry.core.permissions import (
    get_seed_permissions_for_role,
    has_permission,
    list_all_permissions,
    list_roles,
)


def test_hash_password_produces_different_hashes() -> None:
    h1 = hash_password("secret123")
    h2 = hash_password("secret123")
    assert h1 != h2


def test_verify_password_correct() -> None:
    h = hash_password("secret123")
    assert verify_password("secret123", h) is True


def test_verify_password_wrong() -> None:
    h = hash_password("secret123")
    assert verify_password("wrong", h) is False


def test_validate_password_strength() -> None:
    from tacticfoundry.auth.service import validate_password_strength
    assert validate_password_strength("Str0ng!Pass") is True
    assert validate_password_strength("short") is False
    assert validate_password_strength("x" * 129) is False


def test_compute_secret_digest_deterministic() -> None:
    d1 = compute_secret_digest("mysecret")
    d2 = compute_secret_digest("mysecret")
    assert d1 == d2
    assert len(d1) == 64  # HMAC-SHA256 hex


def test_compute_secret_digest_different_secrets() -> None:
    assert compute_secret_digest("secret1") != compute_secret_digest("secret2")


def test_generate_csrf_token_unpredictable() -> None:
    t1 = generate_csrf_token()
    t2 = generate_csrf_token()
    assert t1 != t2
    assert len(t1) > 20


def test_compute_csrf_token_digest_deterministic() -> None:
    assert compute_csrf_token_digest("mytoken") == compute_csrf_token_digest("mytoken")
    assert len(compute_csrf_token_digest("mytoken")) == 64
    assert compute_csrf_token_digest("token1") != compute_csrf_token_digest("token2")


def test_hash_identifier_deterministic() -> None:
    assert _hash_identifier(settings.rate_limit_key, "ip:user") == _hash_identifier(settings.rate_limit_key, "ip:user")
    assert len(_hash_identifier(settings.rate_limit_key, "ip:user")) == 64


def test_hash_identifier_different_inputs() -> None:
    assert _hash_identifier(settings.rate_limit_key, "ip1:user1") != _hash_identifier(settings.rate_limit_key, "ip1:user2")


def test_bucket_key_format() -> None:
    key = _bucket_key(BUCKET_TYPE_IP, "192.168.1.1")
    assert key.startswith("ip:")


def test_rate_limit_settings() -> None:
    assert settings.login_rate_limit_attempts == 5
    assert settings.login_rate_limit_window_seconds == 900
    assert settings.login_rate_limit_block_seconds == 900


def test_session_token_version_default() -> None:
    assert settings.session_token_version == 1


def test_rotate_sessions_on_pepper_change_mock() -> None:
    from unittest.mock import MagicMock

    mock_db = MagicMock()
    mock_session1 = MagicMock()
    mock_session1.is_revoked = False
    mock_session2 = MagicMock()
    mock_session2.is_revoked = False
    mock_db.query.return_value.filter.return_value.all.return_value = [
        mock_session1, mock_session2
    ]

    count = rotate_sessions_on_pepper_change(mock_db, 2)
    assert count == 2
    assert mock_session1.token_version == 2
    assert mock_session2.token_version == 2
    mock_db.commit.assert_called()


def test_has_permission_deny_by_default() -> None:
    assert has_permission("nonexistent_role", "detection:create") is False


def test_platform_admin_has_all_permissions() -> None:
    all_perms = set(list_all_permissions().keys())
    admin_perms = get_seed_permissions_for_role("platform_admin")
    assert all_perms.issubset(admin_perms)


def test_read_only_auditor_cannot_write() -> None:
    auditor_perms = get_seed_permissions_for_role("read_only_auditor")
    assert "detection:create" not in auditor_perms
    assert "user:create" not in auditor_perms
    assert "alert:read" in auditor_perms


def test_soc_l1_analyst_limited() -> None:
    l1 = get_seed_permissions_for_role("soc_l1_analyst")
    assert "detection:approve" not in l1
    assert "incident:close" not in l1
    assert "alert:read" in l1


def test_role_list_complete() -> None:
    roles = list_roles()
    for expected in [
        "platform_admin", "security_admin", "detection_engineer",
        "soc_l1_analyst", "soc_l2_analyst", "soc_l3_analyst",
        "threat_hunter", "incident_responder", "read_only_auditor",
    ]:
        assert expected in roles
