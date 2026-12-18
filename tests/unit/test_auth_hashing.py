"""Unit tests for password hashing and verification (no database required)."""

from tacticfoundry.auth.service import hash_password, verify_password


def test_hash_password_produces_different_hashes() -> None:
    """Same password should hash differently due to Argon2id salt."""
    h1 = hash_password("secret123")
    h2 = hash_password("secret123")
    assert h1 != h2


def test_verify_password_correct() -> None:
    """A correct password verifies against its hash."""
    h = hash_password("secret123")
    assert verify_password("secret123", h) is True


def test_verify_password_wrong() -> None:
    """A wrong password must not verify."""
    h = hash_password("secret123")
    assert verify_password("wrong", h) is False


def test_verify_password_never_plaintext() -> None:
    """The hash must never equal the plaintext password."""
    h = hash_password("secret123")
    assert h != "secret123"
