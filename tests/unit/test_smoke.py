"""Smoke tests to verify the package imports and CLI runs."""

from tacticfoundry import __version__


def test_version_is_set() -> None:
    assert __version__ == "0.1.0"


def test_cli_runs(capsys) -> None:
    from tacticfoundry.cli import main

    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    captured = capsys.readouterr()
    assert "tacticfoundry 0.1.0" in captured.out
