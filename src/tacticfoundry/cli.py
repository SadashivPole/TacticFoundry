"""TacticFoundry command-line interface."""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    """Entry point for the `tacticfoundry` console script."""
    parser = argparse.ArgumentParser(
        prog="tacticfoundry",
        description="TacticFoundry Detection Engineering Platform",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"tacticfoundry {__import__('tacticfoundry').__version__}",
    )
    args = parser.parse_args(argv)
    print("TacticFoundry platform ready. No subcommands implemented yet.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
