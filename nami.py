#!/usr/bin/env python3
"""Python entry point for the same command language as ./nami."""
import sys

from modules.console import console


def main():
    return console(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
