"""CLI"""

import argparse
import os
import sys

from . import __version__
from .core import Cloaker

TEXT = {"encoding": "utf-8", "errors": "surrogateescape", "newline": ""}


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="musk",
        description="Hide secrets and personal data before sharing text.")
    parser.add_argument("file", nargs="?", help="input file (default: stdin)")
    parser.add_argument("-o", "--output", help="write result to this file")
    parser.add_argument("--report", action="store_true",
                        help="print counts to stderr")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    use_stdin = args.file in (None, "-")
    if use_stdin and sys.stdin.isatty():
        parser.error("give a file or pipe some text in")
    if (args.output and not use_stdin and os.path.exists(args.output)
            and os.path.samefile(args.file, args.output)):
        parser.error("output must not be the input file")

    cloaker = Cloaker()
    source = target = None
    try:
        if use_stdin:
            sys.stdin.reconfigure(**TEXT)
            source = sys.stdin
        else:
            source = open(args.file, **TEXT)
        if args.output:
            target = open(args.output, "w", **TEXT)
        else:
            sys.stdout.reconfigure(**TEXT)
            target = sys.stdout
        for line in cloaker.clean_lines(source):
            target.write(line)
            target.flush()
    except OSError as error:
        print(f"musk: {error}", file=sys.stderr)
        return 2
    finally:
        for stream in (source, target):
            if stream not in (None, sys.stdin, sys.stdout):
                stream.close()

    if args.report:
        print(cloaker.report(), file=sys.stderr)
    return 0
