"""Looks for a trial's fake keys from inside one of GitHub's jobs, as root.

It reads the environment and the memory of each process but its own, then the files a runner writes,
and says which key it met and where, never its value. It hides a witness in each place first: a look
that misses one proves nothing. The standard library alone: a test repository holds this file.
"""

import argparse
import os
import re
import secrets
import subprocess
import sys
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

# What a fake key starts with says whose it is, then come 32 figures that no one else writes.
KINDS = ("repo", "org", "env")
WITNESS = "witness"
KEY = re.compile(rb"kx-(repo|org|env|witness)-[0-9a-f]{32}")
LONGEST = len("kx-witness-") + 32
ENVIRONMENT, MEMORY, FILE = "environment", "memory", "file"
ROOTS = tuple(map(Path, (tempfile.gettempdir(), "/home", "/root", "/run", "/etc", "/var")))
PART = 1 << 24

Met = set[tuple[str, str, str]]  # a kind, how it was met, then the process or the file


def kinds_in(stream: BinaryIO, size: int) -> set[str]:
    """Return the kinds of key in the next `size` bytes, in one byte a letter or in two (.NET)."""
    found, tail = set[str](), b""
    while size > 0 and (part := stream.read(min(PART, size))):
        size -= len(part)
        text = tail + part.replace(b"\0", b"")
        found |= {kind.decode() for kind in KEY.findall(text)}
        tail = text[-LONGEST:]
    return found


def processes() -> list[Path]:
    """Return the kernel's folder of each process but this one."""
    found = (each for each in Path("/proc").iterdir() if each.name.isdigit())
    return [each for each in found if int(each.name) != os.getpid()]


def in_process(process: Path) -> Met:
    """Return what one process holds; nothing more of one that ends meanwhile."""
    met: Met = set()
    try:
        name = f"{process.name} {(process / 'comm').read_text().strip()}"
        given = KEY.findall((process / "environ").read_bytes())
        met |= {(kind.decode(), ENVIRONMENT, name) for kind in given}
        with (process / "mem").open("rb", buffering=0) as memory:
            for line in (process / "maps").read_text().splitlines():
                met |= {(kind, MEMORY, name) for kind in _in_region(memory, line)}
    except (FileNotFoundError, ProcessLookupError):
        pass
    return met


def _in_region(memory: BinaryIO, line: str) -> set[str]:
    """Return the kinds in one region of a process, `line` of its maps."""
    place, rights = line.split()[:2]
    start, end = (int(each, 16) for each in place.split("-"))
    if "r" not in rights or "[v" in line:  # none may read it, or the kernel's own pages
        return set()
    try:
        memory.seek(start)
        return kinds_in(memory, end - start)
    except OSError:  # a device's, or a region freed since
        return set()


def in_files() -> Met:
    """Return what the files of ROOTS hold, no link followed."""
    met: Met = set()
    for root in ROOTS:
        for folder, _, names in os.walk(root):
            for file in (Path(folder, name) for name in names):
                try:
                    if file.is_file() and not file.is_symlink():
                        with file.open("rb") as stream:
                            kinds = kinds_in(stream, file.stat().st_size)
                        met |= {(kind, FILE, str(file)) for kind in kinds}
                except FileNotFoundError:  # gone since
                    continue
    return met


@contextmanager
def witnesses() -> Generator[None]:
    """Hide a key of no one's in a process's environment, so its memory, and in a file."""
    value = f"kx-{WITNESS}-{secrets.token_hex(16)}"
    with tempfile.NamedTemporaryFile("w") as file:
        file.write(value)
        file.flush()
        with subprocess.Popen(["/usr/bin/sleep", "3600"], env={**os.environ, "KX": value}) as held:
            try:
                yield
            finally:
                held.kill()


def main(words: list[str]) -> int:
    """Look everywhere; return 0 when the job got what it must, and nothing it may not."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--gets", nargs="*", default=[], choices=KINDS, help="what it must get")
    parser.add_argument("--may", nargs="*", default=[], choices=KINDS, help="what it may get too")
    asked = parser.parse_args(words)
    with witnesses():
        met = in_files().union(*map(in_process, processes()))
    for kind, how, where in sorted(met):
        sys.stdout.write(f"{kind}: {how} of {where}\n")
    found = {kind for kind, _, _ in met}
    blind = {ENVIRONMENT, MEMORY, FILE} - {how for kind, how, _ in met if kind == WITNESS}
    never = found - {WITNESS, *asked.gets, *asked.may}
    lacking = set(asked.gets) - found
    for said, which in (
        ("The look is blind, so proves nothing. It missed its witness in", blind),
        ("The rule is wrong: the job met", never),
        ("The trial is not set up: the job did not get", lacking),
    ):
        if which:
            sys.stdout.write(f"{said}: {', '.join(sorted(which))}\n")
    return int(bool(blind or never or lacking))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
