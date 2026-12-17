"""Minimal hierarchical parser for Cisco IOS-style configurations.

Top-level (unindented) lines become Blocks; every indented line that follows is
attached to the most recent top-level block as a child. That is deliberately
flat: nested sub-modes such as BGP address-families are treated as children of
`router bgp`, which is all the rules need.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Block:
    text: str
    lineno: int
    children: list["Block"] = field(default_factory=list)

    def child_matches(self, pattern: str) -> list[tuple["Block", re.Match]]:
        out = []
        for c in self.children:
            m = re.match(pattern, c.text)
            if m:
                out.append((c, m))
        return out

    def has_child(self, pattern: str) -> bool:
        return bool(self.child_matches(pattern))


class Config:
    def __init__(self, text: str, name: str = "device"):
        self.name = name
        self.blocks = self._parse(text)

    @staticmethod
    def _parse(text: str) -> list[Block]:
        blocks: list[Block] = []
        current: Block | None = None
        banner_delim: str | None = None

        for lineno, raw in enumerate(text.splitlines(), start=1):
            # Swallow multi-line banner bodies so their text isn't parsed as config.
            if banner_delim:
                if banner_delim in raw:
                    banner_delim = None
                continue

            stripped = raw.strip()
            if not stripped:
                continue
            if stripped.startswith("!"):
                if not raw[0].isspace():
                    current = None  # '!' separators end the current sub-mode
                continue

            if raw[0].isspace() and current is not None:
                current.children.append(Block(stripped, lineno))
                continue

            current = Block(stripped, lineno)
            blocks.append(current)

            # Detect the start of a multi-line banner: "banner motd ^C"
            m = re.match(r"banner\s+\S+\s+(\S+)", stripped)
            if m:
                token = m.group(1)
                delim = "^C" if token.startswith("^C") else token[0]
                after_open = stripped[m.start(1) + len(delim):]
                if delim not in after_open:
                    banner_delim = delim  # closing delimiter is on a later line

        return blocks

    # -- query helpers -------------------------------------------------
    def find(self, pattern: str) -> list[Block]:
        return [b for b in self.blocks if re.match(pattern, b.text)]

    def has(self, pattern: str) -> bool:
        return bool(self.find(pattern))

    @classmethod
    def from_file(cls, path: str) -> "Config":
        import os

        with open(path, "r", errors="replace") as fh:
            return cls(fh.read(), name=os.path.splitext(os.path.basename(path))[0])