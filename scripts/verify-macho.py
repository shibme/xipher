#!/usr/bin/env python3
"""Checks the macOS binaries in release zips without needing a Mac.

The macOS artifacts are cross-compiled on Linux, which cannot run them. This
reads the Mach-O files directly and fails on anything that would stop them from
loading on a user's machine.

Usage: scripts/verify-macho.py <folder-with-the-zips>
"""
import hashlib
import re
import struct
import sys
import zipfile
from pathlib import Path

# Oldest macOS each build supports. Keep in sync with scripts/setup-macos-cross.sh.
MIN_MACOS = {"amd64": "10.12", "arm64": "11.0"}
CPU_TYPES = {"amd64": 0x01000007, "arm64": 0x0100000C}
INSTALL_NAME = "@rpath/xipher.dylib"
SYSTEM_LIBRARIES = ("/usr/lib/", "/System/Library/")
# A function in the header of the shared library, which has to export exactly these.
DECLARATION = re.compile(r"^\w.*?\b(\w+)\(", re.MULTILINE)

# Constants from Apple's <mach-o/loader.h>.
MH_MAGIC_64, MH_EXECUTE, MH_DYLIB, PLATFORM_MACOS = 0xFEEDFACF, 2, 6, 1
LC_ID_DYLIB, LC_SEGMENT_64, LC_CODE_SIGNATURE = 0xD, 0x19, 0x1D
LC_VERSION_MIN_MACOSX, LC_BUILD_VERSION = 0x24, 0x32
LC_DYLD_INFO, LC_DYLD_EXPORTS_TRIE = (0x22, 0x80000022), 0x80000033
# LC_LOAD_DYLIB and its lazy, weak, re-export, and upward variants.
LC_LOAD_DYLIBS = (0xC, 0x20, 0x80000018, 0x8000001F, 0x80000023)
# Section types that only take up memory, and no space in the file.
ZEROFILL = (0x1, 0xC, 0x12)


class MachO:
    def __init__(self, data):
        self.data = data
        magic, self.cpu, _, self.filetype, count = struct.unpack_from("<5I", data)
        if magic != MH_MAGIC_64:
            raise ValueError(f"unexpected magic number {magic:#x}")
        self.libraries, self.exports, self.damaged = [], set(), []
        self.install_name = self.min_macos = self.signature = None
        offset = 32
        for _ in range(count):
            command, size = struct.unpack_from("<2I", data, offset)
            self._read_command(command, data[offset : offset + size])
            offset += size

    def _read_command(self, command, raw):
        def path():
            return raw[struct.unpack_from("<I", raw, 8)[0] :].split(b"\0")[0].decode()

        def version(at):
            value = struct.unpack_from("<I", raw, at)[0]
            patch = f".{value & 0xFF}" if value & 0xFF else ""
            return f"{value >> 16}.{value >> 8 & 0xFF}{patch}"

        if command == LC_SEGMENT_64:
            self._read_segment(raw)
        elif command in LC_LOAD_DYLIBS:
            self.libraries.append(path())
        elif command == LC_ID_DYLIB:
            self.install_name = path()
        elif command == LC_VERSION_MIN_MACOSX:
            self.min_macos = version(8)
        elif command == LC_BUILD_VERSION:
            platform = struct.unpack_from("<I", raw, 8)[0]
            self.min_macos = version(12) if platform == PLATFORM_MACOS else f"(platform {platform})"
        elif command == LC_CODE_SIGNATURE:
            self.signature = struct.unpack_from("<2I", raw, 8)
        elif command == LC_DYLD_EXPORTS_TRIE:
            self._read_exports(*struct.unpack_from("<2I", raw, 8))
        elif command in LC_DYLD_INFO:
            self._read_exports(*struct.unpack_from("<2I", raw, 40))

    def _read_segment(self, raw):
        """Finds parts that are cut off, or not where their address says."""

        def name(at):
            return raw[at : at + 16].rstrip(b"\0").decode()

        address, _, start, size = struct.unpack_from("<4Q", raw, 24)
        if start + size > len(self.data):
            self.damaged.append(name(8))
        for at in range(72, len(raw), 80):
            section_address, section_size, offset = struct.unpack_from("<2QI", raw, at + 32)
            if not section_size or raw[at + 64] in ZEROFILL:
                continue
            if offset - start != section_address - address or offset + section_size > start + size:
                self.damaged.append(name(at))

    def _read_exports(self, start, size):
        """Walks the prefix tree that macOS uses to look up exported symbols."""
        trie = self.data[start : start + size]

        def uleb128(at):
            value = shift = 0
            while True:
                byte = trie[at]
                value |= (byte & 0x7F) << shift
                at, shift = at + 1, shift + 7
                if byte < 0x80:
                    return value, at

        pending = [(0, "")] if trie else []
        while pending:
            at, prefix = pending.pop()
            info_size, at = uleb128(at)
            if info_size:
                self.exports.add(prefix)
            at += info_size
            children, at = trie[at], at + 1
            for _ in range(children):
                end = trie.index(b"\0", at)
                child, following = uleb128(end + 1)
                pending.append((child, prefix + trie[at:end].decode()))
                at = following

    def signature_problem(self):
        """Recomputes the page hashes that macOS checks before it runs a file."""
        start, size = self.signature
        blob = self.data[start : start + size]
        for index in range(struct.unpack_from(">I", blob, 8)[0]):
            slot, base = struct.unpack_from(">2I", blob, 12 + 8 * index)
            if slot != 0:  # Only slot 0 holds the code directory.
                continue
            hashes, _, _, pages, limit = struct.unpack_from(">5I", blob, base + 16)
            hash_size, hash_type, _, page_shift = struct.unpack_from(">4B", blob, base + 36)
            if hash_type != 2 or limit != start:
                return f"has an unexpected signature (hash type {hash_type}, covers {limit} bytes)"
            for page in range(pages):
                begin, at = page << page_shift, base + hashes + page * hash_size
                content = self.data[begin : min(begin + (1 << page_shift), limit)]
                if hashlib.sha256(content).digest() != blob[at : at + hash_size]:
                    return f"was changed after signing, at offset {begin:#x}"
            return None
        return "has a signature without a code directory"


def problems(data, arch, exports=None):
    """Checks a shared library if it gets the symbols that it has to export, and otherwise a program."""
    macho, is_library = MachO(data), exports is not None
    if macho.cpu != CPU_TYPES[arch]:
        yield f"is built for the wrong architecture (cpu type {macho.cpu:#x})"
    if macho.filetype != (MH_DYLIB if is_library else MH_EXECUTE):
        yield f"has the wrong Mach-O file type ({macho.filetype})"
    if macho.min_macos != MIN_MACOS[arch]:
        yield f"requires macOS {macho.min_macos}, expected {MIN_MACOS[arch]}"
    if macho.damaged:
        yield f"is damaged, because parts are cut off or in the wrong place: {macho.damaged}"
    for library in macho.libraries:
        if not library.startswith(SYSTEM_LIBRARIES):
            yield f"needs a library that is not part of macOS: {library}"
    if len(set(macho.libraries)) != len(macho.libraries):
        yield f"links a library twice, which macOS can refuse to load: {macho.libraries}"
    if macho.signature:
        problem = macho.signature_problem()
        if problem:
            yield problem
    elif arch == "arm64":
        yield "is unsigned, so Apple silicon will not run it"
    if is_library and macho.install_name != INSTALL_NAME:
        yield f"has install name {macho.install_name}, expected {INSTALL_NAME}"
    if is_library and macho.exports != exports:
        extra, missing = sorted(macho.exports - exports), sorted(exports - macho.exports)
        yield f"exports {len(extra)} unexpected symbols {extra[:3]}, and is missing {missing}"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify-macho.py <folder-with-the-zips>")
    archives = sorted(Path(sys.argv[1]).glob("xipher*_darwin_*.zip"))
    if not archives:
        raise SystemExit(f"no macOS archives in {sys.argv[1]}")
    failures = []
    for archive in archives:
        is_library = archive.name.startswith("xipher-shared-lib_")
        name, exports = "xipher.dylib" if is_library else "xipher", None
        with zipfile.ZipFile(archive) as zf:
            data = zf.read(name)
            if is_library:
                exports = {f"_{function}" for function in DECLARATION.findall(zf.read("xipher.h").decode())}
        try:
            found = list(problems(data, archive.stem.rsplit("_", 1)[1], exports))
        except (ValueError, IndexError, struct.error) as err:
            found = [f"is not a readable 64-bit Mach-O file: {err}"]
        failures += [f"{archive.name}: {name} {problem}" for problem in found]
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"macOS binaries ok: {len(archives)} checked")


if __name__ == "__main__":
    main()
