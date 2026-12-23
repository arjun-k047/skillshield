"""Read the members of an archive in memory, within fixed limits.

Nothing is written to disk. Sizes are counted as data is decompressed, never taken from
the archive's own headers, so an archive that lies about its size is still stopped.
"""

from __future__ import annotations

import gzip
import html
import io
import re
import stat
import sys
import tarfile
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, NamedTuple

# Office documents are zip archives whose text is XML.
OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx"}
_ZIP_EXTENSIONS = {".zip", ".jar"}
_TAR_EXTENSIONS = {".tar", ".tgz"}

# Limits for one archive, with every archive nested inside it counted together.
MAX_ARCHIVE_MEMBERS = 2_000
# Text takes seconds a megabyte to scan, and a few kilobytes can unpack to this much.
MAX_ARCHIVE_BYTES = 5 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 3
# The largest archive file read from disk.
MAX_ARCHIVE_FILE_BYTES = 50 * 1024 * 1024
_CHUNK_BYTES = 64 * 1024
# The longest path Linux opens. Names are repeated in findings, so they need a limit too.
_MAX_NAME_CHARS = 4096
# tarfile copies a tar's global headers for every member. Real ones have a few, if any.
_MAX_TAR_GLOBAL_HEADERS = 100
# The other methods can use far more memory than the bytes asked for, before any limit here
# applies. Office documents and ordinary zips use these two.
_ZIP_METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}

# A password-protected Office document is an OLE container holding this stream.
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OLE_ENCRYPTED_STREAM = "EncryptedPackage".encode("utf-16-le")

_READ_ERRORS = (
    OSError,
    EOFError,
    ValueError,
    OverflowError,  # a tar header can declare a size too large for a read
    LookupError,  # tarfile indexes past the end of a truncated sparse header
    RuntimeError,  # includes NotImplementedError, for a compression method Python lacks
    zipfile.BadZipFile,
    tarfile.TarError,
    zlib.error,
)


class _LimitReached(Exception):
    """A limit was hit; what was read before it is still scanned."""


class _Budget:
    """How many more bytes may be unpacked. A read that fails is charged too."""

    def __init__(self) -> None:
        self._left = MAX_ARCHIVE_BYTES

    def charge(self, size: int) -> None:
        self._left -= size
        if self._left < 0:
            raise _LimitReached(f"it unpacks to more than {MAX_ARCHIVE_BYTES // 1024**2} MB")

    def read(self, stream: IO[bytes]) -> bytes:
        self.charge(0)  # stops here if a failed read used up the budget
        chunks = []
        while True:
            try:
                chunk = stream.read(_CHUNK_BYTES)
            except _READ_ERRORS:
                # The chunk was unpacked before its checksum failed. The next read
                # stops if this was the last of the budget, so the error is still reported.
                self._left -= _CHUNK_BYTES
                raise
            if not chunk:
                return b"".join(chunks)
            self.charge(len(chunk))
            chunks.append(chunk)


class ArchiveMember(NamedTuple):
    path: str  # from the outer archive, such as "inner.zip!notes.txt"
    name: str  # in the archive that holds it, such as "notes.txt"
    archive: str  # the name of the archive that holds it
    data: bytes


@dataclass
class ArchiveContents:
    """What was read from an archive. Encrypted members and errors are named by path."""

    members: list[ArchiveMember] = field(default_factory=list)
    encrypted: list[str] = field(default_factory=list)
    # Links, and devices in a tar, which have no content of their own and are not followed.
    skipped: list[str] = field(default_factory=list)
    # Limits that stopped the read, and members that could not be read.
    limits: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def archive_kind(name: str) -> str:
    """How a file with this name is read: "office", "zip", "tar", or "" if not as an archive.

    Two names for one file are read alike only when this is the same for both.
    """
    lowered = name.lower()
    suffix = PurePosixPath(lowered).suffix
    if suffix in OFFICE_EXTENSIONS:
        return "office"
    if suffix in _ZIP_EXTENSIONS:
        return "zip"
    return "tar" if suffix in _TAR_EXTENSIONS or lowered.endswith(".tar.gz") else ""


def is_archive(name: str) -> bool:
    """Whether a file name has an extension that is opened as an archive."""
    return bool(archive_kind(name))


def has_archive_extension(name: str, extensions: set[str]) -> bool:
    """Whether an extension filter names this archive's extension, ".tar.gz" included."""
    lowered = name.lower()
    return PurePosixPath(lowered).suffix in extensions or (
        ".tar.gz" in extensions and lowered.endswith(".tar.gz")
    )


def is_archive_in(path: Path, folder: Path) -> bool:
    """Whether a scan of folder opens this file as an archive.

    A link to an archive outside the folder is not opened: a skill must not choose which
    other files on the computer are unpacked and quoted in the report.
    """
    return is_archive(path.name) and path.resolve().is_relative_to(folder.resolve())


class _Reader:
    def __init__(self) -> None:
        self.contents = ArchiveContents()
        self._members_left = MAX_ARCHIVE_MEMBERS
        self._members = _Budget()
        # A tar is counted as a whole before it is parsed, which bounds the names and other
        # metadata tarfile reads, and apart from the members then read from it.
        self._tars = _Budget()

    def read(self, data: bytes, name: str, prefix: str, depth: int) -> None:
        """Read one archive. prefix names it in member paths; it is empty for the outer one."""
        label = prefix.rstrip("!")
        if data.startswith(_OLE_MAGIC) and _OLE_ENCRYPTED_STREAM in data:
            self.contents.encrypted.append(label)
            return
        read = self._tar if archive_kind(name) == "tar" else self._zip
        members = read(data, prefix)
        try:
            for member, body in members:
                path = f"{prefix}{member}"
                if not is_archive(member):
                    self.contents.members.append(ArchiveMember(path, member, name, body))
                elif depth >= MAX_ARCHIVE_DEPTH:
                    self.contents.limits.append(
                        f"{path} is nested more than {MAX_ARCHIVE_DEPTH} archives deep"
                    )
                else:
                    self.read(body, member, f"{path}!", depth + 1)
        except _READ_ERRORS as exc:
            detail = str(exc) or type(exc).__name__
            self.contents.errors.append(f"{label}: {detail}" if label else detail)

    def _count_member(self, prefix: str, name: str) -> bool:
        """Count a member towards the limit. False if its name is too long to report."""
        if self._members_left <= 0:
            raise _LimitReached(f"it holds more than {MAX_ARCHIVE_MEMBERS} files")
        self._members_left -= 1
        if len(name) <= _MAX_NAME_CHARS:
            return True
        # Left out by itself, so a long name does not hide the members after it.
        where = f"{prefix.rstrip('!')}: " if prefix else ""
        self.contents.errors.append(
            f"{where}a file name in it is over {_MAX_NAME_CHARS} characters long"
        )
        return False

    def finish(self) -> None:
        """Report a size limit that a failed read used up when no other read came after it."""
        self._members.charge(0)
        self._tars.charge(0)

    def _zip(self, data: bytes, prefix: str) -> Iterator[tuple[str, bytes]]:
        # zipfile builds an object for every directory entry when it opens the archive, so
        # entries are counted first. An archive stored inside this one adds to the count,
        # hence the wider margin; the exact limit is applied to each member below.
        if data.count(b"PK\x01\x02") > MAX_ARCHIVE_MEMBERS * 5:
            raise _LimitReached(f"it holds more than {MAX_ARCHIVE_MEMBERS} files")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if not self._count_member(prefix, info.filename):
                    continue
                # The upper half holds Unix file modes, when a Unix system made the entry.
                if stat.S_ISLNK(info.external_attr >> 16):
                    self.contents.skipped.append(f"{prefix}{info.filename}")
                    continue
                if info.flag_bits & 0x1:
                    self.contents.encrypted.append(f"{prefix}{info.filename}")
                    continue
                if info.compress_type not in _ZIP_METHODS:
                    self.contents.errors.append(
                        f"{prefix}{info.filename}: its compression method is not supported"
                    )
                    continue
                # zipfile stops at the size the entry declares, which would hide the rest of a
                # member that declares less than it holds.
                declared, info.file_size = info.file_size, sys.maxsize
                try:
                    with archive.open(info) as stream:
                        body = self._members.read(stream)
                except _READ_ERRORS as exc:
                    # One damaged member must not hide the ones after it.
                    self.contents.errors.append(f"{prefix}{info.filename}: {exc}")
                    continue
                if len(body) != declared:
                    self.contents.errors.append(
                        f"{prefix}{info.filename}: it holds {len(body)} bytes, not {declared}"
                    )
                yield info.filename, body

    def _tar(self, data: bytes, prefix: str) -> Iterator[tuple[str, bytes]]:
        if data.startswith(b"\x1f\x8b"):
            # Unpacked here rather than by tarfile, which would decompress past the limit
            # to skip over a large member.
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                data = self._tars.read(stream)
        else:
            self._tars.charge(len(data))
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            while info := archive.next():
                archive.members.clear()  # or each one is kept until the end
                if len(archive.pax_headers) > _MAX_TAR_GLOBAL_HEADERS:
                    raise tarfile.ReadError("too many global headers")
                if info.isdir():
                    continue
                if not self._count_member(prefix, info.name):
                    continue
                stream = archive.extractfile(info) if info.isreg() else None
                if stream is None:
                    self.contents.skipped.append(f"{prefix}{info.name}")
                    continue
                yield info.name, self._members.read(stream)
            # tarfile stops without an error at a damaged header after the first one. A tar
            # ends there with zeros, or with nothing.
            if data[archive.offset : archive.offset + tarfile.BLOCKSIZE].strip(b"\0"):
                raise tarfile.ReadError("damaged header after the last file read")


def read_archive_file(path: Path) -> ArchiveContents:
    """Read an archive from disk, unless the file itself is over the size limit."""
    with path.open("rb") as stream:
        data = stream.read(MAX_ARCHIVE_FILE_BYTES + 1)
    if len(data) > MAX_ARCHIVE_FILE_BYTES:
        limit = f"it is larger than {MAX_ARCHIVE_FILE_BYTES // 1024**2} MB"
        return ArchiveContents(limits=[limit])
    return read_archive(data, path.name)


def read_archive(data: bytes, name: str) -> ArchiveContents:
    """Read every member of an archive, and of the archives inside it."""
    reader = _Reader()
    try:
        reader.read(data, name, "", 1)
        reader.finish()
    except _LimitReached as exc:
        reader.contents.limits.append(str(exc))
    return reader.contents


# Where a reader sees a new line or a gap, so the words on each side are not joined.
_LINE_END = re.compile(r"(?=</(?:\w+:)?(?:p|si|c|row|tr)>|<(?:\w+:)?(?:br|cr)\b)")
_TAB = re.compile(r"(?=<(?:\w+:)?p?tab\b)")
_MARKUP = re.compile(r"<[^<]*")
_QUOTED_OR_END = re.compile(r"\"[^\"]*\"|'[^']*'|>")
_COMMENT_OR_CDATA = re.compile(r"<!--|<!\[CDATA\[")
_RELATIONSHIP = re.compile(r"<(?:\w+:)?Relationship\s")
_ATTRIBUTE = re.compile(r"(?<![\w:])([\w:]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")


def is_office_text(member: ArchiveMember) -> bool:
    """Whether a member is a part of an Office document that office_text can read."""
    suffix = PurePosixPath(member.name.lower()).suffix
    return archive_kind(member.archive) == "office" and suffix in {".xml", ".rels"}


def _tag_end(markup: str) -> int:
    """Where the tag that markup starts with ends, or 0 if it is not closed.

    A quoted attribute value may hold a ">". One pattern for a whole tag would do the same,
    but uses over 100 bytes of memory for each character of a long one.
    """
    end = markup.find(">") + 1
    if '"' not in markup[:end] and "'" not in markup[:end]:
        return end
    return next((m.end() for m in _QUOTED_OR_END.finditer(markup) if m.group() == ">"), 0)


def _text_between_tags(xml: str) -> str:
    xml = _TAB.sub(" ", _LINE_END.sub("\n", xml))
    return html.unescape(_MARKUP.sub(lambda m: m.group()[_tag_end(m.group()) :], xml))


def _xml_text(xml: str) -> str:
    """The character data of an XML part: tags and whole comments out, CDATA kept as written."""
    text = []
    at = 0
    while opening := _COMMENT_OR_CDATA.search(xml, at):
        comment = opening.group() == "<!--"
        closing = "-->" if comment else "]]>"
        end = xml.find(closing, opening.end())
        if end < 0:
            break  # malformed: read the rest as markup rather than drop it
        text.append(_text_between_tags(xml[at : opening.start()]))
        if not comment:
            text.append(xml[opening.end() : end])
        at = end + len(closing)
    text.append(_text_between_tags(xml[at:]))
    return "".join(text)


def _outside_links(xml: str) -> str:
    """The targets a .rels part points at outside the document, one per line."""
    links = []
    for match in _MARKUP.finditer(xml):
        markup = match.group()
        if _RELATIONSHIP.match(markup):
            tag = markup[: _tag_end(markup)]
            values = {name: double or single for name, double, single in _ATTRIBUTE.findall(tag)}
            if values.get("TargetMode") == "External":
                links.append(html.unescape(values.get("Target", "")))
    return "\n".join(links)


def office_text(member: str, xml: str) -> str:
    """The text a reader of an Office document gets from one of its XML parts.

    Word splits a sentence over several tags when part of it is formatted or edited, so the
    tags are taken out rather than scanned around. A .rels part gives its outside links.
    """
    return _outside_links(xml) if member.lower().endswith(".rels") else _xml_text(xml)
