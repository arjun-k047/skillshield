"""Read the members of an archive in memory, within fixed limits.

Nothing is written to disk. Sizes are counted as data is decompressed, never taken from
the archive's own headers, so an archive that lies about its size is still stopped.
"""

from __future__ import annotations

import gzip
import html
import io
import re
import tarfile
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import IO, NamedTuple

try:
    from lzma import LZMAError
except ImportError:  # a Python built without lzma; zipfile then refuses such members
    LZMAError = OSError  # type: ignore[misc,assignment]

# Office documents are zip archives whose text is XML.
OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx"}
_ZIP_EXTENSIONS = {".zip", ".jar"} | OFFICE_EXTENSIONS
_TAR_EXTENSIONS = {".tar", ".tgz"}

# Limits for one archive, with every archive nested inside it counted together.
MAX_ARCHIVE_MEMBERS = 2_000
MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 3

# A password-protected Office document is an OLE container holding this stream.
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OLE_ENCRYPTED_STREAM = "EncryptedPackage".encode("utf-16-le")

_READ_ERRORS = (
    OSError,
    EOFError,
    ValueError,
    RuntimeError,  # includes NotImplementedError, for a compression method Python lacks
    zipfile.BadZipFile,
    tarfile.TarError,
    zlib.error,
    LZMAError,
    MemoryError,  # an lzma member can ask for a huge dictionary
)


class _LimitReached(Exception):
    """A limit was hit; what was read before it is still scanned."""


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
    # Limits that stopped the read, and members that could not be read.
    limits: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def is_archive(name: str) -> bool:
    """Whether a file name has an extension that is opened as an archive."""
    lowered = name.lower()
    suffix = PurePosixPath(lowered).suffix
    return suffix in _ZIP_EXTENSIONS | _TAR_EXTENSIONS or lowered.endswith(".tar.gz")


class _Reader:
    def __init__(self) -> None:
        self.contents = ArchiveContents()
        self._members_left = MAX_ARCHIVE_MEMBERS
        self._bytes_left = MAX_ARCHIVE_BYTES
        # Unpacked .tar.gz streams are counted apart from the members then read from them.
        self._stream_bytes_left = MAX_ARCHIVE_BYTES

    def read(self, data: bytes, name: str, prefix: str, depth: int) -> None:
        """Read one archive. prefix names it in member paths; it is empty for the outer one."""
        label = prefix.rstrip("!")
        if data.startswith(_OLE_MAGIC) and _OLE_ENCRYPTED_STREAM in data:
            self.contents.encrypted.append(label)
            return
        suffix = PurePosixPath(name.lower()).suffix
        members = self._zip(data, prefix) if suffix in _ZIP_EXTENSIONS else self._tar(data)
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

    def _count_member(self) -> None:
        if self._members_left <= 0:
            raise _LimitReached(f"it holds more than {MAX_ARCHIVE_MEMBERS} files")
        self._members_left -= 1

    @staticmethod
    def _bounded(stream: IO[bytes], limit: int) -> bytes:
        body = stream.read(limit + 1)
        if len(body) > limit:
            raise _LimitReached(f"it unpacks to more than {MAX_ARCHIVE_BYTES // 1024**2} MB")
        return body

    def _take(self, stream: IO[bytes]) -> bytes:
        body = self._bounded(stream, self._bytes_left)
        self._bytes_left -= len(body)
        return body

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
                self._count_member()
                if info.flag_bits & 0x1:
                    self.contents.encrypted.append(f"{prefix}{info.filename}")
                    continue
                try:
                    with archive.open(info) as stream:
                        body = self._take(stream)
                except _READ_ERRORS as exc:
                    # One damaged member must not hide the ones after it.
                    self.contents.errors.append(f"{prefix}{info.filename}: {exc}")
                    continue
                yield info.filename, body

    def _tar(self, data: bytes) -> Iterator[tuple[str, bytes]]:
        if data.startswith(b"\x1f\x8b"):
            # Unpacked here rather than by tarfile, which would decompress past the limit
            # to skip over a large member.
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                data = self._bounded(stream, self._stream_bytes_left)
            self._stream_bytes_left -= len(data)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for info in archive:
                if info.isdir():
                    continue
                self._count_member()
                # A link or a device has no content of its own.
                stream = archive.extractfile(info) if info.isreg() else None
                if stream is not None:
                    yield info.name, self._take(stream)


def read_archive(data: bytes, name: str) -> ArchiveContents:
    """Read every member of an archive, and of the archives inside it."""
    reader = _Reader()
    try:
        reader.read(data, name, "", 1)
    except _LimitReached as exc:
        reader.contents.limits.append(str(exc))
    return reader.contents


_PARAGRAPH_END = re.compile(r"</(?:\w+:)?(?:p|si|row|tr)>|<(?:\w+:)?br\b[^<>]*>")
_XML_TAG = re.compile(r"<[^<>]*>")
_EXTERNAL_LINK = re.compile(r"<Relationship\b[^<>]*>")
_LINK_TARGET = re.compile(r"\bTarget\s*=\s*[\"']([^\"']*)")


def is_office_text(member: ArchiveMember) -> bool:
    """Whether a member is a part of an Office document that office_text can read."""
    return PurePosixPath(member.archive.lower()).suffix in OFFICE_EXTENSIONS and PurePosixPath(
        member.name.lower()
    ).suffix in {".xml", ".rels"}


def office_text(member: str, xml: str) -> str:
    """The text a reader of an Office document gets from one of its XML parts.

    Word splits a sentence over several tags when part of it is formatted or edited, so the
    tags are taken out rather than scanned around. A .rels part gives its outside links.
    """
    if member.lower().endswith(".rels"):
        links = [tag for tag in _EXTERNAL_LINK.findall(xml) if "External" in tag]
        return html.unescape("\n".join(t for tag in links for t in _LINK_TARGET.findall(tag)))
    return html.unescape(_XML_TAG.sub("", _PARAGRAPH_END.sub("\n", xml)))
