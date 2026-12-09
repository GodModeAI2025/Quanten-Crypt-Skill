"""Read selected file bodies from a normal @electron/asar archive, without extraction."""

from dataclasses import dataclass
import json
import re
import struct
import unicodedata


MAX_HEADER = 8 * 1024 * 1024
MAX_ENTRIES = 50_000
MAX_DEPTH = 64
MAX_PATH_BYTES = 16 * 1024 * 1024
MAX_MEMBER = 1024 * 1024


class ArchiveError(ValueError):
    """A fixed diagnostic safe to include in a coverage report."""


@dataclass(frozen=True)
class Entry:
    path: str
    size: int
    kind: str


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ArchiveError("Doppelte Eigenschaft im ASAR-Index.")
        result[key] = value
    return result


def _integer(value):
    if len(value) > 20:
        raise ArchiveError("Zahlenwert im ASAR-Index außerhalb des unterstützten Bereichs.")
    return int(value)


def _invalid_constant(_):
    raise ArchiveError("Ungültiger Zahlenwert im ASAR-Index.")


def _safe_component(name):
    if not name or name in {".", ".."} or any(char in name for char in "/\\:"):
        return False
    if any(unicodedata.category(char).startswith("C") or char in "\u2028\u2029" for char in name):
        return False
    return len(name.encode("utf-8")) <= 255


class Archive:
    """The caller owns the seekable binary handle for this instance's lifetime."""

    def __init__(self, handle):
        self._handle = handle
        self._files = {}
        try:
            self._load()
        except ArchiveError:
            raise
        except (OSError, ValueError, RecursionError, struct.error, OverflowError):
            raise ArchiveError("ASAR-Index nicht lesbar oder ungültig.") from None

    def _load(self):
        end = self._handle.seek(0, 2)
        self._handle.seek(0)
        prefix = self._handle.read(16)
        # Chromium Pickles: uint32 header length, followed by one aligned UTF-8 string.
        size_field, header_size, body_size, json_size = struct.unpack("<4I", prefix)
        self._data_start = 8 + header_size
        if (size_field != 4 or header_size != 8 + ((json_size + 3) & ~3)
                or body_size != header_size - 4 or self._data_start > end or not json_size):
            raise ArchiveError("Ungültige Längenangaben im ASAR-Header.")
        if header_size > MAX_HEADER:
            raise ArchiveError("ASAR-Index überschreitet das Größenlimit.")
        encoded = self._handle.read(json_size)
        padding = self._handle.read(header_size - 8 - json_size)
        if len(encoded) != json_size or padding != bytes(header_size - 8 - json_size):
            raise ArchiveError("ASAR-Header unvollständig oder ungültig.")
        if encoded.count(b"{") + encoded.count(b"[") > MAX_ENTRIES * 4:
            raise ArchiveError("ASAR-Index überschreitet das Strukturlimit.")
        header = json.loads(encoded.decode("utf-8"), object_pairs_hook=_unique_object,
                            parse_int=_integer, parse_constant=_invalid_constant)
        if (not isinstance(header, dict) or not isinstance(header.get("files"), dict)
                or {"link", "offset", "size", "unpacked"} & header.keys()):
            raise ArchiveError("ASAR-Wurzelverzeichnis fehlt.")
        self._index(header["files"], end - self._data_start)

    def _index(self, root, available):
        entries = []
        intervals = set()
        stack = [(root, "", 1, False)]
        count = path_bytes = 0
        while stack:
            children, parent, depth, inherited_unpacked = stack.pop()
            count += len(children)
            if count > MAX_ENTRIES or depth > MAX_DEPTH:
                raise ArchiveError("ASAR-Verzeichnis überschreitet die Indexgrenzen.")
            for name, metadata in children.items():
                if not _safe_component(name) or not isinstance(metadata, dict):
                    raise ArchiveError("Ungültiger ASAR-Pfad oder Verzeichniseintrag.")
                path = parent + "/" + name if parent else name
                length = len(path.encode("utf-8"))
                path_bytes += length
                if length > 4096 or path_bytes > MAX_PATH_BYTES:
                    raise ArchiveError("ASAR-Pfadumfang überschreitet die Indexgrenzen.")
                unpacked = metadata.get("unpacked", False)
                if type(unpacked) is not bool:
                    raise ArchiveError("Ungültiger ASAR-Eintrag für ausgelagerte Dateien.")
                unpacked = unpacked or inherited_unpacked
                if "files" in metadata:
                    if not isinstance(metadata["files"], dict) or {"link", "offset", "size"} & metadata.keys():
                        raise ArchiveError("Ungültiges ASAR-Unterverzeichnis.")
                    stack.append((metadata["files"], path, depth + 1, unpacked))
                    continue
                if "link" in metadata:
                    if not isinstance(metadata["link"], str) or not metadata["link"] or {"size", "offset"} & metadata.keys():
                        raise ArchiveError("Ungültiger ASAR-Verweis.")
                    entries.append(Entry(path, 0, "link"))
                    continue
                size = metadata.get("size")
                if type(size) is not int or not 0 <= size <= 0xFFFFFFFFFFFFFFFF:
                    raise ArchiveError("Ungültige Dateigröße im ASAR-Index.")
                if unpacked:
                    if "offset" in metadata:
                        raise ArchiveError("Mehrdeutige Position einer ausgelagerten ASAR-Datei.")
                    entries.append(Entry(path, size, "unpacked"))
                    continue
                offset_text = metadata.get("offset")
                if not isinstance(offset_text, str) or not re.fullmatch(r"[0-9]{1,20}", offset_text):
                    raise ArchiveError("Ungültige Dateiposition im ASAR-Index.")
                offset = int(offset_text)
                if offset + size > available:
                    raise ArchiveError("ASAR-Datei reicht über das Ende des Archivs hinaus.")
                entry = Entry(path, size, "file")
                self._files[path] = entry, offset
                entries.append(entry)
                if size:
                    intervals.add((offset, offset + size))
        # Deduplication in @electron/asar can share exactly the same payload range.
        previous_end = 0
        for start, stop in sorted(intervals):
            if start < previous_end:
                raise ArchiveError("ASAR-Dateibereiche überschneiden sich teilweise.")
            previous_end = stop
        self.entries = tuple(sorted(entries, key=lambda entry: entry.path))

    def read(self, entry, limit=MAX_MEMBER):
        record = self._files.get(entry.path) if isinstance(entry, Entry) else None
        if record is None or record[0] is not entry:
            raise ArchiveError("Nur gepackte reguläre Einträge dieses ASAR-Index sind lesbar.")
        if type(limit) is not int or limit < 0 or entry.size > min(limit, MAX_MEMBER):
            raise ArchiveError("ASAR-Datei überschreitet das Leselimit.")
        try:
            self._handle.seek(self._data_start + record[1])
            data = self._handle.read(entry.size)
        except (OSError, ValueError, OverflowError):
            raise ArchiveError("ASAR-Datei nicht lesbar.") from None
        if len(data) != entry.size:
            raise ArchiveError("ASAR-Datei unvollständig gelesen.")
        return data
