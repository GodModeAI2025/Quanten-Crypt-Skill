import base64
import io
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/pq-transition/scripts"))
from pqtransition import asar


def archive_bytes(header, payload=b""):
    encoded = header if isinstance(header, bytes) else json.dumps(header).encode("utf-8")
    padded = encoded + bytes(-len(encoded) % 4)
    return struct.pack("<4I", 4, len(padded) + 8, len(padded) + 4, len(encoded)) + padded + payload


class ReadLog(io.BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.ranges = []

    def read(self, size=-1):
        self.ranges.append((self.tell(), size))
        return super().read(size)


class AsarTests(unittest.TestCase):
    def test_selective_io_and_shared_payload(self):
        indexed = archive_bytes({"files": {
            "package.json": {"size": 2, "offset": "5"},
            "duplicate.json": {"size": 2, "offset": "5"},
            "src": {"files": {"index.js": {"size": 5, "offset": "0"}}},
            "empty.js": {"size": 0, "offset": "7"},
            "unpacked": {"unpacked": True, "files": {"native.node": {"size": 500}}},
            "ref": {"link": "../unexamined"},
        }})
        stream = ReadLog(indexed + b"HELLO{}")
        parsed = asar.Archive(stream)
        members = {e.path: e for e in parsed.entries}
        self.assertEqual(len(members), 6)
        self.assertTrue(all(offset + count <= len(indexed) for offset, count in stream.ranges))
        self.assertEqual(parsed.read(members["package.json"]), b"{}")
        self.assertEqual(stream.ranges[-1], (len(indexed) + 5, 2))
        self.assertEqual(parsed.read(members["duplicate.json"]), b"{}")
        self.assertEqual(parsed.read(members["empty.js"], 0), b"")
        for path, kind in [("unpacked/native.node", "unpacked"), ("ref", "link")]:
            self.assertEqual(members[path].kind, kind)
            with self.assertRaises(asar.ArchiveError):
                parsed.read(members[path])
        another = asar.Archive(io.BytesIO(indexed + b"HELLO{}"))
        with self.assertRaises(asar.ArchiveError):
            another.read(members["package.json"])

    def test_real_electron_asar_archive(self):
        # @electron/asar 4.3.0 CLI: pack input app.asar. Only the test representation
        # is compressed; the bytes passed to Archive are the original 608-byte file.
        original = zlib.decompress(base64.b64decode(
            "eNqlkk1LAzEQhhfxIMWDP2HJuWqSnWSTigdv3nsUD/mYtGvbTdmsWC397yYo1ptIBwYy"
            "k4H3nYc5r6rq6qyqLnNe5NyT0K0xkdmebI1bmQXevKTYlzp1H0hmIKckhpBwJDNCyZR0"
            "/YiLoRvfy4xZL2J+Lzf5c/74wIXME0uTlrlmjWmxlVKA9tIFxAAghbbCB+CMc69ko6lG"
            "66GxGIxmPATHZes8oHFFy66jW82/fDANDYXvXjb8dLrA8+EwJWlwZZMjhiHaAuGIgP9G"
            "API/DAynWlmvuWXUBmUVk56DbYWQljlUDrRRrfYsr6Y0lQIDo4I51iIFHuSfDE4WyAxK"
            "7ElvNlgcJzNch243vg6Y1Temy8dQIN3+gDlMcLeNw1i72KexNn16w6G+r4HfTT4B3Imw"
            "lA=="
        ))
        parsed = asar.Archive(io.BytesIO(original))
        self.assertEqual([e.path for e in parsed.entries], ["package.json", "src/probe.js"])
        self.assertEqual(json.loads(parsed.read(parsed.entries[0]))["main"], "src/probe.js")
        self.assertEqual(parsed.read(parsed.entries[1]), b"export const answer = 42;\n")

    def test_invalid_framing_and_json(self):
        valid = archive_bytes({"files": {}})
        variants = [valid[:11], valid[:-1], archive_bytes(b'{"files":{},"files":{}}'),
                    archive_bytes({"files": {}, "link": "an-alternate-root"}),
                    archive_bytes(b'{"files":[] }'), archive_bytes(b'{"files":42}'),
                    archive_bytes(b"\xff"), archive_bytes(b"null")]
        for offset in (0, 4, 8, 12):
            bad = bytearray(valid)
            bad[offset:offset + 4] = struct.pack("<I", 12345678)
            variants.append(bytes(bad))
        for bad in variants:
            with self.subTest(length=len(bad)), self.assertRaises(asar.ArchiveError):
                asar.Archive(io.BytesIO(bad))

    def test_path_type_and_range_validation(self):
        for name in ("", ".", "..", "a/b", "a\\b", "C:x", "\0", "b\n", "\u202e", "\ud800"):
            content = archive_bytes({"files": {name: {"size": 0, "offset": "0"}}})
            with self.subTest(name=repr(name)), self.assertRaises(asar.ArchiveError):
                asar.Archive(io.BytesIO(content))
        for bad in ({"offset": "1", "size": 3}, {"offset": "-1", "size": 0},
                    {"offset": "+0", "size": 1}, {"offset": "0", "size": True},
                    {"offset": "0", "size": -1}, {"offset": "0", "size": 0.1},
                    {"unpacked": True}, {"unpacked": True, "offset": "0", "size": 1},
                    {"link": 3}, {"files": [], "link": "a"}, {"files": {}, "size": 0}):
            content = archive_bytes({"files": {"NOT-FOR-DIAGNOSTICS": bad}}, b"abc")
            with self.subTest(metadata=bad), self.assertRaises(asar.ArchiveError) as error:
                asar.Archive(io.BytesIO(content))
            self.assertNotIn("NOT-FOR-DIAGNOSTICS", str(error.exception))
        overlap = {"files": {"a": {"size": 2, "offset": "0"}, "b": {"size": 2, "offset": "1"}}}
        with self.assertRaises(asar.ArchiveError):
            asar.Archive(io.BytesIO(archive_bytes(overlap, b"abc")))

    def test_budget_and_short_read(self):
        meta = {"files": {"d": {"files": {"f": {"size": 3, "offset": "0"}}}}}
        packed = archive_bytes(meta, b"abc")
        for limit in ("MAX_HEADER", "MAX_ENTRIES", "MAX_DEPTH", "MAX_PATH_BYTES"):
            with self.subTest(limit=limit), patch.object(asar, limit, 1), self.assertRaises(asar.ArchiveError):
                asar.Archive(io.BytesIO(packed))
        stream = ReadLog(packed)
        parsed = asar.Archive(stream)
        entry = parsed.entries[0]
        before = len(stream.ranges)
        with self.assertRaises(asar.ArchiveError):
            parsed.read(entry, limit=2)
        self.assertEqual(len(stream.ranges), before)
        stream.truncate(len(packed) - 1)
        with self.assertRaises(asar.ArchiveError):
            parsed.read(entry)
