import pathlib
import re
import tempfile
import types
import unittest
from unittest import mock

from ccl_chromium_reader import ccl_chromium_localstorage as localstorage
from ccl_chromium_reader.storage_formats import ccl_leveldb


def _record(user_key: bytes, value: bytes, seq: int):
    return types.SimpleNamespace(
        user_key=user_key, value=value, seq=seq, state=ccl_leveldb.KeyState.Live, origin_file="000003.log")


class MissingKeyTests(unittest.TestCase):
    def setUp(self):
        records = [
            # a storage key which only has metadata (no records left)
            _record(b"META:https://empty.example", b"\x08\x01\x10\x00", 1),
            _record(b"_https://a.example\x00\x01token", b"\x01abc", 2),
            _record(b"_https://b.example\x00\x01theme", b"\x01dark", 3),
        ]
        raw_db = types.SimpleNamespace(iterate_records_raw=lambda: iter(records), close=lambda: None)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(ccl_leveldb, "RawLevelDb", return_value=raw_db):
            self.db = localstorage.LocalStoreDb(pathlib.Path(tmp))

    def test_storage_key_without_records(self):
        self.assertEqual([], list(self.db.iter_script_keys("https://empty.example")))
        self.assertNotIn(("https://empty.example", "token"), self.db)
        self.assertEqual([], list(self.db.iter_records_for_storage_key("https://empty.example")))
        self.assertEqual(2, len(list(self.db.iter_records_for_storage_key(re.compile("example")))))

    def test_script_key_missing_from_some_matched_storage_keys(self):
        found = self.db.iter_records_for_script_key(re.compile("example"), "token")
        self.assertEqual(["abc"], [x.value for x in found])
        found = self.db.iter_records_for_script_key(re.compile("example"), re.compile("theme"))
        self.assertEqual(["dark"], [x.value for x in found])

    def test_no_result_without_raising(self):
        for storage_key, script_key in (("https://a.example", "nope"), (re.compile("example"), "nope")):
            self.assertEqual([], list(self.db.iter_records_for_script_key(
                storage_key, script_key, raise_on_no_result=False)))
            with self.assertRaises(KeyError):
                list(self.db.iter_records_for_script_key(storage_key, script_key))


if __name__ == "__main__":
    unittest.main()
