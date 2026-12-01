import logging
import pathlib
import struct

from ccl_chromium_reader.ccl_chromium_cache import SimpleCacheHeader
from ccl_chromium_reader.ccl_chromium_extensions import ExtensionsReader


def _write_simple_cache_entry(cache_dir: pathlib.Path, filename: str, key: str) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    key_bytes = key.encode("latin-1")
    header = struct.pack(
        "<QIIII",
        SimpleCacheHeader._SIMPLE_INITIAL_MAGIC,
        5,
        len(key_bytes),
        0,
        0,
    )
    (cache_dir / filename).write_bytes(header + key_bytes)


def test_discover_extensions_from_code_cache_and_service_worker_cache(tmp_path, monkeypatch):
    profile_dir = tmp_path / "Default"
    profile_dir.mkdir()
    monkeypatch.chdir(tmp_path)

    code_cache_ext = "a" * 32
    sw_cache_ext = "b" * 32

    _write_simple_cache_entry(
        profile_dir / "Code Cache" / "js",
        "0000000000000001_0",
        f"_keychrome-extension://{code_cache_ext}/script.js\nhttps://example.com",
    )
    _write_simple_cache_entry(
        profile_dir / "Service Worker" / "ScriptCache",
        "0000000000000002_0",
        f"chrome-extension://{sw_cache_ext}/sw.js",
    )

    reader = ExtensionsReader(profile_dir)

    ext1 = reader.get_extension(code_cache_ext)
    assert ext1 is not None
    assert ext1.is_live is False
    assert set(ext1.referenced_in_locations) == {"Code Cache"}

    ext2 = reader.get_extension(sw_cache_ext)
    assert ext2 is not None
    assert ext2.is_live is False
    assert set(ext2.referenced_in_locations) == {"Service Worker Script Cache"}


def test_discover_extensions_warning_log_formats_cleanly(tmp_path, monkeypatch, caplog):
    profile_dir = tmp_path / "Default"
    profile_dir.mkdir()
    # Invalid SQLite file triggers sqlite3.DatabaseError inside the Favicons discoverer.
    (profile_dir / "Favicons").write_bytes(b"not a sqlite database")
    monkeypatch.chdir(tmp_path)

    with caplog.at_level(logging.WARNING, logger="ccl_chromium_reader.ccl_chromium_extensions"):
        ExtensionsReader(profile_dir)

    assert len(caplog.records) == 1
    message = caplog.records[0].getMessage()
    assert "Favicons" in message
