import struct

from pqreadiness.detect import binary
from pqreadiness.detect.source import scan_path


def test_oid_roundtrip():
    for dotted in binary.OID_STRINGS:
        assert binary.decode_oid(binary.encode_oid(dotted)) == dotted


def test_encode_oid_known_bytes():
    assert binary.encode_oid("1.2.840.113549.1.1.1") == bytes.fromhex("06092a864886f70d010101")


def test_scan_binary_finds_der_oid():
    data = b"\x7fELF" + b"\x00" * 20 + binary.encode_oid("1.2.840.113549.1.1.5") + b"\x00" * 8
    labels = {info.label for info, _, _ in binary.scan_binary("lib.so", data)}
    assert "SHA-1" in labels


def test_scan_binary_finds_strings():
    data = b"\x00\x00MD5_Init\x00\x00EVP_des_cbc\x00\x00TLSv1_0_method\x00"
    labels = {info.label for info, _, _ in binary.scan_binary("lib.so", data)}
    assert {"MD5", "DES", "TLS 1.0"} <= labels


def test_scan_binary_ignores_plain_text():
    data = b"this library talks about hashing but nothing more"
    assert binary.scan_binary("readme.bin", data) == []


def test_scan_binary_deduplicates_per_key():
    data = binary.encode_oid("1.2.840.113549.1.1.5") * 3
    found = binary.scan_binary("lib.so", data)
    assert len([info for info, _, _ in found if info.label == "SHA-1"]) == 1


def test_scan_path_reads_binary_file(tmp_path):
    target = tmp_path / "libcrypto.so"
    blob = b"\x7fELF\x02\x01\x01\x00" + struct.pack("<I", 0) + binary.encode_oid("1.2.840.113549.1.1.4")
    blob += b"\x00" * 16 + b"RC4_set_key\x00"
    target.write_bytes(blob)
    result = scan_path(target)
    labels = {asset.algorithm.label for asset in result.assets}
    assert {"MD5", "RC4"} <= labels
    assert all(asset.surface == "binary" for asset in result.assets)


def test_binary_detection_by_null_bytes_and_extension(tmp_path):
    blob = tmp_path / "data.bin"
    blob.write_bytes(b"abc\x00def")
    assert binary.is_binary(blob)
    text = tmp_path / "notes.txt"
    text.write_text("plain text")
    assert not binary.is_binary(text)
    empty = tmp_path / "empty.so"
    empty.write_bytes(b"")
    assert binary.is_binary(empty)


def test_scan_path_skips_documents_and_archives(tmp_path):
    payload = b"%PDF-1.7\n" + b"\x00" * 16 + b"RC4 stream cipher\ndes\n" + b"\x00" * 16
    (tmp_path / "manual.pdf").write_bytes(payload)
    (tmp_path / "notes.docx").write_bytes(payload)
    (tmp_path / "libcrypto.so").write_bytes(b"\x7fELF" + b"\x00" * 8 + b"RC4" + b"\x00" * 8)

    result = scan_path(tmp_path)

    locations = {asset.location for asset in result.assets}
    assert locations == {"libcrypto.so"}
    assert result.scanned_files == 1


def test_bare_names_inside_packed_data_are_not_crypto(tmp_path):
    blob = tmp_path / "vk_map.bin"
    blob.write_bytes(b"\x00\xff\x1cMD5\xfd\x91\xa6=\x00\x9eRC4\x1dwrapped")
    assert binary.scan_binary("vk_map.bin", blob.read_bytes()) == []
    assert scan_path(tmp_path).assets == []
