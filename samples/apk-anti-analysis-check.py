#!/usr/bin/env python3
"""Report APK structures that Android accepts and static analysis tools reject.

Usage: python apk-anti-analysis-check.py sample.apk

The script only reads the file. It parses the ZIP central directory, the
binary AndroidManifest.xml and the DEX headers by hand, because the point is
to look at fields that ZIP and AXML libraries refuse to read past.
"""
import struct
import sys
import zlib

EOCD = b"PK\x05\x06"
CDH = b"PK\x01\x02"
ANDROID_NAME = 0x01010003  # resource ID of android:name


def zip_entries(data):
    """Yield (name, flags, method, csize, usize, payload offset) per entry."""
    eocd = data.rfind(EOCD)
    if eocd < 0:
        raise ValueError("no end of central directory record")
    count, _, offset = struct.unpack_from("<HII", data, eocd + 10)
    for _ in range(count):
        if data[offset:offset + 4] != CDH:
            raise ValueError(f"bad central directory header at {offset:#x}")
        flags, method = struct.unpack_from("<HH", data, offset + 8)
        csize, usize, nlen, xlen, clen = struct.unpack_from(
            "<IIHHH", data, offset + 20
        )
        (lfh,) = struct.unpack_from("<I", data, offset + 42)
        name = data[offset + 46:offset + 46 + nlen].decode("utf-8", "replace")
        lfh_flags, _ = struct.unpack_from("<HH", data, lfh + 6)
        lfh_nlen, lfh_xlen = struct.unpack_from("<HH", data, lfh + 26)
        payload = lfh + 30 + lfh_nlen + lfh_xlen
        yield name, flags | lfh_flags, method, csize, usize, payload
        offset += 46 + nlen + xlen + clen


def read_entry(data, method, csize, payload):
    """Read an entry the way Android does: ignore the encryption flag."""
    raw = data[payload:payload + csize]
    if method == 8:
        return zlib.decompress(raw, -15)
    return raw  # stored, or a method Android treats as stored


def check_zip(data):
    findings, files = [], {}
    for name, flags, method, csize, usize, payload in zip_entries(data):
        if flags & 0x0001:
            # ZipCrypto adds a 12-byte header, so a stored entry with equal
            # sizes cannot really be encrypted.
            fake = method == 0 and csize == usize
            findings.append(
                f"ZIP  {name}: encryption flag set"
                + (" on plain stored data" if fake else "")
            )
        if method not in (0, 8):
            findings.append(f"ZIP  {name}: compression method {method}")
        if name == "AndroidManifest.xml" or name.endswith(".dex"):
            try:
                files[name] = read_entry(data, method, csize, payload)
            except zlib.error as error:
                findings.append(f"ZIP  {name}: cannot inflate ({error})")
    return findings, files


def check_manifest(axml):
    findings = []
    chunk_type, header_size, _ = struct.unpack_from("<HHI", axml, 0)
    if chunk_type != 0x0003:
        findings.append(f"AXML header type is {chunk_type:#06x}, not 0x0003")

    pool = header_size
    _, pool_header, pool_size, count, _, flags, strings_start, _ = (
        struct.unpack_from("<HHIIIIII", axml, pool)
    )
    slots = (strings_start - pool_header) // 4
    if count > slots:
        findings.append(
            f"AXML string pool declares {count} strings, has room for {slots}"
        )
    offsets = struct.unpack_from(f"<{slots}I", axml, pool + pool_header)
    utf8 = bool(flags & 0x100)

    def string(index):
        if not 0 <= index < slots:
            return None
        start = pool + strings_start + offsets[index]
        if utf8:
            for _ in range(2):  # length in characters, then in bytes
                start += 2 if axml[start] & 0x80 else 1
            end = axml.index(b"\x00", start)
            return axml[start:end].decode("utf-8", "replace")
        start += 4 if axml[start + 1] & 0x80 else 2
        end = start
        while axml[end:end + 2] != b"\x00\x00":
            end += 2
        return axml[start:end].decode("utf-16-le", "replace")

    offset = pool + pool_size
    resource_ids = ()
    nameless = bad_values = odd_sizes = elements = 0
    while offset + 8 <= len(axml):
        chunk_type, header_size, size = struct.unpack_from("<HHI", axml, offset)
        if size < 8:
            findings.append(f"AXML chunk at {offset:#x} has size {size}")
            break
        if chunk_type == 0x0180:  # resource map
            resource_ids = struct.unpack_from(
                f"<{(size - 8) // 4}I", axml, offset + 8
            )
        elif chunk_type == 0x0102:  # start element
            elements += 1
            _, _, start, attr_size, attr_count = struct.unpack_from(
                "<IIHHH", axml, offset + 16
            )
            odd_sizes += attr_size != 20
            attr = offset + 16 + start
            for _ in range(attr_count):
                _, name, _, _, _, value_type, value = struct.unpack_from(
                    "<iiiHBBi", axml, attr
                )
                has_id = 0 <= name < len(resource_ids)
                if has_id and not string(name):
                    nameless += 1
                if value_type == 0x03 and string(value) is None:
                    bad_values += 1
                attr += attr_size
        offset += size

    if nameless:
        findings.append(
            f"AXML {nameless} attributes have an empty name"
            " and only a resource ID"
        )
    if bad_values:
        findings.append(
            f"AXML {bad_values} string attributes point outside the pool"
        )
    if odd_sizes:
        findings.append(
            f"AXML {odd_sizes} of {elements} elements use an attribute"
            " size other than 20"
        )
    return findings


def check_dex(name, dex):
    if dex[:4] != b"dex\n" or len(dex) < 0x70:
        return [f"DEX  {name}: not a DEX file"]
    (checksum,) = struct.unpack_from("<I", dex, 0x08)
    (file_size,) = struct.unpack_from("<I", dex, 0x20)
    if file_size >= len(dex):
        return []
    declared_ok = zlib.adler32(dex[0x0C:file_size]) == checksum
    return [
        f"DEX  {name}: header declares {file_size} bytes, file has"
        f" {len(dex)} ({len(dex) - file_size} appended); checksum is"
        f" {'valid' if declared_ok else 'invalid'} for the declared size"
    ]


def main(path):
    with open(path, "rb") as file:
        data = file.read()
    try:
        findings, files = check_zip(data)
    except (ValueError, struct.error) as error:
        print(f"ZIP  cannot read the central directory: {error}")
        return 2
    for name, content in files.items():
        try:
            if name == "AndroidManifest.xml":
                findings += check_manifest(content)
            else:
                findings += check_dex(name, content)
        except (ValueError, struct.error, IndexError) as error:
            findings.append(f"     {name}: parser stopped ({error})")
    print("\n".join(findings) if findings else "nothing unusual")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
