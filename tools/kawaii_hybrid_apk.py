#!/usr/bin/env python3
"""mkhybrid.py ORIGINAL.apk OURS.apk OUT.apk NAME... : ORIGINAL with extra entries NAME... (taken from OURS) appended after its
last local entry; its APK Signing Block is copied as it is (so the certificate the engine reads from it is the vendor's);
the central directory and its end record are written again with the extra entries. The v2/v3 signatures do not cover the
new file (a reader that hashes the whole file sees it); a reader that looks at the entries and the certificate sees the
vendor's APK plus the extra files."""
import struct, sys, zlib, zipfile
orig, ours, out = sys.argv[1], sys.argv[2], sys.argv[3]
names = sys.argv[4:]
data = open(orig, "rb").read()
eocd = data.rfind(b"PK\x05\x06")
assert eocd >= 0 and len(data) - eocd >= 22
_, disk, cddisk, n_disk, n_total, cd_size, cd_off, clen = struct.unpack("<IHHHHIIH", data[eocd:eocd + 22])
assert disk == 0 and cddisk == 0 and n_disk == n_total and clen == 0
print("original: %d bytes; central directory at %d (%d bytes, %d entries); EOCD at %d" % (len(data), cd_off, cd_size, n_total, eocd))
assert data[cd_off - 16:cd_off] == b"APK Sig Block 42", "no APK Signing Block before the central directory"
n_blk = struct.unpack("<Q", data[cd_off - 24:cd_off - 16])[0]
blk_start = cd_off - 8 - n_blk
assert struct.unpack("<Q", data[blk_start:blk_start + 8])[0] == n_blk, "the signing block's two sizes differ"
print("signing block: %d..%d (%d bytes)" % (blk_start, cd_off, cd_off - blk_start))
cd = data[cd_off:cd_off + cd_size]
p = 0; entries = []
while p < len(cd):
    assert cd[p:p + 4] == b"PK\x01\x02"
    crc, csize, usize, nlen, elen, clen2 = struct.unpack("<IIIHHH", cd[p + 16:p + 34]); loff = struct.unpack("<I", cd[p + 42:p + 46])[0]
    entries.append((crc, csize, usize, loff, cd[p + 46:p + 46 + nlen].decode("utf-8", "replace")))
    p += 46 + nlen + elen + clen2
assert len(entries) == n_total
def local_end(loff):
    assert data[loff:loff + 4] == b"PK\x03\x04"
    csize = struct.unpack("<I", data[loff + 18:loff + 22])[0]
    nlen, elen = struct.unpack("<HH", data[loff + 26:loff + 30])
    return loff + 30 + nlen + elen + csize
locals_end = max(local_end(loff) for crc, csize, usize, loff, n in entries)
print("the last local entry ends at %d; between it and the signing block: %d byte(s) (kept)" % (locals_end, blk_start - locals_end))
have = {n for _, _, _, _, n in entries}
for n in names: assert n not in have, "%s is already in the original" % n
z = zipfile.ZipFile(ours)
extra = b""; new_entries = []
for n in names:
    info = z.getinfo(n); payload = z.read(n)
    crc = zlib.crc32(payload) & 0xffffffff; name = n.encode()
    mtime = ((info.date_time[3] & 31) << 11) | ((info.date_time[4] & 63) << 5) | (info.date_time[5] // 2)
    mdate = (((info.date_time[0] - 1980) & 127) << 9) | ((info.date_time[1] & 15) << 5) | (info.date_time[2] & 31)
    off = locals_end + len(extra)
    extra += struct.pack("<IHHHHHIIIHH", 0x04034b50, 20, 0, zipfile.ZIP_STORED, mtime, mdate, crc, len(payload), len(payload), len(name), 0) + name + payload
    new_entries.append(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014b50, (3 << 8) | 20, 20, 0, zipfile.ZIP_STORED, mtime, mdate, crc, len(payload), len(payload), len(name), 0, 0, 0, 0, 0, off) + name)
    print("   + %s: %d byte(s), crc %08x, stored" % (n, len(payload), crc))
new = bytearray(data[:locals_end]) + extra + data[locals_end:cd_off]
new_cd = len(new)
new += cd + b"".join(new_entries)
new += struct.pack("<IHHHHIIH", 0x06054b50, 0, 0, n_total + len(names), n_total + len(names), len(cd) + sum(len(e) for e in new_entries), new_cd, 0)
open(out, "wb").write(new)
print("written: %d bytes; the central directory now at %d; %d entries" % (len(new), new_cd, n_total + len(names)))
