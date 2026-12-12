"""Self-check for the LC_FUNCTION_STARTS parser + binary search used in upgrade.mm.

Mirrors the C code 1:1 (ULEB128 delta, terminator 0, cap 65536, binary search).
Run: python ios_bypass/verify_uleb.py
"""


def parse_uleb_table(buf, base):
    out = []
    addr = base
    i = 0
    n = len(buf)
    while i < n and len(out) < 65536:
        delta = 0
        shift = 0
        while True:
            if i >= n:
                return out
            b = buf[i]
            i += 1
            delta |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80) or shift >= 64:
                break
        if delta == 0:
            break
        addr += delta
        out.append(addr)
    return out


def encode_uleb(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def search(starts, xref):
    lo, hi, best = 0, len(starts) - 1, -1
    while lo <= hi:
        mid = (lo + hi) // 2
        if starts[mid] <= xref:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return starts[best] if best >= 0 else 0


def main():
    # 1) synthetic table: multi-byte deltas (0x12345 can 3 byte), 5 functions
    base = 0x100000000
    starts = [base + 0x1000, base + 0x1080, base + 0x2000, base + 0x12345,
              base + 0x12345 + 0x4000]
    deltas = [starts[0] - base] + [starts[i] - starts[i - 1] for i in range(1, len(starts))]
    table = b"".join(encode_uleb(d) for d in deltas) + b"\x00" + b"\x00" * 8   # terminator + padding
    got = parse_uleb_table(table, base)
    assert got == starts, f"parse sai: {[hex(x) for x in got]}"

    # 2) binary search tra dung function chua xref
    for i, s in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else s + 0x3FF
        assert search(starts, s) == s
        assert search(starts, min(s + 0x3FF, end - 1)) == s
    assert search(starts, base) == 0          # truoc function dau -> khong patch
    assert search(starts, base + 0x1000 - 4) == 0

    # 3) terminator dung: khong doc rac sau bang
    assert parse_uleb_table(encode_uleb(0x40) + b"\x00" + b"\xff\xff\xff", base) == [base + 0x40]

    # 4) bang bi cat giua 1 delta -> dung, khong crash
    assert parse_uleb_table(b"\x80", base) == []

    print("PASS: uleb parser + binary search (5 funcs, delta 0x12345, terminator, truncated)")


if __name__ == "__main__":
    main()
