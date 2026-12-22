"""Reads the capture of stand.sh and says, for every connection, what was first on the first byte of the stream
and what came in its place later. Passes when every connection that got anything with a full TTL through had the
decoy first: a segment with a low TTL and without the blocked name, then other bytes on the same place with a full
TTL, and the blocked name in what came with a full TTL."""
import struct
import sys

# The end of the blocked name: "rec:m" puts a record header in the middle of the whole one.
BLOCKED = b"-name.test"

data = open(sys.argv[1], "rb").read()
order = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
tick = 1e-9 if data[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
if struct.unpack(order + "I", data[20:24])[0] != 1:
    sys.exit("not an Ethernet capture")
flows, isn, at = [], {}, 24
while at + 16 <= len(data):
    sec, part, size, _ = struct.unpack(order + "IIII", data[at:at + 16])
    frame = data[at + 16:at + 16 + size]
    at += 16 + size
    if frame[12:14] != b"\x08\x00":
        continue
    ip = frame[14:]
    ihl, total, ttl = (ip[0] & 15) * 4, struct.unpack(">H", ip[2:4])[0], ip[8]
    tcp = ip[ihl:]
    port, seq, flags = struct.unpack(">H", tcp[:2])[0], struct.unpack(">I", tcp[4:8])[0], tcp[13]
    if flags & 2:  # SYN
        if isn.get(port, (None,))[0] != seq:
            isn[port] = (seq, [])
            flows.append(isn[port][1])
        continue
    head = (tcp[12] >> 4) * 4
    if total - ihl - head > 0 and port in isn:
        place = (seq - isn[port][0] - 1) & 0xffffffff
        if place < 1 << 16:
            isn[port][1].append((place, ttl, total - ihl - head, tcp[head:], sec + part * tick))

good = cut_off = bad = early = 0
waits, example = [], None
for segments in flows:
    start = [s for s in segments if s[0] == 0]
    if not start:
        continue
    decoy = start[0]
    full = [s for s in segments if s[1] >= 100]
    real = [s for s in full if s[0] == 0]
    if not full:
        cut_off += 1  # the sockets of -close: nothing with a full TTL ever came
        continue
    stream = {}
    for place, _, _, payload, _ in full:
        for i, b in enumerate(payload):
            stream.setdefault(place + i, b)
    name = BLOCKED in bytes(stream[i] for i in sorted(stream))
    n = min(len(decoy[3]), len(real[0][3])) if real else 0
    if decoy[1] < 100 and BLOCKED not in decoy[3] and n and real[0][3][:n] != decoy[3][:n] and real[0][3][:2] == b"\x16\x03" and name:
        good += 1
        waits.append((real[0][4] - decoy[4]) * 1000)
        # Sent again while the TTL was still low: lost like the decoy, and the next try comes later.
        early += any(s[1] < 100 for s in start[1:])
        example = example or (decoy, real[0])
    else:
        bad += 1
        print("BAD:", [(s[0], s[1], s[2], s[3][:6].hex()) for s in segments[:5]])
print(f"capture: {good} connections with the decoy first and the real bytes after it, "
      f"{cut_off} that never got a full TTL through, {bad} otherwise")
if waits:
    waits.sort()
    print(f"  from the decoy to the real bytes: median {waits[len(waits) // 2]:.1f} ms, "
          f"90% {waits[len(waits) * 9 // 10]:.1f} ms, max {waits[-1]:.1f} ms; "
          f"sent again before the TTL was back in {early}")
if example:
    for what, (_, ttl, length, payload, _) in zip(("first", "then "), example):
        print(f"  {what} ttl={ttl} len={length} payload={payload[:16].hex()} "
              f"blocked name in it: {BLOCKED in payload}")
sys.exit(0 if good and not bad else 1)
