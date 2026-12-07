# the blue seam — osint

Author / Team: niggæ  
Category: osint  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

the only real lead was [last_reply.pcap](last_reply.pcap), a wi-fi capture. the challenge page wrapped it in a story about a jacket with a line of blue stitches inside the collar and something small sewn into the left cuff. then came the ask at the bottom:

> What he recovered is attached. Her brother wants a place to start looking.
>
> Submit RAIJIN{latitude,longitude} with both coordinates rounded to two decimal places and no spaces.

so the pcap had to take me to a real place, and that place had to be written as two rounded coordinates. the challenge page capture `challenge.png` shows the same story and the 100 point value.

## 2. Initial Analysis

the repetition stood out first. `file` identified the attachment as a little-endian 802.11 capture:

```text
last_reply.pcap: pcap capture file, microsecond ts (little-endian) - version 2.4 (802.11, capture length 65535)
```

when i counted the frame-control subtype values, everything added up to 5,975 management frames:

```text
beacon                5400
probe request          150
probe response         150
association request    150
association response   125
```

the ASCII string `K7-419` showed up in 152 frames, always inside a vendor-specific information element. packet 3421 had a clean example:

```text
dd 0e 02 71 13 01 4b 37 2d 34 31 39 f9 c0 ad 10
```

`dd` is the vendor-specific element id (221) and `0e` is the length. the 14 bytes after that split into a four-byte prefix `02 71 13 01`, six bytes that spelled `K7-419` (`4b 37 2d 34 31 39`), and a four-byte token `f9 c0 ad 10`. the identifier was common, so the token looked like the only part that could tell one exchange from another.

## 3. Methodology

since this was osint, the pcap had to end at a real access point. my plan was to find a probe request and response pair where the access point echoed the client's full vendor value, confirm the same client associated, and then look up the BSSID on WiGLE.

a straight search for `K7-419` went nowhere. 152 frames were too many to read one by one.

so i paired probe requests with probe responses by client and access point. a probe request carries the client in addr2 and the AP in addr1; a probe response flips that, so the key `(client, ap)` normalizes the direction. for each key i kept both values and compared all 14 bytes.

76 complete request-response pairs carried the vendor element, and 51 of them had the identical prefix, identifier, and token in both directions. the other 25 differed only in the four-byte token.

a random match in both directions would happen about 2^-32 per pair, so 51 exact echoes looked like a repeated value, not noise.

the next filter was the association. a status-0 association response for the same client and AP cut the 51 matching pairs down to four. only one of those four had the successful association right after the matching probe exchange: packet 3425 follows 3423, and packet 3427 answers with status `0`. that was the one i followed.

```text
K7-419 vendor frames                        152
client/AP probe pairs with the vendor IE     76
pairs with the identical full vendor value   51
pairs with a status-0 association             4
pairs with status 0 right after the probes    1
```

the 76 requests and 76 responses account for all 152 vendor frames. the last row is packets 3421/3423 followed by 3425/3427. the other three status-0 matches had success earlier in the capture and a denial after the matching probe exchange, so the order of the frames mattered.

## 4. Exploitation / Solution

packet 3421 was a probe request from client `02:31:84:5d:8c:92` to access point `48:db:50:a6:85:40`, and packet 3423 was the access point's probe response. both vendor elements matched exactly:

```text
3421  02 71 13 01 4b 37 2d 34 31 39 f9 c0 ad 10
3423  02 71 13 01 4b 37 2d 34 31 39 f9 c0 ad 10
```

the request also named the SSID `HUAWEI-8540` and channel `13` (`03 01 0d`). packet 3425 was the client's association request for that SSID, and packet 3427 answered with status `0`. now i had one concrete access point:

```text
client   02:31:84:5d:8c:92
ssid     HUAWEI-8540
bssid    48:db:50:a6:85:40
channel  13
status   0 (packet 3427)
```

to pull those fields out, i had to parse the frames myself. the 802.11 management header is 24 bytes: frame control (2), duration (2), addr1 (6), addr2 (6), addr3 (6), and sequence control (2). the subtype is the high nibble of the first frame-control byte, `(b[0] >> 4) & 0x0f`. management frames have type 0, so the subtypes i cared about were 0 (association request), 1 (association response), 4 (probe request), and 5 (probe response).

after the header comes a fixed body that depends on the subtype: 4 bytes for an association request (capability and listen interval), 6 for an association response (capability, status, and AID), 0 for a probe request, and 12 for a probe response (timestamp, beacon interval, and capability).

then the information elements start. they are `tag | length | value` triples, so the walk is `i += 2 + length`. tag 0 is the SSID, tag 3 is the DS parameter set with a one-byte channel, and tag 221 (0xdd) is vendor-specific.

in the association response the fixed body starts at byte 24: capability at 24-25, status at 26-27, and AID at 28-29. status is little-endian, so `struct.unpack("<H", b[26:28])[0]` returns 0 on success.

the pcap itself is a 24-byte global header followed by records of a 16-byte header plus the captured frame, and each record header is `ts_sec`, `ts_usec`, `incl_len`, and `orig_len` as four little-endian uint32 values. my parser used `incl_len` as the slice length and to advance to the next record. tshark wasn't installed, so i wrote the small python parser below:

```python
import struct

data = open("last_reply.pcap", "rb").read()
off, frames = 24, []
while off + 16 <= len(data):
    _, _, caplen, _ = struct.unpack("<IIII", data[off:off+16])
    off += 16
    frames.append(data[off:off+caplen])
    off += caplen

def mac(b):
    return ":".join(f"{x:02x}" for x in b)

def ies(body):
    out, i = [], 0
    while i + 2 <= len(body):
        tag, ln = body[i], body[i+1]
        out.append((tag, body[i+2:i+2+ln]))
        i += 2 + ln
    return out

def fields(n):
    b = frames[n-1]
    sub = (b[0] >> 4) & 0x0f
    fixed = {0: 4, 1: 6, 4: 0, 5: 12, 8: 12}.get(sub, 0)
    ssid = channel = vendor = None
    for tag, val in ies(b[24+fixed:]):
        if tag == 0:
            ssid = val.decode(errors="replace")
        elif tag == 3:
            channel = val[0]
        elif tag == 221 and val.startswith(b"\x02\x71\x13\x01K7-419"):
            vendor = val.hex()
    status = struct.unpack("<H", b[26:28])[0] if sub == 1 else None
    return sub, ssid, channel, vendor, status

names = {0: "assoc req", 1: "assoc resp", 4: "probe req", 5: "probe resp", 8: "beacon"}
print("frames", len(frames))
print("K7-419 frames", sum(b"K7-419" in b for b in frames))
for n in (3421, 3423, 3425, 3427):
    b = frames[n-1]
    sub, ssid, channel, vendor, status = fields(n)
    extra = f" status {status}" if status is not None else ""
    print(n, names[sub], mac(b[10:16]), "->", mac(b[4:10]),
          f"ssid {ssid} ch {channel} vendor {vendor}{extra}")
```

from the challenge folder, it prints:

```text
frames 5975
K7-419 frames 152
3421 probe req 02:31:84:5d:8c:92 -> 48:db:50:a6:85:40 ssid HUAWEI-8540 ch 13 vendor 027113014b372d343139f9c0ad10
3423 probe resp 48:db:50:a6:85:40 -> 02:31:84:5d:8c:92 ssid HUAWEI-8540 ch 13 vendor 027113014b372d343139f9c0ad10
3425 assoc req 02:31:84:5d:8c:92 -> 48:db:50:a6:85:40 ssid HUAWEI-8540 ch 13 vendor None
3427 assoc resp 48:db:50:a6:85:40 -> 02:31:84:5d:8c:92 ssid None ch None vendor None status 0
```

the association response is the last line, status `0`. the channel element in the request is `03 01 0d`, so the AP sits on channel 13. the same functions made the pairing filter short:

```python
probe = {}
for n, b in enumerate(frames, 1):
    sub = (b[0] >> 4) & 0x0f
    v = fields(n)[3]
    if sub == 4 and v:
        probe.setdefault((mac(b[10:16]), mac(b[4:10])), {})["req"] = (n, v)
    elif sub == 5 and v:
        probe.setdefault((mac(b[4:10]), mac(b[10:16])), {})["resp"] = (n, v)

pairs = [p for p in probe.values() if "req" in p and "resp" in p]
exact = [p for p in pairs if p["req"][1] == p["resp"][1]]
print(len(pairs), len(exact))
```

it prints `76 51`, the pair count and the exact-echo count.

next i had to turn that access point into a location. an SSID is only a network name, and several access points can advertise the same one. a BSSID is the 48-bit MAC address of one AP radio, so it points at a single device. `HUAWEI-8540` appeared on eight different BSSIDs in this capture, which is why the SSID alone wouldn't have found the right radio.

i took `48:db:50:a6:85:40` to WiGLE. the record i found matched the full BSSID, the SSID, and channel 13, and gave `35.6813850, 139.7710877`.

to round to two decimal places, look at the third decimal digit. `35.6813850` has a 1 there, so it rounds down to `35.68`. `139.7710877` also has a 1, so it rounds down to `139.77`. the format wants no space after the comma, so the pair is `35.68,139.77`. the wi-fi section of the Oxygen data analysis guide was my reference for the BSSID lookup: [Cyber Defense Institute, Oxygen data analysis guide, PDF page 37](https://www.cyberdefense.jp/support/oxygen/files/DataAnalyze_Guide_ver7.0.pdf#page=37).

## 5. Flag

the full vendor echo, the immediate status-0 association, and the WiGLE record all landed on the same access point. rounding its coordinates to two decimal places gave `35.68` and `139.77`.

```text
RAIJIN{35.68,139.77}
```

## 6. Lessons Learned

`K7-419` was a decoy magnet. it appeared in 152 frames, and stopping at that string would have left dozens of access points. what worked was treating the vendor element as a request-response pair and comparing the full 14-byte value, 32-bit token included, for the same client and AP. the association status was the second filter: 76 probe pairs, 51 exact echoes, four status-0 associations, and one immediate success.

if i did this again, i would write the parser first and print a table of client, AP, SSID, channel, vendor value, and association status instead of grepping one string at a time. i didn't test a WiGLE search by SSID alone; `HUAWEI-8540` appears on eight different BSSIDs in the capture, so that would have been ambiguous. i also didn't need to decode the token itself, because the echo was enough.

## 7. References

- [WiGLE](https://wigle.net/)
- [Cyber Defense Institute, Oxygen data analysis guide, PDF page 37](https://www.cyberdefense.jp/support/oxygen/files/DataAnalyze_Guide_ver7.0.pdf#page=37)
