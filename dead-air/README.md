# dead air — forensics

Author / Team: niggæ  
Category: forensics  
Difficulty: [not shown]  
Points: 200  

---

## 1. Challenge Overview

> The night Mayumi disappeared, Raijin’s night operator kept one packet capture. His shift report dismissed the traffic as noise.

the shift report dismissed a whole night of traffic as noise, which is the kind of line that makes me look harder. so i opened [September_29_2087.pcap](September_29_2087.pcap). the capture was mostly station chatter, but one upload didn't fit, and that's where the flag had to be.

## 2. Initial Analysis

counting the HTTP requests was a cheap way to get the shape of the capture. 1001 POSTs total: 1000 small JSON reports to the other `/comm_dat_*_traffic` endpoints, plus a single `POST /comm_dat_human_traffic` with `Content-Type: image/png` and `Content-Length: 4300061`. the PNG request was packet 9757.

```text
POST /comm_dat_human_traffic HTTP/1.1
Content-Length: 4300061
Content-Type: image/png
```

the JSON wasn't all noise, though. two `operator_note` fields carried flag-shaped strings, `RAIJIN{Mayumi-dead-body}` at packet 666 and `RAIJIN{mayumi_survives}` at packet 7364. those two contradict each other, so i treated them as story and stayed on the binary object.

![preview of the recovered PNG upload](images/carrier_preview.png)

the body turned out to be a PNG cityscape. the interesting part was what came after it.

## 3. Methodology

the capture is Linux cooked v2, so each record starts with a 20-byte link-layer header, then an IPv4 header, then TCP. i pulled out the PNG flow and reassembled it by sequence number. the body came to 4,300,061 bytes, matching `Content-Length` exactly.

```python
import struct

d = open('September_29_2087.pcap', 'rb').read()
off, flow, segs = 24, None, {}
while off + 16 <= len(d):
    _, _, incl, _ = struct.unpack('<IIII', d[off:off+16])
    pkt = d[off+16:off+16+incl]
    off += 16 + incl
    ip = pkt[20:]
    ihl = (ip[0] & 0x0f) * 4
    if ip[9] != 6:
        continue
    tcp = ip[ihl:]
    sport, dport, seq = struct.unpack('!HHI', tcp[:8])
    doff = (tcp[12] >> 4) * 4
    payload = tcp[doff:]
    if flow is None and payload.startswith(b'POST /comm_dat_human_traffic'):
        flow = (sport, dport)
    if flow and (sport, dport) == flow and payload:
        segs[seq] = payload

stream = b''.join(segs[k] for k in sorted(segs))
body = stream[stream.find(b'\r\n\r\n') + 4:]
open('upload.bin', 'wb').write(body)
print(len(body))
```

a PNG ends at its `IEND` chunk, but this upload kept going. a chunk is a 4-byte length, a 4-byte type, the data, and a 4-byte CRC. `IEND` has no data, so its type string plus CRC ends 8 bytes after the `IEND` text. the body had `IEND` at offset 3,802,368, which put the next file at 3,802,376.

```text
body length: 4300061
IEND type at: 3802368
next file at: 3802376
next bytes:   504b0304
```

`50 4b 03 04` is `PK\x03\x04`, the ZIP local file header signature. the tail was exactly `4,300,061 - 3,802,376 = 497,685` bytes. the PNG was a carrier for a second file.

```python
end = body.find(b'IEND') + 8
open('upload.zip', 'wb').write(body[end:])
```

## 4. Exploitation / Solution

the tail opened as a normal ZIP. `7z` identified two AES-128 Deflate entries and unpacked them with the archive password `snowyriver`.

```text
7z x -p'snowyriver' upload.zip
...
Everything is Ok

Folders: 1
Files: 2
Size:       741452
Compressed: 497685
```

inside was an MP3 and [a JPEG](images/tokyo_nights.jpg). the JPEG's XMP description contained `RAIJIN{You_f0und_m3}`, the third flag-shaped decoy. three decoys now, all with the same `RAIJIN{...}` shape and all in the story layer. the MP3 was the only path carrying independent data, so i followed it.

the MP3 is 48 kHz stereo and 37.488 seconds long. splitting the channels first made the two signals easier to separate:

```bash
ffmpeg -i 808552*.mp3 -filter_complex \
  '[0:a]channelsplit=channel_layout=stereo[L][R]' \
  -map '[L]' left.wav -map '[R]' right.wav
```

![audio spectrogram showing the SSTV image and Morse signal](images/audio_spectrogram.png)

the left channel is continuously frequency-modulated, the right is keyed on and off. left turned out to be Robot36 SSTV. Robot36 sends 320 pixels per line, 240 lines, at 150 ms per line, for 36 seconds. each line has a 9 ms 1200 Hz sync, a 3 ms 1500 Hz porch, an 88 ms luminance scan, a 4.5 ms separator, a 44 ms chroma scan, and a 1.5 ms separator. luminance is frequency-modulated between 1500 Hz for black and 2300 Hz for white. for each of the 320 pixels i sampled the instantaneous frequency and mapped

```text
value = (frequency - 1500) / (2300 - 1500) * 255
```

that produced a 320 x 240 frame with a QR code in it.

![QR image recovered from the left audio channel](images/decoded_qr.png)

right was Morse. the dots measured about 70 ms and the dashes about 190 ms, close to the standard 1:3 ratio. the repeating groups decoded as:

```text
-..     D
----.   9
--..--  ,
```

so the channel repeats `D9,` five times. the useful value is the single byte `0xD9`, 217 in decimal.

the [QR payload](evidence/qr_payload.txt) is 216 ASCII bytes and starts with `>hB>hS>hK>hJ>hK>hN`:

```text
>hB>hS>hK>hJ>hK>hN>k]>hw>ie>hr>i`>hu>id>id>ib>h[>hX>hv>hu>ic>hu>ic>id>h[>hs>hv>hr>hv>id>hu>hX>h[>h[>if>hv>hr>h[>ib>id>ib>hY>hs>hw>id>ic>hw>id>if>id>h[>hr>h[>ie>id>hu>hs>id>h[>ig>h[>h[>ic>hr>hY>hX>ig>ib>hr>hX>ig>ig>k_
```

xoring each byte with `0xD9` and decoding the result as UTF-8:

```python
p = open('evidence/qr_payload.txt', 'rb').read()
s = bytes(b ^ 0xD9 for b in p).decode('utf-8')
print(s)
```

the output starts `籛籊籒籓籒籗...`. the first three bytes explain the pattern:

```text
0x3e ^ 0xd9 = 0xe7
0x68 ^ 0xd9 = 0xb1
0x42 ^ 0xd9 = 0x9b
```

`e7 b1 9b` is a UTF-8 sequence, and its code point is

```text
(0xe7 & 0x0f) << 12 | (0xb1 & 0x3f) << 6 | (0x9b & 0x3f)
= 0x7000 | 0x0c40 | 0x1b
= 0x7c5b
```

which is `籛`. the first group is therefore `>hB>hS>hK -> 籛籊籒`.

ROT8000 turns that back into `RAI`, though it's not a flat `+0x8000` shift. the real mapping builds the list of valid BMP code points, 63,404 of them, and pairs the entry at index `i` with the entry at `(i + 31,702) mod 63,404`. `R` is U+0052 at index 49, so it maps to index `49 + 31,702 = 31,751`, which is U+7C5B, the `籛` above. the inverse mapping does the same thing in the other direction. running it over the whole XOR output gave the flag.

the 64-character flag body was also exactly the SHA-256 digest of an empty byte string, which made a clean consistency check:

```python
import hashlib
hashlib.sha256(b'').hexdigest()
```

```text
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

## 5. Flag

i pulled the value out of the QR payload and checked the body against the empty-SHA-256 digest. there's no scoreboard response in the evidence, so this is the value recovered from the capture.

```text
RAIJIN{e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855}
```

## 6. Lessons Learned

`IEND` is a file boundary, not necessarily an upload boundary. a PNG chunk is length, type, data, and CRC, so the bytes after `IEND` belong to the next object. comparing the body length against `Content-Length` before carving would have found the ZIP sooner.

the decoys taught me something too. the two JSON notes and the JPEG metadata all looked like flags, but they were story fragments. `RAIJIN{Mayumi-dead-body}` and `RAIJIN{mayumi_survives}` can't both be right, and that was a good reason to distrust any flag-shaped string without a binary path behind it.

the ZIP was WinZip AES, compression method 99. python's `zipfile` refused it with `That compression method is not supported`, while `7z` handled it. if a ZIP opens but python cannot read the entries, check the method before blaming the password.

ROT8000 is easy to get wrong. it is not a flat `+0x8000`, since that would move `R` from `U+0052` to `U+8052`, not to the `U+7C5B` in the payload. the real mapping builds the valid BMP code-point list and pairs the entry at index `i` with the entry at `(i + half)`. that is what makes `U+7C5B` map back to `R` and the flag fall out.

the two audio channels were independent. splitting them first was simpler than trying to decode a mix. i decoded the left as Robot36 and measured the right as Morse, and never tested a combined-channel decoder.

## 7. References

- [7-Zip](https://www.7-zip.org/)
- [FFmpeg](https://ffmpeg.org/)
- [ROT8000](https://rot8000.com/)
