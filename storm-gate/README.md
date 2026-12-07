# storm gate — hardware

Author / Team: niggæ  
Category: hardware  
Difficulty: [not shown]  
Points: 250  

---

## 1. Challenge Overview

`The captures are opaque. One may be from a different site; verify the CRC before trusting a frame.` was the line in [the bundle README](extracted/README.txt) that got me moving. it also said the firmware was stripped. together they sounded like an instruction to compare the local files against the live console, so i kept both copies around.

the scenario was Amanogawa-9 in `STORM HOLD`, landing cradle locked, four THR pylons armed, and the three ROD diverters extended across the shuttle corridor. the maintenance service would release the site flag only after the cradle reached `PAD_OPEN` and MAINT received `READ_FLAG`, so the job was to walk the interlock from `0x0000` to `0x00FF` and send the last frame.

[the challenge bundle](d6f7a9ac7d136c04465b0562ac168a5f.zip) held [a partial Kaminari datasheet](extracted/Kaminari_Datasheet_v4.2.pdf), [the station schematic](extracted/amanogawa_schematic.png), nine raw IQ captures, and [a stripped firmware dump](extracted/firmware/kaminari_node.bin) from a damaged node. the console showed the eight interlocked nodes on one bus and a transmitter that expected a whitened frame body.

![storm gate banner showing Amanogawa-9](images/stormgate-banner.png)

## 2. Initial Analysis

the console was the first thing i opened. mask `0x0000`, `STORM HOLD`, `Next legal move MUTE THR-1`, eight nodes on one bus. the transmitter body field already held `ECFD7FFEC106E01C707ED8C01BD056D7D20E7B`.

![initial stormgate console](images/console-initial.png)

that placeholder looked live until it turned out to be the datasheet's worked example. its plaintext was `13 02 FF FF 01 01 00 00 00 01 21 00 00 30 34 A6 6A F0 44`, and split into frame fields it read:

```text
field  LEN  FLAGS  SRC   DST   SEQ       CMD  ILOCK  TOKEN     DATA  CRC
size   1    1      2     2     4         1    2      4         0-16  2
value  13   02     FFFF  0101  00000001  21   0000   3034A66A  -     F044
```

`0x13` is 19, which matches `LEN = 19 + len(DATA)` with no payload. all multi-byte fields except the CRC trailer are big-endian; the trailer `F0 44` is little-endian for `0x44F0`. the token belonged to the documentation secret `0x11223344`, so the console parsed the frame but would not accept it. even so, it was a known-good vector for the token, whitening, and CRC before i sent anything.

the bit map ran from THR-1 at bit 0 through THR-4 at bit 3, ROD-1/2/3 at bits 4/5/6, and PAD at bit 7. the only legal path was to mute the four THR pylons, retract the diverters upstream-first as ROD-3, ROD-1, ROD-2, unlock PAD, open PAD, then send `READ_FLAG` to MAINT. the datasheet called out that retract order, and [the schematic](extracted/amanogawa_schematic.png) showed the same power flow.

## 3. Methodology

the local zip and the live console did not agree, which was exactly what the README had primed me to check. i pulled the live bundle and firmware from the console's artifact routes (`/bundle` and `/firmware`). the live firmware dump differed from the [extracted local copy](extracted/firmware/kaminari_node.bin) at exactly four bytes, all in the OTP row at `0xFF00`-`0xFF03`.

live read `5a 44 5b 54`, local read `ba f4 c0 05`. all nine live captures also differed from the local nine. that settled it: the live bundle was the authority, and the local OTP row was the decoy.

next came the reset routine at load address `0x08000042`. it loads the 32-bit word from `0x0800FF00`, XORs it with `0xA5A5A5A5`, and writes the result to `0x20000000`:

```text
08000042: ldr r3, =0x0800FF00
08000044: ldr r2, =0x20000000
08000046: ldr r1, [r3]        ; 32-bit little-endian OTP word
08000048: ldr r3, =0xA5A5A5A5
0800004a: eors r3, r1
0800004c: str r3, [r2]        ; site secret at 0x20000000
0800004e: bx lr
```

the `ldr` is where it gets easy to trip. ARM reads the four bytes as a little-endian word, so `5a 44 5b 54` becomes `0x545B445A`, not `0x5A445B54`. XORing with the factory mask gives the site secret:

```text
  0x545B445A
^ 0xA5A5A5A5
= 0xF1FEE1FF
```

the wrong readings look reasonable, which is the problem. the local row would have produced `0x05C0F4BA ^ 0xA5A5A5A5 = 0xA065511F`, enough to waste a lot of time. reading the live bytes big-endian gives `0x5A445B54 ^ 0xA5A5A5A5 = 0xFFE1FEF1`, another wrong value. the documentation secret `0x11223344` is a third trap: it produces the demo frame but not a live token.

the token routine at `0x080000F0` was next. it mixes the secret with four fields and then runs a three-step xorshift:

```text
080000f0: lsls r3, r3, #8      ; ILOCK << 8
080000f2: eors r3, r0          ; ^ SEQ
080000f4: ldr r0, [pc, #0x1c]  ; &secret in RAM
080000f6: lsls r2, r2, #0x18   ; CMD << 24
080000f8: ldr r0, [r0]         ; site secret
080000fa: eors r3, r0          ; ^ secret
080000fc: eors r3, r2          ; ^ (CMD << 24)
080000fe: ldr r2, [pc, #0x18]  ; 0x9E3779B9
08000100: muls r2, r1, r2      ; DST * 0x9E3779B9
08000102: eors r3, r2
08000104: lsls r2, r3, #0xd    ; x ^= x << 13
08000106: eors r2, r3
08000108: lsrs r3, r2, #0x11   ; x ^= x >> 17
0800010a: eors r3, r2
0800010c: lsls r0, r3, #5      ; x ^= x << 5
0800010e: eors r0, r3
```

in pseudocode:

```text
x = secret ^ seq ^ (ilock << 8) ^ (cmd << 24) ^ (dst * 0x9E3779B9)
x ^= x << 13
x ^= x >> 17
x ^= x << 5
token = x
```

everything here is 32-bit. the shifts put the small fields in separate parts of the word before the multiply and xorshift spread them around: seq sits in the low bits, ilock's low byte lands in bits 8-15, cmd in bits 24-31, and `dst * 0x9E3779B9` covers all 32 bits.

here is step 1 (MUTE THR-1, dst `0x0101`, cmd `0x21`, ilock 0) worked through with the live secret:

```text
dst * 0x9E3779B9 = 0x0101 * 0x9E3779B9 = 0xD5B132B9  (mod 2^32)
x0 = 0xF1FEE1FF ^ 0x00000001 ^ 0x00000000 ^ 0x21000000 ^ 0xD5B132B9
   = 0x054FD347
x1 = x0 ^ (x0 << 13) = 0xFF273347
x2 = x1 ^ (x1 >> 17) = 0xFF274CD4
token = x2 ^ (x2 << 5) = 0x1BCED654
```

the documentation secret `0x11223344` gives `0x3034A66A` through the same formula, matching the datasheet example. each xorshift step is invertible, so a valid token from a captured frame can also be run backwards to recover the secret behind it. i stuck with the OTP path, but that is a useful check when a capture looks foreign.

whitening was a 17-bit LFSR. it starts at `0x1FFFF`, feeds bit 16 xor bit 13 back into bit 0 on each left shift, masks to 17 bits, and XORs the outgoing bit 16 with each data bit, MSB first. that gives the output recurrence `o[n+17] = o[n] xor o[n+3]`, or the polynomial `x^17 + x^3 + 1`.

the state never absorbs the data, so every frame gets the same keystream, and since XOR is its own inverse the same routine dewhitens. 19 zero bytes through it produce `FFFF8001C007E01C707FF9C01BE06271B8FE3F`. the datasheet plaintext `13 02 ... F0 44` whitens to `ECFD7FFEC106E01C707ED8C01BD056D7D20E7B`, the exact placeholder the console had shown me.

the CRC was CRC-16/X-25: polynomial `0x1021` reflected to `0x8408`, init `0xFFFF`, xorout `0xFFFF`, little-endian trailer. the firmware XORs each plaintext byte into the low end and shifts right eight times, applying `0x8408` on carry. for the datasheet frame, the CRC over the 17 bytes from LEN through DATA is `0x44F0`, stored as `F0 44`. it is computed before whitening and covers LEN through the last DATA byte, so a dewhitened frame gets checked before the token.

the interlock was an 8-bit mask: THR-1 to THR-4 are bits 0-3, ROD-1/ROD-2/ROD-3 are bits 4/5/6, and PAD is bit 7. each command's ILOCK field had to equal the current mask before it ran, and a successful command ORed its bit into the mask. from `0x0000`, the four mutes give `0x000F`; ROD-3 sets bit 6 (`0x000F | 0x0040 = 0x004F`), ROD-1 sets bit 4 (`0x005F`), ROD-2 sets bit 5 (`0x007F`), and UNLOCK sets bit 7 (`0x00FF`).

the token binds the pre-move ILOCK, which explains why the ten frames use `0x0000, 0x0001, ... , 0x00FF` and not the post-move mask. the retract order ROD-3, ROD-1, ROD-2 is the upstream-first order on the schematic, and the firmware's dispatcher sets bits 6, 4, and 5 for those addresses.

the replay check was the trap i nearly missed. it indexes its last-sequence table with `DST & 7`, not the full address:

```text
0800019e: movs r3, #7
080001a0: ands r4, r3        ; r4 = DST & 7
080001a8: ldr r2, [r4, #8]   ; last_seq[DST & 7]
080001aa: cmp r2, r7
080001ac: bhs replay
080001b2: str r7, [r4, #8]   ; store before ILOCK check
```

`bhs` rejects when `last_seq >= seq`, so every shared counter has to see strictly increasing values. `0x0101 & 7 = 1`, and so do `0x0201`, `0x0301`, and `0x0001`; THR-3 and ROD-3 both land on index 3 (`0x0103 & 7 = 0x0203 & 7 = 3`).

a per-destination plan starting each address at sequence 1 would set `last[3] = 1` on THR-3 at step 3 and then reject ROD-3 at step 5. one global sequence from 1 to 10 keeps every shared index increasing: index 1 sees 1, 6, 8, 9, 10, and index 3 sees 3, 5. the store happens before the interlock comparison, so a valid-token frame with the wrong mask still burns its sequence. that is why i read the mask back after every accepted frame.

the live console checked things in a fixed order. PHY came first: a wrong frequency returned `PHY mismatch: frequency must be 869.525 MHz.` and added no fault. with valid PHY, the body had to be 19-35 bytes, dewhiten to a matching LEN, pass the CRC, name a known destination, carry a fresh sequence, match the token, and only then satisfy the interlock.

i probed the boundaries with dummy frames: a short body returned `Frame body must be 19-35 bytes.` and added a fault, while the datasheet frame reached `Token mismatch.` on a fresh session. every rejected frame added a fault, and the fifth put the transmitter into a 30 s cooldown, which ruled out guessing the 32-bit token.

i did burn some time on the nine live IQ captures. after Manchester slicing and bit alignment i dewhitened candidate windows with the fixed keystream and checked CRC-16/X-25, then scanned for keystream matches at every bit offset and polarity.

nothing passed the CRC, so i never got a frame i trusted. the README had warned that one capture could be from a different site, which was a good reason not to force a decode. the console path did not need them anyway.

## 4. Exploitation / Solution

once the live secret and frame rules were fixed, all the console wanted was the whitened body. the 19-byte keystream is `FFFF8001C007E01C707FF9C01BE06271B8FE3F`, and the CRC is CRC-16/X-25 over the plaintext from LEN through DATA, polynomial `0x1021` reflected as `0x8408`, init `0xFFFF`, final XOR `0xFFFF`, appended little-endian. i built the ten bodies offline with this script, which also self-checks against the datasheet vector:

```python
import struct

secret = struct.unpack('<I', bytes.fromhex('5a445b54'))[0] ^ 0xA5A5A5A5
# 0x545B445A ^ 0xA5A5A5A5 = 0xF1FEE1FF

def whit(buf, seed=0x1FFFF):
    s = seed
    out = bytearray()
    for b in buf:
        o = 0
        for i in range(7, -1, -1):
            o = (o << 1) | (((b >> i) & 1) ^ ((s >> 16) & 1))
            s = ((s << 1) | (((s >> 16) ^ (s >> 13)) & 1)) & 0x1FFFF
        out.append(o)
    return bytes(out)

ks = whit(bytes(19))

def crc_x25(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF

def token(secret, seq, dst, cmd, il):
    x = secret ^ seq ^ (il << 8) ^ (cmd << 24) ^ ((dst * 0x9E3779B9) & 0xFFFFFFFF)
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 17
    x ^= (x << 5) & 0xFFFFFFFF
    return x & 0xFFFFFFFF

def body(secret, seq, dst, cmd, il):
    pt = (bytes([19, 2]) + b'\xff\xff' + dst.to_bytes(2, 'big') +
          seq.to_bytes(4, 'big') + bytes([cmd]) + il.to_bytes(2, 'big') +
          token(secret, seq, dst, cmd, il).to_bytes(4, 'big'))
    pt += crc_x25(pt).to_bytes(2, 'little')
    return bytes(a ^ b for a, b in zip(pt, ks)).hex().upper()

assert token(0x11223344, 1, 0x0101, 0x21, 0) == 0x3034A66A
assert body(0x11223344, 1, 0x0101, 0x21, 0) == 'ECFD7FFEC106E01C707ED8C01BD056D7D20E7B'
print(body(secret, 1, 0x0101, 0x21, 0))
# ECFD7FFEC106E01C707ED8C01BFBACA7EC3FE3
```

those two asserts reproduce the datasheet vector before any live frame: token `0x3034A66A` and the exact whitened body the console had shown. the printed line uses the live secret and is frame one.

all ten bodies:

```text
 1 MUTE THR-1      dst=0101 seq=1  cmd=21 il=0000 token=1BCED654 body=ECFD7FFEC106E01C707ED8C01BFBACA7EC3FE3
 2 MUTE THR-2      dst=0102 seq=2  cmd=21 il=0001 token=3A74A04C body=ECFD7FFEC105E01C707DD8C01ADA16D1F448B7
 3 MUTE THR-3      dst=0103 seq=3  cmd=21 il=0003 token=52C11755 body=ECFD7FFEC104E01C707CD8C018B2A366EDCF90
 4 MUTE THR-4      dst=0104 seq=4  cmd=21 il=0007 token=BEDD659A body=ECFD7FFEC103E01C707BD8C01C5EBF14224E5D
 5 RETRACT ROD-3   dst=0203 seq=5  cmd=31 il=000F token=84F9E99F body=ECFD7FFEC204E01C707AC8C014649B9827B03D
 6 RETRACT ROD-1   dst=0201 seq=6  cmd=31 il=004F token=EAF0983E body=ECFD7FFEC206E01C7079C8C0540A92E986DE82
 7 RETRACT ROD-2   dst=0202 seq=7  cmd=31 il=005F token=ED519C7C body=ECFD7FFEC205E01C7078C8C0440D33EDC49334
 8 UNLOCK PAD      dst=0301 seq=8  cmd=41 il=007F token=D167DB27 body=ECFD7FFEC306E01C7077B8C0643105AA9F361A
 9 OPEN PAD        dst=0301 seq=9  cmd=42 il=00FF token=A2724286 body=ECFD7FFEC306E01C7076BBC0E44210333ED400
10 READ_FLAG MAINT dst=0001 seq=10 cmd=7F il=00FF token=B83FD2DC body=ECFD7FFEC006E01C707586C0E4585DA364727E
```

![transmitter form with the datasheet placeholder and the documented PHY defaults](images/console-transmitter.png)

i set the PHY to the datasheet values (`869.525` MHz, `GFSK`, `19200` deviation, `76800` symbol rate, `MANCHESTER`) and posted each body as JSON:

```text
POST /api/transmit
Content-Type: application/json

{"frequency":"869.525","modulation":"GFSK","deviation":"19200","symbol_rate":"76800","encoding":"MANCHESTER","frame":"ECFD7FFEC106E01C707ED8C01BFBACA7EC3FE3"}
```

the console adds the preamble, sync, Manchester chips, and GFSK itself, so the frame field is only the whitened body. the first response was encouraging:

```json
{"message":"THR-1 muted. Interlock 0x0001.","ok":true,"reason":"accepted","state":{"mask":1,"faults":0,"next_move":"MUTE THR-2"}}
```

i kept the sends under the five frames per second limit and did not reset between steps. after each one i read `mask` and `faults`. all ten were accepted, `faults` stayed 0, and the mask walked `0x0001, 0x0003, 0x0007, 0x000F, 0x004F, 0x005F, 0x007F, 0x00FF, 0x00FF, 0x00FF`. `STORM HOLD` turned into `MISSION COMPLETE`, PAD read `OPEN`, and the last `READ_FLAG` to MAINT released the flag.

## 5. Flag

step 10 came back as `Site flag released.` with `ok: true` and `reason: accepted`. the final `GET /api/state` had `flag_released: true` and the flag in `state.flag`:

```json
{
 "faults": 0,
 "flag": "RAIJIN{3e3a679a-4fd1-4d67-a819-83623bc7941e}",
 "flag_released": true,
 "mask": 255,
 "next_move": "MISSION COMPLETE",
 "pad": "OPEN",
 "success": true
}
```

none of that was in the local bundle. the live maintenance service only handed it over after the cradle opened and the last frame was accepted.

![completed console with released flag](images/console-complete.png)

![closer view of the released flag](images/console-flag.png)

```text
RAIJIN{3e3a679a-4fd1-4d67-a819-83623bc7941e}
```

## 6. Lessons Learned

the OTP row is the check i would do first next time. the live and local firmware differed only in the four bytes at `0xFF00`, and the local value was a perfectly plausible trap. compare the live `/firmware` download against the bundle copy and read those four bytes as a little-endian word before deriving any token. the factory mask `0xA5A5A5A5` and the `ldr` endianness are the two places to get it wrong.

the replay index was the other pitfall. the datasheet says per-destination sequence, but the firmware indexes `last_seq[DST & 7]` and `bhs` wants strictly greater values. a plan that starts each destination at sequence 1 fails at the first shared index; one global sequence is safe under both the firmware and a real per-destination check.

the sequence is stored before the interlock check too, so a bad mask burns it. read the mask back after every frame.

the datasheet worked example earned its keep as a test vector. it pins the token, the whitening keystream, and the CRC scope without touching the live box. the IQ captures were the detour: Manchester slicing, bit alignment, dewhitening, and CRC checks never produced a frame i trusted. a better demodulator or clock recovery might get something out of them, but i did not test that, and the console path did not need it.

## 7. References

- [Python 3](https://www.python.org/) for the frame builder and firmware simulation
- [Capstone](https://www.capstone-engine.org/) for the firmware disassembly
