# clouded metrics — forensics

Author / Team: niggæ  
Category: forensics  
Difficulty: [not shown]  
Points: 200  

---

## 1. Challenge Overview

clouded metrics was a forensics challenge from Raijin CTF 2026, and the config blob never quite added up. [challenge.zip](challenge.zip) held [capture.pcap](extracted/capture.pcap) and [memory.dmp](extracted/memory.dmp). the page said the host ran CloudMetrics and checked in with `sync.cloud-metrics.io` on a timer. the config response was encrypted with a long hexadecimal key passed on the command line. the job was to recover the key from memory and decrypt the config. the arithmetic on that blob is what eventually pointed me away from the network response and into the dump.

## 2. Initial Analysis

the network config was the obvious place to start, so i pulled the HTTP response out of the capture. its JSON body had a base64 `cfg` field. i decoded it and checked the block arithmetic first:

```sh
$ python3 - <<'EOF'
import base64, re

d = open("extracted/capture.pcap", "rb").read()
cfg = re.search(rb'"cfg":"([^"]+)"', d).group(1)
b = base64.b64decode(cfg)
print(len(b), len(b) - 16, (len(b) - 16) % 16)
EOF
120 104 8
```

taking the first 16 bytes as an IV left 104 bytes. AES-CBC encrypts in 16-byte blocks, so a CBC ciphertext has to be a multiple of 16. `104 = 6 * 16 + 8` leaves a partial block, which rules out `IV || AES-CBC ciphertext` entirely. that mismatch was the break i needed: the ciphertext had to be somewhere else.

there was a plain browser request to `www.google.com` in the capture as noise, then the CloudMetrics beacons. those beacons handed over the next useful value:

```sh
$ strings -a extracted/capture.pcap | grep BEACON
BEACON|WRK-8842|status=OK|sess=7f3a9c2e1b8d4f06|seq=3|hmac=434c97725d425b49
BEACON|WRK-8842|status=OK|seq=4|nonce=/VT4uKYG2GY=
BEACON|WRK-8842|status=OK|seq=5|nonce=T0ijYt+XWFk=
BEACON|WRK-8842|status=OK|seq=6|nonce=qYaknX1lv3A=
```

only the first beacon carried a session, `7f3a9c2e1b8d4f06`. it is 16 ASCII characters, not 8 raw bytes, and that distinction changes the SHA-256 input later.

## 3. Methodology

i searched [memory.dmp](extracted/memory.dmp) for both `WRK-8842` and the session, and hit a `[CM_INTERNAL]` blob:

```sh
$ strings -a -n 6 extracted/memory.dmp | grep CM_INTERNAL
[CM_INTERNAL] blob=Ll8bB1UuUCsBWlAXHFUX
```

right after the blob sat a block of printable but scrambled text beginning `79 7a 31 3f 23`, or `yz1?#`. as ASCII it is nonsense. one xor with `0x5a` turns the five bytes into `23 20 6b 65 79`, which reads `# key`. that was enough to decode the rest:

```sh
$ python3 - <<'EOF'
d = open("extracted/memory.dmp", "rb").read()
i = d.find(b"[CM_INTERNAL]")
j = d.find(b"\x00", i) + 1
while d[j] == 0:
    j += 1
recipe = d[j:d.find(b"\x00", j)]
print(bytes(c ^ 0x5a for c in recipe).decode())
EOF
```

the decoded instruction spelled out the whole recipe:

```text
# deobfuscate blob with repeating XOR key 'CloudMetrics'
# then AES-256-CBC, IV is first 16 bytes of the ciphertext blob
seed[i] = blob[i] XOR "CloudMetrics"[i mod 12]
key     = SHA-256("WRK-8842" || "7f3a9c2e1b8d4f06" || seed)
```

this was also where the easy mistakes lived. the digest is SHA-256 over the host id `WRK-8842`, the session string from the beacon, and the deobfuscated blob, hashed as one concatenated byte string. the order matters because every part goes into that one string, and swapping two of them gives a different digest. the session also has to be the 16-byte ASCII string, not the 8 bytes you get from hex-decoding it.

the dump was not shy about decoys. it held a literal `RAIJIN{AES_1s_t00_h4rd}` and 15 different `--key=` hex strings, and the key derived above was none of them.

## 4. Exploitation / Solution

the `[CM_INTERNAL]` blob is 15 bytes, not 16, which changes how the repeating key lines up. base64 decoding it and applying the repeating XOR gives a worked table:

```text
blob = 2e 5f 1b 07 55 2e 50 2b 01 5a 50 17 1c 55 17
key  = 43 6c 6f 75 64 4d 65 74 72 69 63 73 43 6c 6f
seed = 6d 33 74 72 31 63 35 5f 73 33 33 64 5f 39 78
       m  3  t  r  1  c  5  _  s  3  3  d  _  9  x
```

the key row is just `CloudMetrics` repeated. with a 15-byte blob and a 12-byte key, positions 12 to 14 wrap around to `C`, `l`, `o`. so `2e XOR 43 = 6d` gives `m`, and `17 XOR 6f = 78` gives `x`. a quick script agreed:

```sh
$ python3 - <<'EOF'
import base64
blob = base64.b64decode("Ll8bB1UuUCsBWlAXHFUX")
seed = bytes(c ^ ord("CloudMetrics"[i % 12]) for i, c in enumerate(blob))
print(len(blob), seed)
EOF
15 b'm3tr1c5_s33d_9x'
```

next came the key itself. the inputs are 8, 16, and 15 bytes, so the SHA-256 message is 39 bytes and the digest is 32 bytes, exactly the AES-256 key size:

```sh
$ python3 - <<'EOF'
import hashlib
key = hashlib.sha256(b"WRK-8842" + b"7f3a9c2e1b8d4f06" + b"m3tr1c5_s33d_9x").hexdigest()
print(key)
EOF
c185569262f97c16b7cd6d52b34dc7ab8650c49465bd8e87cbdcf35f8054b1cb
```

with a 32-byte digest in hand, i went looking for structure in the dump and scanned for the `DE AD BE EF` and `CA FE BA BE` markers:

```sh
$ python3 - <<'EOF'
d = open("extracted/memory.dmp", "rb").read()
i = d.find(bytes.fromhex("deadbeef"))
j = d.find(bytes.fromhex("cafebabe"), i)
print("between:", j - i - 4)
field = d[i + 4:i + 4 + 64]
print("iv:", field[:16].hex())
print("ct:", field[16:].hex())
EOF
between: 64
iv: a44b36bdbf3ca948cc9279037d152f9d
ct: 890b39553383158eaa03b134affd48179139abb842df555452641dbb71e488f07149c5d5020f6ed484a4a1473fe27a75
```

64 bytes between the markers is a clean split: 16 bytes of IV and 48 bytes of ciphertext, and `48 / 16 = 3` gives three whole AES blocks. AES-CBC decryption is `P_i = D_K(C_i) XOR C_{i-1}`, with `C_{-1}` set to the IV. the IV only touches the first block's XOR, and every later block chains off the previous ciphertext block.

```sh
$ CT=890b39553383158eaa03b134affd48179139abb842df555452641dbb71e488f07149c5d5020f6ed484a4a1473fe27a75
$ KEY=c185569262f97c16b7cd6d52b34dc7ab8650c49465bd8e87cbdcf35f8054b1cb
$ IV=a44b36bdbf3ca948cc9279037d152f9d
$ printf "$CT" | xxd -r -p | openssl enc -aes-256-cbc -d -K "$KEY" -iv "$IV" -nopad | xxd
00000000: 5241 494a 494e 7b63 3072 7233 6c34 7431  RAIJIN{c0rr3l4t1
00000010: 306e 5f31 735f 6834 7264 3372 5f74 6834  0n_1s_h4rd3r_th4
00000020: 6e5f 3174 5f6c 3030 6b73 7d05 0505 0505  n_1t_l00ks}.....
```

the flag was sitting in that output, 43 bytes of it. `43 = 2 * 16 + 11`, so the last block holds 11 flag bytes and `16 - 11 = 5` padding bytes. PKCS#7 writes that many bytes of that value, hence the five `0x05` at the end. re-encrypting the plaintext reproduced the original 48 ciphertext bytes:

```sh
$ printf "$CT" | xxd -r -p | openssl enc -aes-256-cbc -d -K "$KEY" -iv "$IV" -nopad -out pt.bin
$ openssl enc -aes-256-cbc -e -K "$KEY" -iv "$IV" -nopad -in pt.bin | xxd -p -c 200
890b39553383158eaa03b134affd48179139abb842df555452641dbb71e488f07149c5d5020f6ed484a4a1473fe27a75
```

the network `cfg` never did decrypt for me. its 104-byte remainder rules out CBC, and the other common modes i tried gave nothing readable, so i left it as an open thread. the memory record carried the flag.

## 5. Flag

the plaintext from the memory record was the flag plus five `0x05` padding bytes. running it back through the same key and IV reproduced all 48 ciphertext bytes, so the key, the IV, and the block boundary all checked out.

```text
RAIJIN{c0rr3l4t10n_1s_h4rd3r_th4n_1t_l00ks}
```

## 6. Lessons Learned

check block alignment before chasing an encrypted blob. `120 - 16 = 104` and `104 mod 16 = 8` rule out a 16-byte IV plus CBC ciphertext for that network blob, full stop. that one division should have sent me to the beacons and the memory record a lot sooner.

look for an encoded recipe in memory, not just a raw key. the dump had 15 different `--key=` hex strings and a literal `RAIJIN{AES_1s_t00_h4rd}`, all decoys. the useful part was the XOR-encoded instruction that tied the host id, session, and seed together. the session had to be 16 ASCII bytes, not 8 hex-decoded bytes, or the SHA-256 input is wrong.

the network `cfg` stayed stubborn. i tried the derived key on it with CBC, CTR, CFB, and OFB, and tried the 15 `--key=` values as AES keys on the same blob while watching for a flag or a JSON header. none hit. AES-GCM and other authenticated modes are still untested on that blob, so it remains an open thread.

## 7. References

- [Python 3 documentation](https://docs.python.org/3/)
- [OpenSSL enc documentation](https://docs.openssl.org/3.0/man1/openssl-enc/)
- [GNU strings documentation](https://sourceware.org/binutils/docs/binutils/strings.html)
