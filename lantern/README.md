# lantern — mobile

Author / Team: niggæ  
Category: mobile  
Difficulty: [not shown]  
Points: 300  

---

## 1. Challenge Overview

"It does not speak in words, only in flashes, and it will not speak to a machine, only to an eye." that line from the description set the whole mood. it sounded like the app had to watch a flashing screen with a camera. the same description said the true name was split in three, and the flag format was `RAIJIN{part1part2part3}`.

the handout was [Lantern.apk](Lantern.apk) plus an instance address. the plan was to pull one fragment out of the light and two more out of the service, using keys hidden in the app.

![lantern challenge poster](Lantern_poster.png)

## 2. Initial Analysis

i opened [Lantern.apk](Lantern.apk) as a zip first. one `classes.dex`, no native libraries, and a single asset, `assets/ember.enc`. jadx pulled out a small `com.raijin.lantern` package, and the constant that mattered was in `Lantern.java`:

```java
static final String PHRASE = "363b342e3f2834772c333d3336";
```

`Lantern.d` parses each hex pair and xors it with `0x5a`, so the whole blob fell out in one line:

```text
36 3b 34 2e 3f 28 34 77 2c 33 3d 33 36
^5a -> 6c 61 6e 74 65 72 6e 2d 76 69 67 69 6c
        l  a  n  t  e  r  n  -  v  i  g  i  l
```

the seed was `lantern-vigil`, and two values came out of it:

```text
verify key = SHA-256("lantern-vigil")[:5]   = 31c60c459f
ember key  = SHA-256("lantern-vigil|ember") = 66099200bec6e35004f318cf8103674e310ceddaa2c2a0d44e26886c87085c86
```

the five-byte verify key belonged to the camera payload. `Lantern.payload` takes 40 bits, packs them MSB-first into five bytes, xors those bytes with the key, then checks the fifth byte against the CRC-8 of the first four. `crc8` starts at zero, xors each byte into the register, and shifts eight times with the polynomial `0x07` (x^8 + x^2 + x + 1). a matching checksum meant the first four bytes printed as eight hex characters.

the same phrase produced the 32-byte AES key. `Ember.open` derives `SHA-256(phrase + "|ember")` itself, uses the first 16 bytes of `ember.enc` as the AES-CBC IV, and decrypts the remaining 32 bytes with AES-256-CBC/PKCS5. that plaintext turned out to be a taunt, `f0rg3s_th3_3mb3r_8291f08d`, not a fragment. the key still mattered; the real third piece was the API seal.

the instance page's javascript ended up more useful than the camera. it called `POST api/session` and got the flash data straight back. the session i used returned:

```bash
curl -s -X POST "$BASE/api/session"
```

```json
{"bits":"1101110100011001110010100111100101011100","ok":true,"unit":0.5}
```

the page flipped black for three units, white for three units, then played the 40 bits at half a second each. the app would have recorded the same bits through its camera. they were already sitting in the HTTP response, so there was no reason to film anything.

## 3. Methodology

i rebuilt the decoder in python to check the checksum before sending a code. the whole algorithm:

```python
import hashlib

key5 = hashlib.sha256(b"lantern-vigil").digest()[:5]  # 31c60c459f

def decode(bits):
    b = bytearray(5)
    for i, ch in enumerate(bits):
        if ch == "1":
            b[i // 8] |= 1 << (7 - (i % 8))
    for i in range(5):
        b[i] ^= key5[i]
    crc = 0
    for byte in b[:4]:
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xff if crc & 0x80 else (crc << 1) & 0xff
    assert crc == b[4]
    return b[:4].hex()
```

the packing is the part worth slowing down for. bit 0 of the input becomes the `0x80` bit of byte 0, bit 7 becomes `0x01`, bit 8 becomes `0x80` of byte 1, and so on. the first eight bits `11011000` therefore become `0xd8`. the xor then mixes in the five-byte key, and the fifth byte is not payload; it is the checksum of the four code bytes.

a worked example i ran through the decoder:

```text
bits    1101100011000011111010001111011110011101
packed  d8 c3 e8 f7 9d
xor     31 c6 0c 45 9f
result  e9 05 e4 b2 02
crc8(e9 05 e4 b2) = 02
code    e905e4b2
```

the live session bits produced a different valid code, `ecdfc63c`:

```text
bits    1101110100011001110010100111100101011100
packed/after xor  ec df c6 3c c3
crc8(ec df c6 3c) = c3
code    ecdfc63c
```

both passed the app's check, and i used the live session and its code for the run below. later i posted the worked-example code `e905e4b2` on its own and `/api/verify` accepted it too, even though the session i had just decoded gave `ecdfc63c`. the endpoint took a valid frame without tying it to that particular session.

next came the `ember` token, an HS256 JWT. the header and payload are base64url without padding, and the third segment is `HMAC-SHA256(secret, header + "." + payload)` encoded the same way. the payload named a `rank`, and the API message said the ember "speaks of your rank", so the signature was the thing to attack. i ran the token's signing input against rockyou and got a match at line 63939, `kabuki`. with that secret i could sign any payload, including `rank: keeper`.

the last piece was the seal. `/api/ember` hands back base64 that decodes to 32 bytes. AES-CBC needs a 16-byte IV and a ciphertext that is a multiple of 16, so the natural split is the first 16 bytes as IV and the last 16 as one ciphertext block. the key is the 32-byte ember key from the APK. decryption is `P1 = D_K(C1) xor IV`, then PKCS#7 unpadding, which should leave the final fragment.

## 4. Exploitation / Solution

i turned those bits into `ecdfc63c` and posted it as the `code` field:

```bash
curl -s -X POST "$BASE/api/verify" \
  -H 'Content-Type: application/json' \
  -d '{"code":"ecdfc63c"}'
```

part one and a JWT came back in the response:

```json
{"ember":"<JWT>","fragment":"5bf297d0-8e3","message":"The lantern answers. Part 1 of 3. Keep the ember: it speaks of your rank.","ok":true,"part":"1/3"}
```

the JWT payload's relevant claims were:

```json
{"sub":"vigil","rank":"novice"}
```

`novice` was not enough. the token as-is got `403 {"message":"Novices see only the first light.","ok":false}`. the asset plaintext `f0rg3s_th3_3mb3r_8291f08d` failed as a bearer token too, and `lantern-vigil` and that plaintext failed as JWT secrets with several rank values. all of those came back 401 `The ember is cold, or counterfeit.`

the signature was the weak point. i recomputed the HMAC for each rockyou candidate and compared it with the token's third segment. `kabuki` at line 63939 matched. this signer mints a keeper token with the same header and a new payload:

```python
import base64, hashlib, hmac, json, time

def b64(x):
    return base64.urlsafe_b64encode(x).rstrip(b"=").decode()

def jwt(secret, claims):
    h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64(json.dumps(claims, separators=(",", ":")).encode())
    s = b64(hmac.new(secret, (h + "." + p).encode(), hashlib.sha256).digest())
    return h + "." + p + "." + s

now = int(time.time())
tok = jwt(b"kabuki", {"sub": "vigil", "rank": "keeper", "iat": now, "exp": now + 86400})
```

the header and payload are base64url, and the signature is HMAC-SHA256 over the exact `header.payload` string. the server verifies that signature and then reads the `rank` claim. since i could re-sign with `kabuki`, swapping `novice` for `keeper` was enough. other rank strings still failed with 403; `keeper` was the value the endpoint wanted.

`/api/ember` with the forged token returned part two and the seal:

```bash
curl -s "$BASE/api/ember" -H "Authorization: Bearer $tok"
```

```json
{"fragment":"e-4b3e-a678-","message":"The keeper's ember burns. Part 2 of 3. The last ember comes sealed; the lantern keeps the way to open it.","ok":true,"part":"2/3","seal":"WlDz3RJdHjUroUYXTsBn6UNZGeU7i1JNVZDQmI3QMrQ="}
```

every `/api/ember` call returned a different seal, so i decoded this one and split it at byte 16:

```text
seal hex  5a50f3dd125d1e352ba146174ec067e9435919e53b8b524d5590d0988dd032b4
iv        5a50f3dd125d1e352ba146174ec067e9
ct        435919e53b8b524d5590d0988dd032b4
```

the ciphertext is one 16-byte block, which is exactly what AES-CBC needs for a short plaintext. i used the 32-byte ember key from the APK:

```bash
printf '%s' 'WlDz3RJdHjUroUYXTsBn6UNZGeU7i1JNVZDQmI3QMrQ=' | base64 -d > seal.bin
tail -c 16 seal.bin > ct.bin
openssl enc -aes-256-cbc -d \
  -K 66099200bec6e35004f318cf8103674e310ceddaa2c2a0d44e26886c87085c86 \
  -iv 5a50f3dd125d1e352ba146174ec067e9 \
  -in ct.bin
```

out came `d23a6ff594c8`. openssl stripped the PKCS#7 padding, so that was the plaintext fragment directly. in CBC terms, the block decrypts to `D_K(ct)`, the IV is xored in, and the four `0x04` padding bytes are removed.

i joined the three pieces:

```python
>>> "5bf297d0-8e3" + "e-4b3e-a678-" + "d23a6ff594c8"
'5bf297d0-8e3e-4b3e-a678-d23a6ff594c8'
```

the result is 36 characters and has the UUIDv4 layout: the version nibble in `4b3e` is 4, and the variant nibble in `a678` is `a`.

two decoys were waiting. `assets/ember.enc` looked like the obvious secret, but it decrypted to `f0rg3s_th3_3mb3r_8291f08d`, a taunt rather than a fragment. the instance page also had an HTML comment with `RAIJIN{n1c3_try_th3_l4nt3rn_h4s_n0_fl4g_h3r3}`. neither value belonged in the flag.

one more thing bit me at the very end. my first solve script hardcoded the prefix as `RAJIN{...}`, but the format was `RAIJIN{part1part2part3}`, so i fixed the prefix before assembling the value. the three fragments themselves never changed.

## 5. Flag

part one came back from `/api/verify`, part two from `/api/ember`, and part three from decrypting the seal with the ember key. the fragments joined into a 36-character UUIDv4, matching the stated `RAIJIN{part1part2part3}` format. that structure and the clean joins were all the verification the local evidence offered.

```text
RAIJIN{5bf297d0-8e3e-4b3e-a678-d23a6ff594c8}
```

## 6. Lessons Learned

next time i'll read the instance page's javascript before setting up a camera. the "only to an eye" line set the theme, but `/api/session` handed over the same 40 bits, so the flash sequence could be decoded from the HTTP response instead of filmed.

the verify step turned out looser than the clue suggested. the server accepted a valid frame even when it did not match the session i had decoded, so nothing bound a code to one session. retries got easier, but the frame and its crc were the part that mattered.

the JWT was the real gate. it looked like a normal HS256 token until the secret turned out to be a rockyou word. once `kabuki` matched line 63939, the `rank` claim was mine to change. the asset plaintext as a bearer token and the phrase and asset plaintext as JWT secrets all failed, which made the offline crack the useful path. the endpoint accepted `keeper` and rejected `novice`, `master`, `elder`, `warden`, and `admin` with the same 403 message.

the decoys were worth checking early. the APK asset decrypted cleanly, which made it look important, but the plaintext was a taunt. the fake flag in the page source was a similar trap. both cost less time than assuming the first readable string was the answer.

the prefix check matters too. my first script printed `RAJIN`, the challenge said `RAIJIN`, and a one-letter difference is enough to fail a submission.

## 7. References

- [JADX](https://github.com/skylot/jadx)
- [OpenSSL enc](https://docs.openssl.org/master/man1/openssl-enc/)
- [Python hashlib](https://docs.python.org/3/library/hashlib.html)
- [Python hmac](https://docs.python.org/3/library/hmac.html)
- [JWT introduction](https://jwt.io/introduction)
