# dead drop — misc

Author / Team: niggæ  
Category: misc  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

three short beeps around 1000 Hz were the first thing that jumped out of [call.wav](call.wav). that recording was one of two files sitting beside a 68-byte [drop.bin](drop.bin), with [radio.wav](radio.wav) as the other. the description promised the drop would open for whoever held both halves:

> The drop is sealed. It will open for the one who has both halves, and for no one who has only one.
>
> Be patient. Listen with your eyes.

![dead drop challenge poster](DeadDrop_poster.png)

the poster added "Not everything is in the voice," and that was the nudge i needed. if it wasn't in the audio itself, it had to be in how the audio looked. so the plan became: find both halves, work out how they unlocked the drop, and recover the flag.

## 2. Initial Analysis

the beeps split the 105-second recording cleanly in two: a dialed number before them, a typed message after. the seven tones in front of the beeps were `5 5 5 0 1 4 2`, or `5550142`.

the tones after the beeps encoded old-phone multi-tap. DTMF puts a key at the crossing of one row tone and one column tone:

```text
rows:    697, 770, 852, 941 Hz
columns: 1209, 1336, 1477, 1633 Hz
```

to classify a frame, i ran a Goertzel filter over each of those eight frequencies to measure the energy there:

```text
s[n] = x[n] + 2 cos(2πf/fs) s[n-1] - s[n-2]
power = s[N-1]^2 + s[N-2]^2 - 2 cos(2πf/fs) s[N-1] s[N-2]
```

with 25 ms frames and a 5 ms hop, i kept the frames where one row and one column clearly dominated. that pair gave the digit, and multi-tap turned a run of presses on the same key into a letter:

```text
2 ABC   3 DEF   4 GHI   5 JKL
6 MNO   7 PQRS  8 TUV   9 WXYZ
0 space * erase
```

presses on the same key less than 0.4 s apart belonged to one letter, while a longer pause started the next. `66` was `N`, the second letter on key 6, and `7777` was `S`, the fourth letter on key 7. the line came out as:

```text
DROP IS SEALED PASS MOTHLIGHT CODE IS ON THE AIR ABOVE THE VOICES
```

two erasures stood out in the recording: a `Y` on key 9 was erased before the final `T` in `MOTHLIGHT`, and an `E` was erased and retyped in `ABOVE`. that left one half as `MOTHLIGHT`, with the message pointing at the other half somewhere on the air above the voices.

[radio.wav](radio.wav) was 14 seconds of noise until the spectrogram showed two text-shaped bands. a spectrogram is just a short-time Fourier transform: time on the x-axis, frequency on the y-axis, brightness for the magnitude at each frequency. text shows up as energy added in narrow bands. the lower one, around 6 to 10 kHz, spelled `63W43Y4X`; the upper one, around 16 to 20 kHz, spelled `FP227FL6`.

![full radio spectrogram showing both strings](radio-all.png)

both strings decoded as valid base32. five bits per character means eight characters carry 40 bits, so 5 bytes:

```python
>>> import base64
>>> base64.b32decode('63W43Y4X').hex()
'f6edcde397'
>>> base64.b32decode('FP227FL6').hex()
'2bf5af957e'
```

the lower string was tempting, but speech energy sits mostly below 4 kHz, and the phone message said above the voices. the upper band was the higher-frequency one, so i stayed with `FP227FL6`. the key later wanted the literal eight-character string, not the five decoded bytes.

the binary still didn't fit. its first eight bytes read `DROPMNIC`:

```text
00000000: 4452 4f50 4d4e 4943 1f11 8f99 5b47 88b6  DROPMNIC....[G..
00000010: 41ea 565f 89dd 5baa 52fa 7602 ff2f 3e98  A.V_..[.R.v../>.
```

the other 60 bytes looked random. treating `DROPMNIC` as one eight-byte header was where i went wrong: with a 16-byte IV after it, the ciphertext would be 68 - 8 - 16 = 44 bytes, which is not a multiple of the 16-byte AES block size.

## 3. Methodology

the header itself was the pivot. `DROP` looked like a four-byte marker, and `MNIC` looked like the start of a 16-byte IV. splitting after four bytes made everything line up:

```text
68 = 4 (DROP) + 16 (IV) + 48 (ciphertext)
48 = 3 * 16
```

that gave four bytes of `DROP`, the next 16 as the IV with `MNIC` at its start, and three AES blocks at the end. `DROPMNIC` was never one word, just `DROP` running into the IV.

the halves fell into place too: `MOTHLIGHT` was the password and `FP227FL6` the radio code. before the layout clicked, i threw AES-GCM, ChaCha20-Poly1305, PBKDF2-derived keys, and XOR against combinations of the two audio clues. none of them recovered a flag, because i was guessing at the cipher instead of reading the file format. the bytes settled it this time.

## 4. Exploitation / Solution

the layout i settled on:

```text
blob[:4]   = DROP
blob[4:20] = IV (16 bytes, starts with MNIC)
blob[20:]  = ciphertext (48 bytes)
```

the key input was the literal ASCII string `MOTHLIGHT|FP227FL6`. the pipe was part of it, not a separator i swapped out. hashing 18 bytes with raw SHA-256 gives a 32-byte digest, exactly the AES-256 key size:

```bash
printf 'MOTHLIGHT|FP227FL6' | sha256sum
```

```text
3db7fc1df6c8c2d235610b8f35f97e56aaa87c9cdaa32e7ede54503b61beacaa  -
```

the IV was bytes 4 through 19 of [drop.bin](drop.bin), and the ciphertext was the last 48 bytes. i pulled the IV out first:

```bash
xxd -p -s 4 -l 16 drop.bin
```

```text
4d4e49431f118f995b4788b641ea565f
```

then the ciphertext, and `openssl enc` did the rest:

```bash
dd if=drop.bin bs=1 skip=20 of=ct.bin 2>/dev/null
KEY=3db7fc1df6c8c2d235610b8f35f97e56aaa87c9cdaa32e7ede54503b61beacaa
IV=4d4e49431f118f995b4788b641ea565f
openssl enc -d -aes-256-cbc -K "$KEY" -iv "$IV" -in ct.bin
```

```text
DROP1:RAIJIN{d34d_dr0p_702393e0}
```

AES-CBC decrypts each block with the key, then XORs in the previous ciphertext block, or the IV for the first one:

```text
P1 = D_K(C1) xor IV
P2 = D_K(C2) xor C1
P3 = D_K(C3) xor C2
```

the plaintext was 32 bytes, two AES blocks. PKCS#7 pads it with 16 bytes of `0x10` because 32 is already a multiple of 16, which is why the padded plaintext is 48 bytes, or three blocks. a `-nopad` decrypt showed that padding block. re-encrypting the padded plaintext with the same key and IV gave back the original ciphertext:

```bash
openssl enc -d -aes-256-cbc -K "$KEY" -iv "$IV" -nopad -in ct.bin \
  | openssl enc -e -aes-256-cbc -K "$KEY" -iv "$IV" -nopad \
  | cmp - ct.bin && echo 'ciphertext matches'
```

```text
ciphertext matches
```

the `DROP1:` prefix looked like a format label, so the flag had to be the bracketed part.

## 5. Flag

the flag came out of the decrypted plaintext. the re-encryption check above proved the same key, IV, and ciphertext reproduced all 48 original bytes.

```text
RAIJIN{d34d_dr0p_702393e0}
```

## 6. Lessons Learned

the four-byte header was the whole solve. next time i see a magic string that could be four bytes or eight, i'll check field alignment both ways before trusting the longer reading. the arithmetic is the check: eight bytes of header plus a 16-byte IV leaves 44 bytes, which can't be three AES blocks, while four bytes of header leaves 48, which can. `DROPMNIC` reads like a word, but `DROP` plus an IV starting `MNIC` is what made the lengths work.

"listen with your eyes" turned out to be literal. the upper spectrogram line was the right half, and the lower string was a decoy on the path i took. both decoded as valid base32, so being valid wasn't enough to pick one. i never did test the lower string against another cipher.

the other trap was treating the halves as separate decoded values. the key input was the literal `MOTHLIGHT|FP227FL6`, with no base32 decoding of `FP227FL6` anywhere in it. i'd check that literal-versus-decoded choice sooner.

before the layout made sense, i actually tested AES-GCM, ChaCha20-Poly1305, PBKDF2-derived keys, and XOR. all of them failed because the format was still a guess.

## 7. References

- tools: python's `wave` module ([docs](https://docs.python.org/3/library/wave.html)), `openssl enc` ([docs](https://docs.openssl.org/3.0/man1/openssl-enc/)), and a spectrogram viewer
