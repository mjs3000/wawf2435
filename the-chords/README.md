# the chords — misc

Author / Team: niggæ  
Category: misc  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

the `(repeat)` at the bottom right of [TheChordsTabs.png](TheChordsTabs.png) is what made me look at the tab as a cipher instead of just music. the image was a short acoustic guitar arrangement, four chord columns over one line of scrambled lyrics. a four-column loop over a scrambled string looked like a repeating key, not a performance instruction. the description read:

> A guitarist left behind a sheet of music.

the job was to read the tab and turn the lyrics back into something meaningful.

![the guitar tab and the encoded lyrics](TheChordsTabs.png)

## 2. Initial Analysis

the other detail that mattered was in the header: standard tuning (`E A D G B e`) and a capo at fret 2. the tempo, 72 bpm, never came into the solve.

the four columns are the open shapes `A D G C`. take the first column. frets are counted from the capo, so the A and high e strings are open, the D, G, and B strings sit at fret 2, and the shape's notes are A, E, A, C#, E. that is an A major chord. the other columns match the open D, G, and C shapes. below the staff, the lyrics were `dl0rgt_x3lo_ul3_sw0sc`, 21 characters of letters, digits, and underscores.

## 3. Methodology

each fret is one semitone, so a capo at fret 2 raises every string by two semitones, and the written roots were not the ones that mattered. i used pitch classes with C=0, C#=1, ..., B=11 and shifted each root:

```text
written root   A   D   G   C
pitch class    9   2   7   0
+ capo 2       11  4   9   2
sounding root  B   E   A   D
```

mod 12 arithmetic gives `9+2=11` (B), `2+2=4` (E), `7+2=9` (A), and `0+2=2` (D). the sounding roots spell `BEAD`. all four chords are major, but the key only needs the roots, so `BEAD` became the repeating key.

then the repeat mark earned its keep. the four-chord loop keeps going, and the lyrics are 21 characters with only 14 letters. a four-letter key that advances only on letters runs through three full cycles and two extra letters. that fit a Vigenère ciphertext. with A=0, ..., Z=25, `BEAD` becomes the shift vector `[1, 4, 0, 3]`. decryption is:

```text
P = (C - K) mod 26
```

`C` is the ciphertext letter value, `K` is the current key value, and `P` is the plaintext letter value. the key position is not the character position: it advances only when the current character is a letter. digits and underscores are copied unchanged and leave the key position alone. put differently, the key position is the number of letters already processed modulo 4.

i ran a control with the written shapes as well. using `ADGC` as the key, which is `[0, 3, 6, 2]`, the start looks like this:

```text
d(3)  - A(0) = 3  -> d
l(11) - D(3) = 8  -> i
0 copied
r(17) - G(6) = 11 -> l
```

the full result is `di0let_u3fm_ui3_mu0sz`, which is not readable. the capo transposition was necessary, not cosmetic.

## 4. Exploitation / Solution

i started at the front and counted only letters for the key. the first two letters are `d` and `l`:

```text
d = 3, B = 1: (3 - 1) mod 26 = 2 -> c
l = 11, E = 4: (11 - 4) mod 26 = 7 -> h
```

the next character is `0`. it is copied unchanged and does not advance the key, so the key position is still 2, which is `A`. the next letter `r` therefore uses `A`:

```text
r = 17, A = 0: (17 - 0) mod 26 = 17 -> r
```

if the `0` had consumed a key letter, `r` would have used `D` instead:

```text
r = 17, D = 3: (17 - 3) mod 26 = 14 -> o
```

that would make the opening `ch0o` instead of `ch0r`, the drift i wanted to avoid. the full alignment is:

```text
lyrics   d l 0 r g t _ x 3 l o _ u l 3 _ s w 0 s c
key      B E . A D B . E . A D . B E . . A D . B E
plain    c h 0 r d s _ t 3 l l _ t h 3 _ s t 0 r y
```

the key row uses `.` where the character is not a letter. the decoded line is `ch0rds_t3ll_th3_st0ry`.

to check the key schedule, i ran the same alignment backwards. encryption is `C = (P + K) mod 26`, so the first two letters become:

```text
c = 2, B = 1: (2 + 1) mod 26 = 3 -> d
h = 7, E = 4: (7 + 4) mod 26 = 11 -> l
```

the full re-encryption returns `dl0rgt_x3lo_ul3_sw0sc`, which matches the original lyrics. the round trip confirms both the key order and the rule that nonletters do not consume key letters.

the same thing in python:

```python
lyrics = "dl0rgt_x3lo_ul3_sw0sc"
key = "BEAD"

def shift(text, sign):
    out, key_pos = [], 0
    for ch in text:
        if ch.isalpha():
            k = ord(key[key_pos % len(key)].lower()) - ord("a")
            v = (ord(ch.lower()) - ord("a") + sign * k) % 26
            out.append(chr(v + ord("a")))
            key_pos += 1
        else:
            out.append(ch)
    return "".join(out)

plain = shift(lyrics, -1)
print(plain)
print(shift(plain, 1))
```

```text
ch0rds_t3ll_th3_st0ry
dl0rgt_x3lo_ul3_sw0sc
```

## 5. Flag

the decoded line `ch0rds_t3ll_th3_st0ry` held up under the round-trip check, so i wrapped it in the event format:

```text
RAIJIN{ch0rds_t3ll_th3_st0ry}
```

## 6. Lessons Learned

the repeat mark and the capo are the two details i would check sooner next time. the repeat mark turned four chords into a repeating key, and the capo changed the written roots into the letters that actually keyed the cipher. without the capo the key is `ADGC`, and the decoded text is `di0let_u3fm_ui3_mu0sz`, so the transposition is not cosmetic.

the key schedule was the real pitfall. advancing a repeating key on every character is the easy habit, but then the first `0` would consume the `A` and shift every later key letter. `r` would decode as `o`, and the opening would be `ch0o` instead of `ch0r`. i did not test a full variant that advances on digits and underscores; the first-letter calculation and the successful round trip were enough.

if i saw another tab with a capo, i would write the sounding notes next to the shapes before looking for a cipher. the tempo was a decoy in this challenge, not part of the key.

## 7. References

- [Vigenère cipher](https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher), the repeating-key subtraction used here
