# the glass aria — rev

Author / Team: niggæ  
Category: rev  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

`zout00-PYZ.pyz` stood out in the handout. a PyInstaller archive marker inside a windows executable usually means the logic is Python underneath, not a stripped binary, and that changes the whole approach.

the description set up a restoration puzzle and nothing else:

> Recover the correct arrangement and reveal the maker’s hidden inscription.

the file was [glass-aria.exe](glass-aria.exe), a windows executable, and it came with this illustration.

![illustration of the glass cylinder and the torn sheet music](glass-aria.png)

## 2. Initial Analysis

`file` confirmed the format, a 32-bit windows PE:

```text
$ file glass-aria.exe
glass-aria.exe: PE32 executable for MS Windows 5.00 (console), Intel i386, 4 sections
```

the strings were more useful. `zout00-PYZ.pyz` showed up right away, the usual PyInstaller archive name:

```text
$ strings -n 12 glass-aria.exe | grep -iE 'PYZ|pyinstaller'
zout00-PYZ.pyz
```

so this was less about staring at a binary and more about pulling out a Python program. pyinstxtractor handled the extraction and reported PyInstaller 2.1, Python 2.7, and 26 archive files:

```text
$ python3 pyinstxtractor.py glass-aria.exe
[+] Processing glass-aria.exe
[+] Pyinstaller version: 2.1+
[+] Python version: 2.7
[+] Length of package: 36683037 bytes
[+] Found 26 files in CArchive
[+] Beginning extraction...please standby
[+] Possible entry point: elfie.pyc
[+] Successfully extracted pyinstaller archive: glass-aria.exe
```

the entry point was a nice surprise. it was called a `.pyc`, but after the 8-byte header it was plain Python 2.7 source, not a marshalled code object:

```text
$ xxd -l 16 glass-aria.exe_extracted/elfie.pyc
00000000: 03f3 0d0a 0000 0000 696d 706f 7274 2062  ........import b
```

the first line was `import base64,zlib,hashlib`, and behind it sat a huge `SCORES` tuple. no decompiler required.

## 3. Methodology

the tail of `elfie.pyc` spelled out the packing scheme. `SCORES` is nine groups, and each group is 13,206 `(index, fragment)` pairs. the indices in a group permute `0` through `13205`. every fragment is base64 of `ciphertext XOR keystream`, with the keystream being the SHA-256 digest of the ASCII string `glass:<index>`. put the pairs back in index order and you recover the concatenated zlib stream. `zlib.decompress` inflates it, then the SHA-256 of the inflated source gets compared to one signature:

```python
SIGNATURE = '6518ebbb5e30a460eb687f4cf9f128f3dfb7e655fe0bdb34de0a0006d674f6fe'
for score in SCORES:
    blocks = []
    for index, fragment in sorted(score):
        key = hashlib.sha256(('glass:%d' % index).encode('ascii')).digest()
        data = bytearray(base64.b64decode(fragment))
        blocks.append(''.join(chr(v ^ bytearray(key)[j % 32]) for j,v in enumerate(data)))
    source = zlib.decompress(''.join(blocks))
    if hashlib.sha256(source).hexdigest() == SIGNATURE:
        exec(compile(source, '<cylinder>', 'exec'))
        break
```

the index in the key is why sorting matters at all. every fragment decrypts under its own 32-byte stream, but they are chunks of one zlib stream, so they only inflate when they are back in the original order. the hash is what decides whether the inflated source is the real program.

my first attempt to parse `SCORES` assumed each top-level entry was `(score, fragments)` and died with `ValueError: too many values to unpack (expected 2, got 13206)`. the error told me what was going on: each top-level entry is already a full group of 13,206 pairs. the inner loop in the original source had it right all along.

replaying the loader in Python 3 was mostly copy work. one snag: Python 2 joined `chr()` strings, but Python 3 wants bytes for `zlib.decompress`, so my replay builds a `bytearray` directly:

```python
import ast, base64, hashlib, re, zlib

raw = open('glass-aria.exe_extracted/elfie.pyc', 'rb').read()[8:].decode('latin1')
start = raw.index('SCORES = ') + len('SCORES = ')
end = raw.index('\nSIGNATURE')
groups = ast.literal_eval(raw[start:end])
signature = re.search(r"SIGNATURE = '([0-9a-f]+)'", raw).group(1)

for i, group in enumerate(groups):
    out = bytearray()
    for index, fragment in sorted(group):
        key = hashlib.sha256(('glass:%d' % index).encode()).digest()
        data = base64.b64decode(fragment)
        out.extend(v ^ key[j % 32] for j, v in enumerate(data))
    source = zlib.decompress(bytes(out))
    print(i, hashlib.sha256(source).hexdigest() == signature, len(source))
```

```text
0 False 3706166
1 False 3706166
2 False 3706166
3 False 3706166
4 False 3706166
5 True 3706166
6 False 3706166
7 False 3706166
8 False 3706166
```

all nine groups inflated to 3,706,166 bytes. so much for decompression as a filter. every group was a valid zlib stream, which meant the SHA-256 comparison was the only thing that could pick the real one. group index `5`, the sixth, matched the signature. that was the source for the arrangement check.

## 4. Exploitation / Solution

the decoded program was smaller than the loader. two constants drive the check, `REFERENCE` for the expected twelve-byte witness sequence and `SEALED` for the encrypted inscription, plus a little state machine:

```python
REFERENCE = 'd02e277b93874fe6d7944aec'
SEALED = 'dc40b4c84491b940c2c75025ea8642c1c3fbf1df0a383fc949c30b2bb8890189bf30cdb73fe9bf'
```

the check walks the submitted order from left to right. each bar makes an 8-bit value, rotates it left by `(i % 7) + 1`, xors it with `0xA7`, and folds that witness into the running state:

```python
state, result = 0x53, []
for i,bar in enumerate(order):
    shift = i%7+1
    value = (bar*13+state+i*7)&255
    witness = (((value<<shift)|(value>>(8-shift)))&255)^0xA7
    result.append(witness)
    state = (state+witness+17)&255
if ''.join(chr(v) for v in result).encode('hex') != REFERENCE:
    ...
```

in modulo-256 arithmetic, that rotation is `rotl8(x, s) = ((x << s) | (x >> (8 - s))) mod 256`, and the next state is `state' = (state + witness + 17) mod 256`.

start with slot one, `i = 0`, `shift = 1`, `state = 0x53`. trying `bar = 8` gives `value = (8*13 + 0x53) mod 256 = 104 + 83 = 187 = 0xbb`. rotate left once and `0xbb -> 0x77`, then `0x77 XOR 0xA7 = 0xD0`, which is exactly `REFERENCE[0]`. the other bars landed elsewhere:

```text
1 0x67
2 0x7d
3 0x53
4 0xa8
5 0x8e
6 0xe4
7 0xfa
8 0xd0 MATCH
9 0x36
10 0x0c
11 0x62
12 0x78
```

bar 8 also advanced the state to `(0x53 + 0xD0 + 0x11) mod 256 = 0x34`. next slot, `i = 1`, and `bar = 3` gives `value = (3*13 + 0x34 + 7) mod 256 = 0x62`. `rotl8(0x62, 2) = 0x89`, and `0x89 XOR 0xA7 = 0x2E`, the next reference byte. one down, eleven to go.

`state` only depends on bars already placed, so the order falls out one position at a time. slot `i` has just `12 - i` unused bars left to test. a match fixes the next bar and the next state, so if every slot has a single match there is no backtracking to do. i checked every candidate at every slot and none had two:

```python
REFERENCE = bytes.fromhex('d02e277b93874fe6d7944aec')

def step(state, i, bar):
    shift = i % 7 + 1
    value = (bar * 13 + state + i * 7) & 255
    witness = (((value << shift) | (value >> (8 - shift))) & 255) ^ 0xA7
    return witness, (state + witness + 17) & 255

order, state = [], 0x53
for i in range(12):
    candidates = [bar for bar in range(1, 13)
                  if bar not in order and step(state, i, bar)[0] == REFERENCE[i]]
    print(i + 1, candidates)
    bar = candidates[0]
    order.append(bar)
    state = step(state, i, bar)[1]
print('order:', ' '.join(map(str, order)))

state, result = 0x53, []
for i, bar in enumerate(order):
    witness, state = step(state, i, bar)
    result.append(witness)
print('reference:', bytes(result).hex())
```

```text
1 [8]
2 [3]
3 [11]
4 [1]
5 [6]
6 [10]
7 [4]
8 [12]
9 [2]
10 [9]
11 [5]
12 [7]
order: 8 3 11 1 6 10 4 12 2 9 5 7
reference: d02e277b93874fe6d7944aec
```

so the search tested `12 + 11 + ... + 1 = 78` candidates, not `12! = 479,001,600` permutations. that gap is the shortcut.

with the order verified, only a key derivation stood between me and the inscription. the program packs the twelve bar numbers as bytes, appends the literal `glass-comb`, hashes the 22-byte result with SHA-256, and uses the 32-byte digest as a repeating xor key:

```python
key = hashlib.sha256(struct.pack('12B',*order)+'glass-comb').digest()
inscription = ''.join(chr(ord(v)^ord(key[i%32])) for i,v in enumerate(SEALED.decode('hex')))
```

`struct.pack('12B', *order)` is just the 12 raw bytes `08 03 0b 01 06 0a 04 0c 02 09 05 07`, so the hashed message is those bytes followed by the ASCII `glass-comb`. the key starts with `8e 01 fd 82`, and the first ciphertext byte is `0xdc`. `0xdc XOR 0x8e = 0x52`, the letter `R`. the remaining bytes of the 39-byte inscription use the same key stream, wrapping every 32 bytes.

same step in Python 3:

```python
import hashlib, struct

order = [8, 3, 11, 1, 6, 10, 4, 12, 2, 9, 5, 7]
key = hashlib.sha256(struct.pack('12B', *order) + b'glass-comb').digest()
sealed = bytes.fromhex('dc40b4c84491b940c2c75025ea8642c1c3fbf1df0a383fc949c30b2bb8890189bf30cdb73fe9bf')
print(''.join(chr(b ^ key[i % 32]) for i, b in enumerate(sealed)))
```

```text
RAIJIN{th3_gl4ss_cyl1nd3r_s1ngs_110526}
```

## 5. Flag

the reconstructed order was `8 3 11 1 6 10 4 12 2 9 5 7`, and running the forward loop with it produced `d02e277b93874fe6d7944aec`, all twelve witness bytes matching `REFERENCE`. deriving the key from the same order decrypted `SEALED` into the inscription below. i verified both checks in Python 3.

```text
RAIJIN{th3_gl4ss_cyl1nd3r_s1ngs_110526}
```

## 6. Lessons Learned

`zout00-PYZ.pyz` is worth checking early. this archive carried readable Python source, so extraction beat reversing the PE or running the packed executable. next time i will look at the extracted entry point before reaching for a decompiler.

the shape of `SCORES` was my first stumble. the parse expected `(score, fragments)` and choked on a 13,206-element tuple. the inner loop `for index, fragment in sorted(score)` already described the nesting. reading it first would have saved me the attempt.

the running total was the real shortcut. when each choice feeds into the next state, the check can be solved greedily, one slot at a time, instead of searching all `12!` orders. every slot had exactly one candidate, so i tested the greedy reconstruction and the full reference check and skipped the full permutation search. if a slot had offered several, the same state transition could drive a depth-first search with backtracking, but that variant was not tested here.

the decoy groups are the other lesson. all nine were valid zlib streams of the same length, and only the SHA-256 signature separated the real source from the rest. a packed loader can hand you nine things that decompress and still give you one payload that matters, so verify the expected hash before executing anything.

one practical gotcha: run Python from inside the extracted folder and its `struct.pyc` can shadow the standard library `struct` module. running the decoder from a separate working directory avoided that.

## 7. References

- [pyinstxtractor](https://github.com/extremecoders-re/pyinstxtractor), used to unpack the archive
- [PyInstaller](https://pyinstaller.org/), for the archive format
- [Python](https://www.python.org/), used to replay the loader and arrangement check
