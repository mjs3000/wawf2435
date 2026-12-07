# the drowned orchard — rev

Author / Team: niggæ  
Category: rev  
Difficulty: [not shown]  
Points: 100  

---

## 1. Challenge Overview

> Rain has filled an abandoned hillside orchard's channels. Eight sluice wheels still turn, but the roots remain underwater. The old drainage simulator is the only surviving description of how the gates interact.
>
> Recover the eight wheel openings, west to east, and make the water fall.

![The flooded orchard and its sluice wheels](orchard.png)

[orchard.exe](orchard.exe) was the handout: a Windows console program, with the banner above for flavor. it wants eight wheel openings, west to east, and checks each one against a stored MD5 digest. every correct wheel unlocks a piece of the flag. the openings are integers from `0` to `15`.

## 2. Initial Analysis

`file orchard.exe` paid off right away:

```text
orchard.exe: PE32 executable for MS Windows 4.00 (console), Intel i386 (stripped to external PDB), UPX compressed, 3 sections
```

UPX packed, so i made an unpacked copy and worked from that:

```sh
upx -d orchard.exe -o unpacked.exe
```

`strings -a unpacked.exe` still had the banner and the prompt:

```text
THE DROWNED ORCHARD
Eight sluices. One falling waterline.
Set the eight wheel openings, west to east (integers 0..15):
```

eight wheels with sixteen choices each looks tiny if the wheels are independent. they are not, but the state between them is only one byte, so each wheel drops to sixteen candidates once the previous state is known.

the strings dump also had hundreds of digest and fragment pairs that looked alike. the first one it printed was `2vz5Dse0OTNRyDVxUrXlZa==` with `VsqakKi=`, which is a nice decoy. the checker never touches that table. the live one starts at `0x405b00`, and its first pair is `J6fm3xvpKCXLvmNNgsNm5W==` with `3EafLZW=`. following the pointer instead of the strings dump is what kept me on the right track.

## 3. Methodology

`objdump` was not happy with the raw unpacked file. it said `file format not recognized`. the section table names one section `/4` that points past the end of the file.

the PE header still had `.text` at file offset `0x400` with raw size `0x1e00`, so i carved that out and disassembled the blob as flat i386 at its load address:

```sh
dd if=unpacked.exe of=sec_0_.text.bin bs=1 skip=1024 count=7680
objdump -D -b binary -m i386 -M intel --adjust-vma=0x401000 sec_0_.text.bin
```

`strings -a unpacked.exe` had already listed the full CryptoAPI set (`CryptAcquireContextA`, `CryptCreateHash`, `CryptHashData`, `CryptGetHashParam`, `CryptDestroyHash`, `CryptReleaseContext`), and the carved code called them through the import table.

the hash type was `0x8003` (`CALG_MD5`), and `CryptHashData` got a length of one:

```text
402b2f: mov BYTE PTR [ebp-0x1f9],0x6d   ; running state starts at 109
402b59: mov al,0x13
402b5b: imul eax,ecx                     ; 0x13 * wheel index
402b5e: xor eax,[ebp-0x200]              ; xor the opening
402b64: xor al,[ebp-0x1f9]               ; xor the running state
402b6a: mov BYTE PTR [ebp-0x1ed],al      ; one-byte hash input
402bb8: mov DWORD PTR [esp+0x4],0x8003   ; CALG_MD5
402be8: mov DWORD PTR [esp+0x8],0x1      ; CryptHashData length = 1
402bf4: lea eax,[ebp-0x1ed]              ; pointer to the byte
402c18: mov DWORD PTR [esp+0x4],0x2      ; HP_HASHVAL
402c24: lea eax,[ebp-0x1e0]              ; digest length, 0x10 set at 402b36
```

only `al` goes into the hash, so wheel `i` comes down to:

```c
uint8_t b = ((0x13 * i) ^ opening ^ state) & 0xff;
```

`CryptGetHashParam` fills a 16-byte digest buffer (`0x10` is set at `0x402b36`), and the program compares it against the decoded stored string. that makes the stored value an MD5 digest. when a wheel matches, one byte of its digest rolls the state forward:

```text
402d4c: mov al,0x7
402d4e: imul eax,[ebp-0x200]             ; 7 * opening
402d55: mov cl,[ebp-0x1fa]               ; wheel index
402d5b: add cl,[ebp+edi*1-0x1d7]         ; digest[5 + i]
402d62: add cl,[ebp-0x1f9]               ; old state
402d68: inc edi
402d69: add DWORD PTR [ebp-0x1f8],0x22   ; next 34-byte table entry
402d70: add eax,ecx
402d72: mov [ebp-0x1f9],al               ; new state
```

only `al` is kept, so the update is:

```c
state = (7 * opening + i + digest[5 + i] + state) & 0xff;
```

that `digest[5 + i]` byte is the reason the wheels have to be solved west to east: the next wheel's input depends on the current digest. it also keeps the work small. once the previous state is known, each wheel needs sixteen MD5 computations, not a walk over all `16^8` combinations.

the second trap was the Base64 alphabet. an init stub at `0x4015de` XORs the first 52 characters with `0x20`:

```text
4015df: mov edi,0x403020
4015e4: mov ecx,0x34
4015e9: xor BYTE PTR [edi+ecx*1-0x1],0x20
4015ee: loop 0x4015e9
4015f0: mov BYTE PTR ds:0x403061,0x71
4015f8: jmp 0x401460
```

`0x34` is 52, which covers `A-Z` and `a-z`. XORing an ASCII letter with `0x20` just flips its case bit.

the standard alphabet has `A-Z` at indices `0..25` and `a-z` at `26..51`; the modified one has `a-z` at `0..25` and `A-Z` at `26..51`. that means the index of `J` in the modified alphabet is the index of `j` in the standard one. so decoding a stored string `s` with the modified alphabet is the same as decoding `swapcase(s)` with the standard alphabet:

```text
decode_modified("J6fm...") == base64_decode("j6FM...")
```

the stub also writes `0x71` to a marker byte that `main` checks at `0x402a05`, then jumps to the normal CRT entry at `0x401460`.

this is where a plain unpacked run falls over. the unpacked PE header points at `0x401460`, so it skips the stub, leaves the marker at zero, and takes the failure path, which loads `Pressure simulation unavailable.` from `0x40409a`.

the packed file works because the UPX stub's final jump goes to the custom entry first:

```text
40da33: jmp 0x4015de   ; UPX stub hands off to the custom entry
```

at `0x405b00` sits the digest table. each entry is 34 bytes: a 24-character Base64 digest, a NUL, an 8-character Base64 fragment, and a NUL. the pointer moves by `0x22` after each wheel, which fits that layout exactly.

after a digest match, the fragment is decrypted byte by byte. for wheel `i` and fragment byte `j`, the plaintext byte comes out as:

```c
piece[i][j] = fragment[i][j] ^ digest[i][(i + j) & 0xf];
```

those 16 digest bytes act as a repeating XOR key, and `(i + j) & 0xf` rotates where the key starts for each wheel.

an 8-character Base64 fragment decodes to five bytes when it ends in `=`, or six when it does not. the eight pieces add up to 42 bytes, which is the flag length.

## 4. Exploitation / Solution

the first wheel is the cleanest example. its stored digest is `J6fm3xvpKCXLvmNNgsNm5W==`. decoding it as ordinary Base64 gives `27a7e6df1be92825cbbe634d82c366e5`, which matches nothing. swap the case first and `j6FM3XVPkcxlVMnnGSnM5w==` decodes to `8fa14cdd754f91cc6554c9e71929cce7`. with `state = 0x6d` and `i = 0`, trying openings `0` through `15` leaves only `11`:

```text
b0 = (0x13 * 0) ^ 0x0b ^ 0x6d = 0x66
md5(b"\x66") = 8fa14cdd754f91cc6554c9e71929cce7
```

`3EafLZW=` is the first fragment. case-swap and decode gives `dd e0 05 97 3c`. XOR that with the first five digest bytes and the first piece falls out:

```text
dd e0 05 97 3c
8f a1 4c dd 75
----------------
52 41 49 4a 49  =  RAIJI
```

the state rolls forward from there. `digest[5]` is `0x4f`, so:

```text
state1 = (7 * 11 + 0 + 0x4f + 0x6d) & 0xff = 0x09
```

on the second wheel, `i = 1` and the only opening that matches is `3`:

```text
b1 = (0x13 * 1) ^ 0x03 ^ 0x09 = 0x19
md5(b"\x19") = e5ea7fb51ff27a20c3f622df66b9acdc
```

the second entry's digest is `5EP/Tr/YEIdd9IlFzRMS3a==`, and `5ep/tR/yeiDD9iLfZrms3A==` decodes to the same bytes. its fragment `PatbD8e=` decrypts to `N{th3`. the chain was working, so the rest was repetition.

these are the eight digest and fragment pairs from `0x405b00`:

```text
J6fm3xvpKCXLvmNNgsNm5W==  3EafLZW=
5EP/Tr/YEIdd9IlFzRMS3a==  PatbD8e=
XMHttsilRYhkpmBFw37r1q==  dh1qAmC=
KdpG4WxYr8ddYa0mEeJiSW==  13EwgksX
dwh4nWYThueVGlHnfd4svW==  pCn2mNa=
ZRhN2332PWbFTBGlPUnW/G==  GS8ZamC=
JYXAvwxhfoTXguWDc5fnLW==  inOFrN0=
OdKG5zLcaVD7Nhe5qBxGvq==  XKUPqW88
```

a small script applies the same formulas to the whole table:

```python
import base64
import hashlib

entries = [
    ("J6fm3xvpKCXLvmNNgsNm5W==", "3EafLZW="),
    ("5EP/Tr/YEIdd9IlFzRMS3a==", "PatbD8e="),
    ("XMHttsilRYhkpmBFw37r1q==", "dh1qAmC="),
    ("KdpG4WxYr8ddYa0mEeJiSW==", "13EwgksX"),
    ("dwh4nWYThueVGlHnfd4svW==", "pCn2mNa="),
    ("ZRhN2332PWbFTBGlPUnW/G==", "GS8ZamC="),
    ("JYXAvwxhfoTXguWDc5fnLW==", "inOFrN0="),
    ("OdKG5zLcaVD7Nhe5qBxGvq==", "XKUPqW88"),
]

def decode(s):
    return base64.b64decode(s.swapcase())

state = 0x6d
openings = []
flag = b""
for i, (digest_b64, piece_b64) in enumerate(entries):
    digest = decode(digest_b64)
    for opening in range(16):
        b = (0x13 * i) ^ opening ^ state
        if hashlib.md5(bytes([b])).digest() == digest:
            break
    else:
        raise SystemExit(f"no match for wheel {i}")
    openings.append(opening)
    piece = decode(piece_b64)
    flag += bytes(
        piece[j] ^ digest[(i + j) & 0xf] for j in range(len(piece))
    )
    state = (7 * opening + i + digest[5 + i] + state) & 0xff

print(openings)
print(flag.decode())
```

it prints:

```text
[11, 3, 14, 6, 1, 12, 8, 5]
RAIJIN{th3_0rch4rd_dr1nks_th3_r41n_110526}
```

the fragments come out as `RAIJI`, `N{th3`, `_0rch`, `4rd_dr`, `1nks_`, `th3_r`, `41n_1`, and `10526}` in order.

## 5. Flag

matching all eight wheels against their stored MD5 digests and joining the decrypted fragments in order gave me the flag. the script above reproduces every match and the assembled string locally.

```text
RAIJIN{th3_0rch4rd_dr1nks_th3_r41n_110526}
```

## 6. Lessons Learned

the entry path was the main pitfall. the unpacked PE header points at `0x401460`, which skips the alphabet stub at `0x4015de`. the packed file's UPX stub jumps to `0x4015de` first, and the stub sets the marker before jumping to `0x401460`.

the marker check at `0x402a05` only makes sense once you line up the packer's final jump with the unpacked entry point. next time i'll read that last jump before trusting an unpacked header.

Base64 also doesn't have to mean the standard alphabet. the letter range here had been case-swapped, so the stored strings looked normal but decoded to the wrong bytes.

decoding one string both ways made it obvious: only the case-swapped form produced a valid MD5. the reason is simple. XOR `0x20` swaps `A-Z` with `a-z`, so the modified decode is just the standard decode of the case-swapped string.

follow the table pointer, not the strings. the strings dump had hundreds of similar digest and fragment pairs, but the checker loaded `0x405b00` and moved 34 bytes per wheel. the strings pairs were unused, so chasing them would have been a dead end.

the state chain mattered too. the next wheel's input depends on `digest[5 + i]` from the current wheel, which makes the search sequential.

i didn't test a full `16^8` brute force or a symbolic solver, and neither is needed: each wheel has only sixteen candidates once the state is known. i also never ran the Windows binary. the static digest checks and the entry-stub path were enough to recover and verify the flag.

## 7. References

- [UPX](https://upx.github.io/)
- [GNU binutils, including objdump and strings](https://www.gnu.org/software/binutils/)
- [Python hashlib](https://docs.python.org/3/library/hashlib.html)
- [Python base64](https://docs.python.org/3/library/base64.html)
