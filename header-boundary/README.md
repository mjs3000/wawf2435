# header boundary — pwn

Author / Team: niggæ  
Category: pwn  
Difficulty: [not shown]  
Points: 250  

---

## 1. Challenge Overview

the p.s. at the bottom of the supplied letter is what stuck with me: "P.S. Sometimes, all it takes is a little extra space." everything above it went on about strict formatting, proper headers, and margins where "absolutely nothing is allowed beyond" them. a letter that fussy about its edges is practically begging for a boundary bug, and the handout gave me a binary to test the idea on.

> Our postal department has very strict formatting rules. Every letter must have a proper header, every header must have its place, and absolutely nothing is allowed beyond the margins.

![the challenge letter](header-boundary-header.png)

the handout was [postal-exchange](postal-exchange), a stripped static-PIE x86-64 ELF. the goal was to make the postal service release its seal.

## 2. Initial Analysis

i started by running the binary and typing `HELP`. out came a short line protocol:

```text
220 raijin-postal-exchange ready
HELP        this notice
OPEN <box>  open a window (sender mailbox)
RECIPIENT   set the recipient mailbox
SUBJECT     set the subject line
BODY        set the body text
HEADER      add one array header name
ROUTE       register ground|air|express
SEND        serialize and seal the envelope
PREVIEW     dump the sealed envelope
DISPATCH    release the envelope
QUIT        close the window
```

a normal letter behaved fine. `OPEN box1`, `RECIPIENT dest`, `SUBJECT hello`, `BODY world`, `ROUTE ground`, and `SEND` sealed at 59 bytes. `PREVIEW` showed what the program had actually built:

```text
220 envelope sealed, 59 bytes
221 envelope 59 bytes
MSGID 00017472
FROM box1
TO dest
SUBJECT hello
BODY 5

221 end of envelope
```

`DISPATCH` on the ground desk answered `250 released to the ground desk (hop 1)`. the message id shifts between runs, so a fresh reproduction will show a different number. what mattered was the byte count coming back from `SEND`. the program was packing a text envelope into a fixed-size buffer and reporting exactly how long the result was, which is a handy ruler for a suspected overflow.

## 3. Methodology

`objdump` made the next step straightforward. i followed each verb into the heap struct allocated with `calloc(1, 0x29c)`. the first `0xc0` bytes hold the serialized envelope, and the metadata sits right behind it:

```text
0x000  serialized envelope, 0xc0 bytes
0xc0   delivery desk (1 ground, 2 air, 4 express, 0x20 relay)
0xc1   sealed flag
0xc2   route flag
0xc3   hop counter
0xc4   route name, 16 bytes
0xd4   sender, 32 bytes
0xf4   recipient, 32 bytes
0x114  subject, 64 bytes
0x154  body, 128 bytes
0x1d4  header names, 6 slots of 32 bytes
0x294  header count
0x298  message id
0x29c  end of allocation
```

the serializer always writes the same order: `MSGID ` plus eight hex digits plus `\r\n`, then `FROM ` plus the sender plus `\r\n`, `TO ` plus the recipient plus `\r\n`, `SUBJECT ` plus the subject plus `\r\n`, and `BODY ` plus the decimal body length plus `\r\n`. after the body's `\r\n` it appends the first header as `NAME: `, and every later header gets another `\r\n` in front. there is no trailing `\r\n` after the last header.

if `S`, `R`, and `U` are the sender, recipient, and subject lengths, `D` is the number of decimal digits in the body length, `H_i` are the header name lengths, and `n` is the header count, the serialized length is:

```text
for n >= 1:
L = (6 + 8 + 2)
  + (5 + S + 2)
  + (3 + R + 2)
  + (8 + U + 2)
  + (5 + D + 2)
  + sum(H_i + 2) + 2(n - 1)
  = 43 + S + R + U + D + sum(H_i) + 4n

for n = 0:
L = 45 + S + R + U + D
```

the constants cover the literal labels, the CRLFs, and the two-byte `": "` terminators. the `2(n - 1)` term counts the separators between headers, and the `-2` in the simplified form is the CRLF that never gets written after the last one. no headers means no separator, so the normal letter comes to `45 + 4 + 4 + 5 + 1 = 59`, while the header form would give `43 + 4 + 4 + 5 + 1 = 57`. that formula let me choose field lengths instead of guessing.

each piece is checked against `0xc0`, so a large letter fails with `550 envelope does not fit the window`. the header terminator check is different:

```text
8936: lea    rsi,[rbp+rax*1]
893b: lea    rdx,[rsi+0x1]
893f: cmp    rdx,0xc0
8946: ja     0x8b70
898c: mov    WORD PTR [rbx+rsi*1],r15w
```

`rsi` is the offset where the colon goes. the check treats `rsi + 1 > 0xc0` as if `rsi + 1` were an exclusive end, but the store writes the two-byte `": "` starting at `rsi`. set `rsi = 0xbf` and the colon lands at `0xbf` with the space at `0xc0`, one byte past the envelope buffer. `rsi = 0xc0` fails the check and the serializer bails out. the last write ends at `rsi + 2`, so the largest accepted end offset is `0xbf + 2 = 0xc1`, or 193 bytes.

the strings in the binary included `X-RELAY-DESK`, `FLAG_FILE`, `/home/ctf/.seal`, and the `relay desk: franking privilege honoured` message. chasing those references through `objdump` led me to the `DISPATCH` state machine.

1. it requires the sealed flag at `0xc1` and the route flag at `0xc2`.
2. it increments the hop counter at `0xc3`.
3. it loads the desk byte at `0xc0`. if `desk & 0x20` is set, it takes the relay branch; otherwise it prints the ground, air, or express hop message based on `desk & 7`.
4. the relay branch walks the header array at `0x1d4`, comparing each of the `header_count` entries with `X-RELAY-DESK`.
5. on a match it opens `FLAG_FILE` (default `/home/ctf/.seal`), reads it into a `0xa0`-byte buffer, trims at the first CR or LF, and prints `250 desk seal <contents>`.

the branch that mattered is short:

```text
7af9: movzx edx,BYTE PTR [rbp+0xc0]
7b09: test  dl,0x20
7b0c: jne   0x824b
```

`ROUTE ground` sets the desk byte to 1. the overflow space is `0x20`, so the byte becomes `0x20`, and `0x20 & 0x20` is nonzero. a `\r` (`0x0d`) or `\n` (`0x0a`) from a separator would not set the relay bit. the sealed and route flags sit at `0xc1` and `0xc2`, just past the desk byte, so the overflow had to stop after exactly one byte.

## 4. Exploitation / Solution

a serialized length of exactly 193 bytes does it. the headers are written last, and the final `": "` supplies the byte at `0xc0`. i split the 193 across sender 10, recipient 31, subject 57, two headers (`X-RELAY-DESK` and a 31-byte pad), body `A`, and `ROUTE ground`. the formula gives:

```text
L = 43 + 10 + 31 + 57 + 1 + (12 + 31) + 4*2
  = 43 + 10 + 31 + 57 + 1 + 43 + 8
  = 193
```

the offsets lined up too. the message fields before the headers take `16 + 17 + 36 + 67 + 8 = 144` bytes. the first header `X-RELAY-DESK: ` adds 14, the separator before the pad adds 2, and the 31-byte pad brings the next header's colon to `144 + 14 + 2 + 31 = 191 = 0xbf`. the serializer then writes `": "`, so the space lands at `192 = 0xc0`. the header array starts at `0x1d4`, which is `0x1d4 - 0xc0 = 0x114` bytes past the desk byte, so it stays intact.

a 32-byte header name was not an option. the `HEADER` handler rejects names longer than 31 with `501 invalid header name`, so the subject carried most of the extra length. header names also have to be valid letter/digit/hyphen tokens, which is why `X-RELAY-DESK` and the all-`P` pad both work.

the protocol input looks like this. the subject content does not matter, only its length:

```text
OPEN SSSSSSSSSS
RECIPIENT RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRR
SUBJECT TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT
HEADER X-RELAY-DESK
HEADER PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP
BODY A
ROUTE ground
SEND
DISPATCH
QUIT
```

i tried it locally first with `FLAG_FILE` pointed at a fake seal:

```text
220 envelope sealed, 193 bytes
250 relay desk: franking privilege honoured, envelope 00017473
250 desk seal RAIJIN{local-test-seal}
```

the fake seal coming back through the relay path meant the chain was real. i also tried an envelope with six headers, the relay name plus five 31-byte pads. the separator before the third header would start at 193, so `SEND` returned `550 envelope does not fit the window` instead of sealing. 193 is the ceiling, and the one-byte overrun is all the bug allows.

the same 193-byte sequence against the remote service returned the seal:

```text
220 envelope sealed, 193 bytes
250 relay desk: franking privilege honoured, envelope 0000000f
250 desk seal RAIJIN{8214e97a-291b-4836-a4fa-093aac684385}
```

## 5. Flag

the live service handed back its seal after the 193-byte overflow. the local fake-seal run had already exercised the same relay path, and the value had the expected `RAIJIN{DYNAMIC-UUID}` form.

```text
RAIJIN{8214e97a-291b-4836-a4fa-093aac684385}
```

## 6. Lessons Learned

the bound check in the serializer is what i would look at sooner next time. the field checks reject anything that does not fit, but the header terminator check lets the second byte of `": "` land at `0xc0`. working out `L` and the final colon offset by hand would have found the boundary immediately.

the accepted envelope can spill one byte at most. the header terminator check allows the space at `0xc0`, and a longer envelope is rejected with `550 envelope does not fit the window`. a hypothetical larger write would hit the sealed flag at `0xc1` or the route flag at `0xc2`, and the header array is much farther away. i did not test other routes or other desk bits. the ground route and the relay bit were enough.

the `HEADER` handler's 31-character cap was the other practical constraint. it is why the subject carries most of the padding, and the six-header envelope was the other boundary case i checked.

one more thing i noticed in the disassembly: `PREVIEW` writes at most `0xc0` bytes even when `SEND` reports 193, so the preview hides the spilled byte. the dispatch result is the real confirmation that the desk byte changed.

## 7. References

- [GNU Binutils objdump documentation](https://sourceware.org/binutils/docs/binutils/objdump.html), used to read the serializer and dispatch code
- [nc(1)](https://man.openbsd.org/nc.1), used to speak to the remote line protocol
