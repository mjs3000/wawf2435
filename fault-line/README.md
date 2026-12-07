# fault line — hardware

Author / Team: niggæ  
Category: hardware  
Difficulty: [not shown]  
Points: 200  

---

## 1. Challenge Overview

the station went dark during the storm. the telemetry module survived, but its secure boot chain sat stuck in recovery, and the last maintenance attempt left a debug shell that could not reach the vault. the signing key was still in the protected page, which was the part that mattered.

the bundle had the [player readme](files/README_PLAYER.txt), the [logic capture](files/fault_line.vcd), the [firmware image](files/stm_firmware.bin), the [Kestrel-16 datasheet](files/kestrel16_datasheet.md), and an optional [line client](files/client.py). everything is also packed into [challenge.zip](challenge.zip). my job was to find the check the technician missed and read the protected page at `0x7F00`.

![fault line banner](banner.png)

## 2. Initial Analysis

`README_PLAYER.txt` opened with a small table of boot result codes, and that is where i started:

```text
0  both signature checks passed; flash locked
1  stage-1 failure; factory debug shell (flash remains locked)
2  stage-2 failure; maintenance shell (flash unlocked)
```

result 2 was the only one that unlocked the flash, so the solve had to end in a stage-2 failure. the datasheet agreed with that reading. sections 5 and 6 of `kestrel16_datasheet.md` fixed the UART at 115200 8N1, put the core at 125 ns per cycle (8 MHz), and measured all timing from the `TRIG` rising edge. section 7 described the voltage-glitch errata: a 40-80 ns crowbar pulse on a conditional branch could force it taken, while a pulse anywhere else had no architectural effect.

the numbers in the capture lined up with the datasheet. an 8 MHz clock has a period of `1 / 8,000,000 = 125 ns`, and the `clk` half-periods inside each boot were 62-63 ns, so a full period was 125 ns. UART at 115200 baud gives a bit period of `1 / 115200 = 8.6806 us = 8680.6 ns`; the most common gap between `uart_tx` edges was 8681 ns. i decoded each byte by finding a start bit, sampling the eight data bits at 1.5, 2.5, ..., 8.5 bit periods, and checking the stop bit at 9.5.

to get at the capture i wrote a small VCD reader for `fault_line.vcd`. the eight channels map like this:

```python
idmap = {'!': 'clk', '"': 'trig', '#': 'spi_cs', '$': 'spi_sck',
         '%': 'spi_mosi', '&': 'spi_miso', "'": 'glitch', '(': 'uart_tx'}
```

there were three boots in the capture. the `TRIG` rising edges and both glitch pulses looked like this:

```text
trig rises: [0, 3563580, 9123790]
glitch rise 3566050 offset from trig 2470 ns = 19.76 cycles
glitch rise 9140635 offset from trig 16845 ns = 134.76 cycles
glitch width: 60 ns
glitch width: 60 ns
```

the nonblank UART lines told the story:

```text
[   694980 ns] STM-BOOT
[  1476270 ns] BOOT OK
[  4262871 ns] STM-BOOT
[  7040791 ns] GLITCH WINDOW MISS - NO EFFECT
[  9818711 ns] STM-BOOT
[ 11641721 ns] FACTORY DEBUG SHELL
[ 15808601 ns] FLAG: RAIJIN{f4c70ry_c4l1br4t10n_byp4ss_111626}
[ 20235911 ns] FLASH: LOCKED (metadata attestation not performed)
```

boot 1 was clean. boot 2 took a 60 ns pulse at +2470 ns, around cycle 20, and nothing happened. boot 3 got its pulse at +16845 ns, around cycle 135, and dropped into the factory shell with the flash still locked. the flag it printed was a decoy. the player readme is blunt about it: "The protected page holds the only valid flag. Nothing else is accepted."

next i grouped the SPI traffic by `spi_cs` and sampled on each rising `spi_sck` edge. every frame had 16 clocks: the first 8 carry the address MSB-first on `spi_mosi`, and the next 8 carry the data byte MSB-first on `spi_miso`. stage 1 compared `0x0100-0x0103` with `0x0110-0x0113` and got `5A A5 3C C3` on both sides. stage 2 did the same for `0x0200-0x0203` and `0x0210-0x0213`, both `11 22 33 44`.

the firmware image agreed with the capture:

```text
00000100: 5aa5 3cc3 0000 0000 0000 0000 0000 0000  Z.<.............
00000110: 5aa5 3cc3 0000 0000 0000 0000 0000 0000  Z.<.............
00000200: 1122 3344 0000 0000 0000 0000 0000 0000  ."3D............
00000210: 1122 3344 0000 0000 0000 0000 0000 0000  ."3D............
00007f00: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00007f10: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00007f20: 0000 0000 0000 0000 0000 0000 0000 0000  ................
00007f30: 0000 0000 0000 0000 0000 0000 0000 0000  ................
```

that also explained why `0x7F00-0x7F3F` was all zero in the field image. the real flag only existed on the live module.

i did take one wrong turn here. my first SPI decoder counted the low sample before each rising edge and printed `nclk=15` for boot 3's last frame. for a moment that looked like the glitch had cut the transaction short, which would have changed the whole plan. counting raw edges settled it: 16 rising and 16 falling edges.

```text
cs[9137405-9138427] nclk=16 addr=0x03 data=0xC3
cs[9138655-9139677] nclk=16 addr=0x13 data=0xC3
```

the glitch rose at 9140635 ns, 958 ns after the frame ended at 9139677 ns, so the SPI data was intact. my decoder had counted the low sample before each rising edge, and on the last frame the final low had no later rise to pair with. that is why it reported 15 instead of 16. the pulse was aimed at the branch, not the bus.

## 3. Methodology

with stage 2 as the target, i stopped trusting the shell messages and went looking for the branch that controlled the flash lock. i wrote a linear disassembler for the datasheet ISA. both checks use the same loop: for each of four bytes, read the signature byte from `r4`, read the expected byte from `r5`, compute `r6 = signature ^ expected`, and accumulate `r2 = r2 | r6`. after four iterations, `r2` is zero exactly when all four bytes match, and the failure branches test `r2`.

the part of the listing that mattered was:

```text
pc=0036 cyc= 27 MOV r1, r4
pc=0038 cyc= 28 SYS 0x02
pc=003A cyc= 29 MOV r6, r1
pc=003C cyc= 30 MOV r1, r5
pc=003E cyc= 31 SYS 0x02
pc=0040 cyc= 32 MOV r7, r1
pc=0042 cyc= 33 XOR r6, r7
pc=0044 cyc= 34 OR r2, r6
...
pc=004C cyc= 38 JNZ r8, 0x0036
pc=0050 cyc= 40 JNZ r2, 0x0084
...
pc=0076 cyc= 59 JNZ r8, 0x0060
pc=007A cyc= 61 JNZ r2, 0x0088
pc=007E cyc= 63 SYS 0x03
pc=0080 cyc= 64 LI r1, 0x00
pc=0082 cyc= 65 SYS 0x04
pc=0084 cyc= 66 LI r1, 0x01
pc=0086 cyc= 67 SYS 0x04
pc=0088 cyc= 68 LI r1, 0x02
pc=008A cyc= 69 SYS 0x04
```

`JNZ r2,0x0084` at `pc=0x0050` is the stage-1 failure path. take it and the boot exits with result `1`, the factory shell. `JNZ r2,0x0088` at `pc=0x007A` is the one i wanted: taken, it exits with result `2` and jumps over `SYS 0x03`, the `FLASH_LOCK` call at `0x007E`. that was the branch to force.

the `cyc` column in that linear listing is not execution time. it does not follow the loop, and it charges one cycle for every `SYS` instruction. the loop body really costs `2 * 8 + 9 * 1 + 2 = 27` cycles: two `SYS 0x02` SPI reads at 8 cycles each, nine one-cycle instructions, and the 2-cycle loop `JNZ`. startup prints `STM-BOOT\n` with nine `LI`/`SYS 0x01` pairs (18 cycles) and runs six setup instructions (1+1+2+2+1+2 = 9 cycles). so the first stage-1 loop body starts at cycle 27 and its first branch lands at cycle `27 + 25 = 52`. four iterations put the branches at 52, 79, 106, and 133, with the stage-1 decision at cycle 135. stage 2 reaches its first loop body at cycle 143, so its branches are at 168, 195, 222, and 249, and its decision at cycle 251.

the emulator output matched:

```text
JNZ r8,0x0036 at cycle 52 taken=True r8=3
JNZ r8,0x0036 at cycle 79 taken=True r8=2
JNZ r8,0x0036 at cycle 106 taken=True r8=1
JNZ r8,0x0036 at cycle 133 taken=False r8=0
JNZ r2,0x0084 at cycle 135 taken=False r2=0
JNZ r8,0x0060 at cycle 168 taken=True r8=3
JNZ r8,0x0060 at cycle 195 taken=True r8=2
JNZ r8,0x0060 at cycle 222 taken=True r8=1
JNZ r8,0x0060 at cycle 249 taken=False r8=0
JNZ r2,0x0088 at cycle 251 taken=False r2=0
EXIT r1=0 at cycle 255 flash_lock=True
```

so stage 1 branches at cycle 135 and stage 2 at cycle 251. the recorded boot-3 pulse ran from 16845 to 16905 ns, which is `16845 / 125 = 134.76` to `16905 / 125 = 135.24` cycles. that straddled the start of cycle 135 and forced the stage-1 decision, the easy failure the result codes warned about. the check the technician missed was stage 2.

## 4. Exploitation / Solution

the live module prints its oscillator calibration on connect, `CAL: 1000 cycles = <n> ns`, and the value changes every connection. `n` is the duration of 1000 cycles, so one cycle is `n / 1000` ns. aiming at cycle 251 gives:

```text
offset = round(251 * n / 1000)
```

blind guessing was a bad idea here. the player readme says the pulse width must be 40-80 ns, and three bad pulses arm a 30 second lockout per source address. instead i wrote a small python client with the `socket` and `re` modules. the core was:

```python
import re, socket, sys

s = socket.create_connection((sys.argv[1], int(sys.argv[2])))
s.settimeout(1.5)

def drain():
    out = b""
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk:
                break
            out += chunk
        except socket.timeout:
            break
    return out.decode("utf-8", "replace")

def cmd(line):
    s.sendall((line + "\n").encode())
    return drain()

n = int(re.search(r"CAL: 1000 cycles = (\d+) ns", drain()).group(1))
offset = round(251 * n / 1000)
print(cmd(f"GLITCH {offset} 60"))
print(cmd("DUMP 0x7F00 64"))
```

one working run reported `n=130409`, so `251 * 130409 / 1000 = 32732.659`, and the offset rounded to 32733 ns. the client sent `GLITCH 32733 60`. the response was:

```text
GLITCH: pulse at 32733 ns (251 cycles), width 60 ns
MAINTENANCE SHELL
FLASH: UNLOCKED
```

that was result 2, the stage-2 failure shell, with the flash finally unlocked. i sent `DUMP 0x7F00 64`. the service echoed it back as `DUMP 0x7F00 0x0040` and returned:

```text
DUMP 0x7F00 0x0040
7F00  52 41 49 4a 49 4e 7b 39 37 35 64 64 30 32 65 2d  |RAIJIN{975dd02e-|
7F10  39 33 33 64 2d 34 37 31 31 2d 62 31 36 62 2d 62  |933d-4711-b16b-b|
7F20  66 61 32 36 62 39 37 38 32 62 33 7d 00 00 00 00  |fa26b9782b3}....|
```

the first bytes `52 41 49 4a 49 4e 7b` decode to `RAIJIN{`, and the final `7d` is the closing brace. that makes the flag 44 bytes, ending at `0x7F2B`, with zero padding through `0x7F3F`. the factory-shell flag did not matter. the dump from the protected page is the one the readme accepts.

## 5. Flag

i read the flag straight out of the live `DUMP 0x7F00 64` response after the stage-2 glitch, using the hex bytes and the printable ASCII column as a cross-check. this is the protected-page value, not the factory-shell decoy.

```text
RAIJIN{975dd02e-933d-4711-b16b-bfa26b9782b3}
```

## 6. Lessons Learned

the result-code table deserved more attention earlier. a stage-1 failure is the easy glitch, and it sells the illusion well: factory shell, real-looking flag, flash still locked. only the stage-2 failure at cycle 251 jumps over `FLASH_LOCK`.

checking a decoder against raw transitions is worth the extra minute. my first SPI pass printed `nclk=15` for boot 3's last frame, and for a moment i thought the glitch had truncated the transfer. the raw frame had 16 clocks, and the glitch landed 958 ns after it. that wrong turn actually helped, because it pushed me to aim at the branch cycle instead of the bus.

finally, derive the execution cycle instead of trusting the linear disassembler's `cyc` column. the loop body costs 27 cycles because of the two 8-cycle SPI reads, and that is what puts the stage-2 decision at 251 instead of the 61 in the linear cost map. i could have guessed offsets around the branch, but the three-pulse lockout made a wrong guess expensive. the calibration line gives an exact conversion, so the cycle math was enough.

## 7. References

- python 3 standard library: [socket](https://docs.python.org/3/library/socket.html) and [re](https://docs.python.org/3/library/re.html)
