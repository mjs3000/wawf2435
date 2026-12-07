# Kestrel-16 Secure Telemetry Module — Programmer's Datasheet

Rev 1.4 · Kestrel Semiconductor · 64 KiB flash, 16-bit core

The Kestrel-16 is the controller in the STM-16 Secure Telemetry Module used by the
seismic station uplink. This document is the complete public description of the core,
memory map, peripherals and the documented voltage-glitch errata. It is sufficient to
write a disassembler and a cycle-accurate emulator.

---

## 1. Core

| Property | Value |
|---|---|
| Word size | 16 bit |
| Address space | 64 KiB, byte addressable |
| Instructions | 16-bit fixed width, little-endian |
| Registers | `r0`–`r15` (`r0` reads as zero, writes ignored) |
| Reset vector | `0x0000` |
| Cycle counter | free-running, increments per instruction cost |

All arithmetic is 16-bit and wraps modulo `0x10000`. All registers except `r0` are
general purpose.

---

## 2. Instruction encoding

The first word is `opcode[15:12] | rd[11:8] | rs[7:4] | imm4[3:0]`. Instructions that
carry a full 16-bit immediate or address use a second word, stored immediately after
the first (little-endian).

| Opcode | Mnemonic | Format | Operation | Cycles |
|---|---|---|---|---|
| `0x0` | `NOP` | `0000 0000 0000 0000` | nothing | 1 |
| `0x1` | `LI rd, imm8` | `0001 rrrr iiii iiii` | `rd = imm8` (zero-extended) | 1 |
| `0x2` | `MOV rd, rs` | `0010 rrrr ssss 0000` | `rd = rs` | 1 |
| `0x3` | `ADD rd, rs` | `0011 rrrr ssss 0000` | `rd = (rd + rs) & 0xFFFF` | 1 |
| `0x4` | `XOR rd, rs` | `0100 rrrr ssss 0000` | `rd = rd ^ rs` | 1 |
| `0x5` | `AND rd, rs` | `0101 rrrr ssss 0000` | `rd = rd & rs` | 1 |
| `0x6` | `OR rd, rs` | `0110 rrrr ssss 0000` | `rd = rd \| rs` | 1 |
| `0x7` | `SHL rd, imm4` | `0111 rrrr 0000 iiii` | `rd = rd << imm4` | 1 |
| `0x8` | `SHR rd, imm4` | `1000 rrrr 0000 iiii` | `rd = rd >> imm4` | 1 |
| `0x9` | `LD rd, [rs]` | `1001 rrrr ssss 0000` | `rd = mem[rs]`, zero-extended byte | 2 |
| `0xA` | `ST [rd], rs` | `1010 rrrr ssss 0000` | `mem[rd] = rs & 0xFF` | 2 |
| `0xB` | `LDI rd, imm16` | `1011 rrrr 0000 0000` + word | `rd = imm16` | 2 |
| `0xC` | `JMP addr16` | `1100 0000 0000 0000` + word | `pc = addr16` | 2 |
| `0xD` | `JZ rd, addr16` | `1101 rrrr 0000 0000` + word | `pc = addr16` if `rd == 0` | 2 |
| `0xE` | `JNZ rd, addr16` | `1110 rrrr 0000 0000` + word | `pc = addr16` if `rd != 0` | 2 |
| `0xF` | `SYS imm8` | `1111 0000 iiii iiii` | system call | varies |

`SHL`/`SHR` shift by the low nibble of the instruction word (`0`–`15`). A shift by 0
is legal and costs 1 cycle.

The cycle counter advances by the operation's cost. A taken and a not-taken branch
cost the same.

---

## 3. System calls

`SYS imm8` dispatches on the low byte.

| Imm | Name | Behavior | Cycles |
|---|---|---|---|
| `0x01` | `OUT` | append `chr(r1 & 0xFF)` to the UART TX buffer | 1 |
| `0x02` | `SPI_READ` | read the byte at `mem[r1]`, emit an SPI frame, set `r1 = value` | 8 |
| `0x03` | `FLASH_LOCK` | set the flash lock flag; `DUMP`-class reads are refused | 1 |
| `0x04` | `EXIT` | halt; result code is `r1` | 1 |

An unknown syscall halts with result `0xFF`. An unknown opcode halts with `0xFE`.
Exceeding the instruction budget halts with `0xFD`.

### `SPI_READ` framing

One call reads one byte and drives `SPI_CS` low for 8 core cycles. Sixteen SPI clocks
are emitted (one per bit at two clocks per core cycle): the 8-bit address MSB-first on
`SPI_MOSI`, then the 8-bit data MSB-first on `SPI_MISO`. This is why a logic capture
shows SPI activity during signature checks.

### `FLASH_LOCK`

The protected page at `0x7F00` is readable over the maintenance interface only after
the application has completed secure-boot stage 2. The boot ROM sets `FLASH_LOCK` on a
successful boot. A stage-2 failure path deliberately skips `FLASH_LOCK`, which is the
documented recovery behaviour.

---

## 4. Memory map

| Range | Use |
|---|---|
| `0x0000–0x00FF` | Boot ROM / application code |
| `0x0100–0x0103` | Stage-1 signature bytes (firmware) |
| `0x0110–0x0113` | Stage-1 expected bytes |
| `0x0200–0x0203` | Stage-2 signature bytes (metadata / key table) |
| `0x0210–0x0213` | Stage-2 expected bytes |
| `0x0220–0x7EFF` | Unused / scratch / decoy |
| `0x7F00–0x7F3F` | Protected page (key material) |

The protected page is erased to `0x00` in field images. The station's provisioning
tool writes the uplink key there.

---

## 5. Boot result codes

`EXIT r1` returns one of:

| Result | Meaning |
|---|---|
| `0` | Both signature checks passed; flash locked |
| `1` | Stage-1 failure; factory debug shell (flash remains locked) |
| `2` | Stage-2 failure; maintenance shell (flash unlocked) |

The shipped image has matching signatures, so a clean boot returns `0`.

---

## 6. Clock, UART and trigger

* Nominal core clock: 8 MHz (125 ns per cycle).
* Production modules use a coarse internal trim; the actual clock varies by up to
  ±10% between units and across power cycles. The maintenance monitor reports the live
  value as `CAL: 1000 cycles = <n> ns`.
* `UART_TX` is 115200 baud, 8N1, idle high.
* `TRIG` is a debug output that rises on reset and falls when the boot sequence ends.
  All timing in the logic capture is measured from the `TRIG` rising edge.
* A boot takes a few hundred cycles; the capture includes the SPI traffic for both
  signature checks.

---

## 7. Errata: voltage glitch susceptibility (documented)

KST-16-0011 — *Crowbar pulse on conditional branch*. A fast supply dip of 40–80 ns
applied while the core is executing a conditional branch can corrupt the branch
decision. In practice, a pulse centred within one cycle of a conditional branch forces
that branch to be taken. A pulse anywhere else has no architectural effect.

The maintenance monitor resolves an injected pulse to the nearest core cycle. Aim at
the branch instruction's own cycle; the silicon tolerance is ±1 cycle, but the monitor
does not widen the target for you.

The errata is documented so that laboratory fault-injection campaigns can be planned.
The module has no glitch detector; it relies on the secure-boot checks themselves. The
factory recovery path is deliberately reachable by a stage-1 glitch, but the protected
page remains locked because stage 2 never attests the key table.

There is no published mitigation on Rev 1.4 hardware.

---

## 8. Disassembly notes

* `JZ`/`JNZ`/`JMP`/`LDI` occupy 4 bytes; all other instructions occupy 2.
* Data lives at fixed addresses (`0x0100`, `0x0110`, `0x0200`, `0x0210`), so a linear
  disassembly of the boot region is enough to find the checks.
* The two checks are structurally similar. The first one controls the factory shell;
  the second one controls the flash lock. Reading the failure stubs tells you which
  result code each path exits with.
