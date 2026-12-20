#!/usr/bin/env python3
"""Real-opcode HCS12X emulation & block-diff verification for cc_clutch_auto_resume_14c094.asm.

Loads the actual emitted HCS12X machine code bytes from:
  - build/BV6N-14C094-AS_cc_clutch_resume/blocks/blk_02_0x00D28000_len_0x004000.bin
  - build/BV6N-14C094-AS_cc_clutch_resume/blocks/blk_25_0x00E88000_len_0x004000.bin

Verifies:
  1. Exact 2-block diff vs extracted/BV6N-14C094-AS/blocks/ and exact hook at E8:BB06.
  2. All 12 behavioral & safety test cases executed directly through the emitted opcodes
     with a faithful stub for M60 sensor_fallback_tick (CALL 0x9B6B, 0xE2).
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORIG_BLOCKS = ROOT / "extracted" / "BV6N-14C094-AS" / "blocks"
PATCH_BLOCKS = ROOT / "build" / "BV6N-14C094-AS_cc_clutch_resume" / "blocks"
PATCH_ASM = ROOT / "patches" / "cc_clutch_auto_resume_14c094.asm"

HOOK_BLOCK = "blk_25_0x00E88000_len_0x004000.bin"
CAVE_BLOCK = "blk_02_0x00D28000_len_0x004000.bin"
HOOK_OFFSET = 0x3B06
HOOK_ADDR_LOGICAL = 0xBB06
HOOK_PPAGE = 0xE8
CAVE_ADDR_LOGICAL = 0x8000
CAVE_PPAGE = 0xD2
CAVE_GHIDRA = 0x748000

# RAM addresses used by the hook and BCMii M60/signals
RAM_ED18 = 0xED18  # CCC #23 Cruise Control (0x02 = Standard CC)
RAM_EDE1 = 0xEDE1  # CCC #224 ASL (0x01 = None, 0x02 = With ASL)
RAM_110B = 0x110B  # Hardwired inputs (bit 0x80 = brake switch)
RAM_110C = 0x110C  # Hardwired inputs (bit 0x10 = clutch bottom switch)
RAM_1212 = 0x1212  # CAN inputs (bit 0x20 = CAN brake switch)
RAM_123A = 0x123A  # Raw SWM LIN button word (u16 BE)
RAM_12FF = 0x12FF  # Raw SWM LIN status byte
RAM_130F = 0x130F  # Vehicle Mode (0 = Normal, 3 = Transport, 5 = Crash)
RAM_1310 = 0x1310  # Power Mode (7 = Ignition RUN)
RAM_132F = 0x132F  # HS 0x030 CcButtnStat (u16 BE)
RAM_1334 = 0x1334  # LIN A3 2-bit CC cfg
RAM_13BA = 0x13BA  # HS 0x030 2-bit status
RAM_13BB = 0x13BB  # LIN A3 4-bit CC+ASL cfg
RAM_140B = 0x140B  # Reverse gear active
RAM_1414 = 0x1414  # HS 0x138 Clutch Pedal Pos (u16 BE, 0.1%/bit, 0..1000)
RAM_14EE = 0x14EE  # M60 LIN error flag (bit 0x02)
RAM_259D = 0x259D  # HS 0x200 B6 (CcModeActl in bits 3:1, mask 0x0E)
RAM_25F1 = 0x25F1  # HS 0x060 B7 (CC state in bits 2:0, mask 0x07)
RAM_37B8 = 0x37B8  # HS 0x030 TX trigger flag
RAM_6058 = 0x6058  # M60 latched button word
RAM_605A = 0x605A  # M60 latched status byte
RAM_6063 = 0x6063  # M60 cold-boot / wakeup init request flag

RAM_MAGIC = 0x7900
RAM_STATE = 0x7901
RAM_TIMER = 0x7902
RAM_ACTIVE_MEM = 0x7903


def s8(v: int) -> int:
    return v - 0x100 if v & 0x80 else v


def s16(v: int) -> int:
    return v - 0x10000 if v & 0x8000 else v


def verify_block_diffs() -> bytes:
    """Assert only blk_02 (code cave) and blk_25 (3 bytes inside E8:BB06 CALL) changed."""
    orig_files = sorted(p.name for p in ORIG_BLOCKS.glob("*.bin"))
    patch_files = sorted(p.name for p in PATCH_BLOCKS.glob("*.bin"))
    assert orig_files == patch_files, "Block file list mismatch"

    changed: list[str] = []
    for name in orig_files:
        a = (ORIG_BLOCKS / name).read_bytes()
        b = (PATCH_BLOCKS / name).read_bytes()
        assert len(a) == len(b), f"Size changed for {name}"
        if a != b:
            changed.append(name)

    assert changed == [CAVE_BLOCK, HOOK_BLOCK], f"Unexpected modified blocks: {changed}"

    orig_hook = (ORIG_BLOCKS / HOOK_BLOCK).read_bytes()[HOOK_OFFSET : HOOK_OFFSET + 4]
    new_hook = (PATCH_BLOCKS / HOOK_BLOCK).read_bytes()[HOOK_OFFSET : HOOK_OFFSET + 4]
    assert orig_hook == bytes.fromhex("4A9B6BE2"), f"Unexpected stock hook bytes: {orig_hook.hex()}"
    assert new_hook == bytes.fromhex("4A8000D2"), f"Unexpected patched hook bytes: {new_hook.hex()}"

    cave = (PATCH_BLOCKS / CAVE_BLOCK).read_bytes()
    orig_cave = (ORIG_BLOCKS / CAVE_BLOCK).read_bytes()
    assert orig_cave == b"\x3F" * len(orig_cave), "Stock blk_02 is not all 0x3F fill"
    code_end = max(i for i, byte in enumerate(cave) if byte != 0x3F) + 1
    assert code_end < 0x1000, f"Unexpectedly large code cave usage: {code_end} bytes"

    # Cross-check cave bytes against fresh assembly of the patch file
    sys.path.insert(0, str(ROOT / "tools"))
    from hcs12x_asm import assemble_patch_file

    chunks = assemble_patch_file(PATCH_ASM.read_text(encoding="utf-8"))
    by_addr = {addr: data for addr, data in chunks}
    assert by_addr[0x7A3B06] == bytes.fromhex("4A8000D2")
    assert cave[: len(by_addr[CAVE_GHIDRA])] == by_addr[CAVE_GHIDRA]
    assert cave[len(by_addr[CAVE_GHIDRA]) :] == b"\x3F" * (len(cave) - len(by_addr[CAVE_GHIDRA]))

    print(
        f"[ok] Block diff exact: {CAVE_BLOCK} ({len(by_addr[CAVE_GHIDRA])} B code) + "
        f"{HOOK_BLOCK} (+0x{HOOK_OFFSET:04X}: 4A9B6BE2 -> 4A8000D2)"
    )
    return by_addr[CAVE_GHIDRA]


class Hcs12xHookEmu:
    """Minimal exact HCS12X interpreter executing the emitted hook machine code."""

    def __init__(self, cave_bytes: bytes) -> None:
        self.cave = cave_bytes
        self.ram = bytearray(0x10000)
        self.a = 0
        self.b = 0
        self.sp = 0x10F0
        self.n = 0
        self.z = 0
        self.v = 0
        self.c = 0
        self.lin_fallback = False
        self.m60_calls = 0
        self.reset_vehicle_defaults()

    def reset_vehicle_defaults(self) -> None:
        self.ram[:] = b"\x00" * len(self.ram)
        self.ram[RAM_ED18] = 0x02  # Standard CC
        self.ram[RAM_EDE1] = 0x01  # No ASL
        self.ram[RAM_1310] = 0x07  # Ignition RUN
        self.ram[RAM_130F] = 0x00  # Vehicle Mode Normal
        self.ram[RAM_140B] = 0x00  # Not in Reverse
        self.ram[RAM_6063] = 0x01  # Cold-boot / wakeup init flag set
        self.lin_fallback = False
        self.m60_calls = 0

    def read8(self, addr: int) -> int:
        return self.ram[addr & 0xFFFF]

    def write8(self, addr: int, val: int) -> None:
        self.ram[addr & 0xFFFF] = val & 0xFF

    def read16(self, addr: int) -> int:
        return (self.ram[addr & 0xFFFF] << 8) | self.ram[(addr + 1) & 0xFFFF]

    def write16(self, addr: int, val: int) -> None:
        self.ram[addr & 0xFFFF] = (val >> 8) & 0xFF
        self.ram[(addr + 1) & 0xFFFF] = val & 0xFF

    def set_cc(self, state_060: int, mode_200: int) -> None:
        self.write8(RAM_25F1, (self.read8(RAM_25F1) & 0xF8) | (state_060 & 0x07))
        self.write8(RAM_259D, (self.read8(RAM_259D) & 0xF1) | ((mode_200 & 0x07) << 1))

    def set_clutch(self, raw: int, bottom_sw: bool = False) -> None:
        self.write16(RAM_1414, raw)
        if bottom_sw:
            self.write8(RAM_110C, self.read8(RAM_110C) | 0x10)
        else:
            self.write8(RAM_110C, self.read8(RAM_110C) & ~0x10)

    def set_raw_btn(self, word: int) -> None:
        self.write16(RAM_123A, word)

    def _m60_sensor_fallback_tick_stub(self) -> None:
        """Faithful behavioral stub of M60 sensor_fallback_tick (E2:9B6B)."""
        self.m60_calls += 1
        if self.lin_fallback or (self.read8(RAM_14EE) & 0x02):
            latched = 0x002F if self.lin_fallback else self.read16(RAM_6058)
        else:
            latched = self.read16(RAM_123A)
        self.write16(RAM_6058, latched)

        enabled = (self.read8(RAM_EDE1) == 2) or (self.read8(RAM_ED18) in (2, 3, 4, 6, 7))
        if enabled:
            self.write16(RAM_132F, latched)
            self.write8(RAM_13BA, self.read8(RAM_12FF))
        else:
            self.write16(RAM_132F, 0x0000)
            self.write8(RAM_13BA, 0x00)
        self.write8(RAM_37B8, 0xFF)
        self.write8(RAM_6063, 0x00)

    def _nzv0_8(self, v: int) -> None:
        v &= 0xFF
        self.n = 1 if (v & 0x80) else 0
        self.z = 1 if (v == 0) else 0
        self.v = 0

    def _nzv0_16(self, v: int) -> None:
        v &= 0xFFFF
        self.n = 1 if (v & 0x8000) else 0
        self.z = 1 if (v == 0) else 0
        self.v = 0

    def _cmp8(self, r: int, m: int) -> None:
        r &= 0xFF
        m &= 0xFF
        res = (r - m) & 0xFF
        self.n = 1 if (res & 0x80) else 0
        self.z = 1 if (res == 0) else 0
        self.v = 1 if (((r ^ m) & (r ^ res)) & 0x80) else 0
        self.c = 1 if (r < m) else 0

    def _cmp16(self, r: int, m: int) -> None:
        r &= 0xFFFF
        m &= 0xFFFF
        res = (r - m) & 0xFFFF
        self.n = 1 if (res & 0x8000) else 0
        self.z = 1 if (res == 0) else 0
        self.v = 1 if (((r ^ m) & (r ^ res)) & 0x8000) else 0
        self.c = 1 if (r < m) else 0

    def _cond(self, sub_op: int) -> bool:
        if sub_op == 0x20:  # BRA / LBRA
            return True
        if sub_op == 0x22:  # BHI / LBHI
            return not (self.c or self.z)
        if sub_op == 0x23:  # BLS / LBLS
            return bool(self.c or self.z)
        if sub_op == 0x24:  # BCC / LBCC
            return not self.c
        if sub_op == 0x25:  # BCS / LBCS
            return bool(self.c)
        if sub_op == 0x26:  # BNE / LBNE
            return not self.z
        if sub_op == 0x27:  # BEQ / LBEQ
            return bool(self.z)
        raise NotImplementedError(f"Unsupported branch sub-op 0x{sub_op:02X}")

    def step_tick(self) -> int:
        """Invoke hook from E8:BB06 via CALL 0x8000, 0xD2; return emitted 0x132F word."""
        # Emulate caller CALL pushing 3-byte return frame (PPAGE, RTN_H, RTN_L)
        sp_entry = self.sp
        self.sp -= 3
        self.ram[self.sp] = HOOK_PPAGE
        self.ram[self.sp + 1] = ((HOOK_ADDR_LOGICAL + 4) >> 8) & 0xFF
        self.ram[self.sp + 2] = (HOOK_ADDR_LOGICAL + 4) & 0xFF

        pc = CAVE_ADDR_LOGICAL
        ppage = CAVE_PPAGE
        steps = 0
        prev_m60 = self.m60_calls

        while True:
            steps += 1
            assert steps < 500, f"Execution runaway at {ppage:02X}:{pc:04X}"
            assert ppage == CAVE_PPAGE, f"Unexpected ppage 0x{ppage:02X}"
            off = pc - CAVE_ADDR_LOGICAL
            assert 0 <= off < len(self.cave), f"PC out of cave: 0x{pc:04X}"
            op = self.cave[off]

            if op == 0x0A:  # RTC
                ret_ppage = self.ram[self.sp]
                ret_pc = (self.ram[self.sp + 1] << 8) | self.ram[self.sp + 2]
                self.sp += 3
                assert ret_ppage == HOOK_PPAGE and ret_pc == HOOK_ADDR_LOGICAL + 4
                assert self.sp == sp_entry, f"SP mismatch: {self.sp:#x} != {sp_entry:#x}"
                break
            elif op == 0x4A:  # CALL addr16, ppage
                target_addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                target_page = self.cave[off + 3]
                pc += 4
                if (target_page, target_addr) == (0xE2, 0x9B6B):
                    self._m60_sensor_fallback_tick_stub()
                else:
                    raise NotImplementedError(f"Unexpected CALL {target_page:02X}:{target_addr:04X}")
            elif op == 0x18:  # Long branch page prefix
                sub = self.cave[off + 1]
                rel = s16((self.cave[off + 2] << 8) | self.cave[off + 3])
                pc += 4
                if self._cond(sub):
                    pc = (pc + rel) & 0xFFFF
            elif op in (0x20, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27):  # Short branch
                rel = s8(self.cave[off + 1])
                pc += 2
                if self._cond(op):
                    pc = (pc + rel) & 0xFFFF
            elif op == 0x1E:  # BRSET ext16, imm8, rel8
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                mask = self.cave[off + 3]
                rel = s8(self.cave[off + 4])
                pc += 5
                if (self.read8(addr) & mask) == mask:
                    pc = (pc + rel) & 0xFFFF
            elif op == 0x1F:  # BRCLR ext16, imm8, rel8
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                mask = self.cave[off + 3]
                rel = s8(self.cave[off + 4])
                pc += 5
                if (self.read8(addr) & mask) == 0:
                    pc = (pc + rel) & 0xFFFF
            elif op == 0x84:  # ANDA #imm8
                self.a &= self.cave[off + 1]
                self._nzv0_8(self.a)
                pc += 2
            elif op == 0xC4:  # ANDB #imm8
                self.b &= self.cave[off + 1]
                self._nzv0_8(self.b)
                pc += 2
            elif op == 0x81:  # CMPA #imm8
                self._cmp8(self.a, self.cave[off + 1])
                pc += 2
            elif op == 0xC1:  # CMPB #imm8
                self._cmp8(self.b, self.cave[off + 1])
                pc += 2
            elif op == 0x8C:  # CPD #imm16
                imm = (self.cave[off + 1] << 8) | self.cave[off + 2]
                self._cmp16((self.a << 8) | self.b, imm)
                pc += 3
            elif op == 0x86:  # LDAA #imm8
                self.a = self.cave[off + 1]
                self._nzv0_8(self.a)
                pc += 2
            elif op == 0xC6:  # LDAB #imm8
                self.b = self.cave[off + 1]
                self._nzv0_8(self.b)
                pc += 2
            elif op == 0xCC:  # LDD #imm16
                imm = (self.cave[off + 1] << 8) | self.cave[off + 2]
                self.a = (imm >> 8) & 0xFF
                self.b = imm & 0xFF
                self._nzv0_16(imm)
                pc += 3
            elif op == 0xB6:  # LDAA ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                self.a = self.read8(addr)
                self._nzv0_8(self.a)
                pc += 3
            elif op == 0xF6:  # LDAB ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                self.b = self.read8(addr)
                self._nzv0_8(self.b)
                pc += 3
            elif op == 0xFC:  # LDD ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                val = self.read16(addr)
                self.a = (val >> 8) & 0xFF
                self.b = val & 0xFF
                self._nzv0_16(val)
                pc += 3
            elif op == 0x7A:  # STAA ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                self.write8(addr, self.a)
                self._nzv0_8(self.a)
                pc += 3
            elif op == 0x7B:  # STAB ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                self.write8(addr, self.b)
                self._nzv0_8(self.b)
                pc += 3
            elif op == 0x7C:  # STD ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                val = (self.a << 8) | self.b
                self.write16(addr, val)
                self._nzv0_16(val)
                pc += 3
            elif op == 0x79:  # CLR ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                self.write8(addr, 0)
                self.n, self.z, self.v, self.c = 0, 1, 0, 0
                pc += 3
            elif op == 0x72:  # INC ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                old = self.read8(addr)
                new = (old + 1) & 0xFF
                self.write8(addr, new)
                self.n = 1 if (new & 0x80) else 0
                self.z = 1 if (new == 0) else 0
                self.v = 1 if (old == 0x7F) else 0
                pc += 3
            elif op == 0x73:  # DEC ext16
                addr = (self.cave[off + 1] << 8) | self.cave[off + 2]
                old = self.read8(addr)
                new = (old - 1) & 0xFF
                self.write8(addr, new)
                self.n = 1 if (new & 0x80) else 0
                self.z = 1 if (new == 0) else 0
                self.v = 1 if (old == 0x80) else 0
                pc += 3
            else:
                raise NotImplementedError(
                    f"Unimplemented opcode 0x{op:02X} at {ppage:02X}:{pc:04X} (off=0x{off:X})"
                )

        assert self.m60_calls == prev_m60 + 1, "Hook must invoke M60 exactly once per tick"
        assert self.read8(RAM_37B8) == 0xFF, "M60 TX trigger 0x37B8 not asserted"
        return self.read16(RAM_132F)


def run_tests(cave: bytes) -> None:
    emu = Hcs12xHookEmu(cave)

    # Test 1: Normal gear shift (CC active -> clutch down 1.2 s -> release -> 100 ms settle -> 200 ms RES pulse)
    emu.reset_vehicle_defaults()
    emu.set_cc(2, 1)
    emu.set_clutch(0)
    assert emu.step_tick() == 0x0000
    assert emu.read8(RAM_MAGIC) == 0xA5 and emu.read8(RAM_STATE) == 0
    assert emu.read8(RAM_ACTIVE_MEM) == 3

    # Clutch pressed, PCM cancels to standby
    emu.set_clutch(600)
    emu.set_cc(1, 0)
    assert emu.step_tick() == 0x0000
    assert emu.read8(RAM_STATE) == 1 and emu.read8(RAM_TIMER) == 0

    # Hold clutch down 12 ticks (1.2 s)
    for t in range(1, 13):
        assert emu.step_tick() == 0x0000
        assert emu.read8(RAM_STATE) == 1 and emu.read8(RAM_TIMER) == t

    # Release clutch (< 250): enters ST_SETTLE (no RES yet)
    emu.set_clutch(100)
    assert emu.step_tick() == 0x0000
    assert emu.read8(RAM_STATE) == 2

    # Next tick (100 ms settle done): pulse tick 1 = 0x0020
    assert emu.step_tick() == 0x0020
    assert emu.read8(RAM_STATE) == 3 and emu.read8(RAM_TIMER) == 1

    # Next tick: pulse tick 2 = 0x0020, then auto-returns to ST_IDLE
    assert emu.step_tick() == 0x0020
    assert emu.read8(RAM_STATE) == 0 and emu.read8(RAM_TIMER) == 0

    # Subsequent ticks while PCM remains in standby: NO repeat spam!
    for _ in range(10):
        assert emu.step_tick() == 0x0000
    print("[pass] Test 1: Normal gear shift (100 ms settle + 200 ms single-bit RES 0x0020 + no spam)")

    # Test 2: Early top-switch cancel (PCM drops to standby 200 ms BEFORE clutch crosses 25%)
    emu.reset_vehicle_defaults()
    emu.set_cc(2, 1)
    emu.set_clutch(0)
    assert emu.step_tick() == 0x0000
    assert emu.read8(RAM_ACTIVE_MEM) == 3
    emu.set_cc(1, 0)
    emu.set_clutch(150)  # Below 25%, top switch cancelled early
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_ACTIVE_MEM) == 2
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_ACTIVE_MEM) == 1
    emu.set_clutch(300)  # Crosses 25% on 3rd tick with active_mem == 1 -> arms!
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 1
    emu.set_clutch(50)
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 2
    assert emu.step_tick() == 0x0020
    assert emu.step_tick() == 0x0020
    assert emu.step_tick() == 0x0000
    print("[pass] Test 2: Early top-switch cancel caught via 300 ms grace counter")

    # Test 3: Boundary timing — release at exactly 4.9 s (timer==49) and 5.0 s (timer==50) -> RESUMES
    for target_ticks in (49, 50):
        emu.reset_vehicle_defaults()
        emu.set_cc(3, 2)  # Active accel override variant
        emu.set_clutch(0)
        assert emu.step_tick() == 0x0000
        emu.set_clutch(500)
        assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 1
        emu.set_cc(1, 0)
        for _ in range(target_ticks - 1):
            assert emu.step_tick() == 0x0000
            assert emu.read8(RAM_STATE) == 1
        emu.set_clutch(249)  # Just below 25.0%
        assert emu.step_tick() == 0x0000
        assert emu.read8(RAM_STATE) == 2, f"Expected ST_SETTLE at tick {target_ticks}"
        assert emu.step_tick() == 0x0020
        assert emu.step_tick() == 0x0020
        assert emu.step_tick() == 0x0000
    print("[pass] Test 3: Boundary timing 4.9 s and 5.0 s release resumes cleanly")

    # Test 4: Boundary timing — clutch held 5.1 s (timer==51 > 50) -> EXPIRES
    emu.reset_vehicle_defaults()
    emu.set_cc(2, 1)
    emu.set_clutch(0)
    assert emu.step_tick() == 0x0000
    emu.set_clutch(250)  # Exactly 25.0% counts as pressed
    emu.set_cc(1, 0)
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 1
    for _ in range(50):
        assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 1
    # Tick 51: expires even before releasing
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0
    emu.set_clutch(0)
    for _ in range(5):
        assert emu.step_tick() == 0x0000
    print("[pass] Test 4: Boundary timing 5.1 s expires cleanly without RES pulse")

    # Test 5: Hardwired brake switch (0x110B:80) during clutch press and during settle -> ABORTS
    for phase in ("armed", "settle"):
        emu.reset_vehicle_defaults()
        emu.set_cc(2, 1)
        emu.set_clutch(0)
        emu.step_tick()
        emu.set_clutch(400)
        emu.set_cc(1, 0)
        emu.step_tick()
        assert emu.read8(RAM_STATE) == 1
        if phase == "armed":
            emu.write8(RAM_110B, 0x80)
            assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0
            emu.write8(RAM_110B, 0x00)
            emu.set_clutch(0)
        else:
            emu.set_clutch(0)
            emu.step_tick()
            assert emu.read8(RAM_STATE) == 2
            emu.write8(RAM_110B, 0x80)
            assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0
            emu.write8(RAM_110B, 0x00)
        for _ in range(4):
            assert emu.step_tick() == 0x0000
    print("[pass] Test 5: Hardwired brake switch (0x110B:80) aborts in ARMED & SETTLE")

    # Test 6: CAN brake switch (0x1212:20) before or during clutch press -> ABORTS
    emu.reset_vehicle_defaults()
    emu.set_cc(2, 1)
    emu.write8(RAM_1212, 0x20)
    emu.set_clutch(0)
    emu.step_tick()
    assert emu.read8(RAM_ACTIVE_MEM) == 0
    emu.set_clutch(500)
    emu.set_cc(1, 0)
    emu.step_tick()
    assert emu.read8(RAM_STATE) == 0
    emu.write8(RAM_1212, 0x00)
    emu.set_clutch(0)
    assert emu.step_tick() == 0x0000
    # Now CAN brake during ST_ARMED
    emu.set_cc(2, 1)
    emu.step_tick()
    emu.set_clutch(500)
    emu.set_cc(1, 0)
    emu.step_tick()
    assert emu.read8(RAM_STATE) == 1
    emu.write8(RAM_1212, 0x20)
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0
    print("[pass] Test 6: CAN brake switch (0x1212:20) aborts before & during shift")

    # Test 7: Manual steering-wheel buttons abort AND preserve driver's real 0x132F verbatim
    for btn_word in (0x0008, 0x0020):
        for phase in ("armed", "settle", "pulse"):
            emu.reset_vehicle_defaults()
            emu.set_cc(2, 1)
            emu.set_clutch(0)
            emu.step_tick()
            emu.set_clutch(500)
            emu.set_cc(1, 0)
            emu.step_tick()
            if phase in ("settle", "pulse"):
                emu.set_clutch(0)
                emu.step_tick()
            if phase == "pulse":
                assert emu.step_tick() == 0x0020
                assert emu.read8(RAM_STATE) == 3
            emu.set_raw_btn(btn_word)
            assert emu.step_tick() == btn_word, f"Driver button 0x{btn_word:04X} not preserved"
            assert emu.read8(RAM_STATE) == 0 and emu.read8(RAM_ACTIVE_MEM) == 0
            emu.set_raw_btn(0x0000)
            emu.set_clutch(0)
            assert emu.step_tick() == 0x0000
    print("[pass] Test 7: Manual SWM buttons (0x0008, 0x0020) abort & pass through verbatim")

    # Test 8: CC turned OFF (0x060==0) or Fault (0x060==4) while clutch pressed -> ABORTS
    for bad_state in (0, 4, 7):
        emu.reset_vehicle_defaults()
        emu.set_cc(2, 1)
        emu.set_clutch(0)
        emu.step_tick()
        emu.set_clutch(500)
        emu.set_cc(1, 0)
        emu.step_tick()
        assert emu.read8(RAM_STATE) == 1
        emu.set_cc(bad_state, 0)
        assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0
        emu.set_cc(1, 0)
        emu.set_clutch(0)
        for _ in range(4):
            assert emu.step_tick() == 0x0000
    print("[pass] Test 8: CC OFF (0) and Fault (4/7) abort cleanly while armed")

    # Test 9: CC inactive / already standby > 300 ms -> NO spurious RES pulse
    emu.reset_vehicle_defaults()
    emu.set_cc(2, 1)
    emu.set_clutch(0)
    emu.step_tick()
    emu.set_cc(1, 0)
    for _ in range(4):  # Decays 3 -> 2 -> 1 -> 0 -> 0
        assert emu.step_tick() == 0x0000
    assert emu.read8(RAM_ACTIVE_MEM) == 0
    emu.set_clutch(600)
    for _ in range(10):
        assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0
    emu.set_clutch(0)
    for _ in range(5):
        assert emu.step_tick() == 0x0000
    # Also from OFF (0)
    emu.set_cc(0, 0)
    emu.set_clutch(600)
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0
    print("[pass] Test 9: Inactive CC / expired grace window never emits spurious RES")

    # Test 10: Global safety & variant inhibitions
    inhibits = [
        ("ACC CCC (0xED18=3)", lambda e: e.write8(RAM_ED18, 0x03)),
        ("No CC CCC (0xED18=1)", lambda e: e.write8(RAM_ED18, 0x01)),
        ("Ign != RUN (0x1310=6)", lambda e: e.write8(RAM_1310, 0x06)),
        ("Crash mode (0x130F=5)", lambda e: e.write8(RAM_130F, 0x05)),
        ("Reverse gear (0x140B=1)", lambda e: e.write8(RAM_140B, 0x01)),
        ("LIN error (0x14EE:02=1)", lambda e: e.write8(RAM_14EE, 0x02)),
        ("Invalid clutch (0x03FF)", lambda e: e.set_clutch(0x03FF)),
    ]
    for label, apply_inhibit in inhibits:
        emu.reset_vehicle_defaults()
        emu.set_cc(2, 1)
        emu.set_clutch(0)
        emu.step_tick()
        emu.set_clutch(400)
        emu.set_cc(1, 0)
        emu.step_tick()
        assert emu.read8(RAM_STATE) == 1
        apply_inhibit(emu)
        out = emu.step_tick()
        assert emu.read8(RAM_STATE) == 0 and emu.read8(RAM_ACTIVE_MEM) == 0, f"{label} did not abort"
        assert out != 0x0020, f"{label} emitted RES"
    # Verify LIN timeout fallback 0x002F is preserved and aborts
    emu.reset_vehicle_defaults()
    emu.set_cc(2, 1)
    emu.set_clutch(0)
    emu.step_tick()
    emu.set_clutch(400)
    emu.set_cc(1, 0)
    emu.step_tick()
    emu.lin_fallback = True
    assert emu.step_tick() == 0x002F and emu.read8(RAM_STATE) == 0
    print("[pass] Test 10: All 7 global safety/variant inhibitions + 0x002F fallback abort cleanly")

    # Test 11: Double-clutch during ST_SETTLE preserves original 5.0 s budget
    emu.reset_vehicle_defaults()
    emu.set_cc(2, 1)
    emu.set_clutch(0)
    emu.step_tick()
    emu.set_clutch(500)
    emu.set_cc(1, 0)
    emu.step_tick()
    for _ in range(9):  # timer = 9
        emu.step_tick()
    emu.set_clutch(0)  # timer = 10 -> ST_SETTLE
    emu.step_tick()
    assert emu.read8(RAM_STATE) == 2 and emu.read8(RAM_TIMER) == 10
    emu.set_clutch(0, bottom_sw=True)  # Hardwired bottom switch alone counts as re-pressed!
    assert emu.step_tick() == 0x0000
    assert emu.read8(RAM_STATE) == 1 and emu.read8(RAM_TIMER) == 11
    for _ in range(8):  # timer = 19
        emu.step_tick()
    emu.set_clutch(0, bottom_sw=False)  # timer = 20 -> ST_SETTLE
    emu.step_tick()
    assert emu.read8(RAM_STATE) == 2 and emu.read8(RAM_TIMER) == 20
    assert emu.step_tick() == 0x0020
    assert emu.step_tick() == 0x0020
    assert emu.step_tick() == 0x0000
    print("[pass] Test 11: Double-clutch during ST_SETTLE (incl. 0x110C:10) stays in 5.0 s budget")

    # Test 12: Early PCM resume stops pulse tick 2, consecutive shift works, boot/magic init works
    emu.reset_vehicle_defaults()
    # Dirty uninitialized RAM before wakeup
    emu.write8(RAM_MAGIC, 0x12)
    emu.write8(RAM_STATE, ST := 3)
    emu.write8(RAM_TIMER, 0x77)
    emu.write8(RAM_ACTIVE_MEM, 0x55)
    emu.write8(RAM_6063, 0x00)  # Test magic mismatch path alone
    emu.set_cc(1, 0)
    assert emu.step_tick() == 0x0000
    assert emu.read8(RAM_MAGIC) == 0xA5 and emu.read8(RAM_STATE) == 0 and emu.read8(RAM_TIMER) == 0

    # Shift #1: PCM resumes right after pulse tick 1 -> stops pulsing on tick 2
    emu.set_cc(2, 1)
    emu.set_clutch(0)
    emu.step_tick()
    emu.set_clutch(500)
    emu.set_cc(1, 0)
    emu.step_tick()
    emu.set_clutch(0)
    emu.step_tick()  # ST_SETTLE
    assert emu.step_tick() == 0x0020  # pulse tick 1
    emu.set_cc(2, 1)  # PCM resumed early!
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0

    # Consecutive shift #2 (1 s later)
    for _ in range(10):
        assert emu.step_tick() == 0x0000
    emu.set_clutch(700)
    emu.set_cc(1, 0)
    emu.step_tick()
    assert emu.read8(RAM_STATE) == 1
    emu.set_clutch(0)
    emu.step_tick()
    assert emu.step_tick() == 0x0020
    assert emu.step_tick() == 0x0020
    assert emu.step_tick() == 0x0000

    # Wakeup flag 0x6063 == 1 resets even when magic matches
    emu.set_cc(2, 1)
    emu.step_tick()
    emu.set_clutch(500)
    emu.set_cc(1, 0)
    emu.step_tick()
    assert emu.read8(RAM_STATE) == 1
    emu.write8(RAM_6063, 0x01)
    emu.set_clutch(0)
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0 and emu.read8(RAM_6063) == 0
    # Verify ST_ARMED rejects staying active (0x060==2) on clutch release
    emu.set_cc(2, 1)
    emu.set_clutch(0)
    emu.step_tick()
    emu.set_clutch(500)
    emu.step_tick()
    emu.set_clutch(0)
    assert emu.step_tick() == 0x0000 and emu.read8(RAM_STATE) == 0
    print("[pass] Test 12: Early resume stops pulse, consecutive shift, magic/0x6063 init, non-cancel abort")


def main() -> int:
    cave = verify_block_diffs()
    run_tests(cave)
    print("[ok] ALL CHECKS PASSED (block diff + 12/12 real-opcode HCS12X emulation tests)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
