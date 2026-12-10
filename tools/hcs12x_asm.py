#!/usr/bin/env python3
"""Self-contained assembler for Freescale/NXP MC9S12XEP768 (HCS12X + XGATE).

Matches Ghidra's HCS12X/XGATE disassembly syntax in ``disasm/`` while also
accepting standard Motorola/Freescale operand forms (e.g. ``X``/``Y`` aliases
for ``IX``/``IY``, ``,X`` shorthand for ``0,X``, optional ``#`` on XGATE
immediates, and 24-bit Ghidra addresses on ``CALL``/``JMP``/``JSR``/branches).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Mapping


class AsmUnsupportedError(ValueError):
    """Raised for unimplemented mnemonics or addressing modes."""


# ---------------------------------------------------------------------------
# Numeric, symbol, and string literal parsing
# ---------------------------------------------------------------------------

_BUILTIN_HCS12X_SYMBOLS: dict[str, int] = {
    "GPAGE": 0x0010,
    "DIRECT": 0x0015,
    "RPAGE": 0x0016,
    "EPAGE": 0x0017,
    "PPAGE": 0x0030,
}

_INT_HEX_H_RE = re.compile(r"^([+-]?)[0-9A-Fa-f]+[hH]$")


def _parse_single_atom(
    token: str,
    symbols: Mapping[str, int] | None = None,
    *,
    builtins: Mapping[str, int] | None = None,
) -> int:
    s = token.strip()
    if not s:
        raise ValueError("Empty numeric/symbol expression")

    if len(s) >= 3 and s[0] == "'" and s[-1] == "'":
        unescaped = _unescape_c_string(s[1:-1])
        if len(unescaped) != 1:
            raise ValueError(f"Character literal must decode to 1 byte: {token!r}")
        return unescaped[0]

    sign = 1
    body = s
    if body[0] in "+-":
        if body[0] == "-":
            sign = -1
        body = body[1:].strip()
        if not body:
            raise ValueError(f"Invalid numeric literal: {token!r}")

    if body.lower().startswith("0x"):
        return sign * int(body[2:], 16)
    if body.startswith("$"):
        return sign * int(body[1:], 16)
    if body.lower().startswith("0b"):
        return sign * int(body[2:], 2)
    if body.startswith("%"):
        return sign * int(body[1:], 2)
    if _INT_HEX_H_RE.match(body):
        # Allow a user symbol named e.g. 'ach' to win over hex-suffix if first char is alpha
        if body[0].isdigit() or (symbols is None or body not in symbols):
            return sign * int(body[:-1], 16)
    if body.isdigit():
        return sign * int(body, 10)

    # Symbol lookup (only valid when no leading sign, or apply sign to symbol value)
    if symbols is not None and body in symbols:
        return sign * symbols[body]
    if builtins is not None:
        up = body.upper()
        if up in builtins:
            return sign * builtins[up]
    if symbols is not None:
        # Case-insensitive fallback only if exact match was not found
        body_l = body.lower()
        for k, v in symbols.items():
            if k.lower() == body_l:
                return sign * v

    raise ValueError(f"Undefined symbol or invalid integer literal: {token!r}")


def _parse_expr(
    expr: str,
    symbols: Mapping[str, int] | None = None,
    *,
    builtins: Mapping[str, int] | None = None,
) -> int:
    """Evaluate a literal, symbol, or simple +/- expression."""
    s = expr.strip()
    if not s:
        raise ValueError("Empty expression")

    # Fast path: single literal/symbol with optional leading sign
    try:
        return _parse_single_atom(s, symbols, builtins=builtins)
    except ValueError:
        pass

    # Split on binary + / - outside quotes
    total = 0
    idx = 0
    n = len(s)
    op = 1
    first = True
    while idx < n:
        while idx < n and s[idx].isspace():
            idx += 1
        if idx >= n:
            raise ValueError(f"Trailing operator in expression: {expr!r}")

        if first and s[idx] in "+-":
            op = -1 if s[idx] == "-" else 1
            idx += 1
            while idx < n and s[idx].isspace():
                idx += 1
        first = False

        start = idx
        if idx < n and s[idx] == "'":
            idx += 1
            while idx < n:
                if s[idx] == "\\" and idx + 1 < n:
                    idx += 2
                elif s[idx] == "'":
                    idx += 1
                    break
                else:
                    idx += 1
        else:
            while idx < n and s[idx] not in "+-":
                idx += 1

        atom = s[start:idx].strip()
        if not atom:
            raise ValueError(f"Invalid expression: {expr!r}")
        total += op * _parse_single_atom(atom, symbols, builtins=builtins)

        while idx < n and s[idx].isspace():
            idx += 1
        if idx < n:
            if s[idx] == "+":
                op = 1
            elif s[idx] == "-":
                op = -1
            else:
                raise ValueError(f"Unexpected character in expression: {expr!r}")
            idx += 1
            if idx >= n:
                raise ValueError(f"Trailing operator in expression: {expr!r}")

    return total


def _unescape_c_string(text: str) -> bytes:
    """Unescape C-style string escapes into raw Latin-1/ASCII bytes."""
    out = bytearray()
    simple_escapes = {
        "a": 0x07,
        "b": 0x08,
        "f": 0x0C,
        "n": 0x0A,
        "r": 0x0D,
        "t": 0x09,
        "v": 0x0B,
        "\\": 0x5C,
        '"': 0x22,
        "'": 0x27,
        "?": 0x3F,
    }
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch != "\\":
            code = ord(ch)
            if code > 0xFF:
                out.extend(ch.encode("utf-8"))
            else:
                out.append(code)
            i += 1
            continue

        i += 1
        if i >= n:
            raise ValueError("Trailing backslash in string literal")
        esc = text[i]
        i += 1
        if esc in simple_escapes:
            out.append(simple_escapes[esc])
        elif esc == "x":
            hex_start = i
            while i < n and i - hex_start < 2 and text[i] in "0123456789abcdefABCDEF":
                i += 1
            if i == hex_start:
                raise ValueError("Invalid \\x escape in string literal")
            out.append(int(text[hex_start:i], 16))
        elif esc in "01234567":
            oct_digits = esc
            for _ in range(2):
                if i < n and text[i] in "01234567":
                    oct_digits += text[i]
                    i += 1
                else:
                    break
            out.append(int(oct_digits, 8) & 0xFF)
        else:
            raise ValueError(f"Unknown escape sequence \\{esc} in string literal")
    return bytes(out)


def _split_csv_respecting_quotes(text: str) -> list[str]:
    """Split comma-separated operands while ignoring commas inside quotes/parens."""
    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    paren_depth = 0
    bracket_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote is not None:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
                buf.append(ch)
            elif ch == "(":
                paren_depth += 1
                buf.append(ch)
            elif ch == ")":
                paren_depth -= 1
                if paren_depth < 0:
                    raise ValueError(f"Unmatched ')' in operands: {text!r}")
                buf.append(ch)
            elif ch == "[":
                bracket_depth += 1
                buf.append(ch)
            elif ch == "]":
                bracket_depth -= 1
                if bracket_depth < 0:
                    raise ValueError(f"Unmatched ']' in operands: {text!r}")
                buf.append(ch)
            elif ch == "," and paren_depth == 0 and bracket_depth == 0:
                parts.append("".join(buf).strip())
                buf.clear()
            else:
                buf.append(ch)
        i += 1

    if in_quote is not None:
        raise ValueError(f"Unterminated string literal in operands: {text!r}")
    if paren_depth != 0 or bracket_depth != 0:
        raise ValueError(f"Unclosed bracket/paren in operands: {text!r}")

    tail = "".join(buf).strip()
    if parts or tail:
        parts.append(tail)
    return parts


def _strip_comment(line: str) -> str:
    """Strip `;` (or `//`) comments outside quoted strings."""
    in_quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ('"', "'"):
                in_quote = ch
            elif ch == ";":
                return line[:i]
            elif ch == "/" and i + 1 < n and line[i + 1] == "/":
                return line[:i]
        i += 1
    return line


def _check_u8(val: int, context: str) -> int:
    if not (0 <= val <= 0xFF):
        raise ValueError(f"{context} out of 8-bit unsigned range (0..0xFF): {val:#x}")
    return val


def _check_u16(val: int, context: str) -> int:
    if not (0 <= val <= 0xFFFF):
        raise ValueError(f"{context} out of 16-bit unsigned range (0..0xFFFF): {val:#x}")
    return val


def _check_imm8(val: int, context: str) -> int:
    if not (-0x80 <= val <= 0xFF):
        raise ValueError(f"{context} out of 8-bit range (-128..255): {val:#x}")
    return val & 0xFF


def _check_imm16(val: int, context: str) -> int:
    if not (-0x8000 <= val <= 0xFFFF):
        raise ValueError(f"{context} out of 16-bit range (-32768..65535): {val:#x}")
    return val & 0xFFFF


# ---------------------------------------------------------------------------
# XGATE Assembler (MC9S12XEP768 XGATE V3)
# ---------------------------------------------------------------------------

_XGATE_REGS: dict[str, int] = {f"R{i}": i for i in range(8)}

_XGATE_BRANCHES_9: dict[str, int] = {
    "BCC": 0x2000,
    "BHS": 0x2000,
    "BCS": 0x2200,
    "BLO": 0x2200,
    "BNE": 0x2400,
    "BEQ": 0x2600,
    "BPL": 0x2800,
    "BMI": 0x2A00,
    "BVC": 0x2C00,
    "BVS": 0x2E00,
    "BHI": 0x3000,
    "BLS": 0x3200,
    "BGE": 0x3400,
    "BLT": 0x3600,
    "BGT": 0x3800,
    "BLE": 0x3A00,
}

_XGATE_SHIFTS: dict[str, tuple[int, int]] = {
    # mnemonic: (imm4_low_nibble, reg_low_byte)
    "ASR": (0x09, 0x11),
    "CSL": (0x0A, 0x12),
    "CSR": (0x0B, 0x13),
    "LSL": (0x0C, 0x14),
    "LSR": (0x0D, 0x15),
    "ROL": (0x0E, 0x16),
    "ROR": (0x0F, 0x17),
}

_XGATE_3REG_ALU: dict[str, int] = {
    "AND": 0x1000,
    "OR": 0x1002,
    "XNOR": 0x1003,
    "SUB": 0x1800,
    "SBC": 0x1801,
    "ADD": 0x1802,
    "ADC": 0x1803,
}

_XGATE_IMM8: dict[str, int] = {
    "ANDL": 0x8000,
    "ANDH": 0x8800,
    "BITL": 0x9000,
    "BITH": 0x9800,
    "ORL": 0xA000,
    "ORH": 0xA800,
    "XNORL": 0xB000,
    "XNORH": 0xB800,
    "SUBL": 0xC000,
    "SUBH": 0xC800,
    "CMPL": 0xD000,
    "CPCH": 0xD800,
    "ADDL": 0xE000,
    "ADDH": 0xE800,
    "LDL": 0xF000,
    "LDH": 0xF800,
}

_XGATE_MEM: dict[str, tuple[int, int]] = {
    # mnemonic: (imm5_base, idx_base)
    "LDB": (0x4000, 0x6000),
    "LDW": (0x4800, 0x6800),
    "STB": (0x5000, 0x7000),
    "STW": (0x5800, 0x7800),
}


def _parse_xgate_reg(tok: str) -> int:
    up = tok.strip().upper()
    if up not in _XGATE_REGS:
        raise ValueError(f"Invalid XGATE register: {tok!r}")
    return _XGATE_REGS[up]


def _parse_xgate_mem_operand(
    op: str, symbols: Mapping[str, int] | None
) -> tuple[int, int, int, int]:
    """Parse ``(Rb, off)``, ``(Rb, Ri)``, ``(Rb, Ri+)``, ``(Rb, -Ri)``, or ``(Rb)``.

    Returns ``(is_indexed, rb, ri_or_off5, mode)``.
    """
    s = op.strip()
    if not (s.startswith("(") and s.endswith(")")):
        raise ValueError(f"Expected parenthesized XGATE memory operand: {op!r}")
    inner = s[1:-1].strip()
    parts = _split_csv_respecting_quotes(inner)
    if len(parts) == 1:
        rb = _parse_xgate_reg(parts[0])
        return (0, rb, 0, 0)
    if len(parts) != 2:
        raise ValueError(f"Invalid XGATE memory operand: {op!r}")

    rb = _parse_xgate_reg(parts[0])
    second = parts[1].strip()
    sec_up = second.upper()

    if sec_up.endswith("+") and sec_up[:-1].strip() in _XGATE_REGS:
        ri = _parse_xgate_reg(sec_up[:-1])
        return (1, rb, ri, 1)
    if sec_up.startswith("-") and sec_up[1:].strip() in _XGATE_REGS:
        ri = _parse_xgate_reg(sec_up[1:])
        return (1, rb, ri, 2)
    if sec_up in _XGATE_REGS:
        ri = _parse_xgate_reg(sec_up)
        return (1, rb, ri, 0)

    off = _parse_expr(second, symbols)
    # Ghidra's XGATE sleigh prints off5 with bit 5 of (Rb, off) leaked into the
    # immediate for odd base registers (R1/R3/R5/R7 -> 0x20..0x3F).
    if 0 <= off <= 0x1F:
        off5 = off
    elif (rb & 1) == 1 and 0x20 <= off <= 0x3F:
        off5 = off & 0x1F
    else:
        raise ValueError(f"XGATE memory offset out of 5-bit range (0..0x1F): {off:#x}")
    return (0, rb, off5, 0)


def assemble_xgate(
    mnemonic: str,
    operands: str,
    pc: int,
    symbols: dict[str, int] | None = None,
) -> bytes:
    """Assemble one XGATE instruction into its big-endian 2-byte machine code."""
    mnem = mnemonic.strip().upper()
    ops_raw = operands.strip()
    ops = _split_csv_respecting_quotes(ops_raw) if ops_raw else []

    # 0-operand inherent
    if mnem == "BRK":
        if ops:
            raise ValueError("BRK takes no operands")
        return b"\x00\x00"
    if mnem == "NOP":
        if ops:
            raise ValueError("NOP takes no operands")
        return b"\x01\x00"
    if mnem == "RTS":
        if ops:
            raise ValueError("RTS takes no operands")
        return b"\x02\x00"
    if mnem == "SIF":
        if not ops:
            return b"\x03\x00"
        if len(ops) == 1:
            rs = _parse_xgate_reg(ops[0])
            return (0x00F7 | (rs << 8)).to_bytes(2, "big")
        raise ValueError(f"Invalid SIF operands: {operands!r}")

    # 1-operand control / semaphore
    if mnem in ("JAL", "PAR", "SEX"):
        if len(ops) != 1:
            raise ValueError(f"{mnem} requires 1 register operand")
        rd = _parse_xgate_reg(ops[0])
        low = {"SEX": 0xF4, "PAR": 0xF5, "JAL": 0xF6}[mnem]
        return (low | (rd << 8)).to_bytes(2, "big")

    if mnem in ("CSEM", "SSEM"):
        if len(ops) != 1:
            raise ValueError(f"{mnem} requires 1 operand")
        tok = ops[0].strip()
        if tok.upper() in _XGATE_REGS:
            reg = _parse_xgate_reg(tok)
            low = 0xF0 if mnem == "CSEM" else 0xF3
            return (low | (reg << 8)).to_bytes(2, "big")
        imm_tok = tok[1:].strip() if tok.startswith("#") else tok
        imm3 = _parse_expr(imm_tok, symbols)
        if not (0 <= imm3 <= 7):
            raise ValueError(f"{mnem} immediate out of 3-bit range (0..7): {imm3}")
        low = 0xF1 if mnem == "CSEM" else 0xF2
        return (low | (imm3 << 8)).to_bytes(2, "big")

    if mnem == "TFR":
        if len(ops) != 2:
            raise ValueError(f"TFR requires 2 operands, got {operands!r}")
        a, b = ops[0].strip().upper(), ops[1].strip().upper()
        if a in _XGATE_REGS and b == "CCR":
            word = 0x00F8 | (_XGATE_REGS[a] << 8)
        elif a == "CCR" and b in _XGATE_REGS:
            word = 0x00F9 | (_XGATE_REGS[b] << 8)
        elif a in _XGATE_REGS and b in ("XPC", "PC"):
            word = 0x00FA | (_XGATE_REGS[a] << 8)
        else:
            raise AsmUnsupportedError(f"Unsupported XGATE TFR operands: {operands!r}")
        return word.to_bytes(2, "big")

    # Shifts / rotates / BFF
    if mnem == "BFF":
        if len(ops) != 2:
            raise ValueError("BFF requires 2 register operands")
        rd = _parse_xgate_reg(ops[0])
        rs = _parse_xgate_reg(ops[1])
        return (0x0810 | (rd << 8) | (rs << 5)).to_bytes(2, "big")

    if mnem in _XGATE_SHIFTS:
        if len(ops) != 2:
            raise ValueError(f"{mnem} requires 2 operands")
        rd = _parse_xgate_reg(ops[0])
        imm_low, reg_low = _XGATE_SHIFTS[mnem]
        second = ops[1].strip()
        if second.upper() in _XGATE_REGS:
            rs = _parse_xgate_reg(second)
            word = 0x0800 | (rd << 8) | (rs << 5) | reg_low
        else:
            imm_tok = second[1:].strip() if second.startswith("#") else second
            imm4 = _parse_expr(imm_tok, symbols)
            if not (0 <= imm4 <= 15):
                raise ValueError(f"{mnem} shift amount out of 4-bit range (0..15): {imm4}")
            word = 0x0800 | (rd << 8) | (imm4 << 4) | imm_low
        return word.to_bytes(2, "big")

    # 3-register ALU
    if mnem in _XGATE_3REG_ALU:
        if len(ops) != 3:
            raise ValueError(f"{mnem} requires 3 register operands")
        rd = _parse_xgate_reg(ops[0])
        rs1 = _parse_xgate_reg(ops[1])
        rs2 = _parse_xgate_reg(ops[2])
        word = _XGATE_3REG_ALU[mnem] | (rd << 8) | (rs1 << 5) | (rs2 << 2)
        return word.to_bytes(2, "big")

    # 2-register / 1-register ALU aliases
    if mnem == "MOV":
        if len(ops) != 2:
            raise ValueError("MOV requires 2 register operands")
        rd = _parse_xgate_reg(ops[0])
        rs = _parse_xgate_reg(ops[1])
        return (0x1002 | (rd << 8) | (rs << 2)).to_bytes(2, "big")

    if mnem == "COM":
        if len(ops) == 1:
            rd = rs = _parse_xgate_reg(ops[0])
        elif len(ops) == 2:
            rd = _parse_xgate_reg(ops[0])
            rs = _parse_xgate_reg(ops[1])
        else:
            raise ValueError("COM requires 1 or 2 register operands")
        return (0x1003 | (rd << 8) | (rs << 2)).to_bytes(2, "big")

    if mnem == "NEG":
        if len(ops) == 1:
            rd = rs = _parse_xgate_reg(ops[0])
        elif len(ops) == 2:
            rd = _parse_xgate_reg(ops[0])
            rs = _parse_xgate_reg(ops[1])
        else:
            raise ValueError("NEG requires 1 or 2 register operands")
        return (0x1800 | (rd << 8) | (rs << 2)).to_bytes(2, "big")

    if mnem in ("CMP", "CPC"):
        if len(ops) != 2:
            raise ValueError(f"{mnem} requires 2 register operands")
        rs1 = _parse_xgate_reg(ops[0])
        rs2 = _parse_xgate_reg(ops[1])
        base = 0x1800 if mnem == "CMP" else 0x1801
        return (base | (rs1 << 5) | (rs2 << 2)).to_bytes(2, "big")

    if mnem == "TST":
        if len(ops) != 1:
            raise ValueError("TST requires 1 register operand")
        rs = _parse_xgate_reg(ops[0])
        return (0x1800 | (rs << 5)).to_bytes(2, "big")

    # Branches
    if mnem in _XGATE_BRANCHES_9 or mnem == "BRA":
        if len(ops) != 1:
            raise ValueError(f"{mnem} requires 1 target operand")
        target = _parse_expr(ops[0], symbols)
        diff = target - (pc + 2)
        if diff & 1:
            raise ValueError(f"XGATE branch target must be 16-bit aligned: {target:#x}")
        woff = diff // 2
        if mnem == "BRA":
            if not (-512 <= woff <= 511):
                raise ValueError(f"XGATE BRA target out of 10-bit word range: {woff}")
            return (0x3C00 | (woff & 0x3FF)).to_bytes(2, "big")
        if not (-256 <= woff <= 255):
            raise ValueError(f"XGATE {mnem} target out of 9-bit word range: {woff}")
        return (_XGATE_BRANCHES_9[mnem] | (woff & 0x1FF)).to_bytes(2, "big")

    # Memory Load / Store
    if mnem in _XGATE_MEM:
        if len(ops) != 2:
            raise ValueError(f"{mnem} requires 2 operands")
        rd = _parse_xgate_reg(ops[0])
        is_idx, rb, third, mode = _parse_xgate_mem_operand(ops[1], symbols)
        imm5_base, idx_base = _XGATE_MEM[mnem]
        if is_idx:
            word = idx_base | (rd << 8) | (rb << 5) | (third << 2) | mode
        else:
            word = imm5_base | (rd << 8) | (rb << 5) | third
        return word.to_bytes(2, "big")

    # Immediate 8-bit operations
    if mnem in _XGATE_IMM8:
        if len(ops) != 2:
            raise ValueError(f"{mnem} requires 2 operands")
        rd = _parse_xgate_reg(ops[0])
        imm_tok = ops[1].strip()
        if imm_tok.startswith("#"):
            imm_tok = imm_tok[1:].strip()
        val = _check_u8(_parse_expr(imm_tok, symbols), f"{mnem} immediate")
        return (_XGATE_IMM8[mnem] | (rd << 8) | val).to_bytes(2, "big")

    raise AsmUnsupportedError(f"Unsupported XGATE instruction: {mnemonic!r}")


# ---------------------------------------------------------------------------
# HCS12X Assembler (MC9S12XEP768 CPU12XV2)
# ---------------------------------------------------------------------------

_HCS12X_INHERENT: dict[str, bytes] = {
    "BGND": b"\x00",
    "MEM": b"\x01",
    "INY": b"\x02",
    "DEY": b"\x03",
    "INX": b"\x08",
    "DEX": b"\x09",
    "RTC": b"\x0A",
    "RTI": b"\x0B",
    "EDIV": b"\x11",
    "MUL": b"\x12",
    "EMUL": b"\x13",
    "PULX": b"\x30",
    "PULY": b"\x31",
    "PULA": b"\x32",
    "PULB": b"\x33",
    "PSHX": b"\x34",
    "PSHY": b"\x35",
    "PSHA": b"\x36",
    "PSHB": b"\x37",
    "PULC": b"\x38",
    "PSHC": b"\x39",
    "PULD": b"\x3A",
    "PSHD": b"\x3B",
    "WAVR": b"\x3C",
    "RTS": b"\x3D",
    "WAI": b"\x3E",
    "SWI": b"\x3F",
    "NEGA": b"\x40",
    "COMA": b"\x41",
    "INCA": b"\x42",
    "DECA": b"\x43",
    "LSRA": b"\x44",
    "ROLA": b"\x45",
    "RORA": b"\x46",
    "ASRA": b"\x47",
    "ASLA": b"\x48",
    "LSLA": b"\x48",
    "LSRD": b"\x49",
    "CLRA": b"\x87",
    "TSTA": b"\x97",
    "NOP": b"\xA7",
    "NEGB": b"\x50",
    "COMB": b"\x51",
    "INCB": b"\x52",
    "DECB": b"\x53",
    "LSRB": b"\x54",
    "ROLB": b"\x55",
    "RORB": b"\x56",
    "ASRB": b"\x57",
    "ASLB": b"\x58",
    "LSLB": b"\x58",
    "ASLD": b"\x59",
    "LSLD": b"\x59",
    "CLRB": b"\xC7",
    "TSTB": b"\xD7",
    "CLI": b"\x10\xEF",
    "CLC": b"\x10\xFE",
    "CLV": b"\x10\xFD",
    "SEI": b"\x14\x10",
    "SEC": b"\x14\x01",
    "SEV": b"\x14\x02",
    "TAP": b"\xB7\x02",
    "TPA": b"\xB7\x20",
    "TXS": b"\xB7\x57",
    "TYS": b"\xB7\x67",
    "TSX": b"\xB7\x75",
    "TSY": b"\xB7\x76",
    "XGDX": b"\xB7\xC5",
    "XGDY": b"\xB7\xC6",
    "ABX": b"\x1A\xE5",
    "ABY": b"\x19\xED",
    "INS": b"\x1B\x81",
    "DES": b"\x1B\x9F",
    # 0x18-prefixed HCS12X inherent
    "ABA": b"\x18\x06",
    "DAA": b"\x18\x07",
    "TAB": b"\x18\x0E",
    "TBA": b"\x18\x0F",
    "IDIV": b"\x18\x10",
    "FDIV": b"\x18\x11",
    "EMULS": b"\x18\x13",
    "IDIVS": b"\x18\x15",
    "SBA": b"\x18\x16",
    "CBA": b"\x18\x17",
    "PULCW": b"\x18\x38",
    "PSHCW": b"\x18\x39",
    "WAV": b"\x18\x3C",
    "STOP": b"\x18\x3E",
    "NEGX": b"\x18\x40",
    "COMX": b"\x18\x41",
    "INCX": b"\x18\x42",
    "DECX": b"\x18\x43",
    "LSRX": b"\x18\x44",
    "ROLX": b"\x18\x45",
    "RORX": b"\x18\x46",
    "ASRX": b"\x18\x47",
    "ASLX": b"\x18\x48",
    "LSLX": b"\x18\x48",
    "CLRX": b"\x18\x87",
    "TSTX": b"\x18\x97",
    "NEGY": b"\x18\x50",
    "COMY": b"\x18\x51",
    "INCY": b"\x18\x52",
    "DECY": b"\x18\x53",
    "LSRY": b"\x18\x54",
    "ROLY": b"\x18\x55",
    "RORY": b"\x18\x56",
    "ASRY": b"\x18\x57",
    "ASLY": b"\x18\x58",
    "LSLY": b"\x18\x58",
    "CLRY": b"\x18\xC7",
    "TSTY": b"\x18\xD7",
}

_HCS12X_SHORT_BRANCHES: dict[str, int] = {
    "BRA": 0x20,
    "BRN": 0x21,
    "BHI": 0x22,
    "BLS": 0x23,
    "BCC": 0x24,
    "BHS": 0x24,
    "BCS": 0x25,
    "BLO": 0x25,
    "BNE": 0x26,
    "BEQ": 0x27,
    "BVC": 0x28,
    "BVS": 0x29,
    "BPL": 0x2A,
    "BMI": 0x2B,
    "BGE": 0x2C,
    "BLT": 0x2D,
    "BGT": 0x2E,
    "BLE": 0x2F,
    "BSR": 0x07,
}

_HCS12X_LONG_BRANCHES: dict[str, int] = {
    "LBRA": 0x20,
    "LBRN": 0x21,
    "LBHI": 0x22,
    "LBLS": 0x23,
    "LBCC": 0x24,
    "LBHS": 0x24,
    "LBCS": 0x25,
    "LBLO": 0x25,
    "LBNE": 0x26,
    "LBEQ": 0x27,
    "LBVC": 0x28,
    "LBVS": 0x29,
    "LBPL": 0x2A,
    "LBMI": 0x2B,
    "LBGE": 0x2C,
    "LBLT": 0x2D,
    "LBGT": 0x2E,
    "LBLE": 0x2F,
}

_HCS12X_LOOP_BRANCHES: dict[str, int] = {
    "DBEQ": 0x00,
    "DBNE": 0x20,
    "TBEQ": 0x40,
    "TBNE": 0x60,
    "IBEQ": 0x80,
    "IBNE": 0xA0,
}

_HCS12X_LOOP_REGS: dict[str, int] = {
    "A": 0,
    "B": 1,
    "D": 4,
    "X": 5,
    "IX": 5,
    "Y": 6,
    "IY": 6,
    "SP": 7,
}

# (prefix, imm_op, dir_op, idx_op, ext_op, imm_size)
# None for an opcode means that mode does not exist.
_HCS12X_ALU_TABLE: dict[str, tuple[bytes, int | None, int | None, int | None, int | None, int]] = {
    # 8-bit A
    "SUBA": (b"", 0x80, 0x90, 0xA0, 0xB0, 1),
    "CMPA": (b"", 0x81, 0x91, 0xA1, 0xB1, 1),
    "SBCA": (b"", 0x82, 0x92, 0xA2, 0xB2, 1),
    "ANDA": (b"", 0x84, 0x94, 0xA4, 0xB4, 1),
    "BITA": (b"", 0x85, 0x95, 0xA5, 0xB5, 1),
    "LDAA": (b"", 0x86, 0x96, 0xA6, 0xB6, 1),
    "STAA": (b"", None, 0x5A, 0x6A, 0x7A, 0),
    "EORA": (b"", 0x88, 0x98, 0xA8, 0xB8, 1),
    "ADCA": (b"", 0x89, 0x99, 0xA9, 0xB9, 1),
    "ORAA": (b"", 0x8A, 0x9A, 0xAA, 0xBA, 1),
    "ADDA": (b"", 0x8B, 0x9B, 0xAB, 0xBB, 1),
    # 8-bit B
    "SUBB": (b"", 0xC0, 0xD0, 0xE0, 0xF0, 1),
    "CMPB": (b"", 0xC1, 0xD1, 0xE1, 0xF1, 1),
    "SBCB": (b"", 0xC2, 0xD2, 0xE2, 0xF2, 1),
    "ANDB": (b"", 0xC4, 0xD4, 0xE4, 0xF4, 1),
    "BITB": (b"", 0xC5, 0xD5, 0xE5, 0xF5, 1),
    "LDAB": (b"", 0xC6, 0xD6, 0xE6, 0xF6, 1),
    "STAB": (b"", None, 0x5B, 0x6B, 0x7B, 0),
    "EORB": (b"", 0xC8, 0xD8, 0xE8, 0xF8, 1),
    "ADCB": (b"", 0xC9, 0xD9, 0xE9, 0xF9, 1),
    "ORAB": (b"", 0xCA, 0xDA, 0xEA, 0xFA, 1),
    "ADDB": (b"", 0xCB, 0xDB, 0xEB, 0xFB, 1),
    # 16-bit D / X / Y / SP
    "SUBD": (b"", 0x83, 0x93, 0xA3, 0xB3, 2),
    "ADDD": (b"", 0xC3, 0xD3, 0xE3, 0xF3, 2),
    "CPD": (b"", 0x8C, 0x9C, 0xAC, 0xBC, 2),
    "CPY": (b"", 0x8D, 0x9D, 0xAD, 0xBD, 2),
    "CPX": (b"", 0x8E, 0x9E, 0xAE, 0xBE, 2),
    "CPS": (b"", 0x8F, 0x9F, 0xAF, 0xBF, 2),
    "LDD": (b"", 0xCC, 0xDC, 0xEC, 0xFC, 2),
    "LDY": (b"", 0xCD, 0xDD, 0xED, 0xFD, 2),
    "LDX": (b"", 0xCE, 0xDE, 0xEE, 0xFE, 2),
    "LDS": (b"", 0xCF, 0xDF, 0xEF, 0xFF, 2),
    "STD": (b"", None, 0x5C, 0x6C, 0x7C, 0),
    "STY": (b"", None, 0x5D, 0x6D, 0x7D, 0),
    "STX": (b"", None, 0x5E, 0x6E, 0x7E, 0),
    "STS": (b"", None, 0x5F, 0x6F, 0x7F, 0),
    # Memory unary 8-bit
    "NEG": (b"", None, None, 0x60, 0x70, 0),
    "COM": (b"", None, None, 0x61, 0x71, 0),
    "INC": (b"", None, None, 0x62, 0x72, 0),
    "DEC": (b"", None, None, 0x63, 0x73, 0),
    "LSR": (b"", None, None, 0x64, 0x74, 0),
    "ROL": (b"", None, None, 0x65, 0x75, 0),
    "ROR": (b"", None, None, 0x66, 0x76, 0),
    "ASR": (b"", None, None, 0x67, 0x77, 0),
    "ASL": (b"", None, None, 0x68, 0x78, 0),
    "LSL": (b"", None, None, 0x68, 0x78, 0),
    "CLR": (b"", None, None, 0x69, 0x79, 0),
    "TST": (b"", None, None, 0xE7, 0xF7, 0),
    # HCS12X 0x18-prefixed 16-bit memory unary
    "NEGW": (b"\x18", None, None, 0x60, 0x70, 0),
    "COMW": (b"\x18", None, None, 0x61, 0x71, 0),
    "INCW": (b"\x18", None, None, 0x62, 0x72, 0),
    "DECW": (b"\x18", None, None, 0x63, 0x73, 0),
    "LSRW": (b"\x18", None, None, 0x64, 0x74, 0),
    "ROLW": (b"\x18", None, None, 0x65, 0x75, 0),
    "RORW": (b"\x18", None, None, 0x66, 0x76, 0),
    "ASRW": (b"\x18", None, None, 0x67, 0x77, 0),
    "ASLW": (b"\x18", None, None, 0x68, 0x78, 0),
    "LSLW": (b"\x18", None, None, 0x68, 0x78, 0),
    "CLRW": (b"\x18", None, None, 0x69, 0x79, 0),
    "TSTW": (b"\x18", None, None, 0xE7, 0xF7, 0),
    # HCS12X 0x18-prefixed 16-bit X/Y/D arithmetic & logical
    "SUBX": (b"\x18", 0x80, 0x90, 0xA0, 0xB0, 2),
    "SBEX": (b"\x18", 0x82, 0x92, 0xA2, 0xB2, 2),
    "SBED": (b"\x18", 0x83, 0x93, 0xA3, 0xB3, 2),
    "ANDX": (b"\x18", 0x84, 0x94, 0xA4, 0xB4, 2),
    "BITX": (b"\x18", 0x85, 0x95, 0xA5, 0xB5, 2),
    "EORX": (b"\x18", 0x88, 0x98, 0xA8, 0xB8, 2),
    "ADEX": (b"\x18", 0x89, 0x99, 0xA9, 0xB9, 2),
    "ORX": (b"\x18", 0x8A, 0x9A, 0xAA, 0xBA, 2),
    "ADDX": (b"\x18", 0x8B, 0x9B, 0xAB, 0xBB, 2),
    "CPED": (b"\x18", 0x8C, 0x9C, 0xAC, 0xBC, 2),
    "CPEY": (b"\x18", 0x8D, 0x9D, 0xAD, 0xBD, 2),
    "CPEX": (b"\x18", 0x8E, 0x9E, 0xAE, 0xBE, 2),
    "SUBY": (b"\x18", 0xC0, 0xD0, 0xE0, 0xF0, 2),
    "SBEY": (b"\x18", 0xC2, 0xD2, 0xE2, 0xF2, 2),
    "ADED": (b"\x18", 0xC3, 0xD3, 0xE3, 0xF3, 2),
    "ANDY": (b"\x18", 0xC4, 0xD4, 0xE4, 0xF4, 2),
    "BITY": (b"\x18", 0xC5, 0xD5, 0xE5, 0xF5, 2),
    "EORY": (b"\x18", 0xC8, 0xD8, 0xE8, 0xF8, 2),
    "ADEY": (b"\x18", 0xC9, 0xD9, 0xE9, 0xF9, 2),
    "ORY": (b"\x18", 0xCA, 0xDA, 0xEA, 0xFA, 2),
    "ADDY": (b"\x18", 0xCB, 0xDB, 0xEB, 0xFB, 2),
    # HCS12X global loads / stores (GPAGE)
    "GLDAA": (b"\x18", None, 0x96, 0xA6, 0xB6, 0),
    "GLDAB": (b"\x18", None, 0xD6, 0xE6, 0xF6, 0),
    "GLDD": (b"\x18", None, 0xDC, 0xEC, 0xFC, 0),
    "GLDY": (b"\x18", None, 0xDD, 0xED, 0xFD, 0),
    "GLDX": (b"\x18", None, 0xDE, 0xEE, 0xFE, 0),
    "GLDS": (b"\x18", None, 0xDF, 0xEF, 0xFF, 0),
    "GSTAA": (b"\x18", None, 0x5A, 0x6A, 0x7A, 0),
    "GSTAB": (b"\x18", None, 0x5B, 0x6B, 0x7B, 0),
    "GSTD": (b"\x18", None, 0x5C, 0x6C, 0x7C, 0),
    "GSTY": (b"\x18", None, 0x5D, 0x6D, 0x7D, 0),
    "GSTX": (b"\x18", None, 0x5E, 0x6E, 0x7E, 0),
    "GSTS": (b"\x18", None, 0x5F, 0x6F, 0x7F, 0),
}

_HCS12X_MINMAX: dict[str, int] = {
    "MAXA": 0x18,
    "MINA": 0x19,
    "EMAXD": 0x1A,
    "EMIND": 0x1B,
    "MAXM": 0x1C,
    "MINM": 0x1D,
    "EMAXM": 0x1E,
    "EMINM": 0x1F,
}

_HCS12X_IDX_BASE_REGS: dict[str, int] = {
    "X": 0,
    "IX": 0,
    "Y": 1,
    "IY": 1,
    "SP": 2,
    "PC": 3,
}

_HCS12X_ACC_OFFSETS: dict[str, int] = {"A": 0, "B": 1, "D": 2}

# Base postbyte nibble values for TFR/EXG/SEX:
# A=0, B=1, CCR/CCRL=2, TMP2/TMP3=3, D=4, X/IX=5, Y/IY=6, SP=7
_TFR_REG_BASE: dict[str, tuple[int, int, str]] = {
    # name -> (nibble, size_bits, kind)
    "A": (0, 8, "low"),
    "B": (1, 8, "low"),
    "CCR": (2, 8, "low"),
    "CCRL": (2, 8, "low"),
    "TMP3": (3, 16, "w"),
    "TMP2": (3, 16, "w"),
    "D": (4, 16, "w"),
    "X": (5, 16, "w"),
    "IX": (5, 16, "w"),
    "Y": (6, 16, "w"),
    "IY": (6, 16, "w"),
    "SP": (7, 16, "w"),
    "CCRH": (2, 8, "high"),
    "XH": (5, 8, "high"),
    "IXH": (5, 8, "high"),
    "YH": (6, 8, "high"),
    "IYH": (6, 8, "high"),
    "SPH": (7, 8, "high"),
    "XL": (5, 8, "low_w"),
    "IXL": (5, 8, "low_w"),
    "YL": (6, 8, "low_w"),
    "IYL": (6, 8, "low_w"),
    "SPL": (7, 8, "low_w"),
    "CCRW": (2, 16, "w"),
}


def _encode_tfr_exg_sex(mnem: str, ops: list[str]) -> bytes:
    if len(ops) != 2:
        raise ValueError(f"{mnem} requires 2 register operands")
    s_name = ops[0].strip().upper()
    d_name = ops[1].strip().upper()
    if s_name not in _TFR_REG_BASE or d_name not in _TFR_REG_BASE:
        raise ValueError(f"Unknown register in {mnem}: {ops!r}")
    s_nib, s_sz, s_kind = _TFR_REG_BASE[s_name]
    d_nib, d_sz, d_kind = _TFR_REG_BASE[d_name]

    if mnem == "EXG":
        if s_kind == "high" or d_kind == "high":
            raise ValueError(f"EXG cannot use high-byte register: {ops!r}")
        return bytes([0xB7, 0x80 | (s_nib << 4) | d_nib])

    if mnem == "SEX":
        if s_sz == 16 and d_sz == 16 and s_nib == 4 and d_nib in (5, 6, 7):
            return bytes([0xB7, (s_nib << 4) | 0x08 | d_nib])
        if s_sz == 8 and d_sz == 16:
            return bytes([0xB7, (s_nib << 4) | d_nib])
        raise ValueError(f"Invalid SEX register pair: {ops!r}")

    # TFR
    if s_kind == "high" and d_kind == "low":
        return bytes([0xB7, (s_nib << 4) | 0x08 | d_nib])
    if s_kind == "low" and d_kind == "high" and d_name == "CCRH":
        return bytes([0xB7, (s_nib << 4) | 0x08 | d_nib])
    if s_kind == "high" or d_kind == "high":
        raise ValueError(f"Unsupported TFR high-byte register pair: {ops!r}")
    return bytes([0xB7, (s_nib << 4) | d_nib])


def _is_indexed_base_token(tok: str) -> bool:
    """Return True if *tok* looks like the base register part of an indexed operand."""
    u = tok.strip().upper()
    if u in _HCS12X_IDX_BASE_REGS:
        return True
    if len(u) >= 2 and u[0] in "+-" and u[1:].strip() in ("X", "IX", "Y", "IY", "SP"):
        return True
    if len(u) >= 2 and u[-1] in "+-" and u[:-1].strip() in ("X", "IX", "Y", "IY", "SP"):
        return True
    return False


def _split_hcs12x_operands(operands: str) -> list[str]:
    """Split top-level HCS12X operands while keeping ``off, reg`` indexed pairs together."""
    raw_tokens = _split_csv_respecting_quotes(operands)
    if len(raw_tokens) <= 1:
        return raw_tokens

    grouped: list[str] = []
    i = 0
    while i < len(raw_tokens):
        tok = raw_tokens[i]
        # Keep comma-less bracketed operands intact (already handled by splitter)
        if not tok.startswith("[") and i + 1 < len(raw_tokens) and _is_indexed_base_token(raw_tokens[i + 1]):
            grouped.append(f"{tok}, {raw_tokens[i + 1]}")
            i += 2
        else:
            grouped.append(tok)
            i += 1
    return grouped


def _try_parse_indexed(
    operand: str,
    symbols: Mapping[str, int] | None,
) -> bytes | None:
    """If *operand* is an HCS12X indexed operand, return its postbyte+offset bytes."""
    s = operand.strip()
    if s.startswith("#"):
        return None

    # Indirect: [D, R] or [off16, R]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        parts = _split_csv_respecting_quotes(inner)
        if len(parts) != 2:
            raise ValueError(f"Invalid indirect indexed operand: {operand!r}")
        first = parts[0].strip()
        reg_u = parts[1].strip().upper()
        if reg_u not in _HCS12X_IDX_BASE_REGS:
            raise ValueError(f"Invalid indirect base register: {parts[1]!r}")
        rr = _HCS12X_IDX_BASE_REGS[reg_u]
        if first.upper() == "D":
            return bytes([0xE7 | (rr << 3)])
        off = _check_imm16(_parse_expr(first, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS), "Indirect offset")
        return bytes([0xE3 | (rr << 3)]) + off.to_bytes(2, "big")

    parts = _split_csv_respecting_quotes(s)
    if len(parts) != 2:
        return None

    first = parts[0].strip()
    reg_raw = parts[1].strip()
    reg_u = reg_raw.upper()

    # Check pre/post increment/decrement: +R, -R, R+, R-
    pre_post_kind: str | None = None
    base_name = reg_u
    if reg_u.startswith(("+", "-")) and reg_u[1:].strip() in ("X", "IX", "Y", "IY", "SP"):
        pre_post_kind = "pre_inc" if reg_u[0] == "+" else "pre_dec"
        base_name = reg_u[1:].strip()
    elif reg_u.endswith(("+", "-")) and reg_u[:-1].strip() in ("X", "IX", "Y", "IY", "SP"):
        pre_post_kind = "post_inc" if reg_u[-1] == "+" else "post_dec"
        base_name = reg_u[:-1].strip()

    if base_name not in _HCS12X_IDX_BASE_REGS:
        return None
    rr = _HCS12X_IDX_BASE_REGS[base_name]

    if pre_post_kind is not None:
        if rr == 3:
            raise ValueError(f"PC cannot use auto inc/dec: {operand!r}")
        val = _parse_expr(first, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        if pre_post_kind in ("pre_dec", "post_dec"):
            # Ghidra emits negative offsets (-0x1, -SP / -0x1, IX-); also accept positive 1..8
            mag = -val if val < 0 else val
            if not (1 <= mag <= 8):
                raise ValueError(f"Auto-decrement count must be 1..8 (or -1..-8): {val}")
            nnnn = 16 - mag
        else:
            if not (1 <= val <= 8):
                raise ValueError(f"Auto-increment count must be 1..8: {val}")
            nnnn = val - 1
        p = 1 if pre_post_kind in ("post_inc", "post_dec") else 0
        xb = (rr << 6) | 0x20 | (p << 4) | nnnn
        return bytes([xb])

    # Accumulator offset: A/B/D, R
    first_u = first.upper()
    if first_u in _HCS12X_ACC_OFFSETS:
        aa = _HCS12X_ACC_OFFSETS[first_u]
        return bytes([0xE4 | (rr << 3) | aa])

    # Constant offset: 0,R (shorthand ',R'), 5-bit, 9-bit, or 16-bit
    off = 0 if first == "" else _parse_expr(first, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
    if -16 <= off <= 15:
        xb = (rr << 6) | (off & 0x1F)
        return bytes([xb])
    if -256 <= off <= 255:
        s_bit = 1 if off < 0 else 0
        xb = 0xE0 | (rr << 3) | s_bit
        return bytes([xb, off & 0xFF])
    off16 = _check_imm16(off, "Indexed 16-bit offset")
    xb = 0xE2 | (rr << 3)
    return bytes([xb]) + off16.to_bytes(2, "big")


def _ghidra_addr_to_logical16(target: int, pc: int) -> int:
    """Convert a 24-bit Ghidra flash address to its 16-bit CPU logical address if applicable."""
    if 0 <= target <= 0xFFFF:
        return target
    if 0x7F4000 <= target <= 0x7F7FFF:
        return 0x4000 | (target & 0x3FFF)
    if 0x7FC000 <= target <= 0x7FFFFF:
        return 0xC000 | (target & 0x3FFF)
    if 0x400000 <= target <= 0x7FFFFF:
        target_page = (target - 0x400000) >> 14
        if 0x400000 <= pc <= 0x7FFFFF:
            pc_page = (pc - 0x400000) >> 14
            if target_page == pc_page:
                return 0x8000 | (target & 0x3FFF)
        raise ValueError(
            f"24-bit address {target:#x} (PPAGE {target_page:#04x}) is not directly reachable "
            f"from pc={pc:#x} via 16-bit logical addressing (use CALL)"
        )
    raise ValueError(f"Address out of 16-bit/Ghidra-flash range: {target:#x}")


def _calc_branch_rel(target: int, pc: int, inst_len: int) -> int:
    """Compute relative branch displacement handling matching or mixed 16/24-bit PC/target."""
    if pc >= 0x400000 and 0 <= target <= 0xFFFF:
        pc_log = _ghidra_addr_to_logical16(pc, pc)
        return target - (pc_log + inst_len)
    if 0 <= pc <= 0xFFFF and target >= 0x400000:
        tgt_log = _ghidra_addr_to_logical16(target, target)
        return tgt_log - (pc + inst_len)
    return target - (pc + inst_len)


def _assemble_mem_alu(
    mnem: str,
    op: str,
    symbols: Mapping[str, int] | None,
) -> bytes:
    prefix, imm_op, dir_op, idx_op, ext_op, imm_size = _HCS12X_ALU_TABLE[mnem]
    s = op.strip()

    if s.startswith("#"):
        if imm_op is None:
            raise AsmUnsupportedError(f"{mnem} does not support immediate addressing")
        val = _parse_expr(s[1:].strip(), symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        if imm_size == 1:
            return prefix + bytes([imm_op, _check_imm8(val, f"{mnem} imm8")])
        return prefix + bytes([imm_op]) + _check_imm16(val, f"{mnem} imm16").to_bytes(2, "big")

    xb = _try_parse_indexed(s, symbols)
    if xb is not None:
        if idx_op is None:
            raise AsmUnsupportedError(f"{mnem} does not support indexed addressing")
        return prefix + bytes([idx_op]) + xb

    addr = _parse_expr(s, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
    if 0 <= addr <= 0xFF and dir_op is not None:
        return prefix + bytes([dir_op, addr])
    addr16 = _check_u16(addr, f"{mnem} address")
    if ext_op is None:
        raise AsmUnsupportedError(f"{mnem} does not support extended addressing")
    return prefix + bytes([ext_op]) + addr16.to_bytes(2, "big")


def _assemble_mov(mnem: str, ops: list[str], symbols: Mapping[str, int] | None) -> bytes:
    if len(ops) != 2:
        raise ValueError(f"{mnem} requires 2 operands, got {ops!r}")
    is_word = mnem == "MOVW"
    src_s, dst_s = ops[0].strip(), ops[1].strip()

    def _classify(tok: str, allow_imm: bool) -> tuple[str, bytes]:
        if tok.startswith("#"):
            if not allow_imm:
                raise ValueError(f"{mnem} destination cannot be immediate: {tok!r}")
            val = _parse_expr(tok[1:].strip(), symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
            if is_word:
                return ("imm", _check_imm16(val, "MOVW imm16").to_bytes(2, "big"))
            return ("imm", bytes([_check_imm8(val, "MOVB imm8")]))
        xb = _try_parse_indexed(tok, symbols)
        if xb is not None:
            if len(xb) != 1 or (xb[0] & 0xE7) in (0xE3, 0xE7):
                raise AsmUnsupportedError(
                    f"{mnem} only supports 1-byte non-indirect indexed postbytes: {tok!r}"
                )
            return ("idx", xb)
        addr = _check_u16(
            _parse_expr(tok, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS),
            f"{mnem} address",
        )
        return ("ext", addr.to_bytes(2, "big"))

    s_kind, s_bytes = _classify(src_s, allow_imm=True)
    d_kind, d_bytes = _classify(dst_s, allow_imm=False)

    # HCS12X sub-opcodes after 0x18:
    # MOVW: 00=#->idx, 01=ext->idx, 02=idx->idx, 03=#->ext, 04=ext->ext, 05=idx->ext
    # MOVB: 08=#->idx, 09=ext->idx, 0A=idx->idx, 0B=#->ext, 0C=ext->ext, 0D=idx->ext
    base = 0x00 if is_word else 0x08
    table = {
        ("imm", "idx"): (base + 0, d_bytes + s_bytes),
        ("ext", "idx"): (base + 1, d_bytes + s_bytes),
        ("idx", "idx"): (base + 2, s_bytes + d_bytes),
        ("imm", "ext"): (base + 3, s_bytes + d_bytes),
        ("ext", "ext"): (base + 4, s_bytes + d_bytes),
        ("idx", "ext"): (base + 5, s_bytes + d_bytes),
    }
    sub_op, payload = table[(s_kind, d_kind)]
    return bytes([0x18, sub_op]) + payload


def _assemble_bitop(
    mnem: str,
    operands: str,
    pc: int,
    symbols: Mapping[str, int] | None,
) -> bytes:
    parts = _split_csv_respecting_quotes(operands)
    is_branch = mnem in ("BRSET", "BRCLR")
    min_parts = 3 if is_branch else 2
    if len(parts) < min_parts:
        raise ValueError(f"{mnem} missing operands: {operands!r}")

    if is_branch:
        mem_str = ", ".join(parts[:-2])
        mask_str = parts[-2].strip()
        tgt_str = parts[-1].strip()
    else:
        mem_str = ", ".join(parts[:-1])
        mask_str = parts[-1].strip()
        tgt_str = ""

    if mask_str.startswith("#"):
        mask_str = mask_str[1:].strip()
    mask = _check_u8(_parse_expr(mask_str, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS), f"{mnem} mask")

    is_clear = mnem in ("BCLR", "BRCLR")
    xb = _try_parse_indexed(mem_str, symbols)
    if xb is not None:
        if is_branch:
            op = 0x0F if is_clear else 0x0E
        else:
            op = 0x0D if is_clear else 0x0C
        head = bytes([op]) + xb + bytes([mask])
    else:
        addr = _parse_expr(mem_str, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        if 0 <= addr <= 0xFF:
            if is_branch:
                op = 0x4F if is_clear else 0x4E
            else:
                op = 0x4D if is_clear else 0x4C
            head = bytes([op, addr, mask])
        else:
            addr16 = _check_u16(addr, f"{mnem} address")
            if is_branch:
                op = 0x1F if is_clear else 0x1E
            else:
                op = 0x1D if is_clear else 0x1C
            head = bytes([op]) + addr16.to_bytes(2, "big") + bytes([mask])

    if not is_branch:
        return head

    target = _parse_expr(tgt_str, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
    rel = _calc_branch_rel(target, pc, len(head) + 1)
    if not (-128 <= rel <= 127):
        raise ValueError(f"{mnem} branch target out of 8-bit relative range: {rel}")
    return head + bytes([rel & 0xFF])


def assemble_hcs12x(
    mnemonic: str,
    operands: str,
    pc: int,
    symbols: dict[str, int] | None = None,
) -> bytes:
    """Assemble one HCS12X instruction into its big-endian machine code bytes."""
    mnem = mnemonic.strip().upper()
    ops_raw = operands.strip()

    if mnem in _HCS12X_INHERENT:
        if ops_raw:
            raise ValueError(f"{mnem} takes no operands, got {operands!r}")
        return _HCS12X_INHERENT[mnem]

    if mnem in _HCS12X_SHORT_BRANCHES:
        ops = _split_csv_respecting_quotes(ops_raw)
        if len(ops) != 1:
            raise ValueError(f"{mnem} requires 1 target operand")
        target = _parse_expr(ops[0], symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        rel = _calc_branch_rel(target, pc, 2)
        if not (-128 <= rel <= 127):
            raise ValueError(f"{mnem} branch target out of 8-bit range: {rel}")
        return bytes([_HCS12X_SHORT_BRANCHES[mnem], rel & 0xFF])

    if mnem in _HCS12X_LONG_BRANCHES:
        ops = _split_csv_respecting_quotes(ops_raw)
        if len(ops) != 1:
            raise ValueError(f"{mnem} requires 1 target operand")
        target = _parse_expr(ops[0], symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        rel = _calc_branch_rel(target, pc, 4)
        if not (-32768 <= rel <= 32767):
            raise ValueError(f"{mnem} long branch target out of 16-bit range: {rel}")
        return bytes([0x18, _HCS12X_LONG_BRANCHES[mnem]]) + (rel & 0xFFFF).to_bytes(2, "big")

    if mnem in _HCS12X_LOOP_BRANCHES:
        ops = _split_csv_respecting_quotes(ops_raw)
        if len(ops) != 2:
            raise ValueError(f"{mnem} requires <reg>, <target>")
        reg_u = ops[0].strip().upper()
        if reg_u not in _HCS12X_LOOP_REGS:
            raise ValueError(f"Invalid {mnem} loop register: {ops[0]!r}")
        target = _parse_expr(ops[1], symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        rel = _calc_branch_rel(target, pc, 3)
        if not (-256 <= rel <= 255):
            raise ValueError(f"{mnem} target out of 9-bit relative range: {rel}")
        sign_bit = 0x10 if rel < 0 else 0x00
        lb = _HCS12X_LOOP_BRANCHES[mnem] | sign_bit | _HCS12X_LOOP_REGS[reg_u]
        return bytes([0x04, lb, rel & 0xFF])

    if mnem in ("TFR", "EXG", "SEX"):
        ops = _split_csv_respecting_quotes(ops_raw)
        return _encode_tfr_exg_sex(mnem, ops)

    if mnem in ("ANDCC", "ORCC"):
        ops = _split_csv_respecting_quotes(ops_raw)
        if len(ops) != 1:
            raise ValueError(f"{mnem} requires 1 immediate operand")
        imm_s = ops[0].strip()
        if imm_s.startswith("#"):
            imm_s = imm_s[1:].strip()
        val = _check_u8(_parse_expr(imm_s, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS), f"{mnem} imm8")
        return bytes([0x10 if mnem == "ANDCC" else 0x14, val])

    if mnem in ("LEAX", "LEAY", "LEAS"):
        xb = _try_parse_indexed(ops_raw, symbols)
        if xb is None:
            raise ValueError(f"{mnem} requires an indexed operand, got {operands!r}")
        op = {"LEAX": 0x1A, "LEAY": 0x19, "LEAS": 0x1B}[mnem]
        return bytes([op]) + xb

    if mnem == "JMP":
        xb = _try_parse_indexed(ops_raw, symbols)
        if xb is not None:
            return bytes([0x05]) + xb
        addr = _parse_expr(ops_raw, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        addr16 = _ghidra_addr_to_logical16(addr, pc)
        return bytes([0x06]) + addr16.to_bytes(2, "big")

    if mnem == "JSR":
        xb = _try_parse_indexed(ops_raw, symbols)
        if xb is not None:
            return bytes([0x15]) + xb
        addr = _parse_expr(ops_raw, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        if 0 <= addr <= 0xFF:
            return bytes([0x17, addr])
        addr16 = _ghidra_addr_to_logical16(addr, pc)
        return bytes([0x16]) + addr16.to_bytes(2, "big")

    if mnem == "CALL":
        xb = _try_parse_indexed(ops_raw, symbols)
        if xb is not None:
            return bytes([0x4B]) + xb
        ops = _split_csv_respecting_quotes(ops_raw)
        if len(ops) == 2:
            addr16 = _check_u16(
                _parse_expr(ops[0], symbols, builtins=_BUILTIN_HCS12X_SYMBOLS),
                "CALL logical address",
            )
            page8 = _check_u8(
                _parse_expr(ops[1], symbols, builtins=_BUILTIN_HCS12X_SYMBOLS),
                "CALL page",
            )
            return bytes([0x4A]) + addr16.to_bytes(2, "big") + bytes([page8])
        if len(ops) == 1:
            addr24 = _parse_expr(ops[0], symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
            if not (0x400000 <= addr24 <= 0x7FFFFF):
                raise ValueError(
                    f"Single-operand CALL expects 24-bit Ghidra flash address (0x400000..0x7FFFFF), "
                    f"got {addr24:#x}"
                )
            ppage = (addr24 - 0x400000) >> 14
            logical = 0x8000 | (addr24 & 0x3FFF)
            return bytes([0x4A]) + logical.to_bytes(2, "big") + bytes([ppage])
        raise ValueError(f"Invalid CALL operands: {operands!r}")

    if mnem in ("BSET", "BCLR", "BRSET", "BRCLR"):
        return _assemble_bitop(mnem, ops_raw, pc, symbols)

    if mnem in ("MOVB", "MOVW"):
        ops = _split_hcs12x_operands(ops_raw)
        return _assemble_mov(mnem, ops, symbols)

    if mnem in _HCS12X_MINMAX:
        xb = _try_parse_indexed(ops_raw, symbols)
        if xb is None:
            raise AsmUnsupportedError(f"{mnem} only supports indexed addressing: {operands!r}")
        return bytes([0x18, _HCS12X_MINMAX[mnem]]) + xb

    if mnem in _HCS12X_ALU_TABLE:
        if not ops_raw:
            raise ValueError(f"{mnem} requires an operand")
        return _assemble_mem_alu(mnem, ops_raw, symbols)

    raise AsmUnsupportedError(f"Unsupported HCS12X instruction: {mnemonic!r}")


# ---------------------------------------------------------------------------
# Directives (.byte, .word, .db, .fill, .asciz / .ascii)
# ---------------------------------------------------------------------------


def assemble_directive(directive: str, operands: str, *, nul: bool = False) -> bytes:
    """Assemble data directives (``.byte``, ``.word``, ``.db``, ``.fill``)."""
    d = directive.strip().lower()
    if not d.startswith("."):
        d = "." + d
    ops_raw = operands.strip()
    items = _split_csv_respecting_quotes(ops_raw) if ops_raw else []

    if d in (".byte", ".db", ".dbz", ".ascii", ".asciz", ".string", ".cstr"):
        append_nul = nul or d in (".dbz", ".asciz", ".string", ".cstr")
        out = bytearray()
        for item in items:
            s = item.strip()
            if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
                out.extend(_unescape_c_string(s[1:-1]))
                if append_nul:
                    out.append(0)
            elif d == ".db" and _INT_HEX_H_RE.match(s) and len(s) - 1 > 2:
                # Ghidra emits 16-bit/32-bit `.db 0008h` / `.db C272h`
                hex_digits = s[:-1].lstrip("+-")
                val = _parse_expr(s)
                width = (len(hex_digits) + 1) // 2
                out.extend((val & ((1 << (8 * width)) - 1)).to_bytes(width, "big"))
            else:
                val = _parse_expr(s)
                out.append(_check_imm8(val, f"{d} value"))
        return bytes(out)

    if d in (".word", ".dw"):
        out = bytearray()
        for item in items:
            val = _parse_expr(item)
            out.extend(_check_imm16(val, f"{d} value").to_bytes(2, "big"))
        return bytes(out)

    if d == ".fill":
        if len(items) == 1:
            count = _parse_expr(items[0])
            size, value = 1, 0
        elif len(items) == 2:
            count = _parse_expr(items[0])
            size = 1
            value = _parse_expr(items[1])
        elif len(items) == 3:
            count = _parse_expr(items[0])
            size = _parse_expr(items[1])
            value = _parse_expr(items[2])
        else:
            raise ValueError(f".fill expects 1 to 3 arguments, got {operands!r}")
        if count < 0:
            raise ValueError(f".fill count must be >= 0, got {count}")
        if size not in (1, 2, 4):
            raise ValueError(f".fill size must be 1, 2, or 4, got {size}")
        mask = (1 << (8 * size)) - 1
        unit = (value & mask).to_bytes(size, "big")
        return unit * count

    raise AsmUnsupportedError(f"Unsupported directive: {directive!r}")


# ---------------------------------------------------------------------------
# Patch File Two-Pass Assembler
# ---------------------------------------------------------------------------


class _Pass1SymbolTable(dict[str, int]):
    """Placeholder symbol table for pass-1 size calculation.

    Returns ``0x8000`` for unresolved symbols so instructions choose 16-bit
    extended/immediate forms rather than shrinking to 8-bit direct mode, and
    returns ``pc`` for branch-like contexts via ``_Pass1BranchTable``.
    """

    def __init__(self, initial: Mapping[str, int], default_addr: int = 0x8000) -> None:
        super().__init__(initial)
        self._default_addr = default_addr

    def __contains__(self, key: object) -> bool:
        return True

    def __getitem__(self, key: str) -> int:
        if super().__contains__(key):
            return super().__getitem__(key)
        up = key.upper()
        if up in _BUILTIN_HCS12X_SYMBOLS:
            return _BUILTIN_HCS12X_SYMBOLS[up]
        return self._default_addr


_BRANCH_MNEMS_ALL = (
    set(_XGATE_BRANCHES_9)
    | {"BRA"}
    | set(_HCS12X_SHORT_BRANCHES)
    | set(_HCS12X_LONG_BRANCHES)
    | set(_HCS12X_LOOP_BRANCHES)
    | {"BRSET", "BRCLR"}
)


def _assemble_line_item(
    arch: str,
    mnem: str,
    operands: str,
    pc: int,
    symbols: dict[str, int],
    *,
    pass1: bool = False,
) -> bytes:
    if mnem.startswith(".") or mnem.lower() in ("db", "dw", "byte", "word", "fill"):
        return assemble_directive(mnem, operands)

    sym_map: dict[str, int] = symbols
    if pass1:
        default_addr = pc if mnem.upper() in _BRANCH_MNEMS_ALL else 0x8000
        sym_map = _Pass1SymbolTable(symbols, default_addr=default_addr)

    if arch == "xgate":
        return assemble_xgate(mnem, operands, pc, sym_map)
    if arch == "hcs12x":
        return assemble_hcs12x(mnem, operands, pc, sym_map)
    raise ValueError(f"Unknown architecture: {arch!r}")


def assemble_patch_file(text: str) -> list[tuple[int, bytes]]:
    """Assemble a multi-section patch file with two-pass label resolution.

    Supports ``ORG <addr>`` / ``@<addr>``, ``.arch hcs12x`` / ``.arch xgate``,
    labels ``name:``, ``.equ`` / ``EQU`` constants, ``;`` comments, directives,
    and HCS12X/XGATE instructions.
    """
    parsed_lines: list[tuple[int, str, str, str]] = []
    # Each entry: (lineno, kind, a, b)
    # kind in {"org", "arch", "label", "equ", "stmt"}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        clean = _strip_comment(raw_line).strip()
        if not clean:
            continue

        # Handle one or more leading labels like `foo: NOP`
        while True:
            m_lbl = re.match(r"^([A-Za-z_.$][A-Za-z0-9_.$]*):\s*(.*)$", clean)
            if not m_lbl:
                break
            parsed_lines.append((lineno, "label", m_lbl.group(1), ""))
            clean = m_lbl.group(2).strip()
            if not clean:
                break
        if not clean:
            continue

        # @<addr>
        if clean.startswith("@"):
            parsed_lines.append((lineno, "org", clean[1:].strip(), ""))
            continue

        # NAME = VALUE or .equ NAME, VALUE or NAME EQU VALUE
        m_eq = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", clean)
        if m_eq:
            parsed_lines.append((lineno, "equ", m_eq.group(1), m_eq.group(2).strip()))
            continue

        parts = clean.split(None, 1)
        head = parts[0]
        rest = parts[1].strip() if len(parts) > 1 else ""
        head_u = head.upper()

        if head_u in ("ORG", ".ORG"):
            parsed_lines.append((lineno, "org", rest, ""))
        elif head_u in (".ARCH", "ARCH"):
            parsed_lines.append((lineno, "arch", rest.lower(), ""))
        elif head_u in (".EQU", "EQU"):
            eq_parts = _split_csv_respecting_quotes(rest)
            if len(eq_parts) != 2:
                raise ValueError(f"Line {lineno}: {head} expects 'NAME, VALUE'")
            parsed_lines.append((lineno, "equ", eq_parts[0].strip(), eq_parts[1].strip()))
        elif rest and rest.split(None, 1)[0].upper() == "EQU":
            eq_val = rest.split(None, 1)[1].strip()
            parsed_lines.append((lineno, "equ", head, eq_val))
        else:
            parsed_lines.append((lineno, "stmt", head, rest))

    # Pass 1: assign label addresses
    symbols: dict[str, int] = {}
    arch = "hcs12x"
    pc = 0
    for lineno, kind, a, b in parsed_lines:
        if kind == "org":
            pc = _parse_expr(a, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        elif kind == "arch":
            if a not in ("hcs12x", "xgate"):
                raise ValueError(f"Line {lineno}: unsupported .arch {a!r}")
            arch = a
        elif kind == "label":
            if a in symbols:
                raise ValueError(f"Line {lineno}: duplicate label {a!r}")
            symbols[a] = pc
        elif kind == "equ":
            symbols[a] = _parse_expr(b, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
        elif kind == "stmt":
            try:
                encoded = _assemble_line_item(arch, a, b, pc, symbols, pass1=True)
            except Exception as exc:
                raise type(exc)(f"Line {lineno}: {exc}") from exc
            pc += len(encoded)

    # Pass 2: emit bytes grouped by ORG chunks
    chunks: list[tuple[int, bytes]] = []
    cur_start: int | None = None
    cur_buf = bytearray()
    arch = "hcs12x"
    pc = 0

    def _flush() -> None:
        nonlocal cur_start, cur_buf
        if cur_start is not None and cur_buf:
            chunks.append((cur_start, bytes(cur_buf)))
        cur_start = None
        cur_buf = bytearray()

    for lineno, kind, a, b in parsed_lines:
        if kind == "org":
            _flush()
            pc = _parse_expr(a, symbols, builtins=_BUILTIN_HCS12X_SYMBOLS)
            cur_start = pc
        elif kind == "arch":
            arch = a
        elif kind in ("label", "equ"):
            continue
        elif kind == "stmt":
            if cur_start is None:
                cur_start = pc
            try:
                encoded = _assemble_line_item(arch, a, b, pc, symbols, pass1=False)
            except Exception as exc:
                raise type(exc)(f"Line {lineno}: {exc}") from exc
            cur_buf.extend(encoded)
            pc += len(encoded)

    _flush()
    return chunks


# ---------------------------------------------------------------------------
# Self-test against Ghidra disassembly
# ---------------------------------------------------------------------------

_DISASM_LINE_RE = re.compile(
    r"^0x([0-9A-Fa-f]+)\s+\[[0-9A-Fa-f]{2}:[0-9A-Fa-f]{4}\]\s+((?:[0-9A-Fa-f]{2}\s)+)\s*(.*)$"
)


def run_self_test(repo_root: Path | None = None) -> dict[str, object]:
    """Verify byte-exact assembly against ``page_E1.asm`` (XGATE) and ``fixed_FF_C000.asm``."""
    root = repo_root or Path(__file__).resolve().parent.parent
    page_e1 = root / "disasm" / "pages" / "page_E1.asm"
    fixed_ff = root / "disasm" / "fixed_FF_C000.asm"

    # 1. XGATE verification (0x784400..0x784936)
    xg_total = 0
    xg_matched = 0
    xg_mismatches: list[str] = []
    with page_e1.open("r", encoding="utf-8") as f:
        for line in f:
            m = _DISASM_LINE_RE.match(line.rstrip())
            if not m:
                continue
            addr = int(m.group(1), 16)
            if not (0x784400 <= addr <= 0x784936):
                continue
            raw = bytes.fromhex(m.group(2).strip())
            asm = m.group(3).strip()
            if asm.startswith(".byte"):
                continue
            xg_total += 1
            parts = asm.split(None, 1)
            mnem = parts[0]
            ops = parts[1] if len(parts) > 1 else ""
            got = assemble_xgate(mnem, ops, addr)
            if got == raw:
                xg_matched += 1
            else:
                xg_mismatches.append(f"0x{addr:06X}: {asm!r} got={got.hex()} expected={raw.hex()}")

    # 2. HCS12X verification on fixed_FF_C000.asm
    hc_total = 0
    hc_attempted = 0
    hc_matched = 0
    hc_unsupported = 0
    hc_errors: list[str] = []
    hc_mismatches: list[str] = []
    with fixed_ff.open("r", encoding="utf-8") as f:
        for line in f:
            m = _DISASM_LINE_RE.match(line.rstrip())
            if not m:
                continue
            addr = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).strip())
            asm = m.group(3).strip()
            if asm.startswith((".byte", ".db")):
                continue
            hc_total += 1
            parts = asm.split(None, 1)
            mnem = parts[0]
            ops = parts[1] if len(parts) > 1 else ""
            try:
                got = assemble_hcs12x(mnem, ops, addr)
                hc_attempted += 1
                if got == raw:
                    hc_matched += 1
                else:
                    hc_mismatches.append(
                        f"0x{addr:06X}: {asm!r} got={got.hex()} expected={raw.hex()}"
                    )
            except AsmUnsupportedError:
                hc_unsupported += 1
            except ValueError as exc:
                hc_errors.append(f"0x{addr:06X}: {asm!r} ({exc}) raw={raw.hex()}")

    return {
        "xgate_total": xg_total,
        "xgate_matched": xg_matched,
        "xgate_mismatches": xg_mismatches,
        "hcs12x_total": hc_total,
        "hcs12x_attempted": hc_attempted,
        "hcs12x_matched": hc_matched,
        "hcs12x_unsupported": hc_unsupported,
        "hcs12x_errors": hc_errors,
        "hcs12x_mismatches": hc_mismatches,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MC9S12XEP768 (HCS12X + XGATE) assembler")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Verify assembly against disasm/pages/page_E1.asm (XGATE) and disasm/fixed_FF_C000.asm",
    )
    parser.add_argument(
        "patch_file",
        nargs="?",
        help="Optional patch assembly file to compile and dump as hex",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        stats = run_self_test()
        xg_tot = stats["xgate_total"]
        xg_ok = stats["xgate_matched"]
        xg_pct = (100.0 * xg_ok / xg_tot) if xg_tot else 0.0
        print(f"XGATE  (page_E1.asm 0x784400..0x784936): {xg_ok}/{xg_tot} ({xg_pct:.1f}%)")
        for line in stats["xgate_mismatches"]:
            print(f"  MISMATCH: {line}")

        hc_tot = stats["hcs12x_total"]
        hc_att = stats["hcs12x_attempted"]
        hc_ok = stats["hcs12x_matched"]
        hc_pct_tot = (100.0 * hc_ok / hc_tot) if hc_tot else 0.0
        hc_pct_att = (100.0 * hc_ok / hc_att) if hc_att else 0.0
        print(
            f"HCS12X (fixed_FF_C000.asm): matched={hc_ok}, attempted={hc_att}, total={hc_tot} "
            f"({hc_pct_att:.2f}% of attempted, {hc_pct_tot:.2f}% of total), "
            f"unsupported={stats['hcs12x_unsupported']}, errors={len(stats['hcs12x_errors'])}, "
            f"wrong_bytes={len(stats['hcs12x_mismatches'])}"
        )
        for line in stats["hcs12x_mismatches"][:20]:
            print(f"  WRONG_BYTES: {line}")
        for line in stats["hcs12x_errors"][:20]:
            print(f"  ERROR: {line}")

        ok = (
            xg_ok == xg_tot
            and xg_tot > 0
            and len(stats["hcs12x_mismatches"]) == 0
        )
        return 0 if ok else 1

    if args.patch_file:
        text = Path(args.patch_file).read_text(encoding="utf-8")
        for addr, data in assemble_patch_file(text):
            print(f"0x{addr:06X}: {data.hex(' ')}")
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
