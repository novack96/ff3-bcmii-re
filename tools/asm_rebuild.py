#!/usr/bin/env python3
"""Rebuild binary images, S-Record, Intel HEX, and VBF v2.x from disassembled/edited ASM.

Parses Ghidra HCS12X/XGATE assembly listings (and optional patch files),
reconstructs ordered VBF flash blocks using ``memory_map.json``, writes
``blocks/``, ``.s19``, ``.hex``, ``_flash_linear.bin``, and ``build_manifest.json``,
and optionally repacks and verifies a complete Ford/Volvo VBF v2.x file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

try:
    from .hcs12x_asm import (
        AsmUnsupportedError,
        _strip_comment,
        assemble_directive,
        assemble_hcs12x,
        assemble_patch_file,
        assemble_xgate,
    )
    from .vbf_pack import compare_vbf_bytes, pack_vbf_from_manifest
    from .vbf_unpack import (
        VbfBlock,
        classify_hcs12x_region,
        crc16_ccitt_false,
        parse_vbf,
        verify_and_report,
        write_srec,
    )
except ImportError:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)
    from hcs12x_asm import (  # type: ignore[no-redef]
        AsmUnsupportedError,
        _strip_comment,
        assemble_directive,
        assemble_hcs12x,
        assemble_patch_file,
        assemble_xgate,
    )
    from vbf_pack import compare_vbf_bytes, pack_vbf_from_manifest  # type: ignore[no-redef]
    from vbf_unpack import (  # type: ignore[no-redef]
        VbfBlock,
        classify_hcs12x_region,
        crc16_ccitt_false,
        parse_vbf,
        verify_and_report,
        write_srec,
    )


XGATE_START = 0x784400
XGATE_END = 0x784936

_LISTING_LINE_RE = re.compile(
    r"^0x([0-9A-Fa-f]+)\s+(?:\[(?:[0-9A-Fa-f-]+):(?:[0-9A-Fa-f-]+)\]\s+)?(.*)$"
)
_RAW_HEX_PREFIX_RE = re.compile(r"^((?:[0-9A-Fa-f]{2})(?:\s+[0-9A-Fa-f]{2})*)\s+(.+)$")
_RAW_PLACEHOLDER_RE = re.compile(r"^((?:\?\?|--)+(?:\s+(?:\?\?|--)+)*)\s+(.+)$")
_LABEL_LINE_RE = re.compile(r"^([A-Za-z_.$][A-Za-z0-9_.$]*):\s*(?:;.*)?$")
_FUNC_COMMENT_RE = re.compile(
    r"^;\s*FUNCTION\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\s+@\s*0x([0-9A-Fa-f]+)\b"
)
_DIRECTIVE_MNEMS = {
    ".byte",
    ".db",
    ".dbz",
    ".dw",
    ".word",
    ".fill",
    ".ascii",
    ".asciz",
    ".string",
    ".cstr",
    "byte",
    "db",
    "dw",
    "word",
    "fill",
}


@dataclass
class AsmItem:
    """Single parsed address line from a Ghidra-style assembly listing."""

    addr: int
    raw_bytes: bytes | None
    clean_asm: str
    source_file: str
    lineno: int
    next_addr_in_file: int | None = None


def _parse_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def resolve_asm_inputs(inputs: Sequence[Path]) -> list[Path]:
    """Expand files and directories (sorted ``*.asm``) into a deduplicated ordered list."""
    resolved: list[Path] = []
    seen: set[Path] = set()
    for raw_path in inputs:
        p = Path(raw_path)
        if p.is_dir():
            files = sorted(p.glob("*.asm"))
            if not files:
                raise FileNotFoundError(f"Directory {p} contains no *.asm files")
            for f in files:
                rf = f.resolve()
                if rf not in seen:
                    seen.add(rf)
                    resolved.append(f)
        elif p.is_file():
            rf = p.resolve()
            if rf not in seen:
                seen.add(rf)
                resolved.append(p)
        else:
            raise FileNotFoundError(f"Assembly input path not found: {p}")
    return resolved


def _split_raw_and_asm(tail: str) -> tuple[bytes | None, str]:
    """Extract optional raw hex bytes (or ``--``/``??`` placeholder) and assembly text."""
    stripped = tail.strip()
    m_hex = _RAW_HEX_PREFIX_RE.match(stripped)
    if m_hex:
        return bytes.fromhex(m_hex.group(1)), m_hex.group(2).strip()

    m_ph = _RAW_PLACEHOLDER_RE.match(stripped)
    if m_ph:
        return None, m_ph.group(2).strip()

    return None, stripped


def parse_listing_files(asm_paths: Sequence[Path]) -> tuple[list[AsmItem], dict[str, int]]:
    """Parse Ghidra-style assembly files and collect all symbol labels across them."""
    items: list[AsmItem] = []
    symbols: dict[str, int] = {}

    for path in asm_paths:
        file_items: list[AsmItem] = []
        pending_labels: list[str] = []
        lines = path.read_text(encoding="utf-8").splitlines()

        for lineno, raw_line in enumerate(lines, start=1):
            line = raw_line.rstrip()
            if not line:
                continue

            m_fn = _FUNC_COMMENT_RE.match(line)
            if m_fn:
                symbols[m_fn.group(1)] = int(m_fn.group(2), 16)
                continue

            if line.lstrip().startswith(";"):
                continue

            m_lbl = _LABEL_LINE_RE.match(line)
            if m_lbl:
                pending_labels.append(m_lbl.group(1))
                continue

            m_line = _LISTING_LINE_RE.match(line)
            if not m_line:
                raise ValueError(f"{path}:{lineno}: unrecognized listing line: {line!r}")

            addr = int(m_line.group(1), 16)
            raw_bytes, asm_text = _split_raw_and_asm(m_line.group(2))
            clean_asm = _strip_comment(asm_text).strip()
            if not clean_asm:
                raise ValueError(f"{path}:{lineno}: missing mnemonic/directive at 0x{addr:06X}")

            for lbl in pending_labels:
                symbols[lbl] = addr
            pending_labels.clear()

            file_items.append(
                AsmItem(
                    addr=addr,
                    raw_bytes=raw_bytes,
                    clean_asm=clean_asm,
                    source_file=str(path),
                    lineno=lineno,
                )
            )

        for idx in range(len(file_items) - 1):
            file_items[idx].next_addr_in_file = file_items[idx + 1].addr

        items.extend(file_items)

    return items, symbols


_GHIDRA_DB_HEX_RE = re.compile(r"^([0-9A-Fa-f]+)[hH]$")


def _assemble_directive_safe(mnem: str, ops: str, *, nul: bool = False) -> bytes:
    if not nul and mnem.strip().lower() == ".db":
        item = ops.strip()
        m_hex = _GHIDRA_DB_HEX_RE.match(item)
        if m_hex:
            digits = m_hex.group(1)
            width = max(1, (len(digits) + 1) // 2)
            return int(digits, 16).to_bytes(width, "big")
    return assemble_directive(mnem, ops, nul=nul)


def _is_db_string(mnem: str, ops: str) -> bool:
    return mnem.lower() == ".db" and ops.lstrip().startswith('"')


def _decode_db_string(item: AsmItem, ops: str) -> tuple[bytes, int]:
    """Decode a ``.db "..."`` line with trailing NUL and verify against truncated raw bytes."""
    decoded = _assemble_directive_safe(".db", ops, nul=True)
    if not decoded:
        raise ValueError(
            f"{item.source_file}:{item.lineno}: empty decoded .db string at 0x{item.addr:06X}"
        )

    if item.raw_bytes is not None:
        raw_len = len(item.raw_bytes)
        if len(decoded) < raw_len or decoded[:raw_len] != item.raw_bytes:
            raise ValueError(
                f"{item.source_file}:{item.lineno}: decoded .db string mismatch at 0x{item.addr:06X} "
                f"(decoded={decoded[:raw_len].hex()}, raw={item.raw_bytes.hex()})"
            )

    padded = 0
    if item.next_addr_in_file is not None:
        same_page = (item.addr & ~0x3FFF) == (item.next_addr_in_file & ~0x3FFF)
        if same_page:
            span = item.next_addr_in_file - item.addr
            if span < len(decoded):
                raise ValueError(
                    f"{item.source_file}:{item.lineno}: .db string at 0x{item.addr:06X} "
                    f"({len(decoded)} bytes) overlaps next item at 0x{item.next_addr_in_file:06X}"
                )
            # Ghidra TerminatedCString/String data units occasionally consume 1 extra NUL byte
            if item.raw_bytes is not None and span == len(decoded) + 1:
                decoded += b"\x00"
                padded = 1

    return decoded, padded


def assemble_listing_items(
    items: Sequence[AsmItem],
    symbols: Mapping[str, int],
    *,
    mode: str = "hybrid",
    strict: bool = False,
) -> tuple[dict[int, int], dict[str, int]]:
    """Assemble or extract bytes from parsed listing items into a sparse Ghidra memory map."""
    if mode not in ("hybrid", "reassemble"):
        raise ValueError(f"Unsupported mode: {mode!r}")

    memory: dict[int, int] = {}
    stats: dict[str, int] = {
        "total_lines": len(items),
        "instruction_lines": 0,
        "directive_lines": 0,
        "db_string_lines": 0,
        "db_string_padded_bytes": 0,
        "from_raw_bytes": 0,
        "assembled_exact": 0,
        "assembled_edited": 0,
        "directives_assembled": 0,
        "fallback_non_minimal": 0,
        "fallback_error": 0,
    }

    for item in items:
        parts = item.clean_asm.split(None, 1)
        mnem = parts[0]
        ops = parts[1] if len(parts) > 1 else ""
        is_directive = mnem.startswith(".") or mnem.lower() in _DIRECTIVE_MNEMS

        if is_directive:
            stats["directive_lines"] += 1
            if _is_db_string(mnem, ops):
                stats["db_string_lines"] += 1
                emitted, padded = _decode_db_string(item, ops)
                stats["db_string_padded_bytes"] += padded
            elif mode == "hybrid" and item.raw_bytes is not None:
                emitted = item.raw_bytes
                stats["from_raw_bytes"] += 1
            else:
                try:
                    got = _assemble_directive_safe(mnem, ops, nul=False)
                except Exception as exc:
                    if item.raw_bytes is None or strict:
                        raise ValueError(
                            f"{item.source_file}:{item.lineno}: directive assembly failed at "
                            f"0x{item.addr:06X} ({item.clean_asm!r}): {exc}"
                        ) from exc
                    emitted = item.raw_bytes
                    stats["fallback_error"] += 1
                else:
                    if item.raw_bytes is None:
                        emitted = got
                        stats["directives_assembled"] += 1
                    elif got == item.raw_bytes:
                        emitted = got
                        stats["directives_assembled"] += 1
                    elif strict:
                        raise ValueError(
                            f"{item.source_file}:{item.lineno}: strict mismatch at 0x{item.addr:06X} "
                            f"({item.clean_asm!r}): got={got.hex()}, raw={item.raw_bytes.hex()}"
                        )
                    else:
                        emitted = item.raw_bytes
                        stats["fallback_non_minimal"] += 1
        else:
            stats["instruction_lines"] += 1
            if mode == "hybrid" and item.raw_bytes is not None:
                emitted = item.raw_bytes
                stats["from_raw_bytes"] += 1
            else:
                is_xgate = XGATE_START <= item.addr <= XGATE_END
                try:
                    if is_xgate:
                        got = assemble_xgate(mnem, ops, item.addr, symbols)
                    else:
                        got = assemble_hcs12x(mnem, ops, item.addr, symbols)
                except (AsmUnsupportedError, ValueError) as exc:
                    if item.raw_bytes is None or strict:
                        raise ValueError(
                            f"{item.source_file}:{item.lineno}: instruction assembly failed at "
                            f"0x{item.addr:06X} ({item.clean_asm!r}): {exc}"
                        ) from exc
                    emitted = item.raw_bytes
                    stats["fallback_error"] += 1
                else:
                    if item.raw_bytes is None:
                        emitted = got
                        stats["assembled_edited"] += 1
                    elif got == item.raw_bytes:
                        emitted = got
                        stats["assembled_exact"] += 1
                    elif strict:
                        raise ValueError(
                            f"{item.source_file}:{item.lineno}: strict encoding mismatch at "
                            f"0x{item.addr:06X} ({item.clean_asm!r}): "
                            f"got={got.hex()}, raw={item.raw_bytes.hex()}"
                        )
                    else:
                        emitted = item.raw_bytes
                        stats["fallback_non_minimal"] += 1

        for off, b in enumerate(emitted):
            memory[item.addr + off] = b

    return memory, stats


def apply_patch_files(
    memory: dict[int, int],
    patch_paths: Sequence[Path],
) -> tuple[set[int], list[dict[str, Any]]]:
    """Assemble ``--patch`` files and overlay emitted bytes onto 24-bit Ghidra flash memory."""
    patched_addrs: set[int] = set()
    patch_records: list[dict[str, Any]] = []

    for p in patch_paths:
        if not p.is_file():
            raise FileNotFoundError(f"Patch file not found: {p}")
        chunks = assemble_patch_file(p.read_text(encoding="utf-8"))
        chunk_records: list[dict[str, Any]] = []
        for start_addr, payload in chunks:
            for off, b in enumerate(payload):
                addr = start_addr + off
                memory[addr] = b
                patched_addrs.add(addr)
            chunk_records.append(
                {
                    "ghidra_start": f"0x{start_addr:06X}",
                    "ghidra_end": f"0x{start_addr + len(payload) - 1:06X}",
                    "length": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }
            )
        patch_records.append({"file": str(p), "chunks": chunk_records})

    return patched_addrs, patch_records


def _resolve_fallback_file(entry: Mapping[str, Any], fallback_dir: Path) -> Path:
    rel = Path(str(entry["file"]))
    candidates = [fallback_dir / rel, fallback_dir / rel.name]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        f"Fallback block file not found for {entry['file']!r}; checked: "
        + ", ".join(str(c) for c in candidates)
    )


def reconstruct_blocks(
    manifest: Mapping[str, Any],
    memory: Mapping[int, int],
    patched_addrs: set[int],
    fallback_blocks_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], list[VbfBlock], bytes, tuple[int, int]]:
    """Reconstruct VBF blocks in exact manifest order and build a linear flash image."""
    manifest_blocks = manifest.get("blocks")
    if not isinstance(manifest_blocks, list) or not manifest_blocks:
        raise ValueError("Manifest contains no 'blocks' entries")

    reconstructed_entries: list[dict[str, Any]] = []
    vbf_blocks: list[VbfBlock] = []
    block_spans: list[tuple[int, bytes]] = []

    for idx, entry in enumerate(manifest_blocks):
        vbf_addr = _parse_int(entry["vbf_address"])
        length = int(entry["length"]) if "length" in entry else _parse_int(entry["length_hex"])
        hcs_info = classify_hcs12x_region(vbf_addr, length)
        ghidra_start = (
            _parse_int(entry["ghidra_start"])
            if "ghidra_start" in entry
            else _parse_int(hcs_info["ghidra_start"])
        )

        present_count = 0
        missing_addrs: list[int] = []
        has_patch = False
        for off in range(length):
            addr = ghidra_start + off
            if addr in memory:
                present_count += 1
                if addr in patched_addrs:
                    has_patch = True
            else:
                missing_addrs.append(addr)

        if not missing_addrs:
            payload = bytes(memory[ghidra_start + off] for off in range(length))
            source = "asm+patch" if has_patch else "asm"
        else:
            if fallback_blocks_dir is None:
                raise ValueError(
                    f"Block {idx:02d} ({entry['vbf_address']}, ghidra 0x{ghidra_start:06X}.."
                    f"0x{ghidra_start + length - 1:06X}) is missing {len(missing_addrs)}/{length} bytes "
                    f"(first missing 0x{missing_addrs[0]:06X}) and --fallback-blocks-dir was not provided"
                )
            fb_path = _resolve_fallback_file(entry, fallback_blocks_dir)
            ref_payload = fb_path.read_bytes()
            if len(ref_payload) != length:
                raise ValueError(
                    f"Fallback block {fb_path} length mismatch: expected {length}, got {len(ref_payload)}"
                )

            fb_kind = "fill_fallback" if len(set(ref_payload)) == 1 else "ref_fallback"
            asm_non_patch_present = any(
                (ghidra_start + off) in memory and (ghidra_start + off) not in patched_addrs
                for off in range(length)
            )
            if not asm_non_patch_present:
                payload = bytes(
                    memory[ghidra_start + off]
                    if (ghidra_start + off) in patched_addrs
                    else ref_payload[off]
                    for off in range(length)
                )
                source = f"{fb_kind}+patch" if has_patch else fb_kind
            else:
                payload = bytes(
                    memory[ghidra_start + off]
                    if (ghidra_start + off) in memory
                    else ref_payload[off]
                    for off in range(length)
                )
                source = f"asm+{fb_kind}+patch" if has_patch else f"asm+{fb_kind}"

        crc16 = crc16_ccitt_false(payload)
        vbf_blocks.append(
            VbfBlock(
                index=idx,
                address=vbf_addr,
                length=length,
                crc16=crc16,
                computed_crc16=crc16,
                payload=payload,
            )
        )
        block_spans.append((ghidra_start, payload))

        reconstructed_entries.append(
            {
                "index": int(entry.get("index", idx)),
                "file": str(entry["file"]),
                "vbf_address": f"0x{vbf_addr:08X}",
                "vbf_end": f"0x{vbf_addr + length - 1:08X}",
                "length": length,
                "length_hex": f"0x{length:06X}",
                "crc16": f"0x{crc16:04X}",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "source": source,
                "ppage": hcs_info["ppage"],
                "region_kind": hcs_info["region_kind"],
                "ghidra_start": f"0x{ghidra_start:06X}",
                "ghidra_end": f"0x{ghidra_start + length - 1:06X}",
                "logical_start": hcs_info["logical_start"],
                "logical_end": hcs_info["logical_end"],
            }
        )

    min_ghidra = min(start for start, _ in block_spans)
    max_ghidra = max(start + len(data) - 1 for start, data in block_spans)
    linear = bytearray(b"\xff" * (max_ghidra - min_ghidra + 1))
    for start, data in block_spans:
        rel = start - min_ghidra
        linear[rel : rel + len(data)] = data

    return reconstructed_entries, vbf_blocks, bytes(linear), (min_ghidra, max_ghidra)


def _ihex_line(rec_type: int, offset16: int, payload: bytes) -> str:
    raw = bytes([len(payload), (offset16 >> 8) & 0xFF, offset16 & 0xFF, rec_type]) + payload
    checksum = (-sum(raw)) & 0xFF
    return f":{raw.hex().upper()}{checksum:02X}"


def write_ihex(blocks: Iterable[VbfBlock], out_path: Path) -> None:
    """Write VBF blocks as Intel HEX (32-bit addresses via Extended Linear Address ``04``)."""
    lines: list[str] = []
    current_upper16: int | None = None

    for block in blocks:
        pos = 0
        total = len(block.payload)
        while pos < total:
            addr32 = block.address + pos
            upper16 = (addr32 >> 16) & 0xFFFF
            if upper16 != current_upper16:
                lines.append(_ihex_line(0x04, 0, upper16.to_bytes(2, "big")))
                current_upper16 = upper16
            offset16 = addr32 & 0xFFFF
            max_chunk = min(32, 0x10000 - offset16, total - pos)
            chunk = block.payload[pos : pos + max_chunk]
            lines.append(_ihex_line(0x00, offset16, chunk))
            pos += max_chunk

    lines.append(":00000001FF")
    out_path.write_text("\n".join(lines) + "\n", encoding="ascii")


def write_build_outputs(
    out_dir: Path,
    manifest: Mapping[str, Any],
    entries: list[dict[str, Any]],
    vbf_blocks: list[VbfBlock],
    flash_linear: bytes,
    flash_span: tuple[int, int],
    *,
    asm_inputs: Sequence[Path],
    mode: str,
    stats: Mapping[str, int],
    patch_records: Sequence[Mapping[str, Any]],
) -> dict[str, Path]:
    """Write reconstructed block binaries, ``.s19``, ``.hex``, linear flash bin, and manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    part = str(manifest.get("sw_part_number") or "firmware")

    for entry, blk in zip(entries, vbf_blocks):
        blk_path = out_dir / entry["file"]
        blk_path.parent.mkdir(parents=True, exist_ok=True)
        blk_path.write_bytes(blk.payload)

    srec_path = out_dir / f"{part}.s19"
    write_srec(vbf_blocks, srec_path)

    ihex_path = out_dir / f"{part}.hex"
    write_ihex(vbf_blocks, ihex_path)

    linear_path = out_dir / f"{part}_flash_linear.bin"
    linear_path.write_bytes(flash_linear)

    manifest_path = out_dir / "build_manifest.json"
    provenance_summary: dict[str, int] = {}
    for entry in entries:
        src = entry["source"]
        provenance_summary[src] = provenance_summary.get(src, 0) + 1

    build_manifest = {
        "source_manifest": manifest.get("source_file"),
        "source_asm": [str(p) for p in asm_inputs],
        "mode": mode,
        "sw_part_number": part,
        "sw_part_type": manifest.get("sw_part_type"),
        "vbf_version": manifest.get("vbf_version"),
        "ecu_address": manifest.get("ecu_address"),
        "network": manifest.get("network"),
        "frame_format": manifest.get("frame_format"),
        "total_payload_bytes": sum(blk.length for blk in vbf_blocks),
        "block_count": len(vbf_blocks),
        "flash_linear_span": {
            "ghidra_start": f"0x{flash_span[0]:06X}",
            "ghidra_end": f"0x{flash_span[1]:06X}",
            "size_bytes": len(flash_linear),
            "gap_fill_byte": "0xFF",
            "sha256": hashlib.sha256(flash_linear).hexdigest(),
        },
        "erase_regions": manifest.get("erase_regions", []),
        "assembly_stats": dict(stats),
        "provenance_summary": provenance_summary,
        "patches": list(patch_records),
        "outputs": {
            "srec": str(srec_path),
            "ihex": str(ihex_path),
            "flash_linear": str(linear_path),
        },
        "blocks": entries,
    }
    manifest_path.write_text(json.dumps(build_manifest, indent=2) + "\n", encoding="utf-8")

    return {
        "srec": srec_path,
        "ihex": ihex_path,
        "flash_linear": linear_path,
        "manifest": manifest_path,
    }


def _resolve_header_path(
    header_arg: Path | None,
    manifest_path: Path,
    fallback_dir: Path | None,
) -> Path:
    if header_arg is not None:
        if not header_arg.is_file():
            raise FileNotFoundError(f"Header file not found: {header_arg}")
        return header_arg
    candidates = [manifest_path.parent / "header.txt"]
    if fallback_dir is not None:
        candidates.append(fallback_dir / "header.txt")
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "--header is required with --pack-vbf (checked default header.txt in manifest/fallback dirs)"
    )


def _payload_differs_from_original(packed_vbf_path: Path, orig_vbf_path: Path) -> bool:
    packed = parse_vbf(packed_vbf_path)
    orig = parse_vbf(orig_vbf_path)
    if len(packed.blocks) != len(orig.blocks):
        return True
    return any(
        pb.address != ob.address or pb.payload != ob.payload
        for pb, ob in zip(packed.blocks, orig.blocks)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rebuild Ford Focus MK3 BCMii (MC9S12XEP768) firmware from ASM to BIN/S19/HEX/VBF."
    )
    parser.add_argument(
        "--asm",
        action="append",
        nargs="+",
        type=Path,
        default=[],
        metavar="FILE_OR_DIR",
        help="Input Ghidra-style .asm file(s) or directory (repeatable)",
    )
    parser.add_argument(
        "--manifest",
        required=True,
        type=Path,
        help="Input memory_map.json path (e.g. extracted/BV6N-14C094-AS/memory_map.json)",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Output build directory for blocks/, .s19, .hex, _flash_linear.bin, and build_manifest.json",
    )
    parser.add_argument(
        "--mode",
        choices=("hybrid", "reassemble"),
        default="hybrid",
        help="hybrid (default): use raw bytes unless --/?? or .db string; reassemble: assemble all instructions",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail instead of falling back to raw bytes on non-minimal encodings or assembly errors",
    )
    parser.add_argument(
        "--patch",
        action="append",
        type=Path,
        default=[],
        help="Patch assembly file to compile with assemble_patch_file() and overlay (repeatable)",
    )
    parser.add_argument(
        "--fallback-blocks-dir",
        type=Path,
        default=None,
        help="Reference unpacked blocks directory (or parent containing blocks/) for blocks absent from ASM",
    )
    parser.add_argument(
        "--pack-vbf",
        type=Path,
        default=None,
        help="Optional output .VBF path to pack after rebuilding",
    )
    parser.add_argument(
        "--header",
        type=Path,
        default=None,
        help="Input VBF header.txt path (required for --pack-vbf unless present alongside --manifest)",
    )
    parser.add_argument(
        "--pack-from",
        choices=("blocks", "srec", "ihex"),
        default="blocks",
        help="Source artifact to pack VBF from when --pack-vbf is set (default: blocks)",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify packed VBF CRCs with vbf_unpack.parse_vbf",
    )
    parser.add_argument(
        "--compare",
        type=Path,
        default=None,
        help="Compare packed VBF SHA-256 and raw bytes against original .VBF",
    )
    args = parser.parse_args(argv)

    flat_asm_inputs = [p for group in args.asm for p in group]
    if not flat_asm_inputs and args.fallback_blocks_dir is None:
        parser.error("Must specify at least one --asm input or --fallback-blocks-dir")

    asm_files = resolve_asm_inputs(flat_asm_inputs)
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))

    items, symbols = parse_listing_files(asm_files)
    memory, stats = assemble_listing_items(items, symbols, mode=args.mode, strict=args.strict)
    patched_addrs, patch_records = apply_patch_files(memory, args.patch)

    entries, vbf_blocks, flash_linear, flash_span = reconstruct_blocks(
        manifest,
        memory,
        patched_addrs,
        fallback_blocks_dir=args.fallback_blocks_dir,
    )
    outputs = write_build_outputs(
        args.out_dir,
        manifest,
        entries,
        vbf_blocks,
        flash_linear,
        flash_span,
        asm_inputs=asm_files,
        mode=args.mode,
        stats=stats,
        patch_records=patch_records,
    )

    provenance_counts: dict[str, int] = {}
    for entry in entries:
        src = entry["source"]
        provenance_counts[src] = provenance_counts.get(src, 0) + 1

    print(
        f"Rebuilt {manifest.get('sw_part_number', 'firmware')} in {args.out_dir} "
        f"(mode={args.mode}, blocks={len(vbf_blocks)}, payload={sum(b.length for b in vbf_blocks)} bytes)"
    )
    print(f"  Symbols: {len(symbols)}, ASM lines: {stats['total_lines']}, Patches: {len(patch_records)}")
    print(
        "  Assembly stats: "
        f"assembled_exact={stats['assembled_exact']}, "
        f"assembled_edited={stats['assembled_edited']}, "
        f"from_raw_bytes={stats['from_raw_bytes']}, "
        f"directives_assembled={stats['directives_assembled']}, "
        f"db_strings={stats['db_string_lines']} (padded_nul={stats['db_string_padded_bytes']}), "
        f"fallback_non_minimal={stats['fallback_non_minimal']}, "
        f"fallback_error={stats['fallback_error']}"
    )
    print(f"  Block provenance: {provenance_counts}")
    print(f"  S-Record: {outputs['srec']}")
    print(f"  Intel HEX: {outputs['ihex']}")
    print(
        f"  Flash linear: {outputs['flash_linear']} "
        f"(0x{flash_span[0]:06X}..0x{flash_span[1]:06X}, {len(flash_linear)} bytes)"
    )
    print(f"  Manifest: {outputs['manifest']}")

    ok = True
    if args.pack_vbf is not None:
        header_path = _resolve_header_path(args.header, args.manifest, args.fallback_blocks_dir)
        pack_kwargs: dict[str, Any] = {}
        if args.pack_from == "blocks":
            pack_kwargs["blocks_dir"] = args.out_dir
        elif args.pack_from == "srec":
            pack_kwargs["srec_path"] = outputs["srec"]
        else:
            pack_kwargs["ihex_path"] = outputs["ihex"]

        vbf_bytes = pack_vbf_from_manifest(header_path, outputs["manifest"], **pack_kwargs)
        args.pack_vbf.parent.mkdir(parents=True, exist_ok=True)
        args.pack_vbf.write_bytes(vbf_bytes)

        parsed = parse_vbf(args.pack_vbf)
        vbf_sha = hashlib.sha256(vbf_bytes).hexdigest()
        all_crc16_ok = all(b.crc_valid for b in parsed.blocks)
        print(
            f"Packed VBF: {args.pack_vbf} ({len(vbf_bytes)} bytes, pack_from={args.pack_from})\n"
            f"  SHA-256:     {vbf_sha}\n"
            f"  CRC-32:      0x{parsed.computed_file_checksum:08X} "
            f"(header=0x{parsed.file_checksum:08X}, valid={parsed.file_checksum_valid})\n"
            f"  Block CRC16: {sum(1 for b in parsed.blocks if b.crc_valid)}/{len(parsed.blocks)} valid"
        )

        if args.verify:
            if not verify_and_report(parsed):
                ok = False
            if not (parsed.file_checksum_valid and all_crc16_ok):
                ok = False

        if args.compare is not None:
            orig_bytes = args.compare.read_bytes()
            matched, report_lines = compare_vbf_bytes(vbf_bytes, orig_bytes)
            for line in report_lines:
                print(line)
            if not matched:
                if _payload_differs_from_original(args.pack_vbf, args.compare):
                    print(
                        "WARNING: Rebuilt payload bytes differ from the original VBF! "
                        "Before flashing to a live ECU, remember that ECU-side integrity/checksum "
                        "trailers (0x00FFABF0 in BV6N-14C094-AS / 0x00FCBFF8 in BV6N-14C095-AS) "
                        "are NOT automatically recalculated by asm_rebuild.py.",
                        file=sys.stderr,
                    )
                ok = False

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
