#!/usr/bin/env python3
"""Parse, verify, and unpack Ford/Volvo VBF v2.x firmware files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class VbfBlock:
    """Single data block inside a VBF binary section."""

    index: int
    address: int
    length: int
    crc16: int
    computed_crc16: int
    payload: bytes

    @property
    def crc_valid(self) -> bool:
        return self.crc16 == self.computed_crc16


@dataclass(frozen=True)
class VbfFile:
    """Parsed representation of a VBF v2.x file."""

    path: str
    vbf_version: str
    sw_part_number: str
    sw_part_type: str
    ecu_address: int | None
    network: str | None
    frame_format: str | None
    file_checksum: int | None
    computed_file_checksum: int
    erase_regions: list[tuple[int, int]]
    blocks: list[VbfBlock]
    header_text: str

    @property
    def file_checksum_valid(self) -> bool:
        return self.file_checksum is not None and self.file_checksum == self.computed_file_checksum


def crc16_ccitt_false(data: bytes) -> int:
    """Compute CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, xorout 0x0000)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def find_header_end(data: bytes) -> int:
    """Return the byte offset immediately after the VBF header closing brace."""
    start = data.find(b"{")
    if start == -1:
        raise ValueError("Invalid VBF: missing opening '{' in header")
    depth = 0
    in_string = False
    escaped = False
    for idx in range(start, len(data)):
        ch = chr(data[idx])
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx + 1
    raise ValueError("Invalid VBF: unbalanced braces in header")


def strip_c_comments(text: str) -> str:
    """Remove // and /* */ comments while preserving quoted strings."""
    pattern = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
    return pattern.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", text)


def parse_header_fields(header_text: str) -> dict[str, object]:
    """Extract standard metadata fields from a VBF header."""
    clean = strip_c_comments(header_text)

    def match_str(key: str) -> str | None:
        m = re.search(rf'\b{key}\s*=\s*"([^"]+)"\s*;', clean)
        return m.group(1) if m else None

    def match_ident(key: str) -> str | None:
        m = re.search(rf"\b{key}\s*=\s*([A-Za-z0-9_.-]+)\s*;", clean)
        return m.group(1) if m else None

    def match_int(key: str) -> int | None:
        m = re.search(rf"\b{key}\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*;", clean)
        return int(m.group(1), 0) if m else None

    erase_regions: list[tuple[int, int]] = []
    erase_match = re.search(r"\berase\s*=\s*\{(.*?)\}\s*;", clean, re.DOTALL)
    if erase_match:
        for addr_s, len_s in re.findall(
            r"\{\s*(0x[0-9A-Fa-f]+|\d+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*\}",
            erase_match.group(1),
        ):
            erase_regions.append((int(addr_s, 0), int(len_s, 0)))

    return {
        "vbf_version": match_ident("vbf_version") or "unknown",
        "sw_part_number": match_str("sw_part_number") or "unknown",
        "sw_part_type": match_ident("sw_part_type") or "unknown",
        "ecu_address": match_int("ecu_address"),
        "network": match_ident("network"),
        "frame_format": match_ident("frame_format"),
        "file_checksum": match_int("file_checksum"),
        "erase_regions": erase_regions,
    }


def parse_vbf(path: Path) -> VbfFile:
    """Parse and checksum-verify a VBF v2.x file."""
    data = path.read_bytes()
    header_end = find_header_end(data)
    header_text = data[:header_end].decode("latin1")
    fields = parse_header_fields(header_text)

    binary_section = data[header_end:]
    computed_file_checksum = zlib.crc32(binary_section) & 0xFFFFFFFF

    blocks: list[VbfBlock] = []
    pos = 0
    idx = 0
    while pos < len(binary_section):
        if pos + 8 > len(binary_section):
            raise ValueError(f"{path}: truncated block header at binary offset {pos}")
        addr, length = struct.unpack(">II", binary_section[pos : pos + 8])
        pos += 8
        if pos + length + 2 > len(binary_section):
            raise ValueError(
                f"{path}: truncated block {idx} payload at 0x{addr:08X} (need {length + 2} bytes)"
            )
        payload = binary_section[pos : pos + length]
        pos += length
        crc16 = struct.unpack(">H", binary_section[pos : pos + 2])[0]
        pos += 2
        blocks.append(
            VbfBlock(
                index=idx,
                address=addr,
                length=length,
                crc16=crc16,
                computed_crc16=crc16_ccitt_false(payload),
                payload=payload,
            )
        )
        idx += 1

    return VbfFile(
        path=str(path),
        vbf_version=str(fields["vbf_version"]),
        sw_part_number=str(fields["sw_part_number"]),
        sw_part_type=str(fields["sw_part_type"]),
        ecu_address=fields["ecu_address"],  # type: ignore[arg-type]
        network=fields["network"],  # type: ignore[arg-type]
        frame_format=fields["frame_format"],  # type: ignore[arg-type]
        file_checksum=fields["file_checksum"],  # type: ignore[arg-type]
        computed_file_checksum=computed_file_checksum,
        erase_regions=fields["erase_regions"],  # type: ignore[arg-type]
        blocks=blocks,
        header_text=header_text,
    )


def classify_hcs12x_region(addr: int, length: int) -> dict[str, object]:
    """Map a VBF global 24-bit flash address onto MC9S12XEP768 global & logical space."""
    ppage = (addr >> 16) & 0xFF
    offset_in_page = addr & 0xFFFF
    ghidra_start = 0x400000 | (ppage << 14) | (offset_in_page & 0x3FFF)
    if ppage == 0xFF and 0x8000 <= offset_in_page <= 0xFFFF:
        logical_start = offset_in_page + 0x4000
        region_kind = "fixed_upper_flash"
    elif ppage == 0xFD and 0x8000 <= offset_in_page <= 0xBFFF:
        logical_start = offset_in_page - 0x4000
        region_kind = "fixed_lower_flash"
    elif 0x8000 <= offset_in_page <= 0xBFFF:
        logical_start = offset_in_page
        region_kind = "paged_flash_window"
    else:
        logical_start = offset_in_page
        region_kind = "other"

    return {
        "ppage": f"0x{ppage:02X}",
        "region_kind": region_kind,
        "ghidra_start": f"0x{ghidra_start:06X}",
        "ghidra_end": f"0x{ghidra_start + length - 1:06X}",
        "logical_start": f"0x{logical_start:04X}",
        "logical_end": f"0x{logical_start + length - 1:04X}",
    }


def srec_line(record_type: str, address: int, payload: bytes) -> str:
    """Format a single Motorola S-Record line (S2 for 24-bit, S3 for 32-bit)."""
    addr_size = 3 if record_type in ("S2", "S8") else 4
    addr_bytes = address.to_bytes(addr_size, "big")
    byte_count = addr_size + len(payload) + 1
    body = bytes([byte_count]) + addr_bytes + payload
    checksum = (~sum(body)) & 0xFF
    return f"{record_type}{body.hex().upper()}{checksum:02X}"


def write_srec(blocks: Iterable[VbfBlock], out_path: Path) -> None:
    """Write VBF blocks as a Motorola S28 S-record file (24-bit global addresses)."""
    lines = ["S00600004844521B"]
    for block in blocks:
        for offset in range(0, len(block.payload), 32):
            chunk = block.payload[offset : offset + 32]
            lines.append(srec_line("S2", block.address + offset, chunk))
    lines.append(srec_line("S8", 0, b""))
    out_path.write_text("\n".join(lines) + "\n", encoding="ascii")


def unpack_vbf(vbf: VbfFile, out_dir: Path) -> dict[str, object]:
    """Write unpacked blocks, S-Record image, and memory map JSON to out_dir."""
    blocks_dir = out_dir / "blocks"
    blocks_dir.mkdir(parents=True, exist_ok=True)

    block_records = []
    for blk in vbf.blocks:
        filename = f"blk_{blk.index:02d}_0x{blk.address:08X}_len_0x{blk.length:06X}.bin"
        (blocks_dir / filename).write_bytes(blk.payload)
        hcs12x_info = classify_hcs12x_region(blk.address, blk.length)
        block_records.append(
            {
                "index": blk.index,
                "file": f"blocks/{filename}",
                "vbf_address": f"0x{blk.address:08X}",
                "vbf_end": f"0x{blk.address + blk.length - 1:08X}",
                "length": blk.length,
                "length_hex": f"0x{blk.length:06X}",
                "crc16": f"0x{blk.crc16:04X}",
                "crc16_valid": blk.crc_valid,
                "sha256": hashlib.sha256(blk.payload).hexdigest(),
                "unique_bytes": len(set(blk.payload)),
                **hcs12x_info,
            }
        )

    srec_path = out_dir / f"{vbf.sw_part_number}.s19"
    write_srec(vbf.blocks, srec_path)

    metadata = {
        "source_file": vbf.path,
        "vbf_version": vbf.vbf_version,
        "sw_part_number": vbf.sw_part_number,
        "sw_part_type": vbf.sw_part_type,
        "ecu_address": f"0x{vbf.ecu_address:X}" if vbf.ecu_address is not None else None,
        "network": vbf.network,
        "frame_format": vbf.frame_format,
        "file_checksum": f"0x{vbf.file_checksum:08X}" if vbf.file_checksum is not None else None,
        "computed_file_checksum": f"0x{vbf.computed_file_checksum:08X}",
        "file_checksum_valid": vbf.file_checksum_valid,
        "total_payload_bytes": sum(b.length for b in vbf.blocks),
        "all_block_crcs_valid": all(b.crc_valid for b in vbf.blocks),
        "erase_regions": [
            {"start": f"0x{s:08X}", "length": f"0x{l:08X}"} for s, l in vbf.erase_regions
        ],
        "blocks": block_records,
    }
    (out_dir / "memory_map.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    (out_dir / "header.txt").write_text(vbf.header_text, encoding="utf-8")
    return metadata


def verify_and_report(vbf: VbfFile) -> bool:
    """Print verification summary and return True if all CRCs match."""
    bad_blocks = [b for b in vbf.blocks if not b.crc_valid]
    total_bytes = sum(b.length for b in vbf.blocks)
    ecu_s = f"0x{vbf.ecu_address:X}" if vbf.ecu_address is not None else "unknown"
    c32_ok = "PASS" if vbf.file_checksum_valid else "FAIL"
    c16_ok = "PASS" if not bad_blocks else f"FAIL ({len(bad_blocks)} bad)"
    print(
        f"[{vbf.sw_part_number}] type={vbf.sw_part_type} ecu={ecu_s} "
        f"blocks={len(vbf.blocks)} bytes={total_bytes} "
        f"CRC32={c32_ok} (0x{vbf.computed_file_checksum:08X}) CRC16={c16_ok}"
    )
    return vbf.file_checksum_valid and not bad_blocks


def write_ghidra_manifest(
    all_blocks: Iterable[VbfBlock], out_dir: Path, manifest_path: Path
) -> None:
    """Coalesce contiguous/adjacent VBF blocks and emit a TSV manifest for Ghidra."""
    sorted_blocks = sorted(all_blocks, key=lambda b: b.address)
    merged: list[tuple[int, bytearray]] = []
    for blk in sorted_blocks:
        if merged:
            prev_addr, prev_buf = merged[-1]
            prev_end = prev_addr + len(prev_buf)
            same_page = (prev_addr >> 16) == (blk.address >> 16)
            gap = blk.address - prev_end
            # Merge directly adjacent blocks (e.g., 0x00FF8000 + 0x00FF8020) or tiny intra-page gaps
            if same_page and 0 <= gap <= 0x20:
                prev_buf.extend(b"\xff" * gap)
                prev_buf.extend(blk.payload)
                continue
        merged.append((blk.address, bytearray(blk.payload)))

    merged_dir = out_dir / "ghidra_bins"
    merged_dir.mkdir(parents=True, exist_ok=True)
    lines = ["#name\tghidra_addr\tvbf_addr\tppage\tlength\tunique_bytes\tbin_path"]
    for idx, (vbf_addr, buf) in enumerate(merged):
        ppage = (vbf_addr >> 16) & 0xFF
        ghidra_addr = 0x400000 | (ppage << 14) | (vbf_addr & 0x3FFF)
        name = f"FLASH_P{ppage:02X}_{vbf_addr & 0xFFFF:04X}"
        bin_path = (merged_dir / f"{name}.bin").resolve()
        bin_path.write_bytes(bytes(buf))
        lines.append(
            f"{name}\t0x{ghidra_addr:06X}\t0x{vbf_addr:08X}\t0x{ppage:02X}\t"
            f"0x{len(buf):X}\t{len(set(buf))}\t{bin_path}"
        )
    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify and unpack VBF v2.x files.")
    parser.add_argument("vbf_files", nargs="+", type=Path, help="Input .vbf/.VBF files")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("extracted"),
        help="Output base directory (default: extracted)",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify checksums without writing extracted files",
    )
    parser.add_argument(
        "--merge-srec",
        type=Path,
        default=None,
        help="Optional path to write a combined S19 across all input VBFs",
    )
    parser.add_argument(
        "--ghidra-manifest",
        type=Path,
        default=None,
        help="Optional path to write a coalesced TSV block manifest for Ghidra",
    )
    args = parser.parse_args()

    all_ok = True
    merged_blocks: list[VbfBlock] = []
    for vbf_path in args.vbf_files:
        vbf = parse_vbf(vbf_path)
        if not verify_and_report(vbf):
            all_ok = False
        merged_blocks.extend(vbf.blocks)
        if not args.verify_only:
            target_dir = args.out_dir / vbf.sw_part_number
            unpack_vbf(vbf, target_dir)
            print(f"  -> unpacked to {target_dir}")

    if not args.verify_only and args.merge_srec is not None:
        args.merge_srec.parent.mkdir(parents=True, exist_ok=True)
        write_srec(merged_blocks, args.merge_srec)
        print(f"  -> merged S19 written to {args.merge_srec}")

    if not args.verify_only and args.ghidra_manifest is not None:
        args.ghidra_manifest.parent.mkdir(parents=True, exist_ok=True)
        write_ghidra_manifest(merged_blocks, args.out_dir, args.ghidra_manifest)
        print(f"  -> Ghidra manifest written to {args.ghidra_manifest}")

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
