#!/usr/bin/env python3
"""Pack, patch, and verify Ford/Volvo VBF v2.x firmware files."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any, Iterable, Mapping

try:
    from .vbf_unpack import crc16_ccitt_false, find_header_end, parse_vbf, verify_and_report
except ImportError:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)
    from vbf_unpack import crc16_ccitt_false, find_header_end, parse_vbf, verify_and_report


_FILE_CHECKSUM_TOKEN_RE = re.compile(
    rb'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/|(\bfile_checksum\s*=\s*)(?:0x[0-9A-Fa-f]+|\d+)(\s*;)',
    re.DOTALL,
)
_HEADER_BLOCKS_COMMENT_RE = re.compile(rb"(^[ \t]*//[ \t]*Blocks:[ \t]*)(\d+)", re.MULTILINE)
_HEADER_BYTES_COMMENT_RE = re.compile(rb"(^[ \t]*//[ \t]*Bytes:[ \t]*)(\d+)", re.MULTILINE)


def _read_text_source(source: Path | str | bytes) -> str:
    """Load an S-Record or Intel HEX source from a Path, file path string, or raw text."""
    if isinstance(source, Path):
        return source.read_text(encoding="latin1")
    if isinstance(source, bytes):
        return source.decode("latin1")
    if "\n" not in source and "\r" not in source:
        stripped = source.lstrip()
        if not stripped.startswith(("S", ":")):
            candidate = Path(source)
            if candidate.is_file():
                return candidate.read_text(encoding="latin1")
    return source


def parse_srec(source: Path | str | bytes) -> dict[int, int]:
    """Parse Motorola S-Record (S0/S1/S2/S3/S5/S6/S7/S8/S9) into an address-to-byte map."""
    text = _read_text_source(source)
    memory: dict[int, int] = {}
    addr_sizes = {"1": 2, "2": 3, "3": 4}

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if len(line) < 4 or line[0] not in ("S", "s"):
            raise ValueError(f"SREC line {lineno}: invalid record prefix: {line!r}")

        rec_type = line[1]
        try:
            raw = bytes.fromhex(line[2:])
        except ValueError as exc:
            raise ValueError(f"SREC line {lineno}: invalid hex data") from exc

        if len(raw) < 2:
            raise ValueError(f"SREC line {lineno}: record too short")
        byte_count = raw[0]
        if len(raw) != byte_count + 1:
            raise ValueError(
                f"SREC line {lineno}: byte count mismatch (header={byte_count}, actual={len(raw) - 1})"
            )
        if (sum(raw) & 0xFF) != 0xFF:
            expected = (~sum(raw[:-1])) & 0xFF
            raise ValueError(
                f"SREC line {lineno}: checksum mismatch (got 0x{raw[-1]:02X}, expected 0x{expected:02X})"
            )

        if rec_type in ("0", "5", "6", "7", "8", "9"):
            continue
        if rec_type not in addr_sizes:
            raise ValueError(f"SREC line {lineno}: unsupported record type S{rec_type}")

        addr_len = addr_sizes[rec_type]
        if len(raw) < 1 + addr_len + 1:
            raise ValueError(f"SREC line {lineno}: truncated address in S{rec_type} record")
        addr = int.from_bytes(raw[1 : 1 + addr_len], "big")
        payload = raw[1 + addr_len : -1]
        for offset, byte in enumerate(payload):
            memory[addr + offset] = byte

    return memory


def parse_ihex(source: Path | str | bytes) -> dict[int, int]:
    """Parse Intel HEX (00..05 records) into an address-to-byte map."""
    text = _read_text_source(source)
    memory: dict[int, int] = {}
    upper_base = 0

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if not line.startswith(":"):
            raise ValueError(f"IHEX line {lineno}: missing ':' prefix: {line!r}")

        try:
            raw = bytes.fromhex(line[1:])
        except ValueError as exc:
            raise ValueError(f"IHEX line {lineno}: invalid hex data") from exc

        if len(raw) < 5:
            raise ValueError(f"IHEX line {lineno}: record too short")
        byte_count = raw[0]
        offset = (raw[1] << 8) | raw[2]
        rec_type = raw[3]
        payload = raw[4:-1]
        if len(payload) != byte_count:
            raise ValueError(
                f"IHEX line {lineno}: byte count mismatch (header={byte_count}, actual={len(payload)})"
            )
        if (sum(raw) & 0xFF) != 0:
            expected = (-sum(raw[:-1])) & 0xFF
            raise ValueError(
                f"IHEX line {lineno}: checksum mismatch (got 0x{raw[-1]:02X}, expected 0x{expected:02X})"
            )

        if rec_type == 0x00:
            base = upper_base + offset
            for idx, byte in enumerate(payload):
                memory[base + idx] = byte
        elif rec_type == 0x01:
            break
        elif rec_type == 0x02:
            if byte_count != 2:
                raise ValueError(f"IHEX line {lineno}: extended segment record must have 2 bytes")
            upper_base = int.from_bytes(payload, "big") << 4
        elif rec_type == 0x04:
            if byte_count != 2:
                raise ValueError(f"IHEX line {lineno}: extended linear record must have 2 bytes")
            upper_base = int.from_bytes(payload, "big") << 16
        elif rec_type in (0x03, 0x05):
            continue
        else:
            raise ValueError(f"IHEX line {lineno}: unsupported record type 0x{rec_type:02X}")

    return memory


def _extract_memory_range(memory: Mapping[int, int], start: int, length: int) -> bytes:
    """Slice [start, start + length) out of a sparse byte map, failing on any missing byte."""
    buf = bytearray(length)
    for idx in range(length):
        addr = start + idx
        val = memory.get(addr)
        if val is None:
            raise ValueError(
                f"Missing byte in memory image at 0x{addr:08X} "
                f"(required for block 0x{start:08X}..0x{start + length - 1:08X})"
            )
        buf[idx] = val
    return bytes(buf)


def patch_header_bytes(
    header_bytes: bytes,
    file_checksum: int,
    block_count: int,
    total_bytes: int,
) -> bytes:
    """Patch file_checksum (and // Blocks: / // Bytes: if changed) in raw VBF header bytes."""
    # Validate header brace structure matches VBF expectation
    header_end = find_header_end(header_bytes)
    if header_end != len(header_bytes):
        header_bytes = header_bytes[:header_end]

    checksum_ascii = f"0x{file_checksum:08X}".encode("ascii")
    checksum_matches = 0

    def _replace_checksum(match: re.Match[bytes]) -> bytes:
        nonlocal checksum_matches
        if match.group(1) is None:
            return match.group(0)
        checksum_matches += 1
        return match.group(1) + checksum_ascii + match.group(2)

    patched = _FILE_CHECKSUM_TOKEN_RE.sub(_replace_checksum, header_bytes)
    if checksum_matches == 0:
        raise ValueError("Header does not contain a 'file_checksum = ...;' field")
    if checksum_matches > 1:
        raise ValueError(f"Header contains {checksum_matches} 'file_checksum' fields; expected 1")

    def _replace_blocks_comment(match: re.Match[bytes]) -> bytes:
        existing = int(match.group(2))
        if existing == block_count:
            return match.group(0)
        return match.group(1) + str(block_count).encode("ascii")

    def _replace_bytes_comment(match: re.Match[bytes]) -> bytes:
        existing = int(match.group(2))
        if existing == total_bytes:
            return match.group(0)
        return match.group(1) + str(total_bytes).encode("ascii")

    patched = _HEADER_BLOCKS_COMMENT_RE.sub(_replace_blocks_comment, patched)
    patched = _HEADER_BYTES_COMMENT_RE.sub(_replace_bytes_comment, patched)
    return patched


def pack_vbf_bytes(
    header_bytes: bytes,
    blocks: Iterable[Any],
) -> bytes:
    """Pack raw VBF header bytes and ordered (address, payload) blocks into a VBF byte image.

    Blocks are serialized in the exact iteration order provided (never sorted by address).
    """
    binary_parts: list[bytes] = []
    block_count = 0
    total_bytes = 0

    for item in blocks:
        if hasattr(item, "address") and hasattr(item, "payload"):
            addr = int(item.address)
            payload = bytes(item.payload)
        else:
            addr_raw, payload_raw = item
            addr = int(addr_raw)
            payload = bytes(payload_raw)

        crc16 = crc16_ccitt_false(payload)
        binary_parts.append(struct.pack(">II", addr, len(payload)))
        binary_parts.append(payload)
        binary_parts.append(struct.pack(">H", crc16))
        block_count += 1
        total_bytes += len(payload)

    binary_section = b"".join(binary_parts)
    file_checksum = zlib.crc32(binary_section) & 0xFFFFFFFF
    patched_header = patch_header_bytes(
        header_bytes,
        file_checksum=file_checksum,
        block_count=block_count,
        total_bytes=total_bytes,
    )
    return patched_header + binary_section


def _resolve_block_file(entry: Mapping[str, Any], base_dir: Path) -> Path:
    """Resolve a block .bin file path from a manifest entry and blocks/base directory."""
    rel = Path(str(entry["file"]))
    candidates = [base_dir / rel, base_dir / rel.name]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        f"Block file not found for {entry['file']!r}; checked: "
        + ", ".join(str(c) for c in candidates)
    )


def _parse_int(value: Any) -> int:
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def pack_vbf_from_manifest(
    header_path: Path,
    manifest_path: Path,
    *,
    blocks_dir: Path | None = None,
    srec_path: Path | None = None,
    ihex_path: Path | None = None,
) -> bytes:
    """Pack a VBF v2.x byte image from header.txt + memory_map.json and blocks or SREC/IHEX."""
    if srec_path is not None and ihex_path is not None:
        raise ValueError("Specify at most one of srec_path or ihex_path")
    if blocks_dir is not None and (srec_path is not None or ihex_path is not None):
        raise ValueError("blocks_dir cannot be combined with srec_path or ihex_path")

    header_bytes = Path(header_path).read_bytes()
    manifest_file = Path(manifest_path)
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    manifest_blocks = manifest.get("blocks")
    if not isinstance(manifest_blocks, list) or not manifest_blocks:
        raise ValueError(f"Manifest {manifest_file} contains no 'blocks' entries")

    memory: dict[int, int] | None = None
    if srec_path is not None:
        memory = parse_srec(Path(srec_path))
    elif ihex_path is not None:
        memory = parse_ihex(Path(ihex_path))

    resolved_blocks_dir = Path(blocks_dir) if blocks_dir is not None else manifest_file.parent
    ordered_blocks: list[tuple[int, bytes]] = []

    for entry in manifest_blocks:
        addr = _parse_int(entry["vbf_address"])
        if memory is not None:
            if "length" in entry:
                length = int(entry["length"])
            elif "length_hex" in entry:
                length = _parse_int(entry["length_hex"])
            else:
                raise ValueError(f"Manifest block at 0x{addr:08X} missing 'length'")
            payload = _extract_memory_range(memory, addr, length)
        else:
            blk_path = _resolve_block_file(entry, resolved_blocks_dir)
            payload = blk_path.read_bytes()
        ordered_blocks.append((addr, payload))

    return pack_vbf_bytes(header_bytes, ordered_blocks)


def compare_vbf_bytes(generated: bytes, original: bytes) -> tuple[bool, list[str]]:
    """Compare generated VBF bytes against an original VBF, reporting exact diff offsets."""
    gen_sha = hashlib.sha256(generated).hexdigest()
    orig_sha = hashlib.sha256(original).hexdigest()
    lines = [
        f"Generated: {len(generated)} bytes, sha256={gen_sha}",
        f"Original:  {len(original)} bytes, sha256={orig_sha}",
    ]

    if generated == original:
        lines.append("Compare:   EXACT BYTE-FOR-BYTE MATCH")
        return True, lines

    min_len = min(len(generated), len(original))
    diff_offsets = [i for i in range(min_len) if generated[i] != original[i]]
    lines.append(
        f"Compare:   MISMATCH (size_delta={len(generated) - len(original):+d}, "
        f"differing_bytes_in_overlap={len(diff_offsets)})"
    )

    if diff_offsets:
        # Collapse contiguous differing offsets into compact ranges
        ranges: list[tuple[int, int]] = []
        start = prev = diff_offsets[0]
        for off in diff_offsets[1:]:
            if off == prev + 1:
                prev = off
            else:
                ranges.append((start, prev))
                start = prev = off
        ranges.append((start, prev))

        max_ranges = 20
        for r_start, r_end in ranges[:max_ranges]:
            r_len = r_end - r_start + 1
            preview_len = min(r_len, 16)
            gen_hex = generated[r_start : r_start + preview_len].hex().upper()
            orig_hex = original[r_start : r_start + preview_len].hex().upper()
            suffix = "..." if r_len > preview_len else ""
            if r_start == r_end:
                lines.append(f"  offset 0x{r_start:06X}: gen={gen_hex} orig={orig_hex}")
            else:
                lines.append(
                    f"  offset 0x{r_start:06X}..0x{r_end:06X} ({r_len} bytes): "
                    f"gen={gen_hex}{suffix} orig={orig_hex}{suffix}"
                )
        if len(ranges) > max_ranges:
            lines.append(f"  ... ({len(ranges) - max_ranges} more diff ranges omitted)")

    if len(generated) != len(original):
        lines.append(
            f"  tail difference starting at offset 0x{min_len:06X} "
            f"(gen={len(generated)}, orig={len(original)})"
        )
    return False, lines


def main() -> int:
    parser = argparse.ArgumentParser(description="Pack and verify Ford/Volvo VBF v2.x files.")
    parser.add_argument("--header", required=True, type=Path, help="Input VBF header.txt path")
    parser.add_argument("--manifest", required=True, type=Path, help="Input memory_map.json path")
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument(
        "--blocks-dir",
        type=Path,
        default=None,
        help="Directory containing unpacked block .bin files (or parent containing blocks/)",
    )
    source_group.add_argument(
        "--srec",
        type=Path,
        default=None,
        help="Input Motorola S-Record (.s19) memory image to slice using --manifest",
    )
    source_group.add_argument(
        "--ihex",
        type=Path,
        default=None,
        help="Input Intel HEX (.hex) memory image to slice using --manifest",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output .VBF file path",
    )
    parser.add_argument(
        "output_pos",
        nargs="?",
        type=Path,
        default=None,
        help="Optional positional output .VBF path if -o/--output is omitted",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Re-parse the generated VBF with vbf_unpack.parse_vbf and verify all CRCs",
    )
    parser.add_argument(
        "--compare",
        type=Path,
        default=None,
        help="Compare generated VBF SHA-256 and raw bytes against an original .VBF file",
    )
    args = parser.parse_args()

    output_path = args.output or args.output_pos
    if output_path is None:
        parser.error("Must specify output path via -o/--output or positional argument")

    vbf_bytes = pack_vbf_from_manifest(
        args.header,
        args.manifest,
        blocks_dir=args.blocks_dir,
        srec_path=args.srec,
        ihex_path=args.ihex,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(vbf_bytes)

    out_sha = hashlib.sha256(vbf_bytes).hexdigest()
    print(f"Packed {output_path} ({len(vbf_bytes)} bytes, sha256={out_sha})")

    ok = True
    if args.verify:
        parsed = parse_vbf(output_path)
        all_block_crcs_valid = all(b.crc_valid for b in parsed.blocks)
        if not verify_and_report(parsed):
            ok = False
        if not (parsed.file_checksum_valid and all_block_crcs_valid):
            print(
                f"ERROR: verification failed "
                f"(file_checksum_valid={parsed.file_checksum_valid}, "
                f"all_block_crcs_valid={all_block_crcs_valid})",
                file=sys.stderr,
            )
            ok = False

    if args.compare is not None:
        orig_bytes = args.compare.read_bytes()
        matched, report_lines = compare_vbf_bytes(vbf_bytes, orig_bytes)
        for line in report_lines:
            print(line)
        if not matched:
            ok = False

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
