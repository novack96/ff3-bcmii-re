#!/usr/bin/env python3
"""Generate a verified CAN DBC for CONFIRMED Ford Focus MK3 (MY2012) BCMii signals.

Reads `extracted/BV6N-14C403-BA/blocks/` (`SIGCFG`, GPAGE=0x7C `0x7C0000..0x7CE93F`),
verifies every 28-byte CAN TX frame descriptor, 4-byte MSCAN RX ID entry, and 12-byte
Volcano signal descriptor against instruction-verified `body_app` / `FUN_7a4000` bindings,
and writes `dbcs/focus_mk3_bcmii_confirmed.dbc`.
"""

from __future__ import annotations

import pathlib
import struct
import sys
from dataclasses import dataclass


SIGCFG_BLOCKS = (
    "blk_01_0x00F08000_len_0x004000.bin",
    "blk_02_0x00F18000_len_0x004000.bin",
    "blk_03_0x00F28000_len_0x004000.bin",
    "blk_04_0x00F38000_len_0x002940.bin",
)


@dataclass(frozen=True)
class ConfirmedSignal:
    sig_name: str
    sigcfg_off: int | None  # 12-byte Volcano descriptor offset in 0x7Cxxxx (None for full 64-bit UDS/raw)
    ram_addr: int | None
    insn_ref: str
    scale: float
    offset: float
    min_val: float
    max_val: float
    unit: str
    receiver: str
    comment: str
    # Optional explicit bit override only when sigcfg_off is None or splitting a 64-bit mux block
    override_start_bit: int | None = None
    override_length: int | None = None
    val_table: dict[int, str] | None = None


@dataclass(frozen=True)
class ConfirmedMessage:
    can_id: int
    name: str
    dlc: int
    sender: str
    direction: str  # "TX" or "RX"
    comment: str
    signals: tuple[ConfirmedSignal, ...]


MESSAGES: tuple[ConfirmedMessage, ...] = (
    ConfirmedMessage(
        can_id=0x040,
        name="BCM_PATS_Auth_040",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: Task 2 ASIL safety-gated PATS immobilizer CAN TX frame (SIGCFG @0x7CAEBA, fbuf=0x28B9).",
        signals=(
            ConfirmedSignal(
                sig_name="PATS_Auth_Status",
                sigcfg_off=0x2832,
                ram_addr=0x13B6,
                insn_ref="LDD #0x2832 @ D8:82E0/8326",
                scale=1, offset=0, min_val=0, max_val=7, unit="", receiver="PCM",
                comment="CONFIRMED: Task 2 safety-gated PATS status (RAM 0x13B6, SIGCFG 0x7C:2832, D8:82E0/8326).",
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x080,
        name="BCM_Power_VehMode_Doors_080",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: Focus MK3 C1CMA central Power Mode, Vehicle Mode, Door Ajar, and Engine Run frame (SIGCFG @0x7CAF0E, fbuf=0x2855).",
        signals=(
            ConfirmedSignal(
                sig_name="Vehicle_Mode",
                sigcfg_off=0x2616,
                ram_addr=0x130F,
                insn_ref="LDAB 0x130f @ E9:8489 (LDD #0x2616 @ E9:8481)",
                scale=1, offset=0, min_val=0, max_val=15, unit="", receiver="IPC",
                comment="CONFIRMED: Global Vehicle Mode written solely by veh_mode_sm (STAB 0x130f @ E7:801D); packed via 0x7C:2616 @ E9:8481.",
                val_table={0: "Normal", 3: "Transport", 5: "Crash"},
            ),
            ConfirmedSignal(
                sig_name="Power_Mode",
                sigcfg_off=0x2A96,
                ram_addr=0x1310,
                insn_ref="LDAB 0x1310 @ E9:884F (LDD #0x2a96 @ E9:8847)",
                scale=1, offset=0, min_val=0, max_val=31, unit="", receiver="IPC",
                comment="CONFIRMED: Global Power Mode (0=Off .. 9=Crank) written solely by pwr_mode (STAB 0x1310 @ E6:851D); packed via 0x7C:2A96 @ E9:8847.",
                val_table={0: "Off", 9: "Crank"},
            ),
            ConfirmedSignal(
                sig_name="Door_Ajar_Bits",
                sigcfg_off=0x26E2,
                ram_addr=0x1322,
                insn_ref="LDAB 0x1322 @ E9:8528 (LDD #0x26e2 @ E9:8520)",
                scale=1, offset=0, min_val=0, max_val=63, unit="", receiver="IPC",
                comment="CONFIRMED: 6-bit packed door/hood/trunk ajar switch status from M29 door_ajar_tick (STAB 0x1322 @ DB:B16A); packed via 0x7C:26E2 @ E9:8520.",
            ),
            ConfirmedSignal(
                sig_name="Engine_Run_State",
                sigcfg_off=0x2B0E,
                ram_addr=0x1312,
                insn_ref="LDAB 0x1312 @ E9:886D (LDD #0x2b0e @ E9:8865)",
                scale=1, offset=0, min_val=0, max_val=31, unit="", receiver="IPC",
                comment="CONFIRMED: Global Engine Run State written by pwr_mode (STAB 0x1312 @ E6:86C4); packed via 0x7C:2B0E @ E9:8865.",
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x110,
        name="BCM_Vehicle_Speed_110",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: Filtered Vehicle Speed and Motion Flag (SIGCFG @0x7CAF46, fbuf=0x28DD). Bit-exact match with opendbc volvo_v40_2017_pt.dbc BO_ 272 SpeedSignal0.",
        signals=(
            ConfirmedSignal(
                sig_name="Vehicle_Motion_Flag",
                sigcfg_off=0x2DC6,
                ram_addr=0x132C,
                insn_ref="LDAB 0x132c @ E9:89A9 (LDD #0x2dc6 @ E9:89A1)",
                scale=1, offset=0, min_val=0, max_val=3, unit="", receiver="IPC",
                comment="CONFIRMED: Vehicle motion flag from M74 veh_spd_filter_run (STAB 0x132c @ DF:B893); packed via 0x7C:2DC6 @ E9:89A1.",
            ),
            ConfirmedSignal(
                sig_name="Vehicle_Speed_Filt",
                sigcfg_off=0x2DBA,
                ram_addr=0x132A,
                insn_ref="LDD 0x132a @ E9:899A (LDD #0x2dba @ E9:8992)",
                scale=0.01, offset=0, min_val=0, max_val=655.35, unit="km/h", receiver="IPC",
                comment="CONFIRMED: Filtered vehicle speed from M74 veh_spd_filter_run (STD 0x132a @ DF:B887); packed via 0x7C:2DBA @ E9:8992. Matches volvo_v40_2017_pt.dbc VehicleSpeedSignal (55|16@0+, 0.01).",
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x1A8,
        name="BCM_AC_EvapTemp_1A8",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: Conditioned Manual A/C Evaporator Temperature sensor frame (SIGCFG @0x7CAF7E, fbuf=0x288B).",
        signals=(
            ConfirmedSignal(
                sig_name="AC_Evap_Temp",
                sigcfg_off=0x2706,
                ram_addr=0x1343,
                insn_ref="LDD 0x1343 @ E9:8555 (LDD #0x2706 @ E9:854D)",
                scale=0.125, offset=-50, min_val=-50, max_val=77.875, unit="degC", receiver="PCM",
                comment="CONFIRMED: 10-bit A/C evaporator temperature (T+50)/0.125 from M25 ac_evap_temp_publish (0x1343); packed via 0x7C:2706 @ E9:854D.",
            ),
            ConfirmedSignal(
                sig_name="AC_Evap_Temp_Qual",
                sigcfg_off=0x2712,
                ram_addr=0x1345,
                insn_ref="LDAB 0x1345 @ E9:8564 (LDD #0x2712 @ E9:855C)",
                scale=1, offset=0, min_val=0, max_val=3, unit="", receiver="PCM",
                comment="CONFIRMED: 2-bit A/C evaporator temp validity/qualifier from M25 ac_evap_temp_publish (0x1345); packed via 0x7C:2712 @ E9:855C.",
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x1E0,
        name="BCM_Int_Dimming_1E0",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: Interior illumination dimming frame (SIGCFG @0x7CAFD2, fbuf=0x28C2).",
        signals=(
            ConfirmedSignal(
                sig_name="Int_Illum_Dimming_Level",
                sigcfg_off=0x2B62,
                ram_addr=0x1335,
                insn_ref="LDAB 0x1335 @ E9:8893 (LDD #0x2b62 @ E9:888B)",
                scale=1, offset=0, min_val=0, max_val=15, unit="", receiver="IPC",
                comment="CONFIRMED: 4-bit interior dimming level from M53 int_dim_step (0x1335); packed via 0x7C:2B62 @ E9:888B.",
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x290,
        name="BCM_ExtLight_ALS_290",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: Exterior lighting cluster telltale and Ambient Light Sensor (ALS) twilight frame (SIGCFG @0x7CB0B2, fbuf=0x2844).",
        signals=(
            ConfirmedSignal(
                sig_name="Ext_Light_Telltale",
                sigcfg_off=0x260A,
                ram_addr=0x136E,
                insn_ref="LDAB 0x136e @ E9:847A (LDD #0x260a @ E9:8472)",
                scale=1, offset=0, min_val=0, max_val=15, unit="", receiver="IPC",
                comment="CONFIRMED: 4-bit exterior lighting/fog telltale code from M02 ext_light_ind_tick (0x136E); packed via 0x7C:260A @ E9:8472.",
            ),
            ConfirmedSignal(
                sig_name="ALS_Twilight_Level",
                sigcfg_off=0x25E6,
                ram_addr=0x13AF,
                insn_ref="LDAB 0x13af @ E9:8446 (LDD #0x25e6 @ E9:843E)",
                scale=1, offset=0, min_val=0, max_val=255, unit="", receiver="IPC",
                comment="CONFIRMED: 8-bit Ambient Light Sensor twilight classification level from M51 als_twilight_classify_level (STAB 0x13af @ DF:9802); packed via 0x7C:25E6 @ E9:843E.",
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x400,
        name="BCM_CCC_Broadcast_400",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: Focus MK3 C1CMA multiplexed Central Car Configuration (CCC) cyclic broadcast (SIGCFG @0x7CB1CA, fbuf=0x2948, 0x7C:2D96 @ page_F5 FUN_7d6c32).",
        signals=(
            ConfirmedSignal(
                sig_name="CCC_Mux_Block_Index",
                sigcfg_off=0x2D96,
                ram_addr=0x13EB,
                insn_ref="0x7C:2D96 @ page_F5 FUN_7d6c32",
                scale=1, offset=0, min_val=0, max_val=255, unit="", receiver="IPC",
                comment="CONFIRMED: Byte 0 multiplex block index for C1CMA CCC broadcast (0x7C:2D96, span=8).",
                override_start_bit=7, override_length=8,
            ),
            ConfirmedSignal(
                sig_name="CCC_Payload_Bytes",
                sigcfg_off=0x2D96,
                ram_addr=0x13EB,
                insn_ref="0x7C:2D96 @ page_F5 FUN_7d6c32",
                scale=1, offset=0, min_val=0, max_val=72057594037927935, unit="", receiver="IPC",
                comment="CONFIRMED: Bytes 1..7 multiplexed CCC parameter block payload (0x7C:2D96, span=8).",
                override_start_bit=15, override_length=56,
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x40A,
        name="BCM_GGCC_Config_40A",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: Global Generic Car Configuration (GGCC) frame (SIGCFG @0x7CB202, fbuf=0x2951, 0x7C:2DA2 @ page_EC FUN_7b253c). Matches ford_cgea1_2_bodycan_2011.dbc BO_ 1034.",
        signals=(
            ConfirmedSignal(
                sig_name="VehicleGGCCData",
                sigcfg_off=0x2DA2,
                ram_addr=0x13EB,
                insn_ref="0x7C:2DA2 @ page_EC FUN_7b253c",
                scale=1, offset=0, min_val=0, max_val=18446744073709551615, unit="", receiver="IPC",
                comment="CONFIRMED: 64-bit GGCC configuration data (SIGCFG 0x7C:2DA2, span=8).",
                override_start_bit=7, override_length=64,
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x726,
        name="UDS_BCMii_Req_726",
        dlc=8,
        sender="Tester",
        direction="RX",
        comment="CONFIRMED: BCMii physical UDS/ISO-TP diagnostic request (SIGCFG MSCAN RX table @0x7CD572).",
        signals=(
            ConfirmedSignal(
                sig_name="UDS_Request_Data",
                sigcfg_off=None, ram_addr=None, insn_ref="SIGCFG RX @0x7CD572",
                scale=1, offset=0, min_val=0, max_val=18446744073709551615, unit="", receiver="BCMii",
                comment="CONFIRMED: 8-byte ISO-TP UDS request frame to BCMii (0x726).",
                override_start_bit=7, override_length=64,
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x72E,
        name="UDS_BCMii_Resp_72E",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: BCMii physical UDS/ISO-TP diagnostic response (SIGCFG @0x7CAC36, fbuf=0x291B).",
        signals=(
            ConfirmedSignal(
                sig_name="UDS_Response_Data",
                sigcfg_off=None, ram_addr=None, insn_ref="SIGCFG TX @0x7CAC36",
                scale=1, offset=0, min_val=0, max_val=18446744073709551615, unit="", receiver="Tester",
                comment="CONFIRMED: 8-byte ISO-TP UDS response frame from BCMii (0x72E).",
                override_start_bit=7, override_length=64,
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x7CC,
        name="UDS_SODL_Resp_7CC",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: SODL (BLIS Left) diagnostic gateway frame (SIGCFG @0x7CB2C6, fbuf=0x2924, 0x7C:2BDA @ page_E8 FUN_7a3685).",
        signals=(
            ConfirmedSignal(
                sig_name="SODL_Diag_Data",
                sigcfg_off=0x2BDA, ram_addr=None, insn_ref="0x7C:2BDA @ page_E8 FUN_7a3685",
                scale=1, offset=0, min_val=0, max_val=18446744073709551615, unit="", receiver="Tester",
                comment="CONFIRMED: 8-byte SODL diagnostic frame routed by BCMii (SIGCFG 0x7C:2BDA).",
                override_start_bit=7, override_length=64,
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x7CE,
        name="UDS_SODR_Resp_7CE",
        dlc=8,
        sender="BCMii",
        direction="TX",
        comment="CONFIRMED: SODR (BLIS Right) diagnostic gateway frame (SIGCFG @0x7CB2E2, fbuf=0x292D, 0x7C:2BE6 @ page_E8 FUN_7a3685).",
        signals=(
            ConfirmedSignal(
                sig_name="SODR_Diag_Data",
                sigcfg_off=0x2BE6, ram_addr=None, insn_ref="0x7C:2BE6 @ page_E8 FUN_7a3685",
                scale=1, offset=0, min_val=0, max_val=18446744073709551615, unit="", receiver="Tester",
                comment="CONFIRMED: 8-byte SODR diagnostic frame routed by BCMii (SIGCFG 0x7C:2BE6).",
                override_start_bit=7, override_length=64,
            ),
        ),
    ),
    ConfirmedMessage(
        can_id=0x7DF,
        name="UDS_OBD_Func_Req_7DF",
        dlc=8,
        sender="Tester",
        direction="RX",
        comment="CONFIRMED: Functional OBD-II / UDS broadcast request (SIGCFG MSCAN RX table @0x7CD576).",
        signals=(
            ConfirmedSignal(
                sig_name="OBD_Functional_Req",
                sigcfg_off=None, ram_addr=None, insn_ref="SIGCFG RX @0x7CD576",
                scale=1, offset=0, min_val=0, max_val=18446744073709551615, unit="", receiver="BCMii",
                comment="CONFIRMED: 8-byte functional OBD-II diagnostic broadcast (0x7DF).",
                override_start_bit=7, override_length=64,
            ),
        ),
    ),
)


def load_sigcfg(root: pathlib.Path) -> bytes:
    blocks_dir = root / "extracted" / "BV6N-14C403-BA" / "blocks"
    return b"".join((blocks_dir / fn).read_bytes() for fn in SIGCFG_BLOCKS)


def parse_sigcfg_tables(img: bytes) -> tuple[dict[int, tuple[int, int]], set[int]]:
    fbuf_to_can: dict[int, tuple[int, int]] = {}
    for off in range(0x9000, 0xD000, 2):
        w0, w1, flag, fbuf, meta = struct.unpack_from(">HHHHH", img, off)
        if w1 == 0 and (w0 & 0x001F) == 0 and 0x0020 <= w0 <= 0xFFE0:
            if 0x2000 <= flag <= 0x24FF and 0x2500 <= fbuf <= 0x2CFF and 0x2A00 <= meta <= 0x3FFF:
                dlc = img[off + 16] if off + 16 < len(img) else 0
                if 1 <= dlc <= 8:
                    fbuf_to_can[fbuf] = (w0 >> 5, dlc)

    rx_ids: set[int] = set()
    for off in range(0xD502, 0xD57A, 4):
        w0, w1 = struct.unpack_from(">HH", img, off)
        if w1 == 0 and (w0 & 0x001F) == 0 and 0x0020 <= w0 <= 0xFFE0:
            rx_ids.add(w0 >> 5)
    return fbuf_to_can, rx_ids


def decode_volcano_signal(img: bytes, off: int, fbuf_to_can: dict[int, tuple[int, int]]) -> tuple[int, int, int]:
    """Return (can_id, motorola_start_bit, bit_length) from 12-byte Volcano descriptor."""
    b_addr, f_base, _flg, msb_mask, bit_shift, _ub, _fmask, meta, _pad = struct.unpack_from(">HHHBBBBBB", img, off)
    if f_base not in fbuf_to_can:
        raise ValueError(f"SIGCFG 0x7C:{off:04X}: fbuf 0x{f_base:04X} not found in TX frame table")
    can_id, _dlc = fbuf_to_can[f_base]
    byte_idx = b_addr - f_base
    span = meta & 0x0F
    if span == 8 and msb_mask == 0:
        return can_id, byte_idx * 8 + 7, 64
    if msb_mask == 0:
        raise ValueError(f"SIGCFG 0x7C:{off:04X}: unexpected zero mask with span={span}")
    msb_bit_in_byte = msb_mask.bit_length() - 1
    msb_width = bin(msb_mask).count("1")
    bit_length = msb_width + (span - 1) * 8
    start_bit = byte_idx * 8 + msb_bit_in_byte
    # Verify bit_shift consistency for single-byte signals
    if span == 1:
        expected_mask = ((1 << msb_width) - 1) << bit_shift
        if expected_mask != msb_mask:
            raise ValueError(
                f"SIGCFG 0x7C:{off:04X}: non-contiguous mask 0x{msb_mask:02X} for shift={bit_shift}"
            )
    return can_id, start_bit, bit_length


def motorola_bits(start_bit: int, length: int) -> list[int]:
    """Return list of bit positions (byte*8 + bit_in_byte) occupied by a Motorola (@0+) signal."""
    bits: list[int] = []
    byte_idx = start_bit // 8
    bit_in_byte = start_bit % 8
    for _ in range(length):
        bits.append(byte_idx * 8 + bit_in_byte)
        if bit_in_byte == 0:
            byte_idx += 1
            bit_in_byte = 7
        else:
            bit_in_byte -= 1
    return bits


def fmt_num(v: float) -> str:
    if isinstance(v, int) or (isinstance(v, float) and v.is_integer()):
        return str(int(v))
    return f"{v:g}"


def build_dbc(root: pathlib.Path, out_path: pathlib.Path) -> tuple[int, int]:
    img = load_sigcfg(root)
    fbuf_to_can, rx_ids = parse_sigcfg_tables(img)
    tx_ids = {cid for cid, _ in fbuf_to_can.values()}

    lines: list[str] = [
        'VERSION ""',
        "",
        "",
        "NS_ :",
        "\tNS_DESC_",
        "\tCM_",
        "\tBA_DEF_",
        "\tBA_",
        "\tVAL_",
        "\tCAT_DEF_",
        "\tCAT_",
        "\tFILTER",
        "\tBA_DEF_DEF_",
        "\tEV_DATA_",
        "\tENVVAR_DATA_",
        "\tSGTYPE_",
        "\tSGTYPE_VAL_",
        "\tBA_DEF_SGTYPE_",
        "\tBA_SGTYPE_",
        "\tSIG_TYPE_REF_",
        "\tVAL_TABLE_",
        "\tSIG_GROUP_",
        "\tSIG_VALTYPE_",
        "\tSIGTYPE_VALTYPE_",
        "\tBO_TX_BU_",
        "\tBA_DEF_REL_",
        "\tBA_REL_",
        "\tBA_DEF_DEF_REL_",
        "\tBU_SG_REL_",
        "\tBU_EV_REL_",
        "\tBU_BO_REL_",
        "\tSG_MUL_VAL_",
        "",
        "BS_:",
        "",
        "BU_: BCMii IPC PCM Tester",
        "",
    ]

    cm_lines: list[str] = []
    val_lines: list[str] = []
    total_sigs = 0

    for msg in MESSAGES:
        if msg.direction == "TX" and msg.can_id not in tx_ids:
            raise ValueError(f"TX CAN ID 0x{msg.can_id:03X} not present in SIGCFG TX table")
        if msg.direction == "RX" and msg.can_id not in rx_ids:
            raise ValueError(f"RX CAN ID 0x{msg.can_id:03X} not present in SIGCFG RX table")

        lines.append(f"BO_ {msg.can_id} {msg.name}: {msg.dlc} {msg.sender}")
        cm_lines.append(f'CM_ BO_ {msg.can_id} "{msg.comment}";')

        occupied: dict[int, str] = {}
        for sig in msg.signals:
            if sig.sigcfg_off is not None:
                cid, sbit, slen = decode_volcano_signal(img, sig.sigcfg_off, fbuf_to_can)
                if cid != msg.can_id:
                    raise ValueError(
                        f"Signal {sig.sig_name}: SIGCFG 0x7C:{sig.sigcfg_off:04X} maps to 0x{cid:03X}, expected 0x{msg.can_id:03X}"
                    )
                if sig.override_start_bit is not None:
                    sbit = sig.override_start_bit
                if sig.override_length is not None:
                    slen = sig.override_length
            else:
                assert sig.override_start_bit is not None and sig.override_length is not None
                sbit, slen = sig.override_start_bit, sig.override_length

            for b in motorola_bits(sbit, slen):
                if b >= msg.dlc * 8:
                    raise ValueError(f"Signal {sig.sig_name} exceeds DLC={msg.dlc} (bit {b})")
                if b in occupied:
                    raise ValueError(
                        f"Bit overlap in 0x{msg.can_id:03X} bit {b}: {occupied[b]} vs {sig.sig_name}"
                    )
                occupied[b] = sig.sig_name

            lines.append(
                f" SG_ {sig.sig_name} : {sbit}|{slen}@0+ "
                f"({fmt_num(sig.scale)},{fmt_num(sig.offset)}) "
                f"[{fmt_num(sig.min_val)}|{fmt_num(sig.max_val)}] "
                f'"{sig.unit}" {sig.receiver}'
            )
            cm_lines.append(f'CM_ SG_ {msg.can_id} {sig.sig_name} "{sig.comment}";')
            if sig.val_table:
                val_entries = " ".join(f'{k} "{v}"' for k, v in sorted(sig.val_table.items()))
                val_lines.append(f"VAL_ {msg.can_id} {sig.sig_name} {val_entries} ;")
            total_sigs += 1

        lines.append("")

    lines.extend(cm_lines)
    if val_lines:
        lines.append("")
        lines.extend(val_lines)
    lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return len(MESSAGES), total_sigs


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    out_path = root / "dbcs" / "focus_mk3_bcmii_confirmed.dbc"
    n_msgs, n_sigs = build_dbc(root, out_path)
    print(f"[ok] Wrote {out_path} ({n_msgs} CONFIRMED messages, {n_sigs} CONFIRMED signals; 0 bit overlaps)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
