#!/usr/bin/env python3
"""Annotate disassembled MC9S12XEP768 (HCS12X + XGATE) BCMii .asm listings.

Adds concise inline `; ...` comments explaining each instruction's role
(with resolved function names, MC9S12XEP768 MMIO registers, and known RAM
globals) and appends a short side-effects summary (registers modified,
stack changes, external calls) after every function block.

Designed to be:
  - 100% compatible with ``tools/asm_rebuild.py`` (bit-exact VBF rebuilds).
  - Idempotent (re-running strips prior auto-generated comments and summaries).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Iterable, Mapping, Sequence

try:
    from .hcs12x_asm import _strip_comment
except ImportError:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)
    from hcs12x_asm import _strip_comment  # type: ignore[no-redef]


XGATE_START = 0x784400
XGATE_END = 0x784936

_COMMENT_COL = 64

_LISTING_LINE_RE = re.compile(
    r"^(0x([0-9A-Fa-f]+)\s+\[([0-9A-Za-z-]+):([0-9A-Fa-f-]+)\]\s+"
    r"(?:(?:[0-9A-Fa-f]{2})(?:\s+[0-9A-Fa-f]{2})*)\s+)(.+)$"
)
_FUNC_HDR_RE = re.compile(
    r"^;\s*FUNCTION\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\s+@\s*0x([0-9A-Fa-f]+)\b"
)
_LABEL_LINE_RE = re.compile(r"^([A-Za-z_.$][A-Za-z0-9_.$]*):\s*(?:;.*)?$")
_SUMMARY_START_RE = re.compile(r"^;\s*---\s*Side effects\b")
_SUMMARY_CONT_RE = re.compile(r"^;\s{2,}(?:Regs modified|Stack changes|External calls|Role)\s*:")
_FEAT_HDR_LINE_RE = re.compile(r"^;\s{2,}(?:Symbol|Feature|Anchors)\s*:")
_HEX_RE = re.compile(r"^(?:0x([0-9A-Fa-f]+)|\$([0-9A-Fa-f]+))$")
_IMM_RE = re.compile(r"^#(.+)$")

_DIRECTIVE_MNEMS = {
    ".byte", ".db", ".dbz", ".dw", ".word", ".fill",
    ".ascii", ".asciz", ".string", ".cstr",
}

# ---------------------------------------------------------------------------
# MC9S12XEP768 Hardware Register Map (0x0000..0x03FF) & Key RAM Globals
# ---------------------------------------------------------------------------

MC9S12X_MMIO: dict[int, str] = {
    # Port I/O & Core Integration (0x0000..0x000F)
    0x0000: "PORTA", 0x0001: "PORTB", 0x0002: "DDRA", 0x0003: "DDRB",
    0x0004: "PORTC", 0x0005: "PORTD", 0x0006: "DDRC", 0x0007: "DDRD",
    0x0008: "PORTE", 0x0009: "DDRE", 0x000A: "MMCCTL0", 0x000B: "MODE",
    0x000C: "PUCR", 0x000D: "RDRIV", 0x000E: "EBICTL0", 0x000F: "EBICTL1",
    # S12XMMC (0x0010..0x001F)
    0x0010: "GPAGE", 0x0011: "DIRECT", 0x0012: "IVBR_LO", 0x0013: "MMCCTL1",
    0x0014: "PPAGE_OLD", 0x0015: "PPAGE", 0x0016: "RPAGE", 0x0017: "EPAGE",
    0x001A: "PARTIDH", 0x001B: "PARTIDL", 0x001C: "ECLKCTL", 0x001E: "IRQCR",
    # CRG (0x0034..0x003F)
    0x0034: "SYNR", 0x0035: "REFDV", 0x0036: "POSTDIV", 0x0037: "CRGFLG",
    0x0038: "CRGINT", 0x0039: "CLKSEL", 0x003A: "PLLCTL", 0x003B: "RTICTL",
    0x003C: "COPCTL", 0x003D: "FORBYP", 0x003E: "CTCTL", 0x003F: "ARMCOP",
    # ECT (0x0040..0x007F)
    0x0040: "TIOS", 0x0041: "CFORC", 0x0042: "OC7M", 0x0043: "OC7D",
    0x0044: "TCNT", 0x0046: "TSCR1", 0x0047: "TTOV", 0x0048: "TCTL1",
    0x0049: "TCTL2", 0x004A: "TCTL3", 0x004B: "TCTL4", 0x004C: "TIE",
    0x004D: "TSCR2", 0x004E: "TFLG1", 0x004F: "TFLG2",
    0x0066: "MCCTL", 0x0067: "MCFLG", 0x006F: "PTMCPSR", 0x0076: "MCCNT",
    # ATD0 (0x0080..0x00BF)
    0x0080: "ATD0CTL0", 0x0081: "ATD0CTL1", 0x0082: "ATD0CTL2",
    0x0083: "ATD0CTL3", 0x0084: "ATD0CTL4", 0x0085: "ATD0CTL5",
    0x0086: "ATD0STAT0", 0x008A: "ATD0STAT2",
    # SCI0 / SCI1 / SPI0 / IIC0
    0x00C8: "SCI0BD", 0x00CA: "SCI0CR1", 0x00CB: "SCI0CR2",
    0x00CC: "SCI0SR1", 0x00CD: "SCI0SR2", 0x00CE: "SCI0DRH", 0x00CF: "SCI0DRL",
    0x00D0: "SCI1BD", 0x00D2: "SCI1CR1", 0x00D3: "SCI1CR2",
    0x00D4: "SCI1SR1", 0x00D5: "SCI1SR2", 0x00D6: "SCI1DRH", 0x00D7: "SCI1DRL",
    0x00D8: "SPI0CR1", 0x00D9: "SPI0CR2", 0x00DA: "SPI0BR",
    0x00DB: "SPI0SR", 0x00DD: "SPI0DRL",
    # FTM / MPU / INT (0x0100..0x012F)
    0x0100: "FCLKDIV", 0x0101: "FSEC", 0x0102: "FCCOBIX", 0x0104: "FCNFG",
    0x0105: "FERCNFG", 0x0106: "FSTAT", 0x0107: "FERSTAT", 0x0108: "FPROT",
    0x010A: "FCCOB", 0x0114: "MPUFLG", 0x0121: "IVBR",
    0x0127: "INT_CFADDR", 0x0128: "INT_CFDATA0", 0x0129: "INT_CFDATA1",
    0x012A: "INT_CFDATA2", 0x012B: "INT_CFDATA3", 0x012C: "INT_CFDATA4",
    0x012D: "INT_CFDATA5", 0x012E: "INT_CFDATA6", 0x012F: "INT_CFDATA7",
    # Port T / S / M / P / H / J / K
    0x0240: "PTT", 0x0242: "DDRT", 0x0248: "PTS", 0x024A: "DDRS",
    0x0250: "PTM", 0x0252: "DDRM", 0x0258: "PTP", 0x025A: "DDRP",
    0x0260: "PTH", 0x0262: "DDRH", 0x0268: "PTJ", 0x026A: "DDRJ",
    0x0270: "PT0AD0", 0x0271: "PT1AD0", 0x0278: "PT0AD1", 0x0279: "PT1AD1",
    # PWM (0x0300..0x032F)
    0x0300: "PWME", 0x0301: "PWMPOL", 0x0302: "PWMCLK", 0x0303: "PWMPRCLK",
    0x0304: "PWMCAE", 0x0305: "PWMCTL",
    # PIT (0x0340..0x036F)
    0x0340: "PITCFLMT", 0x0341: "PITFLT", 0x0342: "PITCE", 0x0343: "PITMUX",
    0x0344: "PITINTE", 0x0345: "PITTF", 0x0346: "PITMTLD0", 0x0347: "PITMTLD1",
    # XGATE (0x0380..0x03BF)
    0x0380: "XGMCTL", 0x0382: "XGCHID", 0x0383: "XGCHPL", 0x0385: "XGISPSEL",
    0x0386: "XGVBR", 0x0388: "XGIF_7F_70", 0x0398: "XGSWT", 0x0399: "XGSWTL",
    0x039A: "XGSEMT", 0x039B: "XGSEMTL",
}

# Populate MSCAN0 (0x0140), MSCAN1 (0x0180), MSCAN2 (0x01C0) registers
_MSCAN_OFFS = {
    0x00: "CTL0", 0x01: "CTL1", 0x02: "BTR0", 0x03: "BTR1",
    0x04: "RFLG", 0x05: "RIER", 0x06: "TFLG", 0x07: "TIER",
    0x08: "TARQ", 0x09: "TAAK", 0x0A: "TBSEL", 0x0B: "IDAC",
    0x0D: "MISC", 0x0E: "RXERR", 0x0F: "TXERR",
    0x20: "RXIDR0", 0x22: "RXIDR2", 0x24: "RXDSR0", 0x2C: "RXDLR",
    0x30: "TXIDR0", 0x32: "TXIDR2", 0x34: "TXDSR0", 0x3C: "TXDLR",
    0x3D: "TXTBPR",
}
for _can_i, _can_base in ((0, 0x0140), (1, 0x0180), (2, 0x01C0)):
    for _off, _name in _MSCAN_OFFS.items():
        MC9S12X_MMIO[_can_base + _off] = f"CAN{_can_i}{_name}"

KNOWN_RAM: dict[int, str] = {
    # Core OS / Boot / XGATE RAM
    0x3FFE: "RAM_RESET_MARKER",
    0x6D38: "osKernelRam",
    0x6E1F: "osIsrStackTop",
    0x7142: "osTask1StackTop",
    0x7C00: "xgateSharedRam",
    # AppCmd Hardware Output Bridge (0x1107..0x114F -> FD:45B6 -> HwOut 0x115F..0x1195) & Direct HW Inputs
    0x1107: "AppCmd_HdWash20_ESCL40",
    0x1108: "AppCmd_SpdLockGate80",
    0x1112: "AppIn_Debounced1112",
    0x1113: "AppCmd_Relays_CDL01_FWip02_HtrR04_RWip08_Blw10_Hrn40_HtrF80",
    0x1114: "AppCmd_CrankPostRun10",
    0x1116: "AppCmd_Ign08_Hdlmp10",
    0x1117: "AppCmd_AuxMrk02_Wash08_RevLamp80",
    0x1118: "HwIn_IgnSwContacts07",
    0x111B: "HwIn_BattVolt_ADC",
    0x111F: "HwIn_AC_EvapTemp_mV",
    0x1123: "HwIn_ALS_LightSensor_ADC",
    0x1125: "AppCmd_Crank01_04_IgnRun40",
    0x1126: "AppCmd_IgnRelay01_AuxLatch08",
    0x1127: "AppCmd_FrontWiperMotor",
    0x1128: "AppCmd_DomeLamp_PWM",
    0x112A: "AppCmd_Backlight_PWM",
    0x112C: "AppCmd_Alarm_Out",
    0x112E: "AppCmd_HeatedMirror1",
    0x1130: "AppCmd_HeatedMirror2",
    0x1132: "AppCmd_DRL_FrontFog",
    0x1134: "AppCmd_LicensePlateLamp",
    0x1136: "AppCmd_CHMSL_StopLamp",
    0x1138: "AppCmd_BlowerPTC_PWM",
    0x113A: "AppCmd_StopLamp_R",
    0x113C: "AppCmd_StopLamp_L",
    0x113F: "AppCmd_CourtesyLamp_1",
    0x1141: "AppCmd_CourtesyLamp_2",
    0x1143: "AppCmd_LowBeam_L",
    0x1145: "AppCmd_LowBeam_R",
    0x1147: "AppCmd_ParkLamp_R",
    0x1149: "AppCmd_ParkLamp_L",
    0x114B: "AppCmd_TurnLamp_L",
    0x114D: "AppCmd_TurnLamp_R",
    0x114F: "AppCmd_RearFogLamp",
    # Verified Body App Inputs, Global Dataflow Bus & CAN/LIN Signals (docs/body_app_features.md)
    0x1209: "Sts_LowBeam08_BMSLinC0",
    0x121B: "VehSpeed_Raw",
    0x1224: "WiperStalk_Pos",
    0x1225: "WiperInt_Sens",
    0x1227: "RainSensor_WipeReq",
    0x1228: "HeadlampSw_Pos",
    0x1244: "CoolantTemp_Raw",
    0x1247: "AmbientTemp_Raw",
    0x125E: "Parklicht_Stalk",
    0x130F: "VehMode_0Norm_3Transp_5Crash",
    0x1310: "PowerMode_0Off_9Crank",
    0x1312: "EngineRunState",
    0x1317: "CAN_ACClutch04_ColdLoad08_AutoLamp40",
    0x1322: "CAN_DoorAjar",
    0x132A: "VehSpeed_Filt",
    0x132C: "VehMotion_Flag",
    0x132D: "BMS_LoadShedStage",
    0x1335: "CAN_IntDimming_Lvl",
    0x1337: "CAN_AltTargetVolt",
    0x133B: "IntDimming_Step32",
    0x133D: "CAN_BacklightDim",
    0x133F: "LIN_AlarmSiren_Cmd",
    0x1343: "CAN_AC_EvapTemp",
    0x1348: "BMS_SmartChgState",
    0x1365: "BMS_BattType",
    0x136E: "CAN_ExtLightTelltale",
    0x13AF: "ALS_TwilightLevel",
    0x140B: "ReverseGear_Active",
    0x1430: "SleepInhibit_Flags",
    0x1431: "IgnSw_ArbOut1",
    0x1432: "BattPowerBudget",
    0x1434: "CrashEvent_Flag",
    0x1435: "IgnSw_ArbOut2",
    0x1436: "BodyMode_SM_State",
    0x1437: "BulbPwm_VoltComp1",
    0x1438: "BulbPwm_VoltComp2",
    0x1439: "BattVolt_Filt_mV",
    0x143E: "BMS_FallbackAltVref",
    0x1444: "AC_BlowerLoadReq",
    0x145E: "EBL_Active",
    0x14BA: "DoorAjar_PackedLo",
    0x14BB: "DoorAjar_PackedHi",
    0x14BD: "Alarm_HazardReq",
    0x14BE: "BMS_LinFaultBits",
    0x14C0: "BattSaver_WarnFlags",
    0x14C2: "CanRedundMon_Fault04",
    0x14C7: "WiperRain_LinFaults",
    0x14D2: "CDL03_BMS80_FaultBits",
    0x14D3: "WiperRain_DTC_Flags",
    0x14E9: "HazardSwitch_LED",
    0x14FB: "LIN_RainSensor_Sts",
    0x14FD: "LIN_BMS_Sensor_Sts",
    0x1D95: "HVAC_ModulePresent_U0164",
    0x3F06: "SmartChg_LoadMode",
    0x3F07: "BMS_EstBattTemp",
    # Central Car Configuration (CCC / AsBuilt) Mirror (0xED06..0xEDE3)
    0xED06: "CCC_EngineVariant",
    0xED07: "CCC_BatteryStartStop",
    0xED09: "CCC_LHD_RHD",
    0xED0B: "CCC_IgnRearWiper",
    0xED0D: "CCC_DoorsBody",
    0xED0F: "CCC_FrontFog",
    0xED11: "CCC_HeadlampsDRL",
    0xED12: "CCC_HeadlampType",
    0xED13: "CCC_RearFogCfg1",
    0xED14: "CCC_RearFogCfg2",
    0xED15: "CCC_ExtLightTelltale",
    0xED16: "CCC_KeylessPATS",
    0xED17: "CCC_HeatedGlassFFH",
    0xED18: "CCC_WipersCanMon",
    0xED19: "CCC_WipersRain",
    0xED1A: "CCC_HeadlampWash",
    0xED22: "CCC_CDL_Cfg1",
    0xED23: "CCC_CDL_Cfg2",
    0xED25: "CCC_CDL_BodyCfg",
    0xED28: "CCC_HVAC_ManualAC",
    0xED2B: "CCC_HVAC_Presence",
    0xED30: "CCC_CDL_AutoLock",
    0xED3B: "CCC_HeatedGlassCfg",
    0xED3E: "CCC_PATS_Interlock",
    0xED42: "CCC_FrontWiperCfg",
    0xED46: "CCC_CDL_Deadlock",
    0xED54: "CCC_CDL_ChildLock",
    0xED59: "CCC_FollowMeHome",
    0xED61: "CCC_CanMonA",
    0xED62: "CCC_Ed62Arb",
    0xED66: "CCC_BodyModeCfg",
    0xED6B: "CCC_EBL",
    0xED6D: "CCC_SpdLockGate1",
    0xED6E: "CCC_CDL_Feedback",
    0xED90: "CCC_RearWiperRev",
    0xEDB2: "CCC_BodyModeCfg2",
    0xEDB9: "CCC_SpdLockGate2",
    0xEDC1: "CCC_CanMonC",
    0xEDC5: "CCC_ExtLightTelltale2",
    0xEDD3: "CCC_BMS_BattType",
    0xEDDF: "CCC_AutoStartStop",
    0xEDE1: "CCC_SensorFallback",
}

# Canonical register display orders
_HCS_REG_ORDER = ["A", "B", "D", "X", "Y", "SP", "CCR", "GPAGE", "PPAGE", "RPAGE", "EPAGE"]
_XG_REG_ORDER = ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "CCR"]


# ---------------------------------------------------------------------------
# Operand & Symbol Helpers
# ---------------------------------------------------------------------------

def _parse_hex_addr(tok: str) -> int | None:
    s = tok.strip()
    m = _HEX_RE.match(s)
    if m:
        return int(m.group(1) or m.group(2), 16)
    return None


def _fmt_addr_with_sym(
    tok: str,
    *,
    is_global: bool = False,
    func_names: Mapping[int, str] | None = None,
) -> str:
    """Format a memory operand token, tagging known MMIO/RAM names when applicable."""
    s = tok.strip()
    val = _parse_hex_addr(s)
    if val is None:
        return s
    if not is_global:
        if val in MC9S12X_MMIO:
            return f"{s} ({MC9S12X_MMIO[val]})"
        if val in KNOWN_RAM:
            return f"{s} ({KNOWN_RAM[val]})"
        if 0xED06 <= val <= 0xEDE3:
            return f"{s} (CCC_0x{val:04X})"
    if func_names and val in func_names:
        return f"{s} ({func_names[val]})"
    return s


def _resolve_target_addr(
    target_tok: str,
    cur_addr: int,
    cur_ppage: int | None,
    *,
    is_sbl: bool,
    ppage_tok: str | None = None,
) -> int | None:
    """Resolve a CALL/JSR/JMP/branch target operand to a 24-bit Ghidra address."""
    val = _parse_hex_addr(target_tok)
    if val is None:
        return None
    if ppage_tok is not None:
        if 0xC000 <= val <= 0xFFFF:
            return 0x7FC000 | (val & 0x3FFF)
        if 0x4000 <= val <= 0x7FFF:
            return 0x7F4000 | (val & 0x3FFF)
        pg = _parse_hex_addr(ppage_tok)
        if pg is not None:
            return 0x400000 | ((pg & 0xFF) << 14) | (val & 0x3FFF)
        return None
    if val >= 0x10000:
        return val
    if is_sbl:
        if 0x1000 <= val <= 0x3FFF:
            return 0x0FC000 + val
        if 0xC000 <= val <= 0xFFFF:
            return 0x7F0000 + val
        return val
    if 0xC000 <= val <= 0xFFFF:
        return 0x7FC000 | (val & 0x3FFF)
    if 0x8000 <= val <= 0xBFFF and cur_ppage is not None:
        return 0x400000 | ((cur_ppage & 0xFF) << 14) | (val & 0x3FFF)
    if 0x4000 <= val <= 0x7FFF:
        return 0x7F4000 | (val & 0x3FFF)
    return val


def _split_top_commas(ops: str) -> list[str]:
    """Split operand string on commas outside brackets/parens."""
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in ops:
        if ch in "([":
            depth += 1
            cur.append(ch)
        elif ch in ")]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur or parts:
        parts.append("".join(cur).strip())
    return parts


_INDEX_REGS = {
    "IX", "IY", "X", "Y", "SP", "PC",
    "+IX", "-IX", "IX+", "IX-",
    "+IY", "-IY", "IY+", "IY-",
    "+X", "-X", "X+", "X-",
    "+Y", "-Y", "Y+", "Y-",
    "+SP", "-SP", "SP+", "SP-",
}


def _split_mov_operands(ops: str) -> tuple[str, str]:
    """Split MOVB/MOVW operands into (src, dst), keeping indexed `off,REG` paired."""
    parts = _split_top_commas(ops)
    if len(parts) == 2:
        return parts[0], parts[1]
    if len(parts) == 3:
        # Either (off, REG, dst) or (src, off, REG)
        if parts[1].upper() in _INDEX_REGS:
            return f"{parts[0]}, {parts[1]}", parts[2]
        return parts[0], f"{parts[1]}, {parts[2]}"
    if len(parts) == 4:
        return f"{parts[0]}, {parts[1]}", f"{parts[2]}, {parts[3]}"
    return ops, ""


def _fmt_mem(ops: str, *, is_global: bool = False) -> str:
    """Format an HCS12X memory or immediate operand concisely."""
    s = ops.strip()
    if s.startswith("#"):
        return s[1:].strip()
    if s.startswith("[") and s.endswith("]"):
        return f"*{s}"
    if "," in s:
        return f"[{s}]"
    return f"[{_fmt_addr_with_sym(s, is_global=is_global)}]"


def _norm_reg(r: str) -> str:
    u = r.strip().upper()
    if u == "IX":
        return "X"
    if u == "IY":
        return "Y"
    if u in ("CCRL", "CCRH", "CCRW"):
        return "CCR"
    return u


def _check_idx_auto_reg(ops: str) -> str | None:
    """Detect pre/post auto-inc/dec on an index register (e.g. `2, SP+`, `1, -IX`)."""
    for p in _split_top_commas(ops):
        u = p.strip().upper()
        if u.startswith(("+", "-")) or u.endswith(("+", "-")):
            base = u.strip("+-")
            if base in ("IX", "IY", "X", "Y", "SP"):
                return _norm_reg(base)
    return None


def _signed_imm(tok: str) -> int | None:
    s = tok.strip()
    neg = False
    if s.startswith("-"):
        neg = True
        s = s[1:].strip()
    elif s.startswith("+"):
        s = s[1:].strip()
    v = _parse_hex_addr(s)
    if v is None:
        try:
            v = int(s, 10)
        except ValueError:
            return None
    return -v if neg else v


# ---------------------------------------------------------------------------
# HCS12X Instruction Annotator
# ---------------------------------------------------------------------------

_BRANCH_CONDS: dict[str, str] = {
    "BRA": "always", "BRN": "never",
    "BEQ": "==", "BNE": "!=",
    "BCC": "C==0 (>=u)", "BCS": "C==1 (<u)",
    "BHI": ">u", "BLS": "<=u",
    "BGE": ">=s", "BLT": "<s", "BGT": ">s", "BLE": "<=s",
    "BPL": ">=0 (N==0)", "BMI": "<0 (N==1)",
    "BVC": "V==0", "BVS": "V==1",
    "LBEQ": "==", "LBNE": "!=",
    "LBCC": "C==0 (>=u)", "LBCS": "C==1 (<u)",
    "LBHI": ">u", "LBLS": "<=u",
    "LBGE": ">=s", "LBLT": "<s", "LBGT": ">s", "LBLE": "<=s",
    "LBPL": ">=0 (N==0)", "LBMI": "<0 (N==1)",
    "LBVC": "V==0", "LBVS": "V==1",
}

_LOAD_MAP: dict[str, tuple[str, bool]] = {
    "LDAA": ("A", False), "LDAB": ("B", False), "LDD": ("D", False),
    "LDX": ("X", False), "LDY": ("Y", False), "LDS": ("SP", False),
    "GLDAA": ("A", True), "GLDAB": ("B", True), "GLDD": ("D", True),
    "GLDX": ("X", True), "GLDY": ("Y", True), "GLDS": ("SP", True),
}

_STORE_MAP: dict[str, tuple[str, bool]] = {
    "STAA": ("A", False), "STAB": ("B", False), "STD": ("D", False),
    "STX": ("X", False), "STY": ("Y", False), "STS": ("SP", False),
    "GSTAA": ("A", True), "GSTAB": ("B", True), "GSTD": ("D", True),
    "GSTX": ("X", True), "GSTY": ("Y", True), "GSTS": ("SP", True),
}

_ALU_BIN_MAP: dict[str, tuple[str, str]] = {
    "ADDA": ("A", "+="), "ADDB": ("B", "+="), "ADDD": ("D", "+="),
    "ADDX": ("X", "+="), "ADDY": ("Y", "+="),
    "ADCA": ("A", "+= +C"), "ADCB": ("B", "+= +C"),
    "ADED": ("D", "+= +C"), "ADEX": ("X", "+= +C"), "ADEY": ("Y", "+= +C"),
    "SUBA": ("A", "-="), "SUBB": ("B", "-="), "SUBD": ("D", "-="),
    "SUBX": ("X", "-="), "SUBY": ("Y", "-="),
    "SBCA": ("A", "-= -C"), "SBCB": ("B", "-= -C"),
    "SBED": ("D", "-= -C"), "SBEX": ("X", "-= -C"), "SBEY": ("Y", "-= -C"),
    "ANDA": ("A", "&="), "ANDB": ("B", "&="), "ANDX": ("X", "&="), "ANDY": ("Y", "&="),
    "ORAA": ("A", "|="), "ORAB": ("B", "|="), "ORX": ("X", "|="), "ORY": ("Y", "|="),
    "EORA": ("A", "^="), "EORB": ("B", "^="), "EORX": ("X", "^="), "EORY": ("Y", "^="),
}

_CMP_MAP: dict[str, str] = {
    "CMPA": "A", "CMPB": "B", "CPD": "D", "CPX": "X", "CPY": "Y", "CPS": "SP",
    "CPED": "D (-C)", "CPEX": "X (-C)", "CPEY": "Y (-C)",
}

_BIT_MAP: dict[str, str] = {
    "BITA": "A", "BITB": "B", "BITX": "X", "BITY": "Y",
}

_UNARY_REG_MAP: dict[str, tuple[str, str]] = {
    "CLRA": ("A", "A = 0"), "CLRB": ("B", "B = 0"),
    "CLRX": ("X", "X = 0"), "CLRY": ("Y", "Y = 0"),
    "INCA": ("A", "A += 1"), "INCB": ("B", "B += 1"),
    "INX": ("X", "X += 1"), "INY": ("Y", "Y += 1"),
    "INCX": ("X", "X += 1"), "INCY": ("Y", "Y += 1"),
    "DECA": ("A", "A -= 1"), "DECB": ("B", "B -= 1"),
    "DEX": ("X", "X -= 1"), "DEY": ("Y", "Y -= 1"),
    "DECX": ("X", "X -= 1"), "DECY": ("Y", "Y -= 1"),
    "COMA": ("A", "A = ~A"), "COMB": ("B", "B = ~B"),
    "COMX": ("X", "X = ~X"), "COMY": ("Y", "Y = ~Y"),
    "NEGA": ("A", "A = -A"), "NEGB": ("B", "B = -B"),
    "NEGX": ("X", "X = -X"), "NEGY": ("Y", "Y = -Y"),
    "ASLA": ("A", "A <<= 1"), "ASLB": ("B", "B <<= 1"), "ASLD": ("D", "D <<= 1"),
    "ASLX": ("X", "X <<= 1"), "ASLY": ("Y", "Y <<= 1"),
    "ASRA": ("A", "A >>= 1 (arith)"), "ASRB": ("B", "B >>= 1 (arith)"),
    "ASRX": ("X", "X >>= 1 (arith)"), "ASRY": ("Y", "Y >>= 1 (arith)"),
    "LSRA": ("A", "A >>= 1 (log)"), "LSRB": ("B", "B >>= 1 (log)"), "LSRD": ("D", "D >>= 1 (log)"),
    "LSRX": ("X", "X >>= 1 (log)"), "LSRY": ("Y", "Y >>= 1 (log)"),
    "ROLA": ("A", "A = rol(A,C)"), "ROLB": ("B", "B = rol(B,C)"),
    "ROLX": ("X", "X = rol(X,C)"), "ROLY": ("Y", "Y = rol(Y,C)"),
    "RORA": ("A", "A = ror(A,C)"), "RORB": ("B", "B = ror(B,C)"),
    "RORX": ("X", "X = ror(X,C)"), "RORY": ("Y", "Y = ror(Y,C)"),
    "TSTA": ("", "test A (flags)"), "TSTB": ("", "test B (flags)"),
    "TSTX": ("", "test X (flags)"), "TSTY": ("", "test Y (flags)"),
}

_UNARY_MEM_MAP: dict[str, str] = {
    "CLR": "= 0", "CLRW": "= 0 (16b)",
    "INC": "+= 1", "INCW": "+= 1 (16b)",
    "DEC": "-= 1", "DECW": "-= 1 (16b)",
    "COM": "= ~mem", "COMW": "= ~mem (16b)",
    "NEG": "= -mem", "NEGW": "= -mem (16b)",
    "ASL": "<<= 1", "ASLW": "<<= 1 (16b)",
    "ASR": ">>= 1 (arith)", "ASRW": ">>= 1 (arith 16b)",
    "LSR": ">>= 1 (log)", "LSRW": ">>= 1 (log 16b)",
    "ROL": "= rol(mem,C)", "ROLW": "= rol(mem,C) (16b)",
    "ROR": "= ror(mem,C)", "RORW": "= ror(mem,C) (16b)",
    "TST": "test", "TSTW": "test (16b)",
}

_PSH_MAP: dict[str, tuple[str, int]] = {
    "PSHA": ("A", 1), "PSHB": ("B", 1), "PSHC": ("CCR", 1),
    "PSHCW": ("CCRW", 2), "PSHD": ("D", 2), "PSHX": ("X", 2), "PSHY": ("Y", 2),
}

_PUL_MAP: dict[str, tuple[str, int]] = {
    "PULA": ("A", 1), "PULB": ("B", 1), "PULC": ("CCR", 1),
    "PULCW": ("CCR", 2), "PULD": ("D", 2), "PULX": ("X", 2), "PULY": ("Y", 2),
}


def _track_mmio_reg_write(addr_tok: str, regs: set[str]) -> None:
    u = addr_tok.strip().upper()
    if u in ("GPAGE", "PPAGE", "RPAGE", "EPAGE"):
        regs.add(u)
        return
    val = _parse_hex_addr(addr_tok)
    if val == 0x0010:
        regs.add("GPAGE")
    elif val == 0x0015:
        regs.add("PPAGE")
    elif val == 0x0016:
        regs.add("RPAGE")
    elif val == 0x0017:
        regs.add("EPAGE")


def annotate_hcs12x(
    mnem: str,
    ops: str,
    cur_addr: int,
    cur_ppage: int | None,
    *,
    is_sbl: bool,
    func_names: Mapping[int, str],
) -> tuple[str, set[str], dict[str, object]]:
    """Return (comment, regs_modified, effects_dict) for one HCS12X instruction."""
    m = mnem.upper()
    regs: set[str] = set()
    fx: dict[str, object] = {}

    auto_r = _check_idx_auto_reg(ops)
    if auto_r:
        regs.add(auto_r)

    # Loads
    if m in _LOAD_MAP:
        dst, is_g = _LOAD_MAP[m]
        regs.add(dst)
        regs.add("CCR")
        src = _fmt_mem(ops, is_global=is_g)
        pfx = "GPAGE:" if is_g else ""
        if m == "LDS":
            fx["stack_op"] = ("set_sp", ops.strip())
        return f"{dst} = {pfx}{src}", regs, fx

    # Stores
    if m in _STORE_MAP:
        src, is_g = _STORE_MAP[m]
        regs.add("CCR")
        dst = _fmt_mem(ops, is_global=is_g)
        if not is_g:
            _track_mmio_reg_write(ops, regs)
        pfx = "GPAGE:" if is_g else ""
        return f"{pfx}{dst} = {src}", regs, fx

    # MOVB / MOVW (does not modify CCR)
    if m in ("MOVB", "MOVW"):
        src_t, dst_t = _split_mov_operands(ops)
        src_s = _fmt_mem(src_t)
        dst_s = _fmt_mem(dst_t)
        _track_mmio_reg_write(dst_t, regs)
        w = "8b" if m == "MOVB" else "16b"
        return f"{dst_s} = {src_s} ({w})", regs, fx

    # ALU binary
    if m in _ALU_BIN_MAP:
        dst, op = _ALU_BIN_MAP[m]
        regs.add(dst)
        regs.add("CCR")
        return f"{dst} {op} {_fmt_mem(ops)}", regs, fx

    # Compares & bit tests
    if m in _CMP_MAP:
        regs.add("CCR")
        return f"cmp {_CMP_MAP[m]}, {_fmt_mem(ops)}", regs, fx
    if m in _BIT_MAP:
        regs.add("CCR")
        return f"test {_BIT_MAP[m]} & {_fmt_mem(ops)}", regs, fx

    # Unary register ops
    if m in _UNARY_REG_MAP:
        dst, desc = _UNARY_REG_MAP[m]
        if dst:
            regs.add(dst)
        regs.add("CCR")
        return desc, regs, fx

    # Unary memory ops
    if m in _UNARY_MEM_MAP:
        regs.add("CCR")
        mem_s = _fmt_mem(ops)
        _track_mmio_reg_write(ops, regs)
        if m in ("TST", "TSTW"):
            return f"{_UNARY_MEM_MAP[m]} {mem_s}", regs, fx
        return f"{mem_s} {_UNARY_MEM_MAP[m]}", regs, fx

    # Push / Pull
    if m in _PSH_MAP:
        rname, sz = _PSH_MAP[m]
        regs.add("SP")
        fx["push"] = (m, sz)
        return f"push {rname} (SP-={sz})", regs, fx
    if m in _PUL_MAP:
        rname, sz = _PUL_MAP[m]
        regs.add("SP")
        regs.add(rname)
        fx["pop"] = (m, sz)
        return f"pop {rname} (SP+={sz})", regs, fx

    # LEA instructions (do NOT modify CCR)
    if m in ("LEAS", "LEAX", "LEAY"):
        dst = {"LEAS": "SP", "LEAX": "X", "LEAY": "Y"}[m]
        regs.add(dst)
        parts = _split_top_commas(ops)
        if m == "LEAS" and len(parts) == 2 and parts[1].strip().upper() == "SP":
            delta = _signed_imm(parts[0])
            if delta is not None:
                fx["leas"] = delta
                if delta < 0:
                    return f"SP -= {-delta} (alloc {-delta}B frame)", regs, fx
                if delta > 0:
                    return f"SP += {delta} (free {delta}B frame)", regs, fx
                return "SP += 0", regs, fx
        return f"{dst} = &[{ops}]", regs, fx

    # DES / INS (stack +/- 1, no CCR)
    if m == "DES":
        regs.add("SP")
        fx["leas"] = -1
        return "SP -= 1", regs, fx
    if m == "INS":
        regs.add("SP")
        fx["leas"] = 1
        return "SP += 1", regs, fx

    # Branches
    if m in _BRANCH_CONDS:
        cond = _BRANCH_CONDS[m]
        tgt = _resolve_target_addr(ops, cur_addr, cur_ppage, is_sbl=is_sbl)
        if cond == "always":
            if tgt is not None:
                fx["branch"] = tgt
            return f"branch to {ops.strip()}", regs, fx
        if cond == "never":
            return "branch never (NOP)", regs, fx
        return f"branch to {ops.strip()} if {cond}", regs, fx

    # Loop branches: DBEQ/DBNE/IBEQ/IBNE/TBEQ/TBNE
    if m in ("DBEQ", "DBNE", "IBEQ", "IBNE", "TBEQ", "TBNE"):
        parts = _split_top_commas(ops)
        r = _norm_reg(parts[0]) if parts else "?"
        tgt = parts[1] if len(parts) > 1 else "?"
        if m.startswith("D"):
            regs.add(r)
            act = f"{r} -= 1; "
        elif m.startswith("I"):
            regs.add(r)
            act = f"{r} += 1; "
        else:
            act = ""
        cmp_s = "== 0" if m.endswith("EQ") else "!= 0"
        return f"{act}branch to {tgt} if {r} {cmp_s}", regs, fx

    # Bit-set / Bit-clear / Branch-on-bit
    if m in ("BSET", "BCLR"):
        parts = _split_top_commas(ops)
        mask = parts[-1] if parts else "?"
        mem_tok = ", ".join(parts[:-1])
        regs.add("CCR")
        _track_mmio_reg_write(mem_tok, regs)
        op_s = "|=" if m == "BSET" else "&= ~"
        return f"{_fmt_mem(mem_tok)} {op_s} {mask}", regs, fx
    if m in ("BRSET", "BRCLR"):
        parts = _split_top_commas(ops)
        tgt = parts[-1] if len(parts) >= 3 else "?"
        mask = parts[-2] if len(parts) >= 3 else "?"
        mem_tok = ", ".join(parts[:-2])
        cond_s = f"== {mask}" if m == "BRSET" else "== 0"
        return f"if ({_fmt_mem(mem_tok)} & {mask}) {cond_s} -> {tgt}", regs, fx

    # Calls & Jumps
    if m == "CALL":
        parts = _split_top_commas(ops)
        if len(parts) == 2 and not parts[0].startswith("[") and parts[1].strip().upper() not in _INDEX_REGS:
            tgt = _resolve_target_addr(parts[0], cur_addr, cur_ppage, is_sbl=is_sbl, ppage_tok=parts[1])
            if tgt is not None:
                name = func_names.get(tgt)
                fx["call"] = (f"CALL 0x{tgt:06X}", name, tgt)
                suffix = f" ({name})" if name else ""
                return f"far call 0x{tgt:06X}{suffix}", regs, fx
        fx["call"] = (f"CALL {ops}", None, None)
        return f"indirect far call {ops}", regs, fx

    if m in ("JSR", "BSR"):
        tgt = _resolve_target_addr(ops, cur_addr, cur_ppage, is_sbl=is_sbl)
        if tgt is not None:
            name = func_names.get(tgt)
            fx["call"] = (f"{m} 0x{tgt:06X}", name, tgt)
            suffix = f" ({name})" if name else ""
            return f"call 0x{tgt:06X}{suffix}", regs, fx
        fx["call"] = (f"{m} {ops}", None, None)
        return f"indirect call {ops}", regs, fx

    if m == "JMP":
        tgt = _resolve_target_addr(ops, cur_addr, cur_ppage, is_sbl=is_sbl)
        if tgt is not None:
            name = func_names.get(tgt)
            fx["jmp"] = (f"JMP 0x{tgt:06X}", name, tgt)
            suffix = f" ({name})" if name else ""
            return f"jump to 0x{tgt:06X}{suffix}", regs, fx
        fx["jmp"] = (f"JMP {ops}", None, None)
        return f"indirect jump {ops}", regs, fx

    # Returns & Interrupts
    if m == "RTC":
        regs.add("SP")
        fx["ret"] = "RTC (+3B)"
        return "return (paged, SP+=3)", regs, fx
    if m == "RTS":
        regs.add("SP")
        fx["ret"] = "RTS (+2B)"
        return "return (near, SP+=2)", regs, fx
    if m == "RTI":
        regs.update({"A", "B", "D", "X", "Y", "SP", "CCR"})
        fx["ret"] = "RTI (+9B)"
        return "return from ISR (SP+=9)", regs, fx
    if m == "SWI":
        regs.add("CCR")
        fx["call"] = ("SWI", "ISR_Vect04_D653", 0x7FD653)
        return "software interrupt (RTOS switch -> 0x7FD653)", regs, fx
    if m == "BGND":
        return "background debug trap", regs, fx
    if m == "WAI":
        return "wait for interrupt", regs, fx
    if m == "STOP":
        return "enter STOP low-power mode", regs, fx
    if m == "NOP":
        return "no-op", regs, fx

    # CCR / Interrupt mask ops
    if m == "SEI":
        regs.add("CCR")
        return "disable IRQ (CCR.I=1)", regs, fx
    if m == "CLI":
        regs.add("CCR")
        return "enable IRQ (CCR.I=0)", regs, fx
    if m == "SEC":
        regs.add("CCR")
        return "set carry (CCR.C=1)", regs, fx
    if m == "CLC":
        regs.add("CCR")
        return "clear carry (CCR.C=0)", regs, fx
    if m == "SEV":
        regs.add("CCR")
        return "set overflow (CCR.V=1)", regs, fx
    if m == "CLV":
        regs.add("CCR")
        return "clear overflow (CCR.V=0)", regs, fx
    if m == "ANDCC":
        regs.add("CCR")
        return f"CCR &= {ops.strip().lstrip('#')}", regs, fx
    if m == "ORCC":
        regs.add("CCR")
        return f"CCR |= {ops.strip().lstrip('#')}", regs, fx
    if m == "TPA":
        regs.add("A")
        return "A = CCR", regs, fx
    if m == "TAP":
        regs.add("CCR")
        return "CCR = A", regs, fx

    # Register transfers / exchanges / sign-extend
    if m in ("TFR", "SEX", "EXG"):
        parts = _split_top_commas(ops)
        if len(parts) == 2:
            r1, r2 = _norm_reg(parts[0]), _norm_reg(parts[1])
            if m == "EXG":
                regs.update({r1, r2})
                return f"swap {r1} <-> {r2}", regs, fx
            regs.add(r2)
            if m == "SEX":
                return f"{r2} = sext({r1})", regs, fx
            return f"{r2} = {r1}", regs, fx
    if m == "TAB":
        regs.update({"B", "CCR"})
        return "B = A", regs, fx
    if m == "TBA":
        regs.update({"A", "CCR"})
        return "A = B", regs, fx
    if m == "TSX":
        regs.add("X")
        return "X = SP", regs, fx
    if m == "TSY":
        regs.add("Y")
        return "Y = SP", regs, fx
    if m == "TXS":
        regs.add("SP")
        fx["stack_op"] = ("set_sp", "X")
        return "SP = X", regs, fx
    if m == "TYS":
        regs.add("SP")
        fx["stack_op"] = ("set_sp", "Y")
        return "SP = Y", regs, fx
    if m == "XGDX":
        regs.update({"D", "X"})
        return "swap D <-> X", regs, fx
    if m == "XGDY":
        regs.update({"D", "Y"})
        return "swap D <-> Y", regs, fx

    # Register-register arithmetic / multiply / divide / min-max / fuzzy
    if m == "ABA":
        regs.update({"A", "CCR"})
        return "A += B", regs, fx
    if m == "SBA":
        regs.update({"A", "CCR"})
        return "A -= B", regs, fx
    if m == "CBA":
        regs.add("CCR")
        return "cmp A, B", regs, fx
    if m == "ABX":
        regs.add("X")
        return "X += B (unsigned)", regs, fx
    if m == "ABY":
        regs.add("Y")
        return "Y += B (unsigned)", regs, fx
    if m == "MUL":
        regs.update({"D", "CCR"})
        return "D = A * B (u8*u8)", regs, fx
    if m == "EMUL":
        regs.update({"Y", "D", "CCR"})
        return "Y:D = D * Y (u16*u16)", regs, fx
    if m == "EMULS":
        regs.update({"Y", "D", "CCR"})
        return "Y:D = D * Y (s16*s16)", regs, fx
    if m == "IDIV":
        regs.update({"X", "D", "CCR"})
        return "X = D / X, D = D % X (u16)", regs, fx
    if m == "IDIVS":
        regs.update({"X", "D", "CCR"})
        return "X = D / X, D = D % X (s16)", regs, fx
    if m == "EDIV":
        regs.update({"Y", "D", "CCR"})
        return "Y = Y:D / X, D = rem (u32/u16)", regs, fx
    if m == "DAA":
        regs.update({"A", "CCR"})
        return "BCD decimal adjust A", regs, fx
    if m in ("MAXA", "MINA"):
        regs.update({"A", "CCR"})
        fn = "max" if m == "MAXA" else "min"
        return f"A = {fn}(A, {_fmt_mem(ops)})", regs, fx
    if m in ("MAXM", "MINM"):
        regs.add("CCR")
        fn = "max" if m == "MAXM" else "min"
        mem_s = _fmt_mem(ops)
        return f"{mem_s} = {fn}(A, {mem_s})", regs, fx
    if m in ("EMAXD", "EMIND"):
        regs.update({"D", "CCR"})
        fn = "max" if m == "EMAXD" else "min"
        return f"D = {fn}(D, {_fmt_mem(ops)})", regs, fx
    if m in ("EMAXM", "EMINM"):
        regs.add("CCR")
        fn = "max" if m == "EMAXM" else "min"
        mem_s = _fmt_mem(ops)
        return f"{mem_s} = {fn}(D, {mem_s})", regs, fx
    if m == "MEM":
        regs.update({"X", "Y", "CCR"})
        return "fuzzy membership grade eval", regs, fx
    if m == "WAVR":
        regs.update({"B", "D", "X", "Y", "CCR"})
        return "resume fuzzy weighted average", regs, fx

    return f"{m} {ops}".strip(), regs, fx


# ---------------------------------------------------------------------------
# XGATE Instruction Annotator (PPAGE 0xE1: 0x784400..0x784936)
# ---------------------------------------------------------------------------

def _xg_reg(tok: str) -> str:
    return tok.strip().upper()


def annotate_xgate(
    mnem: str,
    ops: str,
    cur_addr: int,
    func_names: Mapping[int, str],
) -> tuple[str, set[str], dict[str, object]]:
    """Return (comment, regs_modified, effects_dict) for one XGATE instruction."""
    m = mnem.upper()
    regs: set[str] = set()
    fx: dict[str, object] = {}
    parts = _split_top_commas(ops)

    # Loads / Stores
    if m in ("LDW", "LDB"):
        rd = _xg_reg(parts[0])
        mem = parts[1] if len(parts) > 1 else ""
        sz = "u16" if m == "LDW" else "u8"
        if rd != "R0":
            regs.add(rd)
        if "(R0,R7+)" in mem.replace(" ", "").upper() and m == "LDW":
            regs.add("R7")
            fx["pop"] = (f"pop {rd}", 2)
            return f"pop {rd} (R7+=2)", regs, fx
        if "R7+" in mem.upper() or "-R7" in mem.upper():
            regs.add("R7")
        return f"{rd} = *({sz}*){mem}", regs, fx

    if m in ("STW", "STB"):
        rs = _xg_reg(parts[0])
        mem = parts[1] if len(parts) > 1 else ""
        sz = "u16" if m == "STW" else "u8"
        if "(R0,-R7)" in mem.replace(" ", "").upper() and m == "STW":
            regs.add("R7")
            fx["push"] = (f"push {rs}", 2)
            return f"push {rs} (R7-=2)", regs, fx
        if "R7+" in mem.upper() or "-R7" in mem.upper():
            regs.add("R7")
        return f"*({sz}*){mem} = {rs}", regs, fx

    # Immediate low/high ops
    if m == "LDL":
        rd = _xg_reg(parts[0])
        imm = parts[1] if len(parts) > 1 else "?"
        if rd != "R0":
            regs.add(rd)
        return f"{rd} = {imm} (zext16)", regs, fx
    if m in ("ADDL", "SUBL", "ANDL", "ORL", "ANDH", "ORH"):
        rd = _xg_reg(parts[0])
        imm = parts[1] if len(parts) > 1 else "?"
        if rd != "R0":
            regs.add(rd)
        regs.add("CCR")
        if rd == "R7" and m in ("ADDL", "SUBL"):
            v = _parse_hex_addr(imm)
            if v is not None:
                if m == "SUBL":
                    fx["leas"] = -v
                    return f"R7 -= {v} (alloc {v}B frame)", regs, fx
                fx["leas"] = v
                return f"R7 += {v} (free {v}B frame)", regs, fx
        op_s = {
            "ADDL": "+=", "SUBL": "-=",
            "ANDL": "&= (lo)", "ORL": "|= (lo)",
            "ANDH": "&= (hi)", "ORH": "|= (hi)",
        }[m]
        return f"{rd} {op_s} {imm}", regs, fx

    if m in ("CMPL", "BITL"):
        rd = _xg_reg(parts[0])
        imm = parts[1] if len(parts) > 1 else "?"
        regs.add("CCR")
        if m == "CMPL":
            return f"cmp {rd}, {imm}", regs, fx
        return f"test {rd} & {imm}", regs, fx

    # 3-operand ALU
    if m in ("ADD", "SUB", "AND", "OR"):
        rd = _xg_reg(parts[0])
        r1 = _xg_reg(parts[1]) if len(parts) > 1 else "?"
        r2 = _xg_reg(parts[2]) if len(parts) > 2 else "?"
        if rd != "R0":
            regs.add(rd)
        regs.add("CCR")
        sym = {"ADD": "+", "SUB": "-", "AND": "&", "OR": "|"}[m]
        return f"{rd} = {r1} {sym} {r2}", regs, fx

    if m == "MOV":
        rd = _xg_reg(parts[0])
        rs = _xg_reg(parts[1]) if len(parts) > 1 else "?"
        if rd != "R0":
            regs.add(rd)
        regs.add("CCR")
        if rs == "R0":
            return f"{rd} = 0", regs, fx
        return f"{rd} = {rs}", regs, fx

    if m == "COM":
        rd = _xg_reg(parts[0])
        rs = _xg_reg(parts[1]) if len(parts) > 1 else rd
        if rd != "R0":
            regs.add(rd)
        regs.add("CCR")
        return f"{rd} = ~{rs}", regs, fx

    if m in ("LSL", "LSR", "ASR"):
        rd = _xg_reg(parts[0])
        sh = parts[1] if len(parts) > 1 else "?"
        if rd != "R0":
            regs.add(rd)
        regs.add("CCR")
        sym = {"LSL": "<<=", "LSR": ">>= (log)", "ASR": ">>= (arith)"}[m]
        return f"{rd} {sym} {sh}", regs, fx

    if m == "CMP":
        r1 = _xg_reg(parts[0])
        r2 = _xg_reg(parts[1]) if len(parts) > 1 else "?"
        regs.add("CCR")
        return f"cmp {r1}, {r2}", regs, fx
    if m == "TST":
        r1 = _xg_reg(parts[0])
        regs.add("CCR")
        return f"test {r1}", regs, fx

    if m == "TFR":
        rd = _xg_reg(parts[0])
        rs = _xg_reg(parts[1]) if len(parts) > 1 else "?"
        if rd.startswith("R") and rd != "R0":
            regs.add(rd)
        elif rd == "CCR":
            regs.add("CCR")
        return f"{rd} = {rs}", regs, fx

    # Semaphores
    if m == "SSEM":
        regs.add("CCR")
        return f"try lock XGATE sem {ops.strip()} (C=1 if ok)", regs, fx
    if m == "CSEM":
        return f"unlock XGATE sem {ops.strip()}", regs, fx

    # Control flow
    if m in _BRANCH_CONDS:
        cond = _BRANCH_CONDS[m]
        if cond == "always":
            tgt = _parse_hex_addr(ops)
            if tgt is not None:
                fx["branch"] = tgt
            return f"branch to {ops.strip()}", regs, fx
        return f"branch to {ops.strip()} if {cond}", regs, fx

    if m == "JAL":
        r = _xg_reg(ops)
        if r == "R6":
            fx["ret"] = "JAL R6 (return)"
            return "return via R6 (PC=R6)", regs, fx
        regs.add(r)
        fx["call"] = (f"JAL {r}", None, None)
        return f"call/jump via {r} ({r}=PC+2)", regs, fx

    if m == "CSR":
        return f"clear XGATE channel service req {ops.strip()}", regs, fx

    return f"{m} {ops}".strip(), regs, fx


# ---------------------------------------------------------------------------
# Function-Level Side-Effects Summarizer & File Processor
# ---------------------------------------------------------------------------

def _format_summary(
    fn_name: str,
    fn_addr: int,
    mapped_info: Mapping[str, object] | None,
    is_xgate: bool,
    regs_mod: set[str],
    frame_allocs: list[int],
    frame_frees: list[int],
    pushes: list[tuple[str, int]],
    pops: list[tuple[str, int]],
    set_sp_ops: list[str],
    returns: list[str],
    ext_calls: list[str],
) -> list[str]:
    order = _XG_REG_ORDER if is_xgate else _HCS_REG_ORDER
    ordered_regs = [r for r in order if r in regs_mod] + sorted(r for r in regs_mod if r not in order)
    regs_str = ", ".join(ordered_regs) if ordered_regs else "none"

    stack_parts: list[str] = []
    if set_sp_ops:
        stack_parts.append("set SP (" + ", ".join(dict.fromkeys(set_sp_ops)) + ")")
    if frame_allocs or frame_frees:
        a_u = sorted(set(frame_allocs))
        f_u = sorted(set(frame_frees))
        a_s = "/".join(f"-{x}B" for x in a_u) if a_u else "0B"
        f_s = "/".join(f"+{x}B" for x in f_u) if f_u else "0B"
        stack_parts.append(f"frame {a_s}/{f_s}")
    if pushes or pops:
        psh_tot = sum(sz for _, sz in pushes)
        pop_tot = sum(sz for _, sz in pops)
        stack_parts.append(f"push -{psh_tot}B ({len(pushes)}), pop +{pop_tot}B ({len(pops)})")
    if returns:
        stack_parts.append("exit: " + ", ".join(dict.fromkeys(returns)))
    stack_str = "; ".join(stack_parts) if stack_parts else "none"

    calls_str = ", ".join(dict.fromkeys(ext_calls)) if ext_calls else "none"

    hdr_extra = ""
    if mapped_info:
        new_name = str(mapped_info.get("new_name", ""))
        subsys = str(mapped_info.get("subsystem", ""))
        if new_name and new_name != fn_name:
            hdr_extra = f" -> {new_name}"
        if subsys:
            hdr_extra += f" [{subsys}]"

    return [
        f"; --- Side effects: {fn_name} @ 0x{fn_addr:06X}{hdr_extra} ---",
        f";   Regs modified : {regs_str}",
        f";   Stack changes : {stack_str}",
        f";   External calls: {calls_str}",
    ]


def _format_inline_line(prefix: str, asm_text: str, comment: str) -> str:
    base = f"{prefix}{asm_text}"
    if not comment:
        return base
    pad = max(2, _COMMENT_COL - len(base))
    return f"{base}{' ' * pad}; {comment}"


def _format_feature_header(mapped_info: Mapping[str, object] | None) -> list[str]:
    """Build concise function-level feature description lines from function_map metadata."""
    if not mapped_info:
        return []
    new_name = str(mapped_info.get("new_name", "")).strip()
    subsys = str(mapped_info.get("subsystem", "")).strip()
    role = str(mapped_info.get("role", "")).strip()
    conf = str(mapped_info.get("confidence", "")).strip()
    ev = str(mapped_info.get("evidence", "")).strip()

    lines: list[str] = []
    if new_name or subsys:
        meta_tags = " | ".join(p for p in (subsys, role, conf) if p)
        tag_str = f" [{meta_tags}]" if meta_tags else ""
        lines.append(f";   Symbol : {new_name or '?'}{tag_str}")
    if ev:
        if " | " in ev:
            feat_desc, anchors = ev.split(" | ", 1)
            lines.append(f";   Feature: {feat_desc.strip()}")
            if anchors.strip():
                lines.append(f";   Anchors: {anchors.strip()}")
        else:
            lines.append(f";   Feature: {ev}")
    return lines


def _strip_existing_summaries(lines: list[str]) -> list[str]:
    """Remove previously inserted feature headers and `; --- Side effects:` blocks for idempotency."""
    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        if _FEAT_HDR_LINE_RE.match(lines[i]):
            i += 1
            continue
        if _SUMMARY_START_RE.match(lines[i]):
            i += 1
            while i < n and _SUMMARY_CONT_RE.match(lines[i]):
                i += 1
            continue
        out.append(lines[i])
        i += 1
    return out


def annotate_asm_text(
    text: str,
    *,
    is_sbl: bool,
    func_names: Mapping[int, str],
    func_meta: Mapping[int, Mapping[str, object]],
) -> tuple[str, dict[str, int]]:
    """Annotate an entire .asm listing and return (new_text, stats)."""
    raw_lines = _strip_existing_summaries(text.splitlines())

    # First pass: locate function address ranges so intra-function JMP/BRA
    # targets are not misclassified as external calls, and seed local names.
    fn_starts: list[tuple[int, int, str]] = []  # (line_idx, addr, name)
    merged_names: dict[int, str] = dict(func_names)
    for idx, line in enumerate(raw_lines):
        m_fn = _FUNC_HDR_RE.match(line)
        if m_fn:
            faddr = int(m_fn.group(2), 16)
            fname = m_fn.group(1)
            fn_starts.append((idx, faddr, fname))
            merged_names.setdefault(faddr, fname)
    func_names = merged_names

    # Compute end address (exclusive) of each function block
    fn_end_addr: dict[int, int] = {}
    for i, (line_idx, faddr, _fname) in enumerate(fn_starts):
        next_line_idx = fn_starts[i + 1][0] if i + 1 < len(fn_starts) else len(raw_lines)
        max_a = faddr
        for j in range(line_idx + 1, next_line_idx):
            ml = _LISTING_LINE_RE.match(raw_lines[j])
            if ml:
                a = int(ml.group(2), 16)
                if a >= max_a:
                    max_a = a + 8
        fn_end_addr[faddr] = max_a

    # Map line index -> start of separator banner immediately preceding a function
    fn_banner_line: set[int] = set()
    for line_idx, _, _ in fn_starts:
        if line_idx > 0 and raw_lines[line_idx - 1].startswith("; ---"):
            fn_banner_line.add(line_idx - 1)
        else:
            fn_banner_line.add(line_idx)

    out_lines: list[str] = []
    stats = {"instructions": 0, "functions": 0, "xgate_instructions": 0}

    cur_fn_name: str | None = None
    cur_fn_addr: int = 0
    cur_fn_end: int = 0
    cur_fn_is_xgate: bool = False
    cur_fn_has_insn: bool = False
    regs_mod: set[str] = set()
    frame_allocs: list[int] = []
    frame_frees: list[int] = []
    pushes: list[tuple[str, int]] = []
    pops: list[tuple[str, int]] = []
    set_sp_ops: list[str] = []
    returns: list[str] = []
    ext_calls: list[str] = []

    def _flush_summary() -> None:
        nonlocal cur_fn_name, cur_fn_has_insn
        if cur_fn_name is not None and cur_fn_has_insn:
            # Trim trailing blank lines before inserting summary, then restore them
            trailing_blanks: list[str] = []
            while out_lines and out_lines[-1] == "":
                trailing_blanks.append(out_lines.pop())
            out_lines.extend(
                _format_summary(
                    cur_fn_name,
                    cur_fn_addr,
                    func_meta.get(cur_fn_addr),
                    cur_fn_is_xgate,
                    regs_mod,
                    frame_allocs,
                    frame_frees,
                    pushes,
                    pops,
                    set_sp_ops,
                    returns,
                    ext_calls,
                )
            )
            out_lines.extend(reversed(trailing_blanks))
            stats["functions"] += 1
        cur_fn_name = None
        cur_fn_has_insn = False
        regs_mod.clear()
        frame_allocs.clear()
        frame_frees.clear()
        pushes.clear()
        pops.clear()
        set_sp_ops.clear()
        returns.clear()
        ext_calls.clear()

    for idx, line in enumerate(raw_lines):
        if idx in fn_banner_line and cur_fn_name is not None:
            _flush_summary()

        m_fn = _FUNC_HDR_RE.match(line)
        if m_fn:
            if cur_fn_name is not None:
                _flush_summary()
            cur_fn_name = m_fn.group(1)
            cur_fn_addr = int(m_fn.group(2), 16)
            cur_fn_end = fn_end_addr.get(cur_fn_addr, cur_fn_addr)
            cur_fn_is_xgate = (not is_sbl) and (XGATE_START <= cur_fn_addr < XGATE_END)
            out_lines.append(line)
            out_lines.extend(_format_feature_header(func_meta.get(cur_fn_addr)))
            continue

        ml = _LISTING_LINE_RE.match(line)
        if not ml:
            out_lines.append(line)
            continue

        prefix = ml.group(1)
        addr = int(ml.group(2), 16)
        ppage_str = ml.group(3)
        asm_raw = ml.group(5)
        clean_asm = _strip_comment(asm_raw).strip()

        parts = clean_asm.split(None, 1)
        mnem = parts[0]
        ops = parts[1].strip() if len(parts) > 1 else ""

        if mnem.lower() in _DIRECTIVE_MNEMS:
            out_lines.append(f"{prefix}{clean_asm}")
            continue

        cur_ppage: int | None = None
        if len(ppage_str) == 2:
            try:
                cur_ppage = int(ppage_str, 16)
            except ValueError:
                cur_ppage = None

        is_xg = (not is_sbl) and (XGATE_START <= addr < XGATE_END)
        if is_xg:
            comment, rmod, fx = annotate_xgate(mnem, ops, addr, func_names)
            stats["xgate_instructions"] += 1
        else:
            comment, rmod, fx = annotate_hcs12x(
                mnem, ops, addr, cur_ppage, is_sbl=is_sbl, func_names=func_names
            )
        stats["instructions"] += 1

        if cur_fn_name is not None:
            cur_fn_has_insn = True
            regs_mod.update(rmod)
            if "leas" in fx:
                d = int(fx["leas"])  # type: ignore[arg-type]
                if d < 0:
                    frame_allocs.append(-d)
                elif d > 0:
                    frame_frees.append(d)
            if "push" in fx:
                pushes.append(fx["push"])  # type: ignore[arg-type]
            if "pop" in fx:
                pops.append(fx["pop"])  # type: ignore[arg-type]
            if "stack_op" in fx:
                _, desc = fx["stack_op"]  # type: ignore[misc]
                set_sp_ops.append(str(desc))
            if "ret" in fx:
                returns.append(str(fx["ret"]))
            if "call" in fx:
                label, cname, _ = fx["call"]  # type: ignore[misc]
                ext_calls.append(f"{label} ({cname})" if cname else str(label))
            if "jmp" in fx:
                label, cname, tgt = fx["jmp"]  # type: ignore[misc]
                if tgt is None or not (cur_fn_addr <= int(tgt) < cur_fn_end):
                    ext_calls.append(f"{label} ({cname})" if cname else str(label))
                    returns.append("tail-JMP")

        out_lines.append(_format_inline_line(prefix, clean_asm, comment))

    _flush_summary()
    return "\n".join(out_lines) + "\n", stats


# ---------------------------------------------------------------------------
# Symbol Loading & CLI
# ---------------------------------------------------------------------------

def load_symbol_tables(
    function_map_path: Path | None,
    functions_json_path: Path | None,
) -> tuple[dict[int, str], dict[int, dict[str, object]]]:
    func_names: dict[int, str] = {}
    func_meta: dict[int, dict[str, object]] = {}

    if functions_json_path and functions_json_path.is_file():
        data = json.loads(functions_json_path.read_text(encoding="utf-8"))
        for entry in data:
            addr = int(str(entry["ghidra_addr"]), 16)
            name = str(entry.get("name", ""))
            if name:
                func_names[addr] = name

    if function_map_path and function_map_path.is_file():
        data = json.loads(function_map_path.read_text(encoding="utf-8"))
        for entry in data:
            addr = int(str(entry["ghidra_addr"]), 16)
            new_name = str(entry.get("new_name", ""))
            old_name = str(entry.get("old_name", ""))
            if new_name:
                func_names[addr] = new_name
            elif old_name:
                func_names[addr] = old_name
            func_meta[addr] = entry

    return func_names, func_meta


def _self_test() -> None:
    sample = """\
; =====================================================================
; Test Listing
; =====================================================================

; ---------------------------------------------------------------------
; FUNCTION Reset_Entry @ 0x7FC24E [FF:C24E]
; ---------------------------------------------------------------------
0x7FC24E [FF:C24E]  86 0F                     LDAA #0xf
0x7FC250 [FF:C250]  5A 13                     STAA 0x13
0x7FC252 [FF:C252]  4A 93 A6 D6               CALL 0x93a6, 0xd6
0x7FC256 [FF:C256]  0A                        RTC

; ---------------------------------------------------------------------
; FUNCTION XGATE_Code_Start @ 0x784400 [E1:8400]
; ---------------------------------------------------------------------
0x784400 [E1:8400]  7E 1E                     STW R6,(R0,-R7)
0x784402 [E1:8402]  C7 04                     SUBL R7,0x4
0x784404 [E1:8404]  E7 04                     ADDL R7,0x4
0x784406 [E1:8406]  6E 1D                     LDW R6,(R0,R7+)
0x784408 [E1:8408]  06 F6                     JAL R6
"""
    fnames = {0x7593A6: "app_main", 0x7FC24E: "Reset_Entry"}
    fmeta = {
        0x7FC24E: {
            "new_name": "Reset_Entry",
            "subsystem": "entry",
            "role": "reset_vector",
            "confidence": "verified",
            "evidence": "Primary MCU reset entry | Sets MMCCTL1=0x0F and calls app_main",
        }
    }
    out1, st1 = annotate_asm_text(sample, is_sbl=False, func_names=fnames, func_meta=fmeta)
    assert st1["functions"] == 2, st1
    assert st1["instructions"] == 9, st1
    assert st1["xgate_instructions"] == 5, st1
    assert "MMCCTL1" in out1, out1
    assert "app_main" in out1, out1
    assert ";   Symbol : Reset_Entry [entry | reset_vector | verified]" in out1, out1
    assert ";   Feature: Primary MCU reset entry" in out1, out1
    assert ";   Anchors: Sets MMCCTL1=0x0F and calls app_main" in out1, out1
    assert "Regs modified : A, SP, CCR" in out1, out1
    assert "External calls: CALL 0x7593A6 (app_main)" in out1, out1
    assert "push R6 (R7-=2)" in out1, out1
    assert "return via R6" in out1, out1
    # Verify idempotency
    out2, _ = annotate_asm_text(out1, is_sbl=False, func_names=fnames, func_meta=fmeta)
    assert out1 == out2, "Annotation is not idempotent!"
    print("Self-test passed (HCS12X + XGATE + feature headers + idempotency).")


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Annotate BCMii HCS12X/XGATE .asm listings.")
    ap.add_argument("files", nargs="*", type=Path, help="Disassembled .asm files to annotate in place")
    ap.add_argument("--function-map", type=Path, default=Path("disasm/function_map.json"))
    ap.add_argument("--functions-json", type=Path, default=Path("disasm/functions.json"))
    ap.add_argument("--self-test", action="store_true", help="Run built-in unit self-test and exit")
    args = ap.parse_args(argv)

    if args.self_test:
        _self_test()
        return 0

    if not args.files:
        ap.error("Provide one or more .asm files (or --self-test)")

    func_names, func_meta = load_symbol_tables(args.function_map, args.functions_json)
    tot_insns = 0
    tot_funcs = 0
    tot_xg = 0

    for p in args.files:
        is_sbl = "sbl" in p.name.lower()
        orig = p.read_text(encoding="utf-8")
        new_text, st = annotate_asm_text(
            orig,
            is_sbl=is_sbl,
            func_names=func_names if not is_sbl else {},
            func_meta=func_meta if not is_sbl else {},
        )
        p.write_text(new_text, encoding="utf-8")
        tot_insns += st["instructions"]
        tot_funcs += st["functions"]
        tot_xg += st["xgate_instructions"]
        print(
            f"[ok] {p}: {st['instructions']} insns "
            f"({st['xgate_instructions']} XGATE), {st['functions']} functions"
        )

    print(
        f"Done: {len(args.files)} files, {tot_insns} instructions "
        f"({tot_xg} XGATE), {tot_funcs} function summaries."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
