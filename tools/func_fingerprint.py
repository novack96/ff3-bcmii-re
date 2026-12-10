#!/usr/bin/env python3
"""Build per-function fingerprints for BCMii BV6N-14C094-AS and assign
rule-based first-pass names/categories.

Inputs  : disasm/functions.json, disasm/BV6N-14C094-AS_full.asm, disasm/vectors.json
Outputs : extracted/classification/fingerprints.json   (all functions, full detail)
          extracted/classification/pages/page_XX.txt     (compact per-page text for review)
          extracted/classification/rules_names.json      (rule-based first-pass names)

Fingerprints are derived only from instructions Ghidra decoded; roughly a third
of flash bytes are still undisassembled (.byte), so callers/callees are partial.
"""
from __future__ import annotations

import bisect
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "extracted" / "classification"

LINE_RE = re.compile(r"^0x([0-9A-F]{6}) \[([0-9A-F-]{2}):([0-9A-F]{4})\]\s+((?:[0-9A-F]{2} )+)\s+(\S+)\s*(.*?)\s*$")
CALL_RE = re.compile(r"^0x([0-9a-f]+),\s*0x([0-9a-f]+)$")
EXT_RE = re.compile(r"^0x([0-9a-f]+)$")
GPAGE_MOVB_RE = re.compile(r"#0x([0-9a-f]+),\s*(?:0x0*10|GPAGE)$")

# --------------------------------------------------------------------------
# Known anchors (verified in previous sessions, see docs/fixed_upper_flash_re.md)
# --------------------------------------------------------------------------
KNOWN = {
    "D6:93A6": ("entry", "app_main"),
    "D6:92BE": ("os", "os_idle_hook"),
    "D6:92C3": ("os", "task1_extended_10ms"),
    "D6:9320": ("os", "task2_basic_fast"),
    "D6:8C59": ("sched", "sched_main_timeslice"),
    "D6:A165": ("sched", "sched_task1_post"),
    "D8:8000": ("sched", "task2_snapshot_in"),
    "D8:80DA": ("sched", "task2_main"),
    "EA:A05C": ("sched", "task1_snapshot_out"),
    "EB:A192": ("init", "hw_init_early"),
    "EB:A1EC": ("power", "power_enter_sleep"),
    "EB:A24A": ("power", "power_wakeup_reinit"),
    "EB:A29C": ("isr", "isr_trap_bgnd"),
    "EA:9DDE": ("mcal_xgate", "xgate_init_routing"),
    "EA:9E5F": ("mcal_mpu", "mpu_init"),
    "EA:9E55": ("mcal_mpu", "mpu_desc_enable"),
    "EA:9E5A": ("mcal_mpu", "mpu_desc_disable"),
    "E8:B851": ("sched", "sched_modules_init"),
    "D7:BF36": ("diag", "fault_log_report"),
    "FD:821A": ("lib", "lib_memset_far"),
}

# Named periodic dispatcher slots called from sched_main_timeslice (D6:8C59)
DISPATCHERS = [
    "E8:AF7E", "E8:B035", "E8:B063", "E8:BA14", "E8:BA2D", "E8:BA72", "E8:BACB",
    "E8:BAE4", "E8:BAE9", "E8:BAFE", "E8:BB33", "E8:BB3C",
    "FD:91A4", "FD:91AD", "FD:93D2", "FD:9417", "FD:9499", "FD:949E", "FD:94A3",
    "FD:94A8", "FD:94B5", "FD:94BE", "FD:94C3",
]

RT_HELPERS = {  # fixed-flash CodeWarrior runtime (src/bcm_cw_runtime.c)
    0xDDBE: "switch", 0xDDC3: "switch", 0xDDCE: "switch", 0xDDE2: "switch",
    0xDDF6: "switch", 0xDE0D: "switch", 0xDE24: "switch",
    0xD898: "float", 0xD8AD: "float", 0xD98F: "float", 0xDB18: "float", 0xDB2C: "float",
    0xDA05: "float", 0xDA17: "float", 0xDA29: "float", 0xDA3A: "float", 0xD8C0: "float",
    0xDC54: "long", 0xDD2C: "long", 0xDD46: "long", 0xDD7B: "long", 0xDD8C: "long",
    0xDC7B: "long", 0xDC34: "long", 0xDC2B: "long",
    0xDE3E: "farcall", 0xDE4F: "farptr", 0xDEE2: "addrconv", 0xDE73: "addrconv",
}

OSEK_API = {0xD3F5: "WaitEvent", 0xD3CB: "ClearEvent", 0xD514: "GetResource",
            0xD564: "ReleaseResource", 0xD291: "SetRelAlarm", 0xD802: "TerminateTask",
            0xD806: "TerminateTask"}


def io_module(r: int) -> str | None:
    if r <= 0x0F or 0x240 <= r <= 0x27F or 0x258 <= r <= 0x26F: return "gpio"
    if 0x10 <= r <= 0x1F: return "mmc"
    if 0x20 <= r <= 0x2F: return "dbg"
    if 0x30 <= r <= 0x33: return "gpio"
    if 0x34 <= r <= 0x3F: return "crg"
    if 0x40 <= r <= 0x7F: return "ect"
    if 0x80 <= r <= 0xAF: return "atd1"
    if 0xB0 <= r <= 0xC7: return "sci"
    if 0xC8 <= r <= 0xD7: return "sci"
    if 0xD8 <= r <= 0xDF: return "spi"
    if 0xE0 <= r <= 0xEF: return "iic"
    if 0xF0 <= r <= 0xFF: return "spi"
    if 0x100 <= r <= 0x113: return "flash"
    if 0x114 <= r <= 0x11F: return "mpu"
    if 0x120 <= r <= 0x12F: return "int"
    if 0x130 <= r <= 0x13F: return "sci"
    if 0x140 <= r <= 0x17F: return "can0"
    if 0x180 <= r <= 0x1BF: return "can1"
    if 0x1C0 <= r <= 0x1FF: return "can2"
    if 0x200 <= r <= 0x23F: return "can4"
    if 0x280 <= r <= 0x2BF: return "can4"
    if 0x2C0 <= r <= 0x2EF: return "atd0"
    if 0x2F0 <= r <= 0x2FF: return "vreg"
    if 0x300 <= r <= 0x33F: return "pwm"
    if 0x340 <= r <= 0x357: return "pit"
    if 0x380 <= r <= 0x3BF: return "xgate"
    return "io_other"


def to_logical(ga: int) -> str:
    if ga >= 0x400000:
        pp = (ga - 0x400000) >> 14
        if pp == 0xFF:
            return f"FF:{0xC000 | (ga & 0x3FFF):04X}"
        return f"{pp:02X}:{0x8000 | (ga & 0x3FFF):04X}"
    return f"--:{ga:04X}"


def from_logical(s: str) -> int:
    pp, a = s.split(":")
    pp, a = int(pp, 16), int(a, 16)
    if pp == 0xFF:
        return 0x7FC000 | (a & 0x3FFF)
    return 0x400000 | (pp << 14) | (a & 0x3FFF)


def main() -> None:
    funcs = json.loads((ROOT / "disasm/functions.json").read_text())
    vectors = json.loads((ROOT / "disasm/vectors.json").read_text())

    fns: dict[int, dict] = {}
    for f in funcs:
        ga = int(f["ghidra_addr"], 16)
        fns[ga] = {
            "name": f["name"], "ga": ga, "addr": to_logical(ga), "size": f["size"],
            "ghidra_callers": f["callers"], "ghidra_callees": f["callees"],
            "callees": set(), "callers": set(), "io": Counter(), "ram_r": Counter(),
            "ram_w": Counter(), "gpage": Counter(), "rt": Counter(), "osek": Counter(),
            "n_insn": 0, "imm16": Counter(), "ret": set(), "ext_fn_calls": 0,
        }
    # ensure anchors exist even if Ghidra missed them (e.g. Task bodies)
    for la in list(KNOWN) + DISPATCHERS:
        ga = from_logical(la)
        if ga not in fns:
            fns[ga] = {"name": f"UNDIS_{ga:06x}", "ga": ga, "addr": la, "size": 0,
                       "ghidra_callers": 0, "ghidra_callees": 0, "callees": set(),
                       "callers": set(), "io": Counter(), "ram_r": Counter(),
                       "ram_w": Counter(), "gpage": Counter(), "rt": Counter(),
                       "osek": Counter(), "n_insn": 0, "imm16": Counter(), "ret": set(),
                       "ext_fn_calls": 0, "undisassembled": True}

    starts = sorted(a for a in fns if fns[a]["size"] > 0)
    def owner(addr: int) -> int | None:
        i = bisect.bisect_right(starts, addr) - 1
        if i >= 0 and addr < starts[i] + max(fns[starts[i]]["size"], 1):
            return starts[i]
        return None

    store_mn = {"STAA", "STAB", "STD", "STX", "STY", "STS", "CLR", "CLRW", "INC", "DEC",
                "INCW", "DECW", "BSET", "BCLR", "MOVB", "MOVW", "COM", "NEG", "ASL", "LSR"}
    for line in open(ROOT / "disasm/BV6N-14C094-AS_full.asm"):
        m = LINE_RE.match(line)
        if not m:
            continue
        ga = int(m.group(1), 16)
        mn, ops = m.group(5), m.group(6)
        if mn.startswith("."):
            continue
        fo = owner(ga)
        if fo is None:
            continue
        fp = fns[fo]
        fp["n_insn"] += 1
        page = (ga - 0x400000) >> 14 if ga >= 0x400000 else None
        if mn in ("RTC", "RTS", "RTI"):
            fp["ret"].add(mn)
        tgt = None
        if mn == "CALL":
            cm = CALL_RE.match(ops)
            if cm:
                off, pp = int(cm.group(1), 16), int(cm.group(2), 16)
                if off >= 0xC000:
                    tgt = 0x7FC000 | (off & 0x3FFF)
                elif off >= 0x8000:
                    tgt = 0x400000 | (pp << 14) | (off & 0x3FFF)
        elif mn in ("JSR", "JMP", "BSR"):
            em = EXT_RE.match(ops)
            if em:
                v = int(em.group(1), 16)
                if v > 0xFFFF:
                    tgt = v
                elif v >= 0xC000:
                    tgt = 0x7FC000 | (v & 0x3FFF)
                elif v >= 0x8000 and page is not None:
                    tgt = 0x400000 | (page << 14) | (v & 0x3FFF)
        if tgt is not None:
            if 0x7FC000 <= tgt < 0x800000 and (tgt & 0xFFFF) in RT_HELPERS:
                fp["rt"][RT_HELPERS[tgt & 0xFFFF]] += 1
            if 0x7FC000 <= tgt < 0x800000 and (tgt & 0xFFFF) in OSEK_API:
                fp["osek"][OSEK_API[tgt & 0xFFFF]] += 1
            # JMP inside own body is a branch, not a call
            if mn == "JMP" and fo <= tgt < fo + fp["size"]:
                pass
            else:
                fp["callees"].add(tgt)
                if mn == "CALL":
                    fp["ext_fn_calls"] += 1
        # GPAGE loads
        gm = GPAGE_MOVB_RE.search(ops) if mn == "MOVB" else None
        if gm:
            fp["gpage"][int(gm.group(1), 16)] += 1
        # immediate 16-bit constants (useful IDs)
        im = re.match(r"^#0x([0-9a-f]{3,4})$", ops)
        if im and mn in ("LDD", "LDX", "LDY", "CPD", "CPX"):
            fp["imm16"][int(im.group(1), 16)] += 1
        # memory operand: direct/extended 0x... (exclude indexed offsets like `0x2, SP` / `0x4, IX`)
        mem_toks: list[str] = []
        if mn in ("MOVB", "MOVW") and "," in ops:
            parts = [p.strip() for p in ops.split(",")]
            # MOVB/MOVW can have indexed operands like `0x1, SP, 0x3, SP` or `#0x0f, 0x13`
            idx_bases = {"SP", "IX", "IY", "PC", "SP+", "IX+", "IY+", "-SP", "-IX", "-IY", "+SP", "+IX", "+IY"}
            for i_p, p in enumerate(parts):
                if p.startswith("0x") and EXT_RE.match(p):
                    nxt = parts[i_p + 1] if i_p + 1 < len(parts) else ""
                    if nxt.lstrip("+-").rstrip("+-") not in idx_bases:
                        mem_toks.append(p)
        elif mn in ("BSET", "BCLR", "BRSET", "BRCLR"):
            parts = [p.strip() for p in ops.split(",")]
            idx_bases = {"SP", "IX", "IY", "PC", "SP+", "IX+", "IY+", "-SP", "-IX", "-IY", "+SP", "+IX", "+IY"}
            if parts and parts[0].startswith("0x") and EXT_RE.match(parts[0]):
                nxt = parts[1] if len(parts) > 1 else ""
                if nxt.lstrip("+-").rstrip("+-") not in idx_bases:
                    mem_toks.append(parts[0])
        elif mn not in ("CALL", "JSR", "JMP", "BSR") and not mn.startswith(("B", "LB", "DB", "IB", "TB")):
            # Only non-indexed single operand (no comma -> not `off, SP/IX/IY`)
            if "," not in ops and ops.startswith("0x") and EXT_RE.match(ops):
                mem_toks.append(ops)
        for tok in mem_toks:
            v = int(tok, 16)
            if v <= 0x3FF:
                mod = io_module(v)
                fp["io"][f"{mod}:{v:03X}"] += 1
            elif 0x1000 <= v <= 0x7FFF:
                base = mn.rstrip("W")
                if mn in store_mn or base in store_mn:
                    fp["ram_w"][v] += 1
                else:
                    fp["ram_r"][v] += 1

    for a, fp in fns.items():
        for t in fp["callees"]:
            if t in fns:
                fns[t]["callers"].add(a)

    # hand-decoded edges for Ghidra-missed task bodies (raw bytes D6:92C3..93A5)
    manual = {
        "D6:92C3": ["D6:BB69", "D6:9DCA", "EA:A05C", "D6:8C59", "D7:BF9F", "D6:A165",
                    "D7:BFB1", "D6:9E0E", "D6:BBD8", "D6:B8A5"],
        "D6:9320": ["D7:BF9F", "D6:BB69", "D6:9DCA", "EA:9E5A", "D8:8000", "D6:BBD8",
                    "D8:80DA", "EA:9E55", "D6:9E0E", "D6:B913", "D7:BFB1"],
        "D6:93A6": ["EB:A192"],
    }
    for src, dsts in manual.items():
        s = from_logical(src)
        for d in dsts:
            t = from_logical(d)
            fns[s]["callees"].add(t)
            if t in fns:
                fns[t]["callers"].add(s)

    # --------------------------------------------------------------------
    # Reachability from roots (stop at high fan-in library functions)
    # --------------------------------------------------------------------
    LIB_FANIN = 12
    roots: dict[str, list[int]] = {}
    roots["init"] = [from_logical("EB:A192"), from_logical("E8:B851")]
    roots["power"] = [from_logical("EB:A1EC"), from_logical("EB:A24A")]
    roots["task2"] = [from_logical("D8:80DA"), from_logical("D8:8000")]
    for d in DISPATCHERS:
        roots[f"slot_{d.replace(':', '_')}"] = [from_logical(d)]
    roots["task1_misc"] = [from_logical(x) for x in ("D6:A165", "EA:A05C", "D6:B8A5")]
    isr_targets = set()
    for f in fns.values():
        if f["addr"].startswith("FF:") and 0xDF48 <= int(f["addr"][3:], 16) <= 0xE874:
            for t in f["callees"]:
                isr_targets.add(t)
    roots["isr"] = sorted(isr_targets)

    reach: dict[int, set[str]] = defaultdict(set)
    for rname, rlist in roots.items():
        seen = set()
        stack = [r for r in rlist if r in fns]
        while stack:
            a = stack.pop()
            if a in seen:
                continue
            seen.add(a)
            reach[a].add(rname)
            if len(fns[a]["callers"]) >= LIB_FANIN and a not in rlist:
                continue  # library: record but don't expand through
            for t in fns[a]["callees"]:
                if t in fns and not t >= 0x7FC000:
                    stack.append(t)

    # --------------------------------------------------------------------
    # Rule-based classification
    # --------------------------------------------------------------------
    src_names = {}
    names_file = OUT / "fixed_ff_names.json"
    if names_file.exists():
        src_names = json.loads(names_file.read_text())

    def classify(fp: dict) -> tuple[str, str, str]:
        la = fp["addr"]
        tag = la.replace(":", "_")
        if la in KNOWN:
            c, n = KNOWN[la]
            return c, n, "anchor"
        if la in src_names:
            c, n = src_names[la]
            return c, n, "src"
        if la in DISPATCHERS:
            return "sched", f"sched_slot_{tag}", "dispatcher"
        io_mods = Counter()
        for k, v in fp["io"].items():
            io_mods[k.split(":")[0]] += v
        nio = sum(io_mods.values())
        ncal = len(fp["callers"])
        size = fp["size"]
        r = reach.get(fp["ga"], set())
        # trivial / stubs
        if size <= 1 and fp["ret"] & {"RTC", "RTS"}:
            return "stub", f"stub_ret_{tag}", "size<=1"
        if fp["n_insn"] <= 3 and len(fp["callees"]) == 1 and not fp["ram_r"] and not fp["ram_w"] and nio == 0:
            t = next(iter(fp["callees"]))
            return "thunk", f"thunk_{tag}_to_{to_logical(t).replace(':', '_')}", "1 callee, <=3 insn"
        # pure accessors (no calls, touch one RAM location)
        rams = set(fp["ram_r"]) | set(fp["ram_w"])
        if not fp["callees"] and nio == 0 and len(rams) == 1 and fp["n_insn"] <= 6:
            v = next(iter(rams))
            kind = "set" if fp["ram_w"] else "get"
            return "accessor", f"{kind}_ram{v:04X}_{tag}", "single RAM var, no calls"
        if not fp["callees"] and nio == 0 and len(rams) <= 3 and fp["n_insn"] <= 10 and rams:
            kind = "set" if fp["ram_w"] and not fp["ram_r"] else ("get" if not fp["ram_w"] else "rmw")
            v = min(rams)
            return "accessor", f"{kind}_ram{v:04X}_{tag}", "few RAM vars, no calls"
        # hardware drivers
        if nio >= 2:
            mod, cnt = io_mods.most_common(1)[0]
            if mod not in ("mmc",) or cnt == nio:
                role = "isr" if "isr" in r and len(r) == 1 else "drv"
                return f"mcal_{mod}", f"{mod}_{role}_{tag}", f"io {dict(io_mods)}"
        # runtime-heavy math
        if fp["rt"].get("float", 0) >= 3:
            sub = "math"
        elif fp["gpage"].get(0x7F):
            sub = "cfg"  # reads 14C095 local configuration / fixed flash
        elif fp["gpage"].get(0x7D):
            sub = "tbl"  # reads PPAGE F4 far tables
        elif fp["rt"].get("switch"):
            sub = "sm"   # state machine / switch dispatch
        else:
            sub = "fn"
        # role from reachability
        if ncal >= LIB_FANIN:
            return "lib", f"lib_{sub}_{tag}", f"fan-in {ncal}"
        if "isr" in r and len(r) == 1:
            return "isr_body", f"isrb_{sub}_{tag}", "reached only from ISR wrappers"
        if r == {"init"}:
            return "init", f"init_{sub}_{tag}", "reached only from init"
        if r == {"power"}:
            return "power", f"pwr_{sub}_{tag}", "reached only from sleep/wake"
        slots = sorted(x for x in r if x.startswith("slot_"))
        if len(r) == 1 and slots:
            return "app", f"app_{sub}_{tag}", f"only {slots[0]}"
        if r == {"task2"}:
            return "app_fast", f"fast_{sub}_{tag}", "only task2"
        if len(r) > 1:
            return "shared", f"shr_{sub}_{tag}", "multi-root " + ",".join(sorted(r))[:60]
        return "unreached", f"unk_{sub}_{tag}", "no static path from roots"

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "pages").mkdir(exist_ok=True)
    out = []
    for a in sorted(fns):
        fp = fns[a]
        cat, nm, why = classify(fp)
        rec = {
            "addr": fp["addr"], "ghidra": f"0x{a:06X}", "ghidra_name": fp["name"],
            "size": fp["size"], "n_insn": fp["n_insn"], "category": cat, "name": nm,
            "rule": why, "callers": sorted(to_logical(x) for x in fp["callers"]),
            "callees": sorted(to_logical(x) for x in fp["callees"]),
            "io": dict(fp["io"].most_common(8)),
            "ram_r": [f"{k:04X}" for k, _ in fp["ram_r"].most_common(6)],
            "ram_w": [f"{k:04X}" for k, _ in fp["ram_w"].most_common(6)],
            "gpage": {f"{k:02X}": v for k, v in fp["gpage"].items()},
            "rt": dict(fp["rt"]), "osek": dict(fp["osek"]),
            "imm16": [f"{k:04X}" for k, _ in fp["imm16"].most_common(5)],
            "reach": sorted(reach.get(a, set())),
            "undisassembled": fp.get("undisassembled", False),
        }
        out.append(rec)
    (OUT / "fingerprints.json").write_text(json.dumps(out, indent=1))
    rules = {r["addr"]: {"name": r["name"], "category": r["category"], "rule": r["rule"]} for r in out}
    (OUT / "rules_names.json").write_text(json.dumps(rules, indent=1))

    # compact per-page text for LLM review
    by_page = defaultdict(list)
    for r in out:
        by_page[r["addr"][:2]].append(r)
    for pg, recs in by_page.items():
        lines = [f"# PPAGE {pg}: {len(recs)} functions. Fields: addr size ninsn cat name | callers | callees | io | ram_r | ram_w | gpage | rt | osek | imm16 | reach"]
        for r in recs:
            def j(x, n=8):
                return ",".join(x[:n]) + ("+" if len(x) > n else "")
            lines.append(
                f"{r['addr']} {r['size']} {r['n_insn']} {r['category']} {r['name']} | "
                f"C<{len(r['callers'])}>{j(r['callers'], 4)} | E>{j(r['callees'], 10)} | "
                f"io={','.join(f'{k}x{v}' for k, v in r['io'].items())} | r={j(r['ram_r'])} | w={j(r['ram_w'])} | "
                f"gp={r['gpage']} | rt={r['rt']} | os={r['osek']} | imm={j(r['imm16'])} | reach={j(r['reach'], 4)}")
        (OUT / "pages" / f"page_{pg}.txt").write_text("\n".join(lines) + "\n")

    cats = Counter(r["category"] for r in out)
    print(f"{len(out)} functions")
    for c, n in cats.most_common():
        print(f"  {c:14s} {n}")


if __name__ == "__main__":
    main()
