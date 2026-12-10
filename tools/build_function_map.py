#!/usr/bin/env python3
"""Merge verified anchors, src/ fixed-flash names, hardware I/O fingerprints,
call-graph roles, and page-cluster taxonomy into a complete 3,305-function
classification & rename map for BCMii BV6N-14C094-AS.

Inputs : extracted/classification/fingerprints.json
         extracted/classification/fixed_ff_names.json
         src/bcm_isr_wrappers.c
Outputs: disasm/function_map.json
         disasm/function_map_summary.json
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from body_app_features import BODY_APP_MODULES, STATELESS_INIT_STUBS

ROOT = Path(__file__).resolve().parents[1]
CLS_DIR = ROOT / "extracted" / "classification"

# Verified high-value anchors (strictly backed by direct disassembly inspection)
VERIFIED_ANCHORS: dict[str, tuple[str, str, str, str]] = {
    # addr: (new_name, subsystem, role, evidence)
    "D6:93A6": ("app_main", "entry", "entry", "Called by Reset_Init_Main (FF:C266); calls hw_init_early + StartOS"),
    "D6:92BE": ("os_idle_hook", "os", "idle", "Called in StartOS idle loop (FF:D7F2); INCW 0x451E"),
    "D6:92C3": ("task1_extended_10ms", "os", "task", "OSEK Task 1 entry (0xFF:CC16); WaitEvent/ClearEvent + sched_main_timeslice"),
    "D6:9320": ("task2_basic_fast", "os", "task", "OSEK Task 2 entry (0xFF:CC19); MPU toggle + task2_fast_dispatch + TerminateTask"),
    "D6:8C59": ("sched_main_timeslice", "sched", "dispatcher", "Task 1 main ECU lifecycle & 11-slot time-slice scheduler (power mode 0x36AB)"),
    "D6:A165": ("bist_task1_dispatcher", "bist", "dispatcher", "Task 1 periodic BIST switcher (ALU/reg/RAM/Flash self-tests)"),
    "D6:A1CA": ("bist_cpu_alu_test", "bist", "selftest", "CPU ALU/CCR flag self-test (0x55+0x55/0xAA checks)"),
    "D6:93AF": ("lib_crc16_table", "lib", "crc", "Table-driven CRC-16 using ROM table at 0xFF:CCAA"),
    "D6:BB69": ("os_trace_start", "os", "trace", "Task execution timing/trace begin hook"),
    "D6:BBD8": ("os_trace_end", "os", "trace", "Task execution timing/trace end hook"),
    "D6:9DCA": ("sched_pre_tick_hook", "sched", "hook", "Called before Task 1/Task 2 bodies"),
    "D6:9E0E": ("sched_post_tick_hook", "sched", "hook", "Called after Task 1/Task 2 bodies"),
    "D6:B8A5": ("sched_task1_wdg_check", "sched", "watchdog", "Task 1 end-of-cycle watchdog/monitor hook"),
    "D6:B913": ("sched_task2_wdg_check", "sched", "watchdog", "Task 2 end-of-cycle watchdog/monitor hook"),
    "D7:BF36": ("diag_fault_log_report", "diag_dtc", "logger", "Central runtime/BIST/XGATE fault reporting helper"),
    "D7:BF9F": ("os_stack_mon_enter", "os", "monitor", "Stack/runtime monitor begin (0x7143/0x7144)"),
    "D7:BFB1": ("os_stack_mon_exit", "os", "monitor", "Stack/runtime monitor end (0x7143/0x7144)"),
    "D7:BFEB": ("power_wakeup_source_set", "power", "wakeup", "Records wakeup source index into 0x44FF[] from CAN/SCI/PortJ/IRQ ISRs"),
    "EA:A05C": ("task1_snapshot_out", "sched", "ipc", "Task 1 GetResource(1) inter-task RAM snapshot (0x59B8..CF -> 0x599E..B6)"),
    "D8:8000": ("task2_snapshot_in", "sched", "ipc", "Task 2 GetResource(1) inter-task RAM snapshot (0x59A4.. -> 0x7A0B..)"),
    "E8:B851": ("sched_app_modules_init", "sched", "init_dispatch", "Invokes 75 body-application module Init() routines on startup"),
    "E8:AF7E": ("sched_hal_slot_0", "sched", "dispatcher", "Periodic HAL slot called by sched_main_timeslice"),
    "E8:B035": ("sched_hal_slot_1", "sched", "dispatcher", "Periodic HAL slot called by sched_main_timeslice"),
    "E8:B063": ("sched_hal_slot_2", "sched", "dispatcher", "Periodic HAL slot called by sched_main_timeslice"),
    "E8:BA14": ("sched_app_slot_0_early", "sched", "dispatcher", "Periodic app feature slot 0 (6 callees)"),
    "E8:BA2D": ("sched_app_slot_1", "sched", "dispatcher", "Periodic app feature slot 1 (17 callees)"),
    "E8:BA72": ("sched_app_slot_2", "sched", "dispatcher", "Periodic app feature slot 2 (22 callees)"),
    "E8:BACB": ("sched_app_slot_3", "sched", "dispatcher", "Periodic app feature slot 3 (6 callees)"),
    "E8:BAE4": ("sched_app_slot_4", "sched", "dispatcher", "Periodic app feature slot 4 (1 callee)"),
    "E8:BAE9": ("sched_app_slot_5", "sched", "dispatcher", "Periodic app feature slot 5 (5 callees)"),
    "E8:BAFE": ("sched_app_slot_6", "sched", "dispatcher", "Periodic app feature slot 6 (13 callees)"),
    "E8:BB33": ("sched_app_slot_7", "sched", "dispatcher", "Periodic app feature slot 7 (2 callees)"),
    "E8:BB3C": ("sched_app_slot_8", "sched", "dispatcher", "Periodic app feature slot 8 (3 callees)"),
    "FD:91A4": ("sched_mw_init_early", "sched", "init_dispatch", "Middleware early init called by sched_main_timeslice"),
    "FD:91AD": ("sched_mw_tick_early", "sched", "dispatcher", "Middleware early periodic tick called by sched_main_timeslice"),
    "FD:93D2": ("sched_com_init", "sched", "init_dispatch", "Comms/Signal/Diag middleware init (calls F6/F9/FD/EB)"),
    "FD:9417": ("sched_com_tick", "sched", "dispatcher", "Comms/Signal/Diag middleware main tick (calls FC/F9/FB/FD/F6/F8)"),
    "FD:9499": ("sched_com_slot_0", "sched", "dispatcher", "Comms/Signal slot 0 -> F6:B4CD"),
    "FD:949E": ("sched_com_slot_1", "sched", "dispatcher", "Comms/Signal slot 1 -> F6:B4CE"),
    "FD:94A3": ("sched_com_slot_2", "sched", "dispatcher", "Comms/Signal slot 2 -> F6:B4CF"),
    "FD:94A8": ("sched_com_slot_3", "sched", "dispatcher", "Comms/Signal slot 3 -> F6:B4D0, F8:AD66, F8:B6F8"),
    "FD:94B5": ("sched_com_slot_4", "sched", "dispatcher", "Comms/Signal slot 4 -> F6:B5F6, F8:B09C"),
    "FD:94BE": ("sched_com_slot_5", "sched", "dispatcher", "Comms/Signal slot 5 -> F6:B6F9"),
    "FD:94C3": ("sched_com_slot_6", "sched", "dispatcher", "Comms/Signal slot 6 -> F6:B6FE"),
    "FD:821A": ("lib_memset_far", "lib", "memory", "Far memset utility (used by StartOS to fill Task 1 stack with 0x55)"),
    "EB:A192": ("hw_init_early", "init", "hw_init", "Early MCU/CRG/MPU/IRQ init called by app_main before StartOS"),
    "EB:A1EC": ("power_enter_sleep", "power", "sleep", "ECU low-power sleep entry sequence"),
    "EB:A24A": ("power_wakeup_reinit", "power", "wakeup", "ECU wakeup peripheral re-initialization sequence"),
    "EB:A29C": ("isr_trap_bgnd", "isr", "trap", "Shared BGND debug trap target for 35 unused/XGATE-routed ISR wrappers"),
    "EA:9DDE": ("xgate_init_routing", "mcal_xgate", "init", "Configures XGVBR=0x7FDC, XGISP74/31, INT_CFDATA routing, XGMCTL=0xFBC1"),
    "EA:9E5F": ("mpu_init", "mcal_mpu", "init", "Initializes MC9S12XEP768 MPU descriptors (0x0119..0x011F)"),
    "EA:9E55": ("mpu_desc_enable", "mcal_mpu", "ctrl", "BSET 0x0119, 0x80 (re-enables MPU after Task 2)"),
    "EA:9E5A": ("mpu_desc_disable", "mcal_mpu", "ctrl", "BCLR 0x0119, 0x80 (disables MPU for Task 2)"),
    "EA:98AB": ("sci_lin_channel_sm", "mcal_sci_lin", "isr_dispatch", "Common SCI/LIN channel state machine called by SCI0..SCI5 ISRs"),
    "E8:8812": ("can_xgate_offload_cb", "com_can", "isr_cb", "Common CAN0/1/2 XGATE software-trigger callback (called via E9:A5BE)"),
    "E8:8DE7": ("can_error_cb", "com_can", "isr_cb", "Common CAN0/1/2 error handler (called via E9:AC39)"),
    "E8:94F7": ("sci_lin_desc_cb", "com_lin", "isr_cb", "Common SCI/LIN descriptor callback (called via E9:AA8E with GPAGE=0x7D)"),
    "E8:9CA8": ("xgate_atd_read_shared", "mcal_atd", "reader", "Reads 25 filtered ADC channels from shared XGATE RAM 0x7C06..0x7C36 under XGSEM"),
    "E8:ABE2": ("crg_rti_isr_cb", "mcal_crg", "isr_cb", "Clears CRGFLG.RTIF (0x37=0x80) and updates RTI counter"),
    "EB:B0C4": ("pit_channel_dispatch", "mcal_pit", "isr_cb", "Common PIT0..5 channel timeout dispatcher"),
    "EB:A661": ("crg_pll_init", "mcal_crg", "init", "CRG clock/PLL early initialization"),
    "EB:A6B9": ("crg_clock_mode_cfg", "mcal_crg", "ctrl", "CRG clock mode/divider configuration"),
    "EB:A83E": ("crg_scm_fault_cb", "mcal_crg", "isr_cb", "Clears CRGFLG.SCMIF (0x37|=0x02), logs 0x283D"),
    "EB:A859": ("crg_pll_lock_cb", "mcal_crg", "isr_cb", "Clears CRGFLG.LOCKIF (0x37|=0x10), logs 0x283E"),
    "EB:A812": ("crg_force_cop_reset", "mcal_crg", "reset", "Writes 0x3FFF=0x55, COPCTL=0x07, ARMCOP=0x00 to force COP reset"),
    "EB:B341": ("flash_ftm_cmd_exec", "mcal_flash", "driver", "FTM Flash/D-Flash command launch (FSTAT 0x0106 / FCCOB 0x010A)"),
    "F6:B40E": ("com_sig_bitflag_set", "com_can", "lib", "GPAGE-addressed bitflag setter (312 callers across COM/signal layer)"),
    "F6:B428": ("com_sig_state_helper", "com_can", "lib", "High fan-in signal/COM helper (156 callers)"),
    "F8:B736": ("diag_com_helper_b736", "diag_com", "lib", "High fan-in F6/F7/F8 core helper (156 callers)"),
    "F8:B888": ("diag_com_helper_b888", "diag_com", "lib", "High fan-in F6/F7/F8 core helper (157 callers)"),
    "D6:9C17": ("sys_core_helper_9c17", "sys_core", "lib", "High fan-in core utility (156 callers; atomic test-and-clear bit helper)"),
    "EE:B597": ("diag_boot_rom_call_ed34", "diag_uds", "boot_if", "References Bootloader ROM 0xED34"),
}

# Coarse page-level subsystem defaults (only used when no stronger per-function evidence exists)
PAGE_DEFAULT_SUBSYSTEM: dict[str, tuple[str, str]] = {
    "D4": ("sys_core", "sys_d4"),
    "D5": ("com_diag", "com_d5"),
    "D6": ("sys_core", "sys_d6"),
    "D7": ("body_app", "app_d7"),
    "D8": ("body_app", "app_d8"),
    "D9": ("body_app", "app_d9"),
    "DA": ("body_app", "app_da"),
    "DB": ("body_app", "app_db"),
    "DC": ("body_app", "app_dc"),
    "DD": ("body_app", "app_dd"),
    "DE": ("body_app", "app_de"),
    "DF": ("body_app", "app_df"),
    "E0": ("body_app", "app_e0"),
    "E1": ("body_app", "app_e1"),
    "E2": ("body_app", "app_e2"),
    "E3": ("body_app", "app_e3"),
    "E4": ("body_app", "app_e4"),
    "E5": ("body_app", "app_e5"),
    "E6": ("body_app", "app_e6"),
    "E7": ("body_app", "app_e7"),
    "E8": ("hal_mcal", "hal_e8"),
    "E9": ("com_hal", "com_e9"),
    "EA": ("hal_mcal", "hal_ea"),
    "EB": ("hal_mcal", "hal_eb"),
    "EC": ("diag_com", "diag_ec"),
    "ED": ("diag_com", "diag_ed"),
    "EE": ("diag_com", "diag_ee"),
    "EF": ("diag_com", "diag_ef"),
    "F4": ("nvm_cfg", "tbl_f4"),
    "F5": ("com_sig", "sig_f5"),
    "F6": ("com_sig", "sig_f6"),
    "F7": ("com_sig", "sig_f7"),
    "F8": ("com_sig", "sig_f8"),
    "F9": ("com_cfg", "cfg_f9"),
    "FA": ("com_cfg", "cfg_fa"),
    "FB": ("com_cfg", "cfg_fb"),
    "FC": ("nvm_cfg", "cfg_fc"),
    "FD": ("mw_util", "mw_fd"),
    "FF": ("os", "ff"),
    "--": ("io_stub", "io"),
}


def load_isr_body_map() -> dict[str, tuple[str, str]]:
    """Extract EB:xxxx ISR body names directly from src/bcm_isr_wrappers.c."""
    out: dict[str, tuple[str, str]] = {}
    text = (ROOT / "src" / "bcm_isr_wrappers.c").read_text()
    for m in re.finditer(r"DEFINE_ISR_WRAPPER\((\w+),\s*(\w+),\s*(0x7[0-9A-F]{5}),\s*(0x[0-9A-F]{4})u?\)", text):
        wname, _orig, _waddr, eb = m.groups()
        eb_la = f"EB:{eb[2:].upper()}"
        if eb_la == "EB:A29C":
            continue
        bname = wname.replace("isr_", "isrb_", 1)
        out[eb_la] = (bname, f"Cat-1 ISR body invoked by {wname}")
    return out


def main() -> None:
    fps = json.loads((CLS_DIR / "fingerprints.json").read_text())
    fixed_names: dict[str, list[str]] = json.loads((CLS_DIR / "fixed_ff_names.json").read_text())
    isr_bodies = load_isr_body_map()

    fp_by_addr = {r["addr"]: r for r in fps}

    # Direct callees of E8:B851 (75 app init functions) and E8:BA14..BB3C (periodic app entries)
    app_init_set = set(fp_by_addr["E8:B851"]["callees"]) if "E8:B851" in fp_by_addr else set()
    app_slot_map: dict[str, str] = {}
    for slot_idx, slot_addr in enumerate([
        "E8:BA14", "E8:BA2D", "E8:BA72", "E8:BACB", "E8:BAE4", "E8:BAE9", "E8:BAFE", "E8:BB33", "E8:BB3C"
    ]):
        if slot_addr in fp_by_addr:
            for c in fp_by_addr[slot_addr]["callees"]:
                app_slot_map.setdefault(c, f"slot{slot_idx}")

    com_init_set = set(fp_by_addr["FD:93D2"]["callees"]) if "FD:93D2" in fp_by_addr else set()
    com_tick_set: set[str] = set()
    for s in ("FD:9417", "FD:9499", "FD:949E", "FD:94A3", "FD:94A8", "FD:94B5", "FD:94BE", "FD:94C3"):
        if s in fp_by_addr:
            com_tick_set.update(fp_by_addr[s]["callees"])

    # Build body_app feature anchor & module-membership maps from tools/body_app_features.py
    BODY_STOP_FUNCS = {
        "D7:BF36", "D7:BF9F", "D7:BFB1", "D7:BFEB", "D6:9C17", "D6:9CC9",
        "D6:BB69", "D6:BBD8", "D5:8000", "FD:821A", "FD:8138", "FD:816F",
        "E8:B851", "E8:BA14", "E8:BA2D", "E8:BA72", "E8:BACB", "E8:BAE4",
        "E8:BAE9", "E8:BAFE", "E8:BB33", "E8:BB3C", "D8:8000",
    }
    BODY_PAGES = {"D6", "D7", "D8", "D9", "DA", "DB", "DC", "DD", "DE", "DF", "E0", "E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8"}

    body_named: dict[str, tuple[str, dict, str]] = {}   # addr -> (exact_name, mod_dict, desc)
    body_member: dict[str, dict] = {}                    # addr -> mod_dict
    mod_priv_rams: dict[str, set[int]] = defaultdict(set)

    # First pass: seed explicit named functions, tick, init, extra_funcs, and their call trees
    for mod in BODY_APP_MODULES:
        seeds = set(mod.get("named", {}).keys()) | set(mod.get("extra_funcs", []))
        if mod.get("tick"):
            seeds.add(mod["tick"])
        if mod.get("init"):
            seeds.add(mod["init"])
        for a, (nm, desc) in mod.get("named", {}).items():
            body_named[a] = (nm, mod, desc)
        # BFS over body_app pages
        stack = list(seeds)
        visited: set[str] = set()
        while stack:
            u = stack.pop()
            if u in visited or u not in fp_by_addr or u in BODY_STOP_FUNCS:
                continue
            pg_u = u.split(":")[0]
            if pg_u not in BODY_PAGES:
                continue
            if u in VERIFIED_ANCHORS or u in fixed_names or u in isr_bodies:
                continue
            visited.add(u)
            body_member.setdefault(u, mod)
            for rv in fp_by_addr[u].get("ram_r", []) + fp_by_addr[u].get("ram_w", []):
                iv = int(rv, 16)
                if 0x5A00 <= iv <= 0x6D3F:
                    mod_priv_rams[mod["id"]].add(iv)
            for c in fp_by_addr[u].get("callees", []):
                if c not in visited and c not in BODY_STOP_FUNCS and c.split(":")[0] in BODY_PAGES:
                    if c not in VERIFIED_ANCHORS and c not in fixed_names and c not in isr_bodies:
                        stack.append(c)

    # Second pass: assign remaining unreached/orphan functions on D7..E7 sharing private RAM 0x5A00..0x6D3F
    mod_by_id = {m["id"]: m for m in BODY_APP_MODULES}
    for r in fps:
        la = r["addr"]
        pg = la.split(":")[0]
        if la in body_member or la in STATELESS_INIT_STUBS or la in VERIFIED_ANCHORS or la in fixed_names or la in isr_bodies:
            continue
        if pg not in {"D7", "D8", "D9", "DA", "DB", "DC", "DD", "DE", "DF", "E0", "E1", "E2", "E3", "E4", "E5", "E6", "E7"}:
            continue
        pr = {int(x, 16) for x in r.get("ram_r", []) + r.get("ram_w", []) if 0x5A00 <= int(x, 16) <= 0x6D3F}
        if not pr:
            continue
        best_id = max(mod_priv_rams, key=lambda mid: len(mod_priv_rams[mid] & pr))
        if len(mod_priv_rams[best_id] & pr) > 0:
            body_member[la] = mod_by_id[best_id]

    used_names: Counter[str] = Counter()
    results = []

    for r in fps:
        la = r["addr"]
        pg, off = la.split(":")
        tag = f"{pg}_{off}"
        cat_raw = r["category"]
        io_mods = Counter()
        for k, v in r["io"].items():
            io_mods[k.split(":")[0]] += v

        # Priority 1: Verified anchors
        if la in VERIFIED_ANCHORS:
            nm, sub, role, ev = VERIFIED_ANCHORS[la]
            conf = "verified"
        # Priority 1b: Instruction-verified body_app feature anchors
        elif la in body_named:
            nm, mod, desc = body_named[la]
            sub = "body_app"
            if la == mod.get("tick"):
                role = f"module_tick_{app_slot_map[la]}" if la in app_slot_map else ("task2_fast" if mod["id"] == "T2" else "feature_tick")
            elif la == mod.get("init"):
                role = "module_init"
            else:
                role = "task2_fast" if mod["id"] == "T2" else "feature_core"
            conf = mod.get("conf", "verified")
            ev = f"[{mod['id']}:{mod['group']}] {desc} | {mod['evidence']}"
        # Priority 1c: Empty 6-byte stateless module init stubs in E8:B851
        elif la in STATELESS_INIT_STUBS:
            nm, ev = STATELESS_INIT_STUBS[la]
            sub = "body_app"
            role = "module_init"
            conf = "verified"
        # Priority 2: Verified fixed-flash / XGATE names from src/
        elif la in fixed_names:
            sub, nm = fixed_names[la]
            role = sub
            conf = "verified"
            ev = "Reconstructed in src/ (docs/fixed_upper_flash_re.md)"
        # Priority 3: Verified Cat-1 ISR body target in PPAGE 0xEB
        elif la in isr_bodies:
            nm, ev = isr_bodies[la]
            sub = "isr"
            role = "isr_body"
            conf = "verified"
        # Priority 3b: Helper functions belonging to an identified body_app feature module
        elif la in body_member:
            mod = body_member[la]
            sub = "body_app"
            if r["rt"].get("float", 0) >= 3:
                struct = "math"
            elif r["gpage"].get("7F"):
                struct = "cfg"
            elif r["rt"].get("switch"):
                struct = "sm"
            elif cat_raw == "accessor":
                struct = "acc"
            else:
                struct = "fn"
            nm = f"{mod['prefix']}_{struct}_{tag}"
            role = "task2_fast" if mod["id"] == "T2" else ("accessor" if cat_raw == "accessor" else "feature_helper")
            conf = "observed"
            ev = f"[{mod['id']}:{mod['group']}] Helper of {mod['title']} ({mod['tick']})"
        # Priority 4: App module Init() called directly by E8:B851
        elif la in app_init_set:
            sub = "body_app"
            role = "module_init"
            nm = f"app_mod_init_{tag}"
            conf = "observed"
            ev = "Called directly by sched_app_modules_init (E8:B851)"
        # Priority 5: App module Periodic Tick called directly by E8:BA14..BB3C
        elif la in app_slot_map:
            sub = "body_app"
            role = f"module_tick_{app_slot_map[la]}"
            nm = f"app_mod_{app_slot_map[la]}_{tag}"
            conf = "observed"
            ev = f"Called directly by E8 periodic dispatcher ({app_slot_map[la]})"
        # Priority 6: Comms/Diag middleware Init/Tick called by FD:93D2 / FD:9417..94C3
        elif la in com_init_set:
            sub = "com_sig" if pg in ("F5", "F6", "F7", "F8") else "mw_util"
            role = "mw_init"
            nm = f"com_init_{tag}"
            conf = "observed"
            ev = "Called directly by sched_com_init (FD:93D2)"
        elif la in com_tick_set:
            sub = "com_sig" if pg in ("F5", "F6", "F7", "F8") else "mw_util"
            role = "mw_tick"
            nm = f"com_tick_{tag}"
            conf = "observed"
            ev = "Called directly by sched_com_tick / sched_com_slot_* (FD:9417..94C3)"
        # Priority 7: Direct hardware peripheral drivers (verified non-indexed IO accesses)
        elif cat_raw.startswith("mcal_") and cat_raw != "mcal_mmc":
            sub = cat_raw
            mod = cat_raw.replace("mcal_", "")
            role = "isr_drv" if r["reach"] == ["isr"] else "hw_drv"
            nm = f"{mod}_{'isr' if role == 'isr_drv' else 'drv'}_{tag}"
            conf = "observed"
            ev = f"Direct IO accesses: {', '.join(f'{k}x{v}' for k, v in r['io'].items())}"
        # Priority 8: Trivial stubs, thunks, pure RAM accessors
        elif cat_raw == "stub":
            sub, pfx = PAGE_DEFAULT_SUBSYSTEM.get(pg, ("unk", "unk"))
            role = "stub"
            nm = f"stub_ret_{tag}"
            conf = "observed"
            ev = "Single-instruction RTC/RTS stub"
        elif cat_raw == "thunk":
            sub, pfx = PAGE_DEFAULT_SUBSYSTEM.get(pg, ("unk", "unk"))
            role = "thunk"
            tgt = r["callees"][0].replace(":", "_") if r["callees"] else "ext"
            nm = f"thunk_{tag}_to_{tgt}"
            conf = "observed"
            ev = f"Tail-jump/call thunk to {r['callees'][0] if r['callees'] else 'external'}"
        elif cat_raw == "accessor":
            sub, pfx = PAGE_DEFAULT_SUBSYSTEM.get(pg, ("unk", "unk"))
            role = "accessor"
            nm = r["name"]  # already get_ramXXXX_PP_ADDR / set_ramXXXX_PP_ADDR / rmw_...
            conf = "observed"
            ev = f"Pure RAM accessor (r={r['ram_r'][:3]}, w={r['ram_w'][:3]})"
        # Priority 9: Power / ISR-only / Task2-fast / High-fan-in lib / Structural role + page cluster
        else:
            def_sub, def_pfx = PAGE_DEFAULT_SUBSYSTEM.get(pg, ("unk", "unk"))
            # Structural suffix from real opcode evidence
            if r["rt"].get("float", 0) >= 3:
                struct = "math"
            elif r["gpage"].get("7F"):
                struct = "cfg"
            elif r["gpage"].get("7D"):
                struct = "tbl"
            elif r["rt"].get("switch"):
                struct = "sm"
            else:
                struct = "fn"

            if len(r["callers"]) >= 12:
                sub = "lib" if def_sub not in ("com_sig", "diag_com", "hal_mcal") else def_sub
                role = "lib"
                nm = f"lib_{def_pfx}_{struct}_{tag}"
                conf = "observed"
                ev = f"High fan-in ({len(r['callers'])} callers)"
            elif r["reach"] == ["power"]:
                sub = "power"
                role = "power"
                nm = f"pwr_{struct}_{tag}"
                conf = "observed"
                ev = "Reached exclusively from sleep/wakeup (EB:A1EC/EB:A24A)"
            elif r["reach"] == ["isr"]:
                sub = "isr"
                role = "isr_helper"
                nm = f"isrb_{struct}_{tag}"
                conf = "observed"
                ev = "Reached exclusively from Cat-1 ISR wrappers"
            elif r["reach"] == ["task2"]:
                sub = "body_app"
                role = "task2_fast"
                nm = f"fast_{struct}_{tag}"
                conf = "observed"
                ev = "Reached exclusively from Task 2 fast dispatcher (D8:80DA)"
            elif r["reach"] == ["init"]:
                sub = def_sub
                role = "init_helper"
                nm = f"{def_pfx}_init_{struct}_{tag}"
                conf = "observed"
                ev = "Reached exclusively from init chain (EB:A192/E8:B851)"
            elif r["reach"]:
                sub = def_sub
                role = "reachable"
                nm = f"{def_pfx}_{struct}_{tag}"
                conf = "observed" if struct != "fn" else "inferred"
                ev = f"Reachable from {', '.join(r['reach'][:3])}"
            else:
                sub = def_sub
                role = "unreached_static"
                nm = f"{def_pfx}_{struct}_{tag}"
                conf = "inferred"
                ev = "Page-cluster classification (no direct static call path; may be indirect/CALL_IND)"

        # Guarantee unique identifier
        used_names[nm] += 1
        if used_names[nm] > 1:
            nm = f"{nm}_{tag}"

        results.append({
            "ghidra_addr": r["ghidra"],
            "logical_addr": la,
            "old_name": r["ghidra_name"],
            "new_name": nm,
            "subsystem": sub,
            "role": role,
            "confidence": conf,
            "size": r["size"],
            "callers": len(r["callers"]),
            "callees": len(r["callees"]),
            "evidence": ev,
        })

    (ROOT / "disasm" / "function_map.json").write_text(json.dumps(results, indent=1))

    # Summary stats
    sub_cnt = Counter(x["subsystem"] for x in results)
    conf_cnt = Counter(x["confidence"] for x in results)
    role_cnt = Counter(x["role"] for x in results)
    summary = {
        "total_functions": len(results),
        "unique_names": len({x["new_name"] for x in results}),
        "by_confidence": dict(conf_cnt.most_common()),
        "by_subsystem": dict(sub_cnt.most_common()),
        "by_role": dict(role_cnt.most_common()),
    }
    (ROOT / "disasm" / "function_map_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
