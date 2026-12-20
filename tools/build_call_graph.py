#!/usr/bin/env python3
"""Build top-down BCMii call graph hierarchy from disasm/BV6N-14C094-AS_full.asm.

Outputs:
  - disasm/call_graph.json        (machine-readable call graph, depths, workstreams)
  - docs/call_graph_hierarchy.md  (human-readable top-down call hierarchy from app_main)
"""

from __future__ import annotations

import json
import pathlib
import re
from collections import Counter, defaultdict, deque

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
FMAP_PATH = ROOT_DIR / "disasm" / "function_map.json"
ASM_PATH = ROOT_DIR / "disasm" / "BV6N-14C094-AS_full.asm"
OUT_JSON = ROOT_DIR / "disasm" / "call_graph.json"
OUT_MD = ROOT_DIR / "docs" / "call_graph_hierarchy.md"

# Confirmed indirect / table / switch dispatch edges documented in docs/feature_map.md
# and docs/boot_and_vectors.md (not directly visible to linear disassembly).
CONFIRMED_INDIRECT_EDGES: dict[str, list[str]] = {
    "StartOS": ["os_idle_hook", "task1_extended_10ms", "task2_basic_fast"],
    "task1_extended_10ms": [
        "SetRelAlarm",
        "GetResource",
        "task1_snapshot_out",
        "ReleaseResource",
        "sched_main_timeslice",
        "bist_task1_dispatcher",
    ],
    "task2_basic_fast": [
        "GetResource",
        "task2_snapshot_in",
        "ReleaseResource",
        "safety_task2_main",
        "TerminateTask",
    ],
    "sched_main_timeslice": [
        "sched_app_modules_init",
        "sched_app_slot_0",
        "sched_app_slot_1",
        "sched_app_slot_2",
        "sched_app_slot_3",
        "sched_app_slot_4",
        "sched_app_slot_5",
        "sched_app_slot_6",
        "sched_app_slot_7",
        "sched_app_slot_8",
        "sched_hal_slot_0",
        "sched_hal_slot_1",
        "sched_hal_slot_2",
        "sched_com_init",
        "sched_com_tick",
        "sched_com_slot_0",
        "sched_com_slot_1",
        "sched_com_slot_2",
        "sched_com_slot_3",
        "sched_com_slot_4",
        "sched_com_slot_5",
        "sched_com_slot_6",
    ],
}


def load_functions() -> tuple[dict[int, dict], dict[str, int]]:
    fmap = json.loads(FMAP_PATH.read_text(encoding="utf-8"))
    by_addr: dict[int, dict] = {}
    by_name: dict[str, int] = {}
    for entry in fmap:
        addr = int(entry["ghidra_addr"], 16)
        by_addr[addr] = entry
        by_name[entry["new_name"]] = addr
    return by_addr, by_name


def parse_direct_edges(by_addr: dict[int, dict]) -> dict[int, list[int]]:
    edges: dict[int, list[int]] = defaultdict(list)
    cur: int | None = None
    fn_re = re.compile(r"^; FUNCTION .*?@ 0x([0-9A-Fa-f]+)")
    call_re = re.compile(r";\s*(?:far call|call|jump)\s+0x([0-9A-Fa-f]{6})")

    with ASM_PATH.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("; FUNCTION "):
                m = fn_re.match(line)
                cur = int(m.group(1), 16) if m else None
                continue
            if cur is None or not line.startswith("0x"):
                continue
            m = call_re.search(line)
            if not m:
                continue
            tgt = int(m.group(1), 16)
            if tgt != cur and tgt in by_addr and tgt not in edges[cur]:
                edges[cur].append(tgt)
    return edges


def add_indirect_edges(
    edges: dict[int, list[int]], by_name: dict[str, int]
) -> set[tuple[int, int]]:
    indirect_set: set[tuple[int, int]] = set()
    for src_name, targets in CONFIRMED_INDIRECT_EDGES.items():
        if src_name not in by_name:
            continue
        u = by_name[src_name]
        for tgt_name in targets:
            if tgt_name not in by_name:
                continue
            v = by_name[tgt_name]
            if v not in edges[u]:
                edges[u].append(v)
                indirect_set.add((u, v))
    return indirect_set


def bfs_from(root: int, edges: dict[int, list[int]]) -> tuple[dict[int, int], dict[int, int | None]]:
    dist: dict[int, int] = {root: 0}
    parent: dict[int, int | None] = {root: None}
    q: deque[int] = deque([root])
    while q:
        u = q.popleft()
        for v in edges.get(u, []):
            if v not in dist:
                dist[v] = dist[u] + 1
                parent[v] = u
                q.append(v)
    return dist, parent


def classify_backbone_group(addr: int, meta: dict, dist: dict[int, int], parent: dict[int, int | None], by_addr: dict[int, dict]) -> str | None:
    """Assign Depth 0..4 non-fixed-FF backbone functions to parallel analysis groups."""
    if addr not in dist or dist[addr] > 4:
        return None
    # Fixed PPAGE 0xFF (0x7FC000..0x7FEBFF) is already reconstructed in src/
    if 0x7FC000 <= addr <= 0x7FEBFF:
        return "already_in_src_fixed_ff"
    name = meta["new_name"]
    sub = meta["subsystem"]
    if name in ("app_main", "hw_init_early", "mpu_init") or sub in ("mcal_crg", "hal_mcal", "mcal_mpu"):
        return "group1_boot_hw_init"
    if name in ("os_idle_hook", "task1_extended_10ms", "task1_snapshot_out", "sched_main_timeslice", "bist_task1_dispatcher") or sub in ("bist", "sys_core", "diag_dtc") or name.startswith("sched_hal_slot_"):
        return "group2_task1_sched_bist"
    if name in ("task2_basic_fast", "task2_snapshot_in", "safety_task2_main") or sub == "body_app":
        return "group3_task2_safety"
    if name.startswith("sched_app_") or name.startswith("sched_com_") or sub in ("sched", "lib", "mw_util"):
        return "group4_app_com_dispatchers"
    return "group2_task1_sched_bist"


def render_tree_lines(
    u: int,
    edges: dict[int, list[int]],
    by_addr: dict[int, dict],
    indirect_set: set[tuple[int, int]],
    max_depth: int,
    prefix: str = "",
    is_last: bool = True,
    depth: int = 0,
    visited: set[int] | None = None,
) -> list[str]:
    if visited is None:
        visited = set()
    meta = by_addr[u]
    connector = "" if depth == 0 else ("└─ " if is_last else "├─ ")
    reconstructed = " [in src/]" if (0x7FC000 <= u <= 0x7FEBFF) else ""
    callees = edges.get(u, [])
    line = (
        f"{prefix}{connector}{meta['new_name']} "
        f"(`{meta['logical_addr']}` / `0x{u:06X}`, `{meta['subsystem']}`){reconstructed}"
    )
    if u in visited:
        return [line + " *(see above)*"]
    visited.add(u)
    out = [line]
    if depth >= max_depth:
        if callees:
            child_prefix = prefix + ("   " if is_last else "│  ")
            out.append(f"{child_prefix}└─ *({len(callees)} callees omitted at depth {depth + 1}+)*")
        return out

    child_prefix = "" if depth == 0 else prefix + ("   " if is_last else "│  ")
    for idx, v in enumerate(callees):
        last_child = idx == len(callees) - 1
        tag = " *(indirect/table)*" if (u, v) in indirect_set else ""
        sub_lines = render_tree_lines(
            v, edges, by_addr, indirect_set, max_depth, child_prefix, last_child, depth + 1, visited
        )
        if tag and sub_lines:
            sub_lines[0] = sub_lines[0] + tag
        out.extend(sub_lines)
    return out


def main() -> None:
    by_addr, by_name = load_functions()
    edges = parse_direct_edges(by_addr)
    indirect_set = add_indirect_edges(edges, by_name)

    app_main = by_name["app_main"]
    dist, parent = bfs_from(app_main, edges)

    # Reverse callers
    callers: dict[int, list[int]] = defaultdict(list)
    for u, vs in edges.items():
        for v in vs:
            callers[v].append(u)

    # Backbone groups (Depth 0..4)
    groups: dict[str, list[int]] = defaultdict(list)
    for addr in sorted(dist, key=lambda a: (dist[a], a)):
        g = classify_backbone_group(addr, by_addr[addr], dist, parent, by_addr)
        if g:
            groups[g].append(addr)

    # Save JSON
    nodes_out = []
    for addr in sorted(dist, key=lambda a: (dist[a], a)):
        m = by_addr[addr]
        nodes_out.append(
            {
                "ghidra_addr": f"0x{addr:06X}",
                "logical_addr": m["logical_addr"],
                "name": m["new_name"],
                "subsystem": m["subsystem"],
                "role": m["role"],
                "depth": dist[addr],
                "parent": f"0x{parent[addr]:06X}" if parent[addr] is not None else None,
                "backbone_group": classify_backbone_group(addr, m, dist, parent, by_addr),
                "callees": [f"0x{v:06X}" for v in edges.get(addr, [])],
                "callers_count": len(callers.get(addr, [])),
                "in_fixed_src": 0x7FC000 <= addr <= 0x7FEBFF,
            }
        )

    payload = {
        "root": "app_main",
        "root_addr": f"0x{app_main:06X}",
        "total_functions": len(by_addr),
        "reachable_from_app_main": len(dist),
        "depth_histogram": {str(k): v for k, v in sorted(Counter(dist.values()).items())},
        "subsystem_histogram": dict(Counter(by_addr[a]["subsystem"] for a in dist).most_common()),
        "backbone_groups": {
            g: [
                {
                    "ghidra_addr": f"0x{a:06X}",
                    "logical_addr": by_addr[a]["logical_addr"],
                    "name": by_addr[a]["new_name"],
                    "subsystem": by_addr[a]["subsystem"],
                    "depth": dist[a],
                }
                for a in addrs
            ]
            for g, addrs in sorted(groups.items())
        },
        "nodes": nodes_out,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    # Build Markdown documentation
    md: list[str] = [
        "# BCMii Top-Down Call Graph Hierarchy (`BV6N-14C094-AS`)",
        "",
        "Generated from [BV6N-14C094-AS_full.asm](../disasm/BV6N-14C094-AS_full.asm) and [function_map.json](../disasm/function_map.json) via [build_call_graph.py](../tools/build_call_graph.py). Machine-readable graph: [call_graph.json](../disasm/call_graph.json).",
        "",
        "## 1. Reachability Summary (from `app_main` `D6:93A6`)",
        "",
        f"- **Total functions in BCMii image**: `{len(by_addr)}`",
        f"- **Reachable top-down from `app_main` (`0x7593A6`) + OSEK Task 0/1/2 + `sched_main_timeslice` slots**: `{len(dist)}`",
        f"- **Remaining functions (`{len(by_addr) - len(dist)}`)**: Category-1 ISR bodies (`PPAGE 0xEB`), indirect ROM table / `_CALL_IND` targets (`PPAGE 0xEC..0xFC` UDS/SIGCFG/COM/NVM), and XGATE coprocessor (`E1:8400`).",
        "",
        "### Depth Distribution from `app_main`",
        "",
        "| Depth | Count | Layer |",
        "| :---: | ---: | :--- |",
    ]
    layer_desc = {
        0: "`app_main` (`D6:93A6`)",
        1: "`hw_init_early` (`EB:A192`) + `StartOS` (`FF:D721`)",
        2: "CRG/HAL/MPU init + OSEK OS init + Task 0/1/2 entry points",
        3: "`sched_main_timeslice`, `bist_task1_dispatcher`, `safety_task2_main`, snapshots, CRG/HAL helpers",
        4: "App/HAL/COM slot dispatchers (`E8:B851..BB3C`, `E8:AF7E..B063`, `FD:93D2..94C3`), Task 2 ASIL safety sub-modules, BIST/sys_core helpers",
        5: "75 `body_app` module inits, 74 `body_app` periodic tick entries, comms/HAL slot entries",
        6: "Feature core helpers, COM signal accessors, middleware utilities",
        7: "Low-level signal/config/runtime leaf helpers",
        8: "Deep leaf helpers",
        9: "Deepest leaf helpers",
    }
    for d, cnt in sorted(Counter(dist.values()).items()):
        md.append(f"| {d} | {cnt} | {layer_desc.get(d, 'Leaf helpers')} |")

    md.extend(
        [
            "",
            "## 2. Top-Down Execution Backbone Hierarchy (Depth 0–4)",
            "",
            "Pre-`main` hardware reset chain (already reconstructed in [bcm_startup.c](../src/bcm_startup.c)):",
            "`Reset_Entry` (`FF:C24E`) → `Reset_Init_Main` (`FF:C258`) → `_Startup_CopyDown` (`FF:C1F0`) → `app_main` (`D6:93A6`).",
            "",
            "```text",
        ]
    )
    md.extend(render_tree_lines(app_main, edges, by_addr, indirect_set, max_depth=4))
    md.append("```")

    md.extend(
        [
            "",
            "## 3. Delegation Workstreams (Depth 0–4 Non-Fixed-Flash Backbone)",
            "",
            "Functions in `PPAGE 0xFF` (`0x7FC000..0x7FEBFF`) are already reconstructed as human-friendly C99 in `src/` (`bcm_startup.c`, `bcm_osek_rtos.c`, `bcm_cw_runtime.c`, `bcm_isr_wrappers.c`). The remaining Depth 0–4 backbone functions are partitioned into 4 independent analysis groups for parallel reconstruction:",
            "",
        ]
    )

    group_titles = {
        "group1_boot_hw_init": ("Group 1: Boot, Early Hardware, CRG/PLL & MPU Init", "src/bcm_hw_init.c"),
        "group2_task1_sched_bist": ("Group 2: Task 1, Main Timeslice Scheduler, HAL Slots & BIST", "src/bcm_scheduler_task1.c"),
        "group3_task2_safety": ("Group 3: Task 2 Fast Safety Partition (ASIL Monitor & Snapshot)", "src/bcm_task2_safety.c"),
        "group4_app_com_dispatchers": ("Group 4: App Module Init/Tick & Comms Slot Dispatchers", "src/bcm_app_com_dispatch.c"),
    }
    for gkey, (title, target_c) in group_titles.items():
        addrs = groups.get(gkey, [])
        md.append(f"### {title} → `{target_c}` ({len(addrs)} functions)")
        md.append("")
        md.append("| Depth | Ghidra Addr | Logical | Symbol | Subsystem | Callees |")
        md.append("| :---: | :--- | :--- | :--- | :--- | ---: |")
        for a in addrs:
            m = by_addr[a]
            md.append(
                f"| {dist[a]} | `0x{a:06X}` | `{m['logical_addr']}` | `{m['new_name']}` | `{m['subsystem']}` | {len(edges.get(a, []))} |"
            )
        md.append("")

    md.extend(
        [
            "## 4. Depth 5 Overview (Next Tier Down: Application & Comms Modules)",
            "",
            "Depth 5 contains the `200` module-level entry points invoked by the Group 4 dispatchers:",
            "- `sched_app_modules_init` (`E8:B851`) → 75 `body_app` module `*_init` routines",
            "- `sched_app_slot_0..8` (`E8:BA14..BB3C`) → 74 `body_app` periodic `*_tick` / `*_sm` routines",
            "- `sched_com_init` / `sched_com_tick` / `sched_com_slot_0..6` (`FD:93D2..94C3`) → comms/signal/diagnostic stack entries",
            "",
            "Full adjacency lists for all `1,168` reachable functions (Depth 0–9) are stored in [call_graph.json](../disasm/call_graph.json).",
            "",
        ]
    )

    OUT_MD.write_text("\n".join(md), encoding="utf-8")
    print(f"Wrote {OUT_JSON} ({len(nodes_out)} nodes)")
    print(f"Wrote {OUT_MD}")
    for gkey in sorted(groups):
        print(f"  {gkey}: {len(groups[gkey])} functions")


if __name__ == "__main__":
    main()
