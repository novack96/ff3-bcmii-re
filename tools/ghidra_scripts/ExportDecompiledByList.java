// Export Ghidra decompiled C pseudocode for a TSV list of function addresses,
// configured for cleaner C output (`DecompileOptions`) and paired with a
// per-group `*_struct_hints.txt` report highlighting RAMHM=1 `DAT_7f4..7f7`
// aliases, contiguous global clusters, pointer+offset accesses, and cast counts.
//
// Usage:
//   -postScript ExportDecompiledByList.java <input_tsv> <output_dir> [--no-casts]
// Input TSV columns (no header): <group_name>\t<hex_ghidra_addr>\t<symbol_name>\t<logical_addr>
//@category BCMii

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class ExportDecompiledByList extends GhidraScript {

    private static final Pattern PAT_RAMHM_DAT = Pattern.compile("(?:\\bDAT_|\\b0x)7f([4-7][0-9a-fA-F]{3})\\b");
    private static final Pattern PAT_ANY_DAT   = Pattern.compile("(?:\\bDAT_|RAM,0x)([0-9a-fA-F]{6})\\b");
    private static final Pattern PAT_PTR_OFF   = Pattern.compile("\\*\\([^)]*\\)\\s*\\(\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*\\+\\s*(0x[0-9a-fA-F]+|\\d+)\\s*\\)");
    private static final Pattern PAT_CAST      = Pattern.compile("\\(\\s*(?:const\\s+|volatile\\s+)*(?:u?int(?:8|16|32|64)_t|byte|ushort|short|uint|int|ulong|long|char|void|undefined[1248]?)\\s*\\*?\\s*\\)");

    private static void writeStructHints(File hintsFile, String groupName,
                                         TreeSet<Integer> ramhmAddrs,
                                         TreeSet<Integer> allDats,
                                         Map<String, TreeSet<String>> ptrOffsets,
                                         Map<String, Integer> castCounts) throws Exception {
        try (BufferedWriter hw = new BufferedWriter(new FileWriter(hintsFile, StandardCharsets.UTF_8))) {
            hw.write("# Struct & Cast Analysis Hints - " + groupName + "\n\n");

            hw.write("## 1. RAMHM=1 Aliased Globals (DAT_7f4xxx..7f7xxx -> RAM 0x4xxx..0x7xxx / 0x0FCxxx..0x0FFxxx)\n");
            if (ramhmAddrs.isEmpty()) {
                hw.write("  (none)\n");
            } else {
                for (int local : ramhmAddrs) {
                    int phys = 0x0F8000 + local;
                    hw.write(String.format("  DAT_7f%04x -> local 0x%04X -> physical RAM 0x%06X\n",
                            local, local, phys));
                }
            }

            hw.write("\n## 2. Contiguous DAT_xxxxxx Global Clusters (>= 3 within 0x40 B)\n");
            List<Integer> sorted = new ArrayList<>(allDats);
            Collections.sort(sorted);
            int clusterStart = 0;
            int clusterCount = 0;
            int i = 0;
            while (i < sorted.size()) {
                int j = i;
                while (j + 1 < sorted.size() && (sorted.get(j + 1) - sorted.get(j)) <= 0x40) {
                    j++;
                }
                int len = j - i + 1;
                if (len >= 3) {
                    int first = sorted.get(i);
                    int last = sorted.get(j);
                    hw.write(String.format("  0x%06X..0x%06X (%d symbols, span 0x%X B)\n",
                            first, last, len, (last - first + 1)));
                    clusterCount++;
                }
                i = j + 1;
            }
            if (clusterCount == 0 && clusterStart == 0) {
                hw.write("  (none)\n");
            }

            hw.write("\n## 3. Repeated Pointer+Offset Accesses\n");
            int ptrShown = 0;
            for (Map.Entry<String, TreeSet<String>> pe : ptrOffsets.entrySet()) {
                if (pe.getValue().size() >= 2) {
                    hw.write("  " + pe.getKey() + " -> offsets " + pe.getValue() + "\n");
                    ptrShown++;
                }
            }
            if (ptrShown == 0) {
                hw.write("  (none)\n");
            }

            hw.write("\n## 4. Cast Density per Function\n");
            for (Map.Entry<String, Integer> ce : castCounts.entrySet()) {
                hw.write(String.format("  %-36s : %d casts\n", ce.getKey(), ce.getValue()));
            }
        }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("Expected args: <input_tsv> <output_dir> [--no-casts]");
        }
        File tsvFile = new File(args[0]);
        File outDir = new File(args[1]);
        boolean noCasts = (args.length >= 3 && "--no-casts".equals(args[2]));
        if (!outDir.exists() && !outDir.mkdirs()) {
            throw new IllegalStateException("Failed to create output dir: " + outDir);
        }

        Map<String, List<String[]>> groups = new LinkedHashMap<>();
        try (BufferedReader br = new BufferedReader(new FileReader(tsvFile, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split("\t");
                if (parts.length < 4) {
                    continue;
                }
                groups.computeIfAbsent(parts[0], k -> new ArrayList<>()).add(parts);
            }
        }

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        opts.setEliminateUnreachable(true);
        opts.setPredicate(true);
        opts.setInferConstantPointers(true);
        if (noCasts) {
            opts.setNoCastPrint(true);
        }
        ifc.setOptions(opts);
        ifc.openProgram(currentProgram);
        try {
            int totalOk = 0;
            int totalMissing = 0;
            for (Map.Entry<String, List<String[]>> entry : groups.entrySet()) {
                String groupName = entry.getKey();
                File outFile = new File(outDir, groupName + ".c");
                File hintsFile = new File(outDir, groupName + "_struct_hints.txt");

                TreeSet<Integer> ramhmAddrs = new TreeSet<>();
                TreeSet<Integer> allDats = new TreeSet<>();
                Map<String, TreeSet<String>> ptrOffsets = new TreeMap<>();
                Map<String, Integer> castCounts = new LinkedHashMap<>();

                try (BufferedWriter bw = new BufferedWriter(new FileWriter(outFile, StandardCharsets.UTF_8))) {
                    bw.write("// Ghidra Decompiled C Pseudocode - " + groupName + "\n");
                    bw.write("// Generated from BCMii_BV6N_14C094_AS by ExportDecompiledByList.java\n\n");
                    for (String[] row : entry.getValue()) {
                        String addrStr = row[1];
                        String symName = row[2];
                        String logAddr = row[3];
                        Address addr = toAddr(addrStr);
                        Function fn = getFunctionAt(addr);
                        if (fn == null) {
                            fn = getFunctionContaining(addr);
                        }
                        bw.write("// =====================================================================\n");
                        bw.write(String.format("// %s @ %s [%s]\n", symName, addrStr, logAddr));
                        bw.write("// =====================================================================\n");
                        if (fn == null) {
                            bw.write("// <no Ghidra function at address; inspect assembly listing directly>\n\n");
                            totalMissing++;
                            continue;
                        }
                        DecompileResults res = ifc.decompileFunction(fn, 45, monitor);
                        if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                            String cCode = res.getDecompiledFunction().getC();
                            bw.write(cCode);
                            bw.write("\n");
                            totalOk++;

                            Matcher mRam = PAT_RAMHM_DAT.matcher(cCode);
                            while (mRam.find()) {
                                ramhmAddrs.add(Integer.parseInt(mRam.group(1), 16));
                            }
                            Matcher mDat = PAT_ANY_DAT.matcher(cCode);
                            while (mDat.find()) {
                                allDats.add(Integer.parseInt(mDat.group(1), 16));
                            }
                            Matcher mPtr = PAT_PTR_OFF.matcher(cCode);
                            while (mPtr.find()) {
                                ptrOffsets.computeIfAbsent(mPtr.group(1), k -> new TreeSet<>()).add(mPtr.group(2));
                            }
                            int cCnt = 0;
                            Matcher mCast = PAT_CAST.matcher(cCode);
                            while (mCast.find()) {
                                cCnt++;
                            }
                            castCounts.put(symName + " [" + logAddr + "]", cCnt);
                        } else {
                            String err = (res != null) ? res.getErrorMessage() : "null result";
                            bw.write("// <decompilation failed: " + err + ">\n\n");
                            totalMissing++;
                        }
                    }
                }
                writeStructHints(hintsFile, groupName, ramhmAddrs, allDats, ptrOffsets, castCounts);
                println("Wrote " + outFile.getAbsolutePath() + " (" + entry.getValue().size() + " entries) + hints");
            }
            println("ExportDecompiledByList complete: ok=" + totalOk + ", missing/failed=" + totalMissing);
        } finally {
            ifc.dispose();
        }
    }
}
