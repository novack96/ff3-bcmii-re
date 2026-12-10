// Load coalesced Ford Focus MK3 BCMii (MC9S12XEP768 / HCS12X) VBF blocks,
// configure banked/fixed memory and PPAGE context, run analysis, and export ASM/JSON/C.
//@category Automotive.BCMii

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class BcmVbfAnalyzeAndExport extends GhidraScript {

    private static class BlockSpec {
        String name;
        long ghidraAddr;
        long vbfAddr;
        int ppage;
        int length;
        int uniqueBytes;
        String binPath;
    }

    private Address ramAddr(long offset) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }

    private List<BlockSpec> readManifest(File manifestFile) throws IOException {
        List<BlockSpec> specs = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(manifestFile, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split("\t");
                if (parts.length < 7) {
                    continue;
                }
                BlockSpec spec = new BlockSpec();
                spec.name = parts[0];
                spec.ghidraAddr = Long.decode(parts[1]);
                spec.vbfAddr = Long.decode(parts[2]);
                spec.ppage = Integer.decode(parts[3]);
                spec.length = Integer.decode(parts[4]);
                spec.uniqueBytes = Integer.parseInt(parts[5]);
                spec.binPath = parts[6];
                specs.add(spec);
            }
        }
        return specs;
    }

    private void ensureUninitializedBlock(String name, long start, long size, boolean write, boolean execute, boolean isVolatile)
            throws Exception {
        Memory mem = currentProgram.getMemory();
        Address addr = ramAddr(start);
        MemoryBlock existing = mem.getBlock(addr);
        if (existing != null) {
            return;
        }
        MemoryBlock blk = mem.createUninitializedBlock(name, addr, size, false);
        blk.setRead(true);
        blk.setWrite(write);
        blk.setExecute(execute);
        blk.setVolatile(isVolatile);
    }

    private void setupMemoryAndContext(List<BlockSpec> specs) throws Exception {
        Memory mem = currentProgram.getMemory();
        // Remove initial BinaryLoader placeholder blocks so manifest controls exact layout
        for (MemoryBlock blk : mem.getBlocks()) {
            mem.removeBlock(blk, monitor);
        }

        ProgramContext ctx = currentProgram.getProgramContext();
        Register ppageReg = ctx.getRegister("PPAGE");
        Register xgateReg = ctx.getRegister("XGATE");

        for (BlockSpec spec : specs) {
            Address start = ramAddr(spec.ghidraAddr);
            Address end = ramAddr(spec.ghidraAddr + spec.length - 1);
            try (FileInputStream fis = new FileInputStream(spec.binPath)) {
                MemoryBlock blk = mem.createInitializedBlock(spec.name, start, fis, spec.length, monitor, false);
                boolean isFillOnly = spec.uniqueBytes <= 2;
                boolean isConfigData = (spec.vbfAddr >= 0x00FCB000L && spec.vbfAddr <= 0x00FCBFFFL)
                        || spec.name.equals("FLASH_PFF_ABF0");
                blk.setRead(true);
                blk.setWrite(false);
                blk.setExecute(!isFillOnly && !isConfigData);
            }
            if (ppageReg != null) {
                ctx.setRegisterValue(start, end, new RegisterValue(ppageReg, BigInteger.valueOf(spec.ppage)));
            }
            // Block at 0x00E18400 (0x784400) contains XGATE coprocessor routines
            if (xgateReg != null && spec.vbfAddr == 0x00E18400L) {
                ctx.setRegisterValue(start, end, new RegisterValue(xgateReg, BigInteger.ONE));
            }
        }

        // Standard MC9S12XEP768 hardware blocks (registers, D-Flash/EEPROM, 48KB RAM, Bootloader)
        ensureUninitializedBlock("IO_REGISTERS", 0x000000L, 0x0400L, true, false, true);
        ensureUninitializedBlock("RAM_PAGED", 0x0F4000L, 0xA000L, true, true, false);
        ensureUninitializedBlock("RAM_FIXED_FE", 0x0FE000L, 0x1000L, true, true, false);
        ensureUninitializedBlock("RAM_FIXED_FF", 0x0FF000L, 0x1000L, true, true, false);
        ensureUninitializedBlock("EEPROM_DFLASH_FIXED", 0x13FC00L, 0x0400L, true, false, false);
        ensureUninitializedBlock("BOOTLOADER_ROM", 0x7FEC00L, 0x1400L, false, true, false);
    }

    private long mapLogicalToGhidra(int logicalAddr, int currentPpage) {
        int a = logicalAddr & 0xFFFF;
        if (a >= 0xC000) {
            return 0x400000L | (0xFFL << 14) | (a & 0x3FFFL);
        }
        if (a >= 0x4000 && a <= 0x7FFF) {
            return 0x400000L | (0xFDL << 14) | (a & 0x3FFFL);
        }
        if (a >= 0x8000 && a <= 0xBFFF) {
            return 0x400000L | ((currentPpage & 0xFFL) << 14) | (a & 0x3FFFL);
        }
        return a;
    }

    private List<Map<String, Object>> seedVectorTrampolinesAndEntryPoints(List<BlockSpec> specs) throws Exception {
        Memory mem = currentProgram.getMemory();
        SymbolTable symtab = currentProgram.getSymbolTable();
        AddressSet seeds = new AddressSet();
        List<Map<String, Object>> vectors = new ArrayList<>();
        Set<Long> fnTargets = new LinkedHashSet<>();

        // 1. Parse 99 x 5-byte trampoline entries at 0x7FC000 (logical 0xC000..0xC1EE)
        long trampBase = 0x7FC000L;
        for (int i = 0; i < 99; i++) {
            long entryGhidra = trampBase + (i * 5L);
            Address entryAddr = ramAddr(entryGhidra);
            int op = mem.getByte(entryAddr) & 0xFF;
            int target16 = mem.getShort(entryAddr.add(1)) & 0xFFFF;
            long targetGhidra = mapLogicalToGhidra(target16, 0xFF);
            seeds.add(entryAddr);
            String trampName = String.format("VECT_TRAMP_%02d", i);
            symtab.createLabel(entryAddr, trampName, SourceType.USER_DEFINED);

            if (op == 0x06 && targetGhidra >= 0x7FC000L && targetGhidra < 0x800000L) {
                Address targetAddr = ramAddr(targetGhidra);
                seeds.add(targetAddr);
                fnTargets.add(targetGhidra);
                if (symtab.getPrimarySymbol(targetAddr) == null || symtab.getPrimarySymbol(targetAddr).getSource() == SourceType.DEFAULT) {
                    String isrName = (i <= 2 && target16 == 0xC24E)
                            ? "Reset_Entry"
                            : String.format("ISR_Vect%02d_%04X", i, target16);
                    symtab.createLabel(targetAddr, isrName, SourceType.USER_DEFINED);
                }
            }
            Map<String, Object> rec = new LinkedHashMap<>();
            rec.put("index", i);
            rec.put("logical_addr", String.format("0x%04X", 0xC000 + i * 5));
            rec.put("ghidra_addr", String.format("0x%06X", entryGhidra));
            rec.put("opcode", String.format("0x%02X", op));
            rec.put("target_logical", String.format("0x%04X", target16));
            rec.put("target_ghidra", String.format("0x%06X", targetGhidra));
            vectors.add(rec);
        }

        // 2. Application _Startup copy-down/BSS-clear at 0x7FC1F0, Reset_Init_Main at 0x7FC258,
        //    fixed lower flash 0x7F4000 (PPAGE 0xFD), and XGATE block at 0x784400 (PPAGE 0xE1)
        Address startupAddr = ramAddr(0x7FC1F0L);
        symtab.createLabel(startupAddr, "_Startup_CopyDown", SourceType.USER_DEFINED);
        seeds.add(startupAddr);
        fnTargets.add(0x7FC1F0L);

        Address resetInitAddr = ramAddr(0x7FC258L);
        symtab.createLabel(resetInitAddr, "Reset_Init_Main", SourceType.USER_DEFINED);
        seeds.add(resetInitAddr);
        fnTargets.add(0x7FC258L);

        seeds.add(ramAddr(0x7F4000L));
        fnTargets.add(0x7F4000L);

        Address xgateStart = ramAddr(0x784400L);
        if (mem.contains(xgateStart)) {
            symtab.createLabel(xgateStart, "XGATE_Code_Start", SourceType.USER_DEFINED);
            seeds.add(xgateStart);
            fnTargets.add(0x784400L);
        }

        // 3. Initial sweep from entry seeds
        new DisassembleCommand(seeds, null, true).applyTo(currentProgram, monitor);

        // 4. Iteratively follow disassembled CALL (0x4A), JSR (0x16), JMP (0x06), and BSR (0x07) targets
        //    plus seed any valid 0x4A <addr16> <ppage> across executable blocks until convergence.
        Listing listing = currentProgram.getListing();
        for (int pass = 0; pass < 6; pass++) {
            AddressSet nextSeeds = new AddressSet();
            var instIter = listing.getInstructions(true);
            while (instIter.hasNext()) {
                Instruction inst = instIter.next();
                String mnem = inst.getMnemonicString();
                if (!mnem.equals("CALL") && !mnem.equals("JSR") && !mnem.equals("JMP")) {
                    continue;
                }
                int len = inst.getLength();
                byte[] ibytes = inst.getBytes();
                long callerOff = inst.getAddress().getOffset();
                int callerPpage = (callerOff >= 0x400000L && callerOff <= 0x7FFFFFL)
                        ? (int) ((callerOff - 0x400000L) >> 14) : 0xFF;

                Long targetGhidra = null;
                boolean isCallOrJsr = mnem.equals("CALL") || mnem.equals("JSR");
                if ((ibytes[0] & 0xFF) == 0x4A && len >= 4) {
                    int target16 = ((ibytes[1] & 0xFF) << 8) | (ibytes[2] & 0xFF);
                    int pg = ibytes[3] & 0xFF;
                    if (pg >= 0xD4 && pg <= 0xFF) {
                        targetGhidra = mapLogicalToGhidra(target16, pg);
                    }
                } else if (((ibytes[0] & 0xFF) == 0x16 || (ibytes[0] & 0xFF) == 0x06) && len >= 3) {
                    int target16 = ((ibytes[1] & 0xFF) << 8) | (ibytes[2] & 0xFF);
                    if (target16 >= 0x4000) {
                        targetGhidra = mapLogicalToGhidra(target16, callerPpage);
                    }
                }
                if (targetGhidra != null) {
                    Address ta = ramAddr(targetGhidra);
                    if (mem.contains(ta) && mem.getBlock(ta).isExecute()) {
                        if (isCallOrJsr) {
                            fnTargets.add(targetGhidra);
                        }
                        if (listing.getInstructionAt(ta) == null && listing.getDefinedDataAt(ta) == null) {
                            nextSeeds.add(ta);
                        }
                    }
                }
            }

            // On pass 0 also scan raw CALL opcodes (0x4A addr16 ppage) in executable blocks
            if (pass == 0) {
                for (BlockSpec spec : specs) {
                    if (spec.uniqueBytes <= 2 || spec.vbfAddr == 0x00E18400L
                            || (spec.vbfAddr >= 0x00FCB000L && spec.vbfAddr <= 0x00FCBFFFL)) {
                        continue;
                    }
                    MemoryBlock blk = mem.getBlock(ramAddr(spec.ghidraAddr));
                    if (blk == null || !blk.isExecute()) {
                        continue;
                    }
                    byte[] buf = new byte[spec.length];
                    blk.getBytes(ramAddr(spec.ghidraAddr), buf);
                    for (int off = 0; off + 3 < buf.length; off++) {
                        if ((buf[off] & 0xFF) == 0x4A) {
                            int target16 = ((buf[off + 1] & 0xFF) << 8) | (buf[off + 2] & 0xFF);
                            int pg = buf[off + 3] & 0xFF;
                            if (target16 >= 0x8000 && target16 <= 0xBFFF && pg >= 0xD4 && pg <= 0xFF) {
                                long tg = mapLogicalToGhidra(target16, pg);
                                Address ta = ramAddr(tg);
                                if (mem.contains(ta) && mem.getBlock(ta).isExecute()) {
                                    int tbyte = mem.getByte(ta) & 0xFF;
                                    if (tbyte != 0x3F && tbyte != 0xFF) {
                                        fnTargets.add(tg);
                                        if (listing.getInstructionAt(ta) == null && listing.getDefinedDataAt(ta) == null) {
                                            nextSeeds.add(ta);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (nextSeeds.isEmpty()) {
                break;
            }
            new DisassembleCommand(nextSeeds, null, true).applyTo(currentProgram, monitor);
        }

        for (long tg : fnTargets) {
            Address a = ramAddr(tg);
            if (listing.getInstructionAt(a) != null && currentProgram.getFunctionManager().getFunctionAt(a) == null) {
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
            }
        }

        // 5. Mark known ASCII string & local config block
        Address hwStr = ramAddr(0x7FCBE0L); // 0x00FF8BE0 -> 0x7FCBE0
        if (mem.contains(hwStr)) {
            DataUtilities.createData(currentProgram, hwStr, new StringDataType(), -1,
                    DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
        }

        // Run Ghidra full auto-analysis
        analyzeAll(currentProgram);

        // Ensure all discovered function entry points that have instructions become Functions
        for (long tg : fnTargets) {
            Address a = ramAddr(tg);
            if (listing.getInstructionAt(a) != null && currentProgram.getFunctionManager().getFunctionAt(a) == null) {
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
            }
        }

        return vectors;
    }

    private String formatLogicalAddr(Address addr) {
        long off = addr.getOffset();
        if (off >= 0x400000L && off <= 0x7FFFFFL) {
            int ppage = (int) ((off - 0x400000L) >> 14);
            int inPage = (int) (off & 0x3FFFL);
            if (ppage == 0xFF) {
                return String.format("FF:%04X", 0xC000 + inPage);
            } else if (ppage == 0xFD) {
                return String.format("FD:%04X", 0x4000 + inPage);
            }
            return String.format("%02X:%04X", ppage, 0x8000 + inPage);
        }
        return String.format("--:%04X", off & 0xFFFF);
    }

    private String jsonEscape(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append("\"");
        return sb.toString();
    }

    private void writeAssemblyForSet(AddressSet set, File outFile, String title) throws Exception {
        Listing listing = currentProgram.getListing();
        SymbolTable symtab = currentProgram.getSymbolTable();
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(outFile, StandardCharsets.UTF_8))) {
            bw.write("; =====================================================================\n");
            bw.write("; " + title + "\n");
            bw.write("; Architecture: Freescale/NXP MC9S12XEP768 (HCS12X / XGATE)\n");
            bw.write("; Format: <GhidraAddr> [<PPAGE:Logical>]  <RawBytes>  <Mnemonic & Operands>\n");
            bw.write("; =====================================================================\n\n");

            var cuIter = listing.getCodeUnits(set, true);
            while (cuIter.hasNext()) {
                CodeUnit cu = cuIter.next();
                Address addr = cu.getMinAddress();
                Function fn = currentProgram.getFunctionManager().getFunctionAt(addr);
                if (fn != null) {
                    bw.write("\n; ---------------------------------------------------------------------\n");
                    bw.write(String.format("; FUNCTION %s @ 0x%06X [%s]\n",
                            fn.getName(), addr.getOffset(), formatLogicalAddr(addr)));
                    bw.write("; ---------------------------------------------------------------------\n");
                }
                Symbol[] syms = symtab.getSymbols(addr);
                if (syms != null && syms.length > 0) {
                    for (Symbol sym : syms) {
                        if (fn == null || !sym.getName().equals(fn.getName())) {
                            bw.write(sym.getName() + ":\n");
                        }
                    }
                }

                byte[] bytes = new byte[cu.getLength()];
                try {
                    cu.getBytes(bytes, 0);
                } catch (Exception ignored) {
                }
                StringBuilder hexBytes = new StringBuilder();
                for (int i = 0; i < Math.min(bytes.length, 8); i++) {
                    hexBytes.append(String.format("%02X ", bytes[i] & 0xFF));
                }

                String text;
                if (cu instanceof Instruction) {
                    Instruction inst = (Instruction) cu;
                    text = inst.toString();
                } else if (cu instanceof Data) {
                    Data d = (Data) cu;
                    if (d.isDefined()) {
                        text = ".db " + d.getDefaultValueRepresentation();
                    } else {
                        text = String.format(".byte 0x%02X", bytes.length > 0 ? (bytes[0] & 0xFF) : 0);
                    }
                } else {
                    text = cu.toString();
                }

                String eol = cu.getComment(CodeUnit.EOL_COMMENT);
                String eolStr = (eol != null && !eol.isEmpty()) ? "  ; " + eol.replace("\n", " ") : "";
                bw.write(String.format("0x%06X [%s]  %-24s  %s%s\n",
                        addr.getOffset(), formatLogicalAddr(addr), hexBytes.toString().trim(), text, eolStr));
            }
        }
    }

    private void exportAll(File disasmDir, List<BlockSpec> specs, List<Map<String, Object>> vectors) throws Exception {
        disasmDir.mkdirs();
        File pagesDir = new File(disasmDir, "pages");
        pagesDir.mkdirs();

        // Group specs by PPAGE
        Map<Integer, AddressSet> byPage = new TreeMap<>();
        AddressSet allFlash = new AddressSet();
        for (BlockSpec spec : specs) {
            if (spec.uniqueBytes <= 2) {
                continue;
            }
            Address start = ramAddr(spec.ghidraAddr);
            Address end = ramAddr(spec.ghidraAddr + spec.length - 1);
            byPage.computeIfAbsent(spec.ppage, k -> new AddressSet()).add(start, end);
            allFlash.add(start, end);
        }

        // Fixed upper flash 0xFF (0xC000..0xEBFF)
        if (byPage.containsKey(0xFF)) {
            writeAssemblyForSet(byPage.get(0xFF), new File(disasmDir, "fixed_FF_C000.asm"),
                    "BCMii Fixed Upper Flash PPAGE 0xFF (0xC000..0xEBFF)");
        }
        // Per-page files
        for (Map.Entry<Integer, AddressSet> entry : byPage.entrySet()) {
            int ppage = entry.getKey();
            String fname = String.format("page_%02X.asm", ppage);
            writeAssemblyForSet(entry.getValue(), new File(pagesDir, fname),
                    String.format("BCMii Flash PPAGE 0x%02X", ppage));
        }
        // Full combined assembly
        writeAssemblyForSet(allFlash, new File(disasmDir, "BV6N-14C094-AS_full.asm"),
                "BCMii BV6N-14C094-AS Full Disassembly");

        // Vectors JSON
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(new File(disasmDir, "vectors.json"), StandardCharsets.UTF_8))) {
            bw.write("[\n");
            for (int i = 0; i < vectors.size(); i++) {
                Map<String, Object> v = vectors.get(i);
                bw.write("  {");
                int k = 0;
                for (Map.Entry<String, Object> e : v.entrySet()) {
                    if (k++ > 0) bw.write(", ");
                    bw.write(jsonEscape(e.getKey()) + ": ");
                    if (e.getValue() instanceof Number) bw.write(e.getValue().toString());
                    else bw.write(jsonEscape(String.valueOf(e.getValue())));
                }
                bw.write("}" + (i + 1 < vectors.size() ? "," : "") + "\n");
            }
            bw.write("]\n");
        }

        // Functions JSON
        List<Function> allFuncs = new ArrayList<>();
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        while (fit.hasNext()) {
            allFuncs.add(fit.next());
        }
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(new File(disasmDir, "functions.json"), StandardCharsets.UTF_8))) {
            bw.write("[\n");
            for (int i = 0; i < allFuncs.size(); i++) {
                Function fn = allFuncs.get(i);
                Address entry = fn.getEntryPoint();
                long size = fn.getBody().getNumAddresses();
                Set<Function> callers = fn.getCallingFunctions(monitor);
                Set<Function> callees = fn.getCalledFunctions(monitor);
                bw.write("  {");
                bw.write("\"name\": " + jsonEscape(fn.getName()) + ", ");
                bw.write("\"ghidra_addr\": " + jsonEscape(String.format("0x%06X", entry.getOffset())) + ", ");
                bw.write("\"logical_addr\": " + jsonEscape(formatLogicalAddr(entry)) + ", ");
                bw.write("\"size\": " + size + ", ");
                bw.write("\"callers\": " + callers.size() + ", ");
                bw.write("\"callees\": " + callees.size());
                bw.write("}" + (i + 1 < allFuncs.size() ? "," : "") + "\n");
            }
            bw.write("]\n");
        }

        // Strings JSON
        List<String[]> foundStrings = new ArrayList<>();
        var dataIter = currentProgram.getListing().getDefinedData(true);
        while (dataIter.hasNext()) {
            Data d = dataIter.next();
            if (d.hasStringValue()) {
                Object val = d.getValue();
                if (val != null) {
                    foundStrings.add(new String[]{
                            String.format("0x%06X", d.getMinAddress().getOffset()),
                            formatLogicalAddr(d.getMinAddress()),
                            val.toString()
                    });
                }
            }
        }
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(new File(disasmDir, "strings.json"), StandardCharsets.UTF_8))) {
            bw.write("[\n");
            for (int i = 0; i < foundStrings.size(); i++) {
                String[] rec = foundStrings.get(i);
                bw.write("  {\"ghidra_addr\": " + jsonEscape(rec[0])
                        + ", \"logical_addr\": " + jsonEscape(rec[1])
                        + ", \"value\": " + jsonEscape(rec[2]) + "}"
                        + (i + 1 < foundStrings.size() ? "," : "") + "\n");
            }
            bw.write("]\n");
        }

        // Decompile fixed flash (0xFF) + XGATE (0x784400) functions
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(new File(disasmDir, "decompiled_fixed.c"), StandardCharsets.UTF_8))) {
            bw.write("// Ghidra Decompiled C Pseudocode - BCMii Fixed Upper Flash (PPAGE 0xFF) & XGATE\n\n");
            for (Function fn : allFuncs) {
                long off = fn.getEntryPoint().getOffset();
                boolean inFixedFF = (off >= 0x7FC000L && off <= 0x7FEBFFL);
                boolean inXgate = (off >= 0x784400L && off <= 0x784936L);
                if (!inFixedFF && !inXgate) {
                    continue;
                }
                DecompileResults res = ifc.decompileFunction(fn, 30, monitor);
                bw.write(String.format("// %s @ 0x%06X [%s]\n",
                        fn.getName(), off, formatLogicalAddr(fn.getEntryPoint())));
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    bw.write(res.getDecompiledFunction().getC());
                } else {
                    bw.write("// <decompilation failed>\n");
                }
                bw.write("\n");
            }
        } finally {
            ifc.dispose();
        }

        println(String.format("Export complete: %d vectors, %d functions, %d strings -> %s",
                vectors.size(), allFuncs.size(), foundStrings.size(), disasmDir.getAbsolutePath()));
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File rootDir = (args.length > 0) ? new File(args[0]) : new File(System.getProperty("user.dir"));
        File manifestFile = new File(rootDir, "extracted/ghidra_blocks.tsv");
        File disasmDir = new File(rootDir, "disasm");

        if (!manifestFile.exists()) {
            throw new IllegalStateException("Missing manifest: " + manifestFile.getAbsolutePath());
        }

        List<BlockSpec> specs = readManifest(manifestFile);
        println("Loaded manifest entries: " + specs.size());
        setupMemoryAndContext(specs);
        List<Map<String, Object>> vectors = seedVectorTrampolinesAndEntryPoints(specs);
        exportAll(disasmDir, specs, vectors);
    }
}
