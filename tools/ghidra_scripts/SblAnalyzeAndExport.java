// Configure Ford Focus MK3 BCMii Secondary Bootloader (BV6N-14C097-AC) memory map
// in MC9S12XEP768 (HCS12X) RAM, seed entry and call targets, run analysis, and export ASM/C.
//@category Automotive.BCMii

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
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
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class SblAnalyzeAndExport extends GhidraScript {

    private static final long SBL_START = 0x0FD000L; // logical 0x1000
    private static final long SBL_ENTRY = 0x0FD100L; // logical 0x1100 (VBF call = 0x00001100)
    private static final long SBL_END   = 0x0FEDE3L; // logical 0x2DE3
    private static final long SBL_LEN   = SBL_END - SBL_START + 1L; // 0x1DE4 (7652 bytes)

    private Address ramAddr(long offset) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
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

    private void setupMemoryAndContext(File rootDir) throws Exception {
        Memory mem = currentProgram.getMemory();
        Address start = ramAddr(SBL_START);
        Address end = ramAddr(SBL_END);

        MemoryBlock sblBlk = mem.getBlock(start);
        if (sblBlk == null || !mem.contains(start, end)) {
            for (MemoryBlock blk : mem.getBlocks()) {
                mem.removeBlock(blk, monitor);
            }
            File sblBin = new File(rootDir, "extracted/BV6N-14C097-AC/sbl_0x1000.bin");
            if (!sblBin.exists()) {
                throw new IllegalStateException("Missing SBL binary: " + sblBin.getAbsolutePath());
            }
            try (FileInputStream fis = new FileInputStream(sblBin)) {
                sblBlk = mem.createInitializedBlock("SBL_RAM", start, fis, SBL_LEN, monitor, false);
            }
        }
        sblBlk.setRead(true);
        sblBlk.setWrite(true);
        sblBlk.setExecute(true);

        // Set HCS12X banking/mode registers across SBL RAM range (0x0FD000..0x0FEDE3)
        ProgramContext ctx = currentProgram.getProgramContext();
        Register rpageReg = ctx.getRegister("RPAGE");
        Register ppageReg = ctx.getRegister("PPAGE");
        Register gpageReg = ctx.getRegister("GPAGE");
        Register xgateReg = ctx.getRegister("XGATE");

        if (rpageReg != null) {
            ctx.setRegisterValue(start, end, new RegisterValue(rpageReg, BigInteger.valueOf(0xFDL)));
        }
        if (ppageReg != null) {
            ctx.setRegisterValue(start, end, new RegisterValue(ppageReg, BigInteger.valueOf(0xFFL)));
        }
        if (gpageReg != null) {
            ctx.setRegisterValue(start, end, new RegisterValue(gpageReg, BigInteger.ZERO));
        }
        if (xgateReg != null) {
            ctx.setRegisterValue(start, end, new RegisterValue(xgateReg, BigInteger.ZERO));
        }

        // Uninitialized peripheral/RAM/ROM regions so references resolve cleanly
        ensureUninitializedBlock("IO_REGISTERS", 0x000000L, 0x0400L, true, false, true);
        ensureUninitializedBlock("RAM_FIXED_REST", 0x0FEDE4L, 0x121CL, true, true, false);
        ensureUninitializedBlock("BOOTLOADER_ROM", 0x7FEC00L, 0x1400L, false, true, false);
    }

    private Long mapLogicalSblTarget(int logicalAddr) {
        int a = logicalAddr & 0xFFFF;
        if (a >= 0x1100 && a <= 0x2DE3) {
            return 0x0FC000L + a;
        }
        return null;
    }

    private void seedAndAnalyze() throws Exception {
        SymbolTable symtab = currentProgram.getSymbolTable();
        Listing listing = currentProgram.getListing();
        Memory mem = currentProgram.getMemory();

        Address entryAddr = ramAddr(SBL_ENTRY);
        symtab.createLabel(entryAddr, "SBL_Entry", SourceType.USER_DEFINED);

        AddressSet seeds = new AddressSet();
        seeds.add(entryAddr);
        Set<Long> fnTargets = new LinkedHashSet<>();
        fnTargets.add(SBL_ENTRY);

        new DisassembleCommand(seeds, null, true).applyTo(currentProgram, monitor);

        AddressSet sblCodeRange = new AddressSet(ramAddr(SBL_ENTRY), ramAddr(SBL_END));
        for (int pass = 0; pass < 16; pass++) {
            AddressSet nextSeeds = new AddressSet();
            var instIter = listing.getInstructions(sblCodeRange, true);
            while (instIter.hasNext()) {
                Instruction inst = instIter.next();
                String mnem = inst.getMnemonicString();
                boolean isCall = mnem.equals("JSR") || mnem.equals("CALL") || mnem.equals("BSR");
                boolean isJump = mnem.equals("JMP");
                if (!isCall && !isJump) {
                    continue;
                }

                List<Long> candidateOffsets = new ArrayList<>();
                Address[] flows = inst.getFlows();
                if (flows != null) {
                    for (Address flow : flows) {
                        long off = flow.getOffset();
                        if (off >= SBL_ENTRY && off <= SBL_END) {
                            candidateOffsets.add(off);
                        }
                    }
                }

                int len = inst.getLength();
                byte[] ibytes = inst.getBytes();
                int op = ibytes[0] & 0xFF;
                if (op == 0x4A && len >= 4) {
                    int target16 = ((ibytes[1] & 0xFF) << 8) | (ibytes[2] & 0xFF);
                    int pg = ibytes[3] & 0xFF;
                    if (pg == 0xFD || pg == 0xFE || pg == 0xFF) {
                        Long mapped = mapLogicalSblTarget(target16);
                        if (mapped != null) {
                            candidateOffsets.add(mapped);
                        }
                    }
                } else if ((op == 0x16 || op == 0x06) && len >= 3) {
                    int target16 = ((ibytes[1] & 0xFF) << 8) | (ibytes[2] & 0xFF);
                    Long mapped = mapLogicalSblTarget(target16);
                    if (mapped != null) {
                        candidateOffsets.add(mapped);
                    }
                } else if (op == 0x07 && len >= 2) {
                    long targetOff = inst.getAddress().getOffset() + 2L + ibytes[1];
                    if (targetOff >= SBL_ENTRY && targetOff <= SBL_END) {
                        candidateOffsets.add(targetOff);
                    }
                }

                for (long targetGhidra : candidateOffsets) {
                    if (targetGhidra < SBL_ENTRY || targetGhidra > SBL_END) {
                        continue;
                    }
                    Address ta = ramAddr(targetGhidra);
                    if (mem.contains(ta) && mem.getBlock(ta).isExecute()) {
                        if (isCall) {
                            fnTargets.add(targetGhidra);
                        }
                        if (listing.getInstructionAt(ta) == null && listing.getDefinedDataAt(ta) == null) {
                            nextSeeds.add(ta);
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

        analyzeAll(currentProgram);

        for (long tg : fnTargets) {
            Address a = ramAddr(tg);
            if (listing.getInstructionAt(a) != null && currentProgram.getFunctionManager().getFunctionAt(a) == null) {
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
            }
        }
    }

    private String formatLogicalAddr(Address addr) {
        long off = addr.getOffset();
        if (off >= 0x0FD000L && off <= 0x0FFFFFL) {
            return String.format("RAM:%04X", 0x1000L + (off - 0x0FD000L));
        }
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

    private void writeAssemblyForSet(AddressSet set, File outFile, String title) throws Exception {
        Listing listing = currentProgram.getListing();
        SymbolTable symtab = currentProgram.getSymbolTable();
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(outFile, StandardCharsets.UTF_8))) {
            bw.write("; =====================================================================\n");
            bw.write("; " + title + "\n");
            bw.write("; Architecture: Freescale/NXP MC9S12XEP768 (HCS12X)\n");
            bw.write("; Format: <GhidraAddr> [<Logical>]  <RawBytes>  <Mnemonic & Operands>\n");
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

    private void exportOutputs(File disasmDir) throws Exception {
        disasmDir.mkdirs();

        AddressSet sblSet = new AddressSet(ramAddr(SBL_START), ramAddr(SBL_END));
        File asmFile = new File(disasmDir, "sbl_BV6N-14C097-AC.asm");
        writeAssemblyForSet(sblSet, asmFile,
                "BCMii Secondary Bootloader BV6N-14C097-AC (0x0FD000..0x0FEDE3 / RAM 0x1000..0x2DE3)");

        List<Function> allFuncs = new ArrayList<>();
        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        while (fit.hasNext()) {
            allFuncs.add(fit.next());
        }

        File cFile = new File(disasmDir, "sbl_BV6N-14C097-AC.c");
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(cFile, StandardCharsets.UTF_8))) {
            bw.write("// Ghidra Decompiled C Pseudocode - BCMii SBL BV6N-14C097-AC\n\n");
            for (Function fn : allFuncs) {
                long off = fn.getEntryPoint().getOffset();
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

        println(String.format("SBL export complete: %d functions -> %s, %s",
                allFuncs.size(), asmFile.getAbsolutePath(), cFile.getAbsolutePath()));
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File rootDir = (args.length > 0) ? new File(args[0]) : new File(System.getProperty("user.dir"));
        File disasmDir = new File(rootDir, "disasm");

        setupMemoryAndContext(rootDir);
        seedAndAnalyze();
        exportOutputs(disasmDir);
    }
}
