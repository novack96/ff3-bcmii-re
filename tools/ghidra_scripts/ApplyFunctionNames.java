// ApplyFunctionNames.java
// Ghidra headless script: applies classified function names and plate comments
// from disasm/function_map.json to the BCMii_BV6N_14C094_AS program.
//
// Usage:
//   JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless \
//     ./ghidra_proj BCMii_BV6N_14C094_AS \
//     -process FLASH_PFF_8000.bin -noanalysis \
//     -scriptPath ./tools/ghidra_scripts \
//     -postScript ApplyFunctionNames.java ./disasm/function_map.json
//
//@category BCMii

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class ApplyFunctionNames extends GhidraScript {

    private static final Pattern OBJ_PAT = Pattern.compile("\\{([^{}]+)\\}");
    private static final Pattern FIELD_PAT = Pattern.compile("\"([^\"]+)\"\\s*:\\s*\"([^\"]*)\"");

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String mapPath = (args.length > 0)
            ? args[0]
            : "disasm/function_map.json";

        String json = new String(Files.readAllBytes(Paths.get(mapPath)), "UTF-8");
        Matcher om = OBJ_PAT.matcher(json);

        int renamed = 0;
        int missing = 0;

        while (om.find()) {
            String body = om.group(1);
            String addrStr = null, newName = null, subsystem = null, role = null, conf = null, ev = null;
            Matcher fm = FIELD_PAT.matcher(body);
            while (fm.find()) {
                String k = fm.group(1);
                String v = fm.group(2);
                switch (k) {
                    case "ghidra_addr": addrStr = v; break;
                    case "new_name":    newName = v; break;
                    case "subsystem":   subsystem = v; break;
                    case "role":        role = v; break;
                    case "confidence":  conf = v; break;
                    case "evidence":    ev = v; break;
                    default: break;
                }
            }
            if (addrStr == null || newName == null) {
                continue;
            }
            Address addr = toAddr(addrStr);
            Function fn = getFunctionAt(addr);
            if (fn == null) {
                missing++;
                continue;
            }
            fn.setName(newName, SourceType.USER_DEFINED);
            String comment = String.format("[%s | %s | %s] %s",
                subsystem != null ? subsystem : "unk",
                role != null ? role : "fn",
                conf != null ? conf : "inferred",
                ev != null ? ev : "");
            currentProgram.getListing().setComment(addr, CodeUnit.PLATE_COMMENT, comment);
            renamed++;
        }

        println("ApplyFunctionNames: renamed=" + renamed + " missing_in_program=" + missing);
    }
}
