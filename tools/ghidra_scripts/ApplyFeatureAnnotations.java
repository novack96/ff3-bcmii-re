// ApplyFeatureAnnotations.java
// Ghidra headless script: applies structured feature plate comments from
// disasm/function_map.json and codepart EOL comments (CCC 0xED06..0xEDE3,
// AppCmd 0x1107..0x114F, Global Dataflow Bus 0x130F..0x14FD, key signals)
// across all identified body_app / Task 2 functions in BCMii_BV6N_14C094_AS.
//
// Usage:
//   JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless \
//     ./ghidra_proj BCMii_BV6N_14C094_AS \
//     -process FLASH_PFF_8000.bin -noanalysis \
//     -scriptPath ./tools/ghidra_scripts \
//     -postScript ApplyFeatureAnnotations.java ./disasm/function_map.json
//
//@category BCMii

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class ApplyFeatureAnnotations extends GhidraScript {

    private static final Pattern OBJ_PAT = Pattern.compile("\\{([^{}]+)\\}");
    private static final Pattern FIELD_PAT = Pattern.compile("\"([^\"]+)\"\\s*:\\s*\"([^\"]*)\"");

    private static final Map<Integer, String> KNOWN_SIGNALS = new HashMap<>();
    static {
        // AppCmd Hardware Outputs & Direct HW Inputs
        KNOWN_SIGNALS.put(0x1107, "AppCmd: bit5=HeadlampWashRelay(B1C82), bit6=ESCL_Supply(B1026)");
        KNOWN_SIGNALS.put(0x1108, "AppCmd: bit7=SpdLockGateRelay(B113D)");
        KNOWN_SIGNALS.put(0x1112, "AppIn: Debounced signal 0x1112");
        KNOWN_SIGNALS.put(0x1113, "AppCmd Relays: b0=CDL(B10A5) b1=FrontWiper(B1096) b2=RearDefrost(B1C84) b3=RearWiper(B1C77) b4=BlowerFan(B10AF) b6=Horn(B1C55) b7=HeatedWindshield(B1097)");
        KNOWN_SIGNALS.put(0x1114, "AppCmd: bit4=CrankPostRunRelay(B10E5)");
        KNOWN_SIGNALS.put(0x1116, "AppCmd: bit3=IgnRelay(B112A), bit4=HeadlampRelay");
        KNOWN_SIGNALS.put(0x1117, "AppCmd: bit1=AuxMarkerLamp, bit3=WasherPump, bit7=ReversingLamp");
        KNOWN_SIGNALS.put(0x1118, "HwIn: Ignition switch contacts [2:0] (B108A/B/C)");
        KNOWN_SIGNALS.put(0x111B, "HwIn: Battery voltage ADC");
        KNOWN_SIGNALS.put(0x111F, "HwIn: A/C Evaporator temp sensor mV (B1B71/DID 411A)");
        KNOWN_SIGNALS.put(0x1123, "HwIn: Ambient Light Sensor (ALS) ADC (B1A85/DID 412A)");
        KNOWN_SIGNALS.put(0x1125, "AppCmd: bit0/2=CrankRelay(B1206/B10C0), bit6=IgnRunStart(B131A)");
        KNOWN_SIGNALS.put(0x1126, "AppCmd: bit0=IgnRelay(B10E7), bit3=AuxLatch(B1319)");
        KNOWN_SIGNALS.put(0x1127, "AppCmd: Front Wiper motor/park control");
        KNOWN_SIGNALS.put(0x1128, "AppCmd: Interior Dome Lamp PWM (B1249)");
        KNOWN_SIGNALS.put(0x112A, "AppCmd: Interior Switch Backlight PWM (U2010)");
        KNOWN_SIGNALS.put(0x112C, "AppCmd: Anti-Theft Alarm output (B1287)");
        KNOWN_SIGNALS.put(0x112E, "AppCmd: Heated Mirrors / Washer Nozzles 1 (B112D)");
        KNOWN_SIGNALS.put(0x1130, "AppCmd: Heated Mirrors / Washer Nozzles 2 (B1133)");
        KNOWN_SIGNALS.put(0x1132, "AppCmd: DRL / Front Fog Lamp output (B1092)");
        KNOWN_SIGNALS.put(0x1134, "AppCmd: License Plate Lamp output (B109B)");
        KNOWN_SIGNALS.put(0x1136, "AppCmd: CHMSL Center Stop Lamp (B1115)");
        KNOWN_SIGNALS.put(0x1138, "AppCmd: Manual A/C Blower / PTC Heater PWM (B10EA)");
        KNOWN_SIGNALS.put(0x113A, "AppCmd: Right Stop/Brake Lamp (C111B)");
        KNOWN_SIGNALS.put(0x113C, "AppCmd: Left Stop/Brake Lamp (C111A)");
        KNOWN_SIGNALS.put(0x113F, "AppCmd: Interior Courtesy Lamp 1 (B1D13)");
        KNOWN_SIGNALS.put(0x1141, "AppCmd: Interior Courtesy Lamp 2 (B1D14)");
        KNOWN_SIGNALS.put(0x1143, "AppCmd: Left Low Beam Headlamp (B1D00)");
        KNOWN_SIGNALS.put(0x1145, "AppCmd: Right Low Beam Headlamp (B1D01)");
        KNOWN_SIGNALS.put(0x1147, "AppCmd: Right Position/Parking Lamp (B1099)");
        KNOWN_SIGNALS.put(0x1149, "AppCmd: Left Position/Parking Lamp (B1098)");
        KNOWN_SIGNALS.put(0x114B, "AppCmd: Left Turn Signal Lamp (B1D06)");
        KNOWN_SIGNALS.put(0x114D, "AppCmd: Right Turn Signal Lamp (B1D07)");
        KNOWN_SIGNALS.put(0x114F, "AppCmd: Rear Fog Lamp (B1A79)");

        // Global Inter-Module Dataflow Bus & Key Feature Signals
        KNOWN_SIGNALS.put(0x1209, "Status: bit3=LowBeamActive, bit6..7=BMS_LIN_Status");
        KNOWN_SIGNALS.put(0x121B, "Signal: Raw Vehicle Speed (0.01 km/h)");
        KNOWN_SIGNALS.put(0x1224, "Signal: Front Wiper Stalk Position");
        KNOWN_SIGNALS.put(0x1225, "Signal: Front Wiper Intermittent Sensitivity");
        KNOWN_SIGNALS.put(0x1227, "Signal: LIN Rain Sensor Wipe Request");
        KNOWN_SIGNALS.put(0x1228, "Signal: Headlamp Switch Position");
        KNOWN_SIGNALS.put(0x1244, "Signal: Engine Coolant Temp (raw, offset -60C)");
        KNOWN_SIGNALS.put(0x1247, "Signal: Ambient Air Temp (raw, *0.25-128C)");
        KNOWN_SIGNALS.put(0x125E, "Signal: Standing Light (Parklicht) Stalk Input");
        KNOWN_SIGNALS.put(0x130F, "GlobalBus: Vehicle Mode (0=Normal, 3=Transport, 5=Crash; writer=veh_mode_sm)");
        KNOWN_SIGNALS.put(0x1310, "GlobalBus: Power Mode (0..9: Off/KeyIn/Acc/Run/Crank; writer=pwr_mode_tick)");
        KNOWN_SIGNALS.put(0x1312, "GlobalBus: Engine Run State");
        KNOWN_SIGNALS.put(0x1317, "CAN TX: bit2=AC_ClutchReq, bit3=BMS_ColdLoadReq, bit6=AutolampDarkness");
        KNOWN_SIGNALS.put(0x1322, "CAN TX: Door/Hood/Trunk Ajar Status");
        KNOWN_SIGNALS.put(0x132A, "GlobalBus: Filtered Vehicle Speed (writer=veh_spd_filter_run)");
        KNOWN_SIGNALS.put(0x132C, "GlobalBus: Vehicle Motion Flag (writer=veh_spd_filter_run)");
        KNOWN_SIGNALS.put(0x132D, "GlobalBus: BMS Load-Shed Stage 0..8 (writer=bms_load_shed_tick)");
        KNOWN_SIGNALS.put(0x1335, "CAN TX: Interior Dimming Level");
        KNOWN_SIGNALS.put(0x1337, "CAN TX: Smart Charging Alternator Target Voltage (DID 4120)");
        KNOWN_SIGNALS.put(0x133B, "Signal: Interior Illumination 32-Step Dimming Level");
        KNOWN_SIGNALS.put(0x133D, "CAN TX: Interior Switch Backlight Dimming");
        KNOWN_SIGNALS.put(0x133F, "LIN TX: Anti-Theft Battery-Backed Sounder (BBS) Siren Command");
        KNOWN_SIGNALS.put(0x1343, "CAN TX: Conditioned A/C Evaporator Temp ((T+50)/0.125)");
        KNOWN_SIGNALS.put(0x1348, "Signal: BMS Smart Regenerative Charging State 0..5 (DID 40D7)");
        KNOWN_SIGNALS.put(0x1365, "Signal: BMS Mapped Battery Type");
        KNOWN_SIGNALS.put(0x136E, "CAN TX: Exterior Lighting / Fog Cluster Telltale Code");
        KNOWN_SIGNALS.put(0x13AF, "Signal: ALS Twilight Classification Level (0..5)");
        KNOWN_SIGNALS.put(0x140B, "Signal: Reverse Gear Active (1=Reverse)");
        KNOWN_SIGNALS.put(0x1430, "GlobalBus: Per-Feature Sleep-Inhibit Flags");
        KNOWN_SIGNALS.put(0x1431, "Signal: Ignition Switch Arbitrator Output 1");
        KNOWN_SIGNALS.put(0x1432, "GlobalBus: Battery/Alternator Signed Power Budget (writer=batt_load_bal_tick)");
        KNOWN_SIGNALS.put(0x1434, "Signal: Debounced RCM Crash/Impact Event Flag");
        KNOWN_SIGNALS.put(0x1435, "Signal: Ignition Switch Arbitrator Output 2");
        KNOWN_SIGNALS.put(0x1436, "Signal: Body Mode Configuration SM State (DID 4132)");
        KNOWN_SIGNALS.put(0x1437, "GlobalBus: Bulb-Life Voltage-Compensated PWM Duty Factor 1 (60..100%)");
        KNOWN_SIGNALS.put(0x1438, "GlobalBus: Bulb-Life Voltage-Compensated PWM Duty Factor 2 (60..100%)");
        KNOWN_SIGNALS.put(0x1439, "Signal: EMA-Filtered Battery Voltage mV");
        KNOWN_SIGNALS.put(0x143E, "Signal: BMS Fallback Alternator Voltage Setpoint (13.5..15.2V)");
        KNOWN_SIGNALS.put(0x1444, "Signal: Manual A/C Blower/PTC Load Request");
        KNOWN_SIGNALS.put(0x145E, "Signal: Emergency Brake Light (EBL) Active");
        KNOWN_SIGNALS.put(0x14BA, "Signal: Packed Door/Hood/Trunk Ajar Bits (Lo)");
        KNOWN_SIGNALS.put(0x14BB, "Signal: Packed Door/Hood/Trunk Ajar Bits (Hi)");
        KNOWN_SIGNALS.put(0x14BD, "Signal: Alarm Hazard Flash Request");
        KNOWN_SIGNALS.put(0x14BE, "Signal: BMS LIN Fault Bits (DID 5B17)");
        KNOWN_SIGNALS.put(0x14C0, "Signal: Battery-Saver / Lamp-Left-On Warning Flags");
        KNOWN_SIGNALS.put(0x14C2, "Signal: bit2=Redundant CAN Counter/Checksum Fault (gates ESCL)");
        KNOWN_SIGNALS.put(0x14C7, "Signal: Wiper/Rain LIN Fault Flags (B1131/B1D38)");
        KNOWN_SIGNALS.put(0x14D2, "Signal: bit0..1=CDL Motor Faults(B1108..B110B), bit7=BMS LIN Fault");
        KNOWN_SIGNALS.put(0x14D3, "Signal: Wiper/Rain LIN DTC Flags (B1131/B1D38/B10AD)");
        KNOWN_SIGNALS.put(0x14E9, "Signal: Hazard Switch LED Output");
        KNOWN_SIGNALS.put(0x14FB, "Signal: LIN Rain Sensor Status");
        KNOWN_SIGNALS.put(0x14FD, "Signal: LIN BMS Battery Sensor Status");
        KNOWN_SIGNALS.put(0x1D95, "Signal: HVAC Module CAN Presence Flag (U0164)");
        KNOWN_SIGNALS.put(0x3F06, "Signal: Smart Charging Electrical Load Mode 0/1/2 (DID EE1F)");
        KNOWN_SIGNALS.put(0x3F07, "Signal: BMS Estimated Battery Temp -40..+80C (DID 408A)");

        // Central Car Configuration (CCC / AsBuilt) Mirror (0xED06..0xEDE3)
        KNOWN_SIGNALS.put(0xED06, "CCC(0xED06): Engine / Powertrain Variant");
        KNOWN_SIGNALS.put(0xED07, "CCC(0xED07): Battery / Start-Stop Config");
        KNOWN_SIGNALS.put(0xED09, "CCC(0xED09): LHD / RHD Steering Config");
        KNOWN_SIGNALS.put(0xED0B, "CCC(0xED0B): Ignition / Rear Wiper Config");
        KNOWN_SIGNALS.put(0xED0D, "CCC(0xED0D): Doors / Body Style Config");
        KNOWN_SIGNALS.put(0xED0F, "CCC(0xED0F): Front Fog Lamp Config");
        KNOWN_SIGNALS.put(0xED11, "CCC(0xED11): Headlamps / DRL Config");
        KNOWN_SIGNALS.put(0xED12, "CCC(0xED12): Headlamp Type Config");
        KNOWN_SIGNALS.put(0xED13, "CCC(0xED13): Rear Fog Config 1");
        KNOWN_SIGNALS.put(0xED14, "CCC(0xED14): Rear Fog Config 2");
        KNOWN_SIGNALS.put(0xED15, "CCC(0xED15): Exterior Light Telltale Config");
        KNOWN_SIGNALS.put(0xED16, "CCC(0xED16): Keyless / PATS Config");
        KNOWN_SIGNALS.put(0xED17, "CCC(0xED17): Heated Glass / FFH Parking Heater Config");
        KNOWN_SIGNALS.put(0xED18, "CCC(0xED18): Wipers / CAN Supervision Config");
        KNOWN_SIGNALS.put(0xED19, "CCC(0xED19): Wipers / Rain Sensor Config");
        KNOWN_SIGNALS.put(0xED1A, "CCC(0xED1A): Headlamp Washer Config (2=Equipped)");
        KNOWN_SIGNALS.put(0xED22, "CCC(0xED22): Central Door Locking Config 1");
        KNOWN_SIGNALS.put(0xED23, "CCC(0xED23): Central Door Locking Config 2");
        KNOWN_SIGNALS.put(0xED25, "CCC(0xED25): CDL / Body Mode Config");
        KNOWN_SIGNALS.put(0xED28, "CCC(0xED28): HVAC Type (2=Manual A/C)");
        KNOWN_SIGNALS.put(0xED2B, "CCC(0xED2B): HVAC Module Presence Config");
        KNOWN_SIGNALS.put(0xED30, "CCC(0xED30): CDL Auto-Lock Config");
        KNOWN_SIGNALS.put(0xED3B, "CCC(0xED3B): Heated Glass Config");
        KNOWN_SIGNALS.put(0xED3E, "CCC(0xED3E): PATS Interlock Config");
        KNOWN_SIGNALS.put(0xED42, "CCC(0xED42): Front Wiper Config");
        KNOWN_SIGNALS.put(0xED46, "CCC(0xED46): CDL Deadlock Config");
        KNOWN_SIGNALS.put(0xED54, "CCC(0xED54): CDL Child-Lock Config");
        KNOWN_SIGNALS.put(0xED59, "CCC(0xED59): Follow-Me-Home Headlamp Config");
        KNOWN_SIGNALS.put(0xED61, "CCC(0xED61): CAN Monitor Group A Config");
        KNOWN_SIGNALS.put(0xED62, "CCC(0xED62): ED62 Dual-Timer Arbiter Config");
        KNOWN_SIGNALS.put(0xED66, "CCC(0xED66): Body Mode Config");
        KNOWN_SIGNALS.put(0xED6B, "CCC(0xED6B): Emergency Brake Light (EBL) Config");
        KNOWN_SIGNALS.put(0xED6D, "CCC(0xED6D): Speed Lock Gate Config 1");
        KNOWN_SIGNALS.put(0xED6E, "CCC(0xED6E): CDL Feedback Indicator Config");
        KNOWN_SIGNALS.put(0xED90, "CCC(0xED90): Rear Wiper Reverse-Gear Auto-Wipe Config");
        KNOWN_SIGNALS.put(0xEDB2, "CCC(0xEDB2): Body Mode Config 2");
        KNOWN_SIGNALS.put(0xEDB9, "CCC(0xEDB9): Speed Lock Gate Config 2");
        KNOWN_SIGNALS.put(0xEDC1, "CCC(0xEDC1): CAN Monitor Group C Config");
        KNOWN_SIGNALS.put(0xEDC5, "CCC(0xEDC5): Exterior Light Telltale Config 2");
        KNOWN_SIGNALS.put(0xEDD3, "CCC(0xEDD3): BMS Battery Type/Capacity Config");
        KNOWN_SIGNALS.put(0xEDDF, "CCC(0xEDDF): Auto Start-Stop Config (2=Equipped)");
        KNOWN_SIGNALS.put(0xEDE1, "CCC(0xEDE1): Sensor Fallback Config");
    }

    private String lookupSignal(int addr16) {
        String s = KNOWN_SIGNALS.get(addr16);
        if (s != null) {
            return s;
        }
        if (addr16 >= 0xED06 && addr16 <= 0xEDE3) {
            return String.format("CCC(0x%04X): Central Car Configuration byte", addr16);
        }
        return null;
    }

    private boolean isControlFlow(String mnem) {
        String m = mnem.toUpperCase();
        return m.equals("CALL") || m.equals("JSR") || m.equals("JMP") || m.equals("BSR")
            || m.startsWith("B") || m.startsWith("LB") || m.startsWith("DB")
            || m.startsWith("IB") || m.startsWith("TB");
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String mapPath = (args.length > 0) ? args[0] : "disasm/function_map.json";

        String json = new String(Files.readAllBytes(Paths.get(mapPath)), "UTF-8");
        Matcher om = OBJ_PAT.matcher(json);

        Listing listing = currentProgram.getListing();
        int plateUpdated = 0;
        int bodyFuncsAnnotated = 0;
        int codepartComments = 0;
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

            if (!fn.getName().equals(newName)) {
                fn.setName(newName, SourceType.USER_DEFINED);
            }

            // Build structured multi-line PLATE_COMMENT
            StringBuilder plate = new StringBuilder();
            plate.append(String.format("%s [%s | %s | %s]",
                newName,
                subsystem != null ? subsystem : "unk",
                role != null ? role : "fn",
                conf != null ? conf : "inferred"));
            if (ev != null && !ev.isEmpty()) {
                int sep = ev.indexOf(" | ");
                if (sep >= 0) {
                    plate.append("\nFeature: ").append(ev.substring(0, sep).trim());
                    plate.append("\nAnchors: ").append(ev.substring(sep + 3).trim());
                } else {
                    plate.append("\nFeature: ").append(ev.trim());
                }
            }
            listing.setComment(addr, CodeUnit.PLATE_COMMENT, plate.toString());
            plateUpdated++;

            // Annotate codeparts inside body_app functions with EOL_COMMENT
            if ("body_app".equals(subsystem)) {
                bodyFuncsAnnotated++;
                InstructionIterator it = listing.getInstructions(fn.getBody(), true);
                while (it.hasNext() && !monitor.isCancelled()) {
                    Instruction insn = it.next();
                    String mnem = insn.getMnemonicString();
                    boolean isBranchBit = mnem.equalsIgnoreCase("BRSET") || mnem.equalsIgnoreCase("BRCLR");
                    if (isControlFlow(mnem) && !isBranchBit) {
                        continue;
                    }
                    String foundDesc = null;
                    int numOps = insn.getNumOperands();
                    for (int opIdx = 0; opIdx < numOps && foundDesc == null; opIdx++) {
                        // For BRSET/BRCLR only operand 0 is the memory address
                        if (isBranchBit && opIdx > 0) {
                            break;
                        }
                        for (Object obj : insn.getOpObjects(opIdx)) {
                            int val16 = -1;
                            if (obj instanceof Address) {
                                long off = ((Address) obj).getOffset();
                                if (off <= 0xFFFF) {
                                    val16 = (int) off;
                                } else if (off >= 0x7FC000 && off <= 0x7FFFFF) {
                                    val16 = (int) (0xC000 | (off & 0x3FFF));
                                } else if (off >= 0x0F0000 && off <= 0x0FFFFF) {
                                    val16 = (int) (off & 0xFFFF);
                                }
                            } else if (obj instanceof Scalar) {
                                long sv = ((Scalar) obj).getUnsignedValue();
                                if (sv >= 0x1100 && sv <= 0xFFFF) {
                                    val16 = (int) sv;
                                }
                            }
                            if (val16 >= 0) {
                                foundDesc = lookupSignal(val16);
                                if (foundDesc != null) {
                                    break;
                                }
                            }
                        }
                    }
                    if (foundDesc == null) {
                        for (Reference ref : insn.getReferencesFrom()) {
                            if (ref.getReferenceType().isData()) {
                                long off = ref.getToAddress().getOffset();
                                int val16 = -1;
                                if (off <= 0xFFFF) {
                                    val16 = (int) off;
                                } else if (off >= 0x7FC000 && off <= 0x7FFFFF) {
                                    val16 = (int) (0xC000 | (off & 0x3FFF));
                                }
                                if (val16 >= 0) {
                                    foundDesc = lookupSignal(val16);
                                    if (foundDesc != null) {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if (foundDesc != null) {
                        listing.setComment(insn.getAddress(), CodeUnit.EOL_COMMENT, foundDesc);
                        codepartComments++;
                    }
                }
            }
        }

        println("ApplyFeatureAnnotations: plateUpdated=" + plateUpdated
            + " bodyFuncsAnnotated=" + bodyFuncsAnnotated
            + " codepartEolComments=" + codepartComments
            + " missing=" + missing);
    }
}
