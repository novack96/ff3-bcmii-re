// Define all recovered BCMii C structs under /BCMii in Ghidra's DataTypeManager
// and apply them to confirmed RAM / MMIO / ROM addresses so Ghidra's decompiler
// emits readable `->member` accesses with minimal pointer/integer casts.
//
// Usage:
//   JAVA_HOME=/usr/lib/jvm/java-27-openjdk /usr/bin/ghidra-analyzeHeadless \
//     ./ghidra_proj BCMii_BV6N_14C094_AS \
//     -process FLASH_PFF_8000.bin -noanalysis \
//     -scriptPath ./tools/ghidra_scripts \
//     -postScript ApplyBcmStructs.java
//@category BCMii

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.ShortDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.UnsignedCharDataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.program.model.data.UnsignedShortDataType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.SourceType;

public class ApplyBcmStructs extends GhidraScript {

    private static final CategoryPath CAT = new CategoryPath("/BCMii");
    private DataTypeManager dtm;
    private DataType u8, u16, u32, s16;

    private StructureDataType newStruct(String name) {
        StructureDataType st = new StructureDataType(CAT, name, 0, dtm);
        st.setPackingEnabled(false);
        return st;
    }

    private DataType register(StructureDataType st) {
        return dtm.addDataType(st, DataTypeConflictHandler.REPLACE_HANDLER);
    }

    private void applyAt(String addrHex, DataType dt, String label) {
        try {
            Address addr = toAddr(addrHex);
            if (!currentProgram.getMemory().contains(addr)) {
                println("  [skip] " + addrHex + " not in memory map (" + label + ")");
                return;
            }
            Listing listing = currentProgram.getListing();
            Address end = addr.add(dt.getLength() - 1);
            listing.clearCodeUnits(addr, end, false);
            DataUtilities.createData(currentProgram, addr, dt, dt.getLength(),
                    DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
            if (label != null && !label.isEmpty()) {
                createLabel(addr, label, true, SourceType.USER_DEFINED);
            }
            println(String.format("  [ok] %s (%d B) @ %s -> %s",
                    dt.getName(), dt.getLength(), addrHex, label));
        } catch (Exception e) {
            println("  [warn] failed to apply " + dt.getName() + " @ " + addrHex + ": " + e.getMessage());
        }
    }

    @Override
    protected void run() throws Exception {
        dtm = currentProgram.getDataTypeManager();
        u8  = UnsignedCharDataType.dataType;
        u16 = UnsignedShortDataType.dataType;
        u32 = UnsignedIntegerDataType.dataType;
        s16 = ShortDataType.dataType;

        // 0. cw_far_ptr_t (3 bytes: page + addr16) & mscan_regs_t (64 bytes)
        StructureDataType cwFarPtr = newStruct("cw_far_ptr_t");
        cwFarPtr.add(u8,  "page",   "Flash/Global page byte");
        cwFarPtr.add(u16, "addr",   "16-bit logical address");
        DataType dtFarPtr = register(cwFarPtr);

        StructureDataType mscanRegs = newStruct("mscan_regs_t");
        mscanRegs.add(u8,  "ctl0",       "CANCTL0");
        mscanRegs.add(u8,  "ctl1",       "CANCTL1");
        mscanRegs.add(u8,  "btr0",       "CANBTR0");
        mscanRegs.add(u8,  "btr1",       "CANBTR1");
        mscanRegs.add(u8,  "rflg",       "CANRFLG (RXF=0x01, WUPIF=0x80)");
        mscanRegs.add(u8,  "rier",       "CANRIER");
        mscanRegs.add(u8,  "tflg",       "CANTFLG");
        mscanRegs.add(u8,  "tier",       "CANTIER");
        mscanRegs.add(u8,  "tarq",       "CANTARQ");
        mscanRegs.add(u8,  "taak",       "CANTAAK");
        mscanRegs.add(u8,  "tbsel",      "CANTBSEL");
        mscanRegs.add(u8,  "idac",       "CANIDAC");
        mscanRegs.add(u8,  "reserved0c", "Reserved");
        mscanRegs.add(u8,  "misc",       "CANMISC");
        mscanRegs.add(u8,  "rxerr",      "CANRXERR");
        mscanRegs.add(u8,  "txerr",      "CANTXERR");
        mscanRegs.add(new ArrayDataType(u8, 4, 1), "idar0", "CANIDAR0..3");
        mscanRegs.add(new ArrayDataType(u8, 4, 1), "idmr0", "CANIDMR0..3");
        mscanRegs.add(new ArrayDataType(u8, 4, 1), "idar1", "CANIDAR4..7");
        mscanRegs.add(new ArrayDataType(u8, 4, 1), "idmr1", "CANIDMR4..7");
        mscanRegs.add(u16, "rxidr_hi",   "CANRXIDR0..1");
        mscanRegs.add(u16, "rxidr_lo",   "CANRXIDR2..3");
        mscanRegs.add(new ArrayDataType(u8, 8, 1), "rxdsr", "CANRXDSR0..7");
        mscanRegs.add(u8,  "rxdlr",      "CANRXDLR");
        mscanRegs.add(u8,  "reserved2d", "Reserved");
        mscanRegs.add(u16, "rxtsr",      "CANRXTSR");
        mscanRegs.add(u16, "txidr_hi",   "CANTXIDR0..1");
        mscanRegs.add(u16, "txidr_lo",   "CANTXIDR2..3");
        mscanRegs.add(new ArrayDataType(u8, 8, 1), "txdsr", "CANTXDSR0..7");
        mscanRegs.add(u8,  "txdlr",      "CANTXDLR");
        mscanRegs.add(u8,  "txtbpr",     "CANTXTBPR");
        mscanRegs.add(u16, "txtsr",      "CANTXTSR");
        DataType dtMscan = register(mscanRegs);

        // 1. crg_clock_mode_entry_t (5 bytes) & crg_mcu_cfg_t (15 bytes)
        StructureDataType crgMode = newStruct("crg_clock_mode_entry_t");
        crgMode.add(u8, "use_pll", "0=bypass PLL, nonzero=configure PLL");
        crgMode.add(u8, "pllctl",  "PLLCTL register value");
        crgMode.add(u8, "synr",    "SYNR register value");
        crgMode.add(u8, "refdv",   "REFDV register value");
        crgMode.add(u8, "postdiv", "POSTDIV register value");
        DataType dtCrgMode = register(crgMode);

        StructureDataType crgCfg = newStruct("crg_mcu_cfg_t");
        crgCfg.add(new ArrayDataType(u8, 8, 1), "reserved_00", "Unknown config bytes");
        crgCfg.add(u8,  "num_clock_modes", "Clock mode count (=3)");
        crgCfg.add(u16, "aux_tbl_a_ptr",   "0xC640");
        crgCfg.add(u16, "aux_tbl_b_ptr",   "0xC64C");
        crgCfg.add(u16, "clock_modes_ptr", "0xC652");
        DataType dtCrgCfg = register(crgCfg);

        // 2. crg_driver_ram_t (8 bytes) & det_error_record_t (5 bytes)
        StructureDataType crgRam = newStruct("crg_driver_ram_t");
        crgRam.add(dtFarPtr, "cfg_ptr",        "Active Mcu_ConfigType far ptr");
        crgRam.add(u8,       "reset_crgflg",   "Latched reset CRGFLG");
        crgRam.add(u8,       "cached_pllctl",  "Cached PLLCTL");
        crgRam.add(u8,       "cached_synr",    "Cached SYNR");
        crgRam.add(u8,       "cached_refdv",   "Cached REFDV");
        crgRam.add(u8,       "cached_postdiv", "Cached POSTDIV");
        DataType dtCrgRam = register(crgRam);

        StructureDataType detRec = newStruct("det_error_record_t");
        detRec.add(u16, "module_id",   "AUTOSAR module ID (0x0065=MCU, 0x0078=DIO)");
        detRec.add(u8,  "instance_id", "Instance ID");
        detRec.add(u8,  "api_id",      "API service ID");
        detRec.add(u8,  "error_id",    "DET error code");
        DataType dtDetRec = register(detRec);

        // 3. Scheduler / BIST / Trace / Fault Ring
        StructureDataType tsSlot = newStruct("sched_timeslice_slot_t");
        tsSlot.add(u16, "addr16",     "Far callback logical addr16");
        tsSlot.add(u8,  "ppage",      "Far callback PPAGE");
        tsSlot.add(u8,  "period",     "Reload period in 10 ms ticks");
        tsSlot.add(u8,  "init_phase", "Initial phase offset");
        tsSlot.add(u8,  "countdown",  "Remaining ticks");
        tsSlot.add(u8,  "state",      "Slot state 0..4");
        DataType dtTsSlot = register(tsSlot);

        StructureDataType schedCtx = newStruct("sched_lifecycle_ctx_t");
        schedCtx.add(u8,  "state_entered",   "1 once state entered");
        schedCtx.add(u8,  "lifecycle_state", "ECU lifecycle state 0..5");
        schedCtx.add(u32, "state_ticks",     "Ticks in current state");
        schedCtx.add(u8,  "idle_sample_idx", "0..19 sample counter");
        schedCtx.add(u32, "idle_window_sum", "20-sample idle sum");
        schedCtx.add(u32, "idle_window_max", "Peak 200ms idle sum");
        schedCtx.add(u32, "idle_ema_acc",    "31/32 IIR EMA accumulator");
        schedCtx.add(u32, "idle_ema_max",    "Post-warmup EMA max");
        schedCtx.add(u16, "cpu_idle_cnt",    "Incremented by os_idle_hook");
        DataType dtSchedCtx = register(schedCtx);

        StructureDataType bistCtx = newStruct("bist_ctx_t");
        bistCtx.add(u8, "step_idx",   "Active BIST step 0..4");
        bistCtx.add(u8, "fault_mask", "Latched BIST fault bits");
        DataType dtBistCtx = register(bistCtx);

        StructureDataType traceSlot = newStruct("os_trace_slot_t");
        traceSlot.add(new ArrayDataType(u16, 25, 2), "stack", "Nested trace markers");
        traceSlot.add(u8,  "depth",      "Current stack depth");
        traceSlot.add(u8,  "ok_flag",    "Cleared to 0 on fault");
        traceSlot.add(s16, "state",      "1->2 armed/active");
        traceSlot.add(u16, "err_marker", "Last faulting marker");
        traceSlot.add(u16, "err_code",   "0=ovf, 1=mismatch, 2=uf");
        DataType dtTraceSlot = register(traceSlot);

        StructureDataType faultRing = newStruct("fault_log_ring_t");
        faultRing.add(u16, "count",      "Saturated entry count 0..16");
        faultRing.add(u16, "last_fault", "Last fatal/COP fault code");
        faultRing.add(new ArrayDataType(u16, 16, 2), "entries", "16-entry fault ring");
        DataType dtFaultRing = register(faultRing);

        // 4. Task 1 <-> Task 2 IPC & ASIL Safety RAM
        StructureDataType ipcSnap = newStruct("ipc_snapshot_buf_t");
        ipcSnap.add(u8,  "escl_rx_b0",    "ESCL RX byte 0");
        ipcSnap.add(u8,  "escl_rx_b1",    "ESCL RX byte 1");
        ipcSnap.add(u8,  "escl_rx_new",   "ESCL RX fresh flag");
        ipcSnap.add(u8,  "can_12b5",      "CAN 0x7C:1ACA byte 0");
        ipcSnap.add(u8,  "can_12b6",      "CAN 0x7C:1ACA byte 1");
        ipcSnap.add(u8,  "can_12b5_new",  "CAN 0x7C:1ACA fresh flag");
        ipcSnap.add(u8,  "sig_0dfe",      "Mode gate (valid 2/3)");
        ipcSnap.add(u16, "veh_spd_a",     "VehSpeed_Raw channel A");
        ipcSnap.add(u8,  "veh_spd_a_new", "VehSpeed A fresh flag");
        ipcSnap.add(u8,  "redun_sig_a",   "Redundant signal A");
        ipcSnap.add(u16, "veh_spd_b",     "VehSpeed_Raw channel B");
        ipcSnap.add(u8,  "veh_spd_b_new", "VehSpeed B fresh flag");
        ipcSnap.add(u8,  "nibble_a",      "Checksum nibble A");
        ipcSnap.add(u8,  "nibble_b",      "Checksum nibble B");
        ipcSnap.add(u8,  "rc_a",          "Rolling counter A");
        ipcSnap.add(u8,  "rc_b",          "Rolling counter B");
        ipcSnap.add(u8,  "redun_sig_c",   "Redundant signal C");
        ipcSnap.add(u16, "sig_1411",      "Secondary speed word");
        ipcSnap.add(u8,  "sig_1411_new",  "Secondary speed fresh flag");
        ipcSnap.add(u8,  "sig_1240",      "Auxiliary status byte");
        ipcSnap.add(u8,  "power_mode",    "PowerMode_0Off_9Crank");
        ipcSnap.add(u8,  "porte_shadow",  "Task 1 PORTE shadow");
        DataType dtIpcSnap = register(ipcSnap);

        StructureDataType t2Ram = newStruct("task2_safety_ram_t");
        t2Ram.add(u16,       "march_saved_word", "Saved word during RAM march");
        t2Ram.add(u16,       "march_cursor",     "Active RAM march cursor");
        t2Ram.add(u8,        "checks_all_ok",    "1 if all 8 checks pass");
        t2Ram.add(dtIpcSnap, "snap",             "Task 2 private IPC snapshot");
        t2Ram.add(u8,        "march_fault",      "Nonzero trips COP reset");
        t2Ram.add(u8,        "pats_subfault",    "PATS gate fault");
        t2Ram.add(u8,        "pats_subgate",     "Sub-check fault");
        t2Ram.add(u8,        "porte6_gate",      "PORTE.6 active gate");
        t2Ram.add(u8,        "prev_porte6_gate", "Previous tick gate");
        t2Ram.add(u8,        "subchk_a",         "D8:8363 output");
        t2Ram.add(u8,        "subchk_b",         "D8:83A3 output");
        t2Ram.add(u8,        "prev_porte6_pin",  "PORTE.6 loopback");
        t2Ram.add(u8,        "chk_fresh_a",      "Consumed fresh A");
        t2Ram.add(u8,        "chk_fresh_b",      "Consumed fresh B");
        t2Ram.add(u8,        "chk_vote_a",       "3-sample vote A");
        t2Ram.add(u8,        "chk_vote_b",       "3-sample vote B");
        t2Ram.add(u8,        "chk_vote_c",       "3-sample vote C");
        t2Ram.add(new ArrayDataType(u8, 8, 1), "chk_res", "8-check result array");
        t2Ram.add(u8,        "rx1_fresh",        "D8:8085 freshness");
        t2Ram.add(u8,        "rx2_fresh",        "D8:8096 freshness");
        DataType dtT2Ram = register(t2Ram);

        // 5. SIGCFG & Volcano CAN HAL
        StructureDataType sigTx = newStruct("sigcfg_tx_desc_t");
        sigTx.add(u16, "buf_ptr",    "Target Volcano TX buffer in RAM");
        sigTx.add(u16, "flag0_ptr",  "Primary TX flag byte ptr");
        sigTx.add(u16, "flag1_ptr",  "Secondary TX flag byte ptr");
        sigTx.add(u8,  "bit_mask",   "Bit mask in *buf_ptr");
        sigTx.add(u8,  "bit_shift",  "Left shift count");
        sigTx.add(u8,  "flag0_mask", "Bit mask OR'd into *flag0_ptr");
        sigTx.add(u8,  "flag1_mask", "Bit mask OR'd into *flag1_ptr");
        sigTx.add(u8,  "flags",      "Bit 4 (0x10) = enabled");
        register(sigTx);

        StructureDataType busCfg = newStruct("mscan_bus_cfg_t");
        busCfg.add(new ArrayDataType(u8, 4, 1),    "mode_flags",  "Bus mode flags");
        busCfg.add(u16,                            "ctl_prefix",  "Control prefix");
        busCfg.add(u16,                            "mscan_base",  "MSCAN base 0x0140/0180/01C0");
        busCfg.add(u8,                             "rx_mode",     "2=hash, 3=bsearch");
        busCfg.add(u8,                             "rx_count",    "RX ID count");
        busCfg.add(new ArrayDataType(u8, 0x14, 1), "reserved_0A", "Reserved");
        busCfg.add(u8,                             "btr0",        "CANBTR0");
        busCfg.add(u8,                             "btr1",        "CANBTR1");
        busCfg.add(new ArrayDataType(u8, 0x18, 1), "reserved_20", "Reserved");
        busCfg.add(u8,                             "canidac",     "CANIDAC");
        register(busCfg);

        StructureDataType vNet = newStruct("volcano_net_ram_t");
        vNet.add(new ArrayDataType(u16, 16, 2), "rx_evt_bitmap",    "RX event bitmap");
        vNet.add(new ArrayDataType(u16, 16, 2), "notif_bitmap",     "Notification mask");
        vNet.add(u8,  "tx_pending_flag",  "TX pending flag");
        vNet.add(u8,  "reserved_41",      "Reserved");
        vNet.add(u8,  "mode_change_req",  "Mode change request");
        vNet.add(u8,  "active_mode_idx",  "Active mode index");
        vNet.add(u8,  "pending_mode_idx", "Pending mode index");
        vNet.add(u8,  "reserved_45",      "Reserved");
        vNet.add(u8,  "active_mode_page", "Active mode PPAGE");
        vNet.add(u16, "active_mode_addr", "Active mode addr16");
        register(vNet);

        StructureDataType vSub = newStruct("volcano_sub_ram_t");
        vSub.add(new ArrayDataType(u8, 8, 1),     "rx_payload",       "Staging CAN RX payload");
        vSub.add(u8,                              "active_rx_page",   "Active RX desc PPAGE");
        vSub.add(u16,                             "active_rx_addr",   "Active RX desc addr16");
        vSub.add(u8,                              "reserved_0B",      "Reserved");
        vSub.add(u8,                              "active_mode_page", "Active mode PPAGE");
        vSub.add(u16,                             "active_mode_addr", "Active mode addr16");
        vSub.add(u8,                              "reserved_0F",      "Reserved");
        vSub.add(new ArrayDataType(u16, 16, 2),   "evt_bitmap",       "Pending RX frame flags");
        vSub.add(new ArrayDataType(u8, 0x20, 1),  "reserved_30",      "Reserved");
        vSub.add(u8,                              "mode_flag_50",     "Mode flag");
        vSub.add(u8,                              "reserved_51",      "Reserved");
        vSub.add(u16,                             "queue_word_52",    "Queue word 52");
        vSub.add(u16,                             "queue_word_54",    "Queue word 54");
        vSub.add(u8,                              "ctrl_state_56",    "[3:0]=state,[6:4]=evt,[7]=lock");
        vSub.add(new ArrayDataType(u8, 2, 1),     "reserved_57",      "Reserved");
        vSub.add(u8,                              "evt_counter_59",   "Event counter");
        register(vSub);

        StructureDataType xgMbox = newStruct("xg_shared_mbox_ram_t");
        xgMbox.add(u8, "mbox0_idx",  "Mailbox 0 descriptor index");
        xgMbox.add(u8, "mbox0_flag", "Mailbox 0 pending flag");
        xgMbox.add(u8, "mbox1_idx",  "Mailbox 1 descriptor index");
        xgMbox.add(u8, "mbox1_flag", "Mailbox 1 pending flag");
        DataType dtXgMbox = register(xgMbox);

        StructureDataType rxPayBank = newStruct("can_rx_payload_bank_t");
        rxPayBank.add(new ArrayDataType(new ArrayDataType(u8, 8, 1), 14, 8), "frame", "14 x 8-byte CAN RX frames");
        DataType dtRxPayBank = register(rxPayBank);

        // 6. ISO-TP, UDS, DEM & Signal Engine
        StructureDataType udsPdu = newStruct("uds_pdu_desc_t");
        udsPdu.add(dtFarPtr, "data_ptr",  "Far payload buffer ptr");
        udsPdu.add(u16,      "len",       "Current payload length");
        udsPdu.add(u16,      "cap",       "Max buffer capacity");
        udsPdu.add(u8,       "pending",   "1=pending, 0=idle");
        udsPdu.add(u16,      "meta_addr", "Addressing metadata");
        udsPdu.add(u8,       "rx_notify", "1=new RX activity");
        udsPdu.add(u8,       "bus_busy",  "Atomic busy latch");
        udsPdu.add(u16,      "result",    "Result code (0x0D=OK)");
        DataType dtUdsPdu = register(udsPdu);

        StructureDataType tpFrame = newStruct("isotp_frame_t");
        tpFrame.add(new ArrayDataType(u8, 8, 1), "data", "Raw 8-byte CAN payload");
        tpFrame.add(u8,  "pci",      "PCI byte");
        tpFrame.add(u8,  "pci_type", "Masked PCI nibble");
        tpFrame.add(u8,  "pci_low",  "Low nibble (SF len / FC FS)");
        tpFrame.add(u16, "ff_len",   "12-bit First Frame length");
        tpFrame.add(u8,  "cf_sn",    "Consecutive Frame sequence");
        DataType dtTpFrame = register(tpFrame);

        StructureDataType tpTmr = newStruct("isotp_timer_ctx_t");
        tpTmr.add(u8,  "fc_tx_pending",  "FC TX requested");
        tpTmr.add(u8,  "wait_fc_active", "Awaiting FC from peer");
        tpTmr.add(u16, "bs_counter",     "Block-size frame counter");
        tpTmr.add(u32, "tx_deadline",    "N_As deadline");
        tpTmr.add(u32, "rx_deadline",    "N_Bs deadline");
        tpTmr.add(u32, "cf_deadline",    "N_Cr deadline");
        tpTmr.add(u8,  "tp_active",      "ISO-TP active flag");
        DataType dtTpTmr = register(tpTmr);

        StructureDataType demSlot = newStruct("dem_dtc_event_slot_t");
        demSlot.add(u8,  "cmd",     "DEM event command 1..5");
        demSlot.add(u16, "dtc_idx", "DTC table index 0..245");
        demSlot.add(u8,  "param",   "Snapshot parameter");
        register(demSlot);

        StructureDataType demQ = newStruct("dem_dtc_event_queue_t");
        demQ.add(new ArrayDataType(u8, 5, 1),  "cmd", "5-slot DEM command ring");
        demQ.add(new ArrayDataType(u16, 5, 2), "arg", "5-slot DEM arg word ring");
        DataType dtDemQ = register(demQ);

        StructureDataType sigDeb = newStruct("com_sig_debounce_bank_t");
        sigDeb.add(new ArrayDataType(u8, 6, 1), "ch_cnt", "6 x 1 s debounce counters");
        register(sigDeb);

        StructureDataType sigCh = newStruct("com_sig_channel_ram_t");
        sigCh.add(new ArrayDataType(u8, 3, 1), "state", "3-byte timer/debounce state");
        sigCh.add(u8, "bitflags", "Bitflag byte set |= 0x0F");
        register(sigCh);

        StructureDataType sigRef = newStruct("com_sig_refresh_ctx_t");
        sigRef.add(u8, "refresh_active",  "Active cadence refresh latch");
        sigRef.add(u8, "refresh_20ms",    "20 ms refresh latch");
        sigRef.add(u8, "refresh_200ms_a", "200 ms phase-3 refresh latch");
        sigRef.add(u8, "refresh_200ms_b", "200 ms phase-5 refresh latch");
        sigRef.add(u8, "refresh_2000ms",  "2000 ms refresh latch");
        sigRef.add(u8, "ign_ctr_shadow",  "Shadow of ignition cycle counter");
        sigRef.add(u8, "reserved_3d00",   "Reserved");
        sigRef.add(u8, "warmup_ticks",    "Startup warmup counter (<=3)");
        sigRef.add(u8, "dtc_7d_status",   "Polled DTC 0x007D status");
        sigRef.add(u8, "dtc_7f_status",   "Polled DTC 0x007F status");
        DataType dtSigRef = register(sigRef);

        // 7. HS-CAN Supervision Groups A/B/C & Redundant Speed Monitor
        StructureDataType rmonTupA = newStruct("rmon_ch_a_tuple_t");
        rmonTupA.add(u8, "sig_status",  "Signal quality byte (0x121A)");
        rmonTupA.add(u8, "speed_b0",    "VehSpeed_Raw MSB (0x121B)");
        rmonTupA.add(u8, "speed_b1",    "VehSpeed_Raw LSB (0x121C)");
        rmonTupA.add(u8, "checksum",    "Ford 0xFF checksum (0x121D)");
        rmonTupA.add(u8, "rolling_cnt", "4-bit rolling counter (0x121E)");
        DataType dtRmonTupA = register(rmonTupA);

        StructureDataType rmonTupB = newStruct("rmon_ch_b_tuple_t");
        rmonTupB.add(u8, "speed_b0",    "VehSpeed_Raw B MSB (0x121F)");
        rmonTupB.add(u8, "speed_b1",    "VehSpeed_Raw B LSB (0x1220)");
        rmonTupB.add(u8, "sig_status",  "Signal quality byte (0x1221)");
        rmonTupB.add(u8, "checksum",    "Ford 0xFF checksum (0x1222)");
        rmonTupB.add(u8, "rolling_cnt", "4-bit rolling counter (0x1223)");
        DataType dtRmonTupB = register(rmonTupB);

        StructureDataType rmonCnt = newStruct("rmon_fault_counters_t");
        rmonCnt.add(u8, "chk_a_cnt",     "Checksum A +2/-1 (0x1467)");
        rmonCnt.add(u8, "roll_a_cnt",    "Rolling-cnt A +2/-1 (0x1468)");
        rmonCnt.add(u8, "reserved_1469", "Gap byte (0x1469)");
        rmonCnt.add(u8, "chk_b_cnt",     "Checksum B +2/-1 (0x146A)");
        rmonCnt.add(u8, "roll_b_cnt",    "Rolling-cnt B +2/-1 (0x146B)");
        DataType dtRmonCnt = register(rmonCnt);

        StructureDataType rmonRam = newStruct("rmon_state_ram_t");
        rmonRam.add(u16, "sig_1411_x2",  "Sampled (0x1411 << 1)");
        rmonRam.add(u16, "lim_c_low_ms", "Ch C low-threshold limit");
        rmonRam.add(u16, "lim_c_act_ms", "Ch C active limit");
        rmonRam.add(u16, "lim_c_to_ms",  "Ch C timeout limit");
        rmonRam.add(u16, "lim_a_act_ms", "Ch A active limit");
        rmonRam.add(u16, "lim_a_mon_ms", "Ch A monitor limit");
        rmonRam.add(u16, "lim_a_to_ms",  "Ch A timeout limit");
        rmonRam.add(u16, "lim_b_act_ms", "Ch B active limit");
        rmonRam.add(u16, "lim_b_mon_ms", "Ch B monitor limit");
        rmonRam.add(u16, "lim_b_to_ms",  "Ch B timeout limit");
        rmonRam.add(u16, "tmr_c_low_ms", "Ch C low-threshold timer");
        rmonRam.add(u16, "tmr_c_act_ms", "Ch C active timer");
        rmonRam.add(u16, "tmr_c_to_ms",  "Ch C timeout timer");
        rmonRam.add(u16, "tmr_a_act_ms", "Ch A active timer");
        rmonRam.add(u16, "tmr_a_mon_ms", "Ch A monitor timer");
        rmonRam.add(u16, "tmr_a_to_ms",  "Ch A timeout timer");
        rmonRam.add(u16, "tmr_b_act_ms", "Ch B active timer");
        rmonRam.add(u16, "tmr_b_mon_ms", "Ch B monitor timer");
        rmonRam.add(u16, "tmr_b_to_ms",  "Ch B timeout timer");
        rmonRam.add(u8,  "flag_c_ok",    "Ch C gate OK flag");
        rmonRam.add(u8,  "samp_1240",    "Sampled 0x1240");
        rmonRam.add(u8,  "samp_121a",    "Sampled 0x121A");
        rmonRam.add(u8,  "samp_1221",    "Sampled 0x1221");
        rmonRam.add(u8,  "prev_cnt_a",   "Previous rolling counter A");
        rmonRam.add(u8,  "prev_cnt_b",   "Previous rolling counter B");
        rmonRam.add(u8,  "state_a",      "Eval/timeout state bits A");
        rmonRam.add(u8,  "state_b",      "Fault/checksum state bits B");
        rmonRam.add(u8,  "hist_flags",   "4-sample RX presence history");
        rmonRam.add(u8,  "flags_6c3d",   "History & ESCL flags");
        rmonRam.add(u8,  "flags_6c3e",   "Channel status latch flags");
        rmonRam.add(u8,  "flags_6c3f",   "Init/run state flags");
        DataType dtRmonRam = register(rmonRam);

        StructureDataType monARam = newStruct("can_mon_a_ram_t");
        monARam.add(u32, "cal_timeout_32_ms", "cal(0x302D)*10000");
        monARam.add(u16, "cfg_tmo_0_ms",      "cal(0x30A7)*100");
        monARam.add(u16, "cfg_tmo_8_ms",      "cal(0x30A8)*100");
        monARam.add(u16, "cfg_tmo_1_ms",      "cal(0x30AA)*100");
        monARam.add(u16, "cfg_tmo_2_ms",      "cal(0x30AB)*100");
        monARam.add(u16, "cfg_tmo_3_ms",      "cal(0x30AD)*100");
        monARam.add(u16, "cfg_tmo_4_ms",      "cal(0x30AE)*100");
        monARam.add(u16, "cfg_tmo_9_ms",      "cal(0x30AF)*100");
        monARam.add(u16, "cfg_tmo_6_ms",      "cal(0x30B0)*100");
        monARam.add(u16, "cfg_tmo_5_ms",      "cal(0x30A6)*100");
        monARam.add(u16, "cfg_tmo_7_ms",      "cal(0x309F)*100");
        monARam.add(u16, "cfg_hold_ms",       "round(cal(0x309D)*100)");
        monARam.add(u16, "cfg_flt_deb_ms",    "round(cal(0x3097)*200)");
        monARam.add(u16, "cfg_3099_ms",       "round(cal(0x3099)*100)");
        monARam.add(u16, "cfg_3094_ms",       "round(cal(0x3094)*100)");
        monARam.add(u16, "cfg_3095_ms",       "cal(0x3095)*100");
        monARam.add(u16, "cfg_fast_step_ms",  "cal(0x309A)*20");
        monARam.add(u16, "cfg_out_deb_ms",    "cal(0x30B7)*100");
        monARam.add(u32, "lim_32_ms",         "32-bit timeout limit");
        monARam.add(u32, "run_tmr_32_ms",     "32-bit run timer");
        monARam.add(u16, "tmr_1416_ms",       "Debounce for 0x1416:02");
        monARam.add(u16, "lim_f7_ms",         "Limit F7");
        monARam.add(u16, "lim_f5_ms",         "Limit F5");
        monARam.add(u16, "lim_f1_ms",         "Limit F1");
        monARam.add(u16, "lim_f2_ms",         "Limit F2");
        monARam.add(u16, "lim_f0_ms",         "Limit F0");
        monARam.add(u16, "lim_f8_ms",         "Limit F8");
        monARam.add(u16, "lim_f6_ms",         "Limit F6");
        monARam.add(u16, "lim_f3_ms",         "Limit F3");
        monARam.add(u16, "lim_f4_ms",         "Limit F4");
        monARam.add(u16, "lim_f9_ms",         "Limit F9");
        monARam.add(new ArrayDataType(u8, 6, 1), "reserved_5cfb", "Reserved");
        monARam.add(u16, "lim_out_ms",        "Output debounce limit");
        monARam.add(u16, "lim_sub2_ms",       "Sub-SM2 limit");
        monARam.add(u16, "lim_hold_ms",       "Hold limit");
        monARam.add(u16, "lim_flt_ms",        "Fault debounce limit");
        monARam.add(u16, "tmr_out0_ms",       "Output 0 timer");
        monARam.add(u16, "tmr_out1_ms",       "Output 1 timer");
        monARam.add(u16, "tmr_out2_ms",       "Output 2 timer");
        monARam.add(new ArrayDataType(u8, 4, 1), "reserved_5d0f", "Reserved");
        monARam.add(u16, "tmr_sub2_rec_ms",   "Sub-SM2 recovery timer");
        monARam.add(u16, "tmr_f7_ms",         "Timer F7");
        monARam.add(u16, "tmr_f5_ms",         "Timer F5");
        monARam.add(u16, "tmr_f1_ms",         "Timer F1");
        monARam.add(u16, "tmr_f2_ms",         "Timer F2");
        monARam.add(u16, "tmr_f0_ms",         "Timer F0");
        monARam.add(u16, "tmr_f8_ms",         "Timer F8");
        monARam.add(u16, "tmr_f6_ms",         "Timer F6");
        monARam.add(u16, "tmr_f3_ms",         "Timer F3");
        monARam.add(u16, "tmr_f4_ms",         "Timer F4");
        monARam.add(u16, "tmr_f9_ms",         "Timer F9");
        monARam.add(new ArrayDataType(u8, 6, 1), "reserved_5d29", "Reserved");
        monARam.add(u16, "tmr_sub2_flt_ms",   "Sub-SM2 fault timer");
        monARam.add(u16, "tmr_hold0_ms",      "Hold timer 0");
        monARam.add(u16, "tmr_hold1_ms",      "Hold timer 1");
        monARam.add(u16, "tmr_hold2_ms",      "Hold timer 2");
        monARam.add(u16, "tmr_flt_ms",        "Fault debounce timer");
        monARam.add(u8,  "reserved_5d39",     "Reserved");
        monARam.add(u8,  "state_b",           "State bank B");
        monARam.add(u8,  "state_a",           "State bank A");
        monARam.add(u8,  "state_c",           "State bank C");
        monARam.add(u8,  "latch",             "Sub-group latches");
        monARam.add(u8,  "tout_lo",           "Timeout flags lo");
        monARam.add(u8,  "tout_hi",           "Timeout flags hi");
        monARam.add(u8,  "reserved_5d40",     "Reserved");
        monARam.add(u8,  "init_gate",         "First-tick init gate");
        monARam.add(u8,  "cal_reload",        "1=reload 14C095 cal");
        DataType dtMonARam = register(monARam);

        StructureDataType monBRam = newStruct("can_mon_b_ram_t");
        monBRam.add(u32, "cal_timeout_32_ms", "cal(0x302D)*10000");
        monBRam.add(u16, "cfg_tmo_0_ms",      "cal(0x309E)*100");
        monBRam.add(u16, "cfg_tmo_3_ms",      "cal(0x30A0)*100");
        monBRam.add(u16, "cfg_tmo_2_ms",      "cal(0x30A3)*100");
        monBRam.add(u16, "cfg_tmo_1_ms",      "cal(0x30A5)*100");
        monBRam.add(u16, "cfg_tmo_4_ms",      "cal(0x309F)*100");
        monBRam.add(u16, "cfg_tmo_6_ms",      "cal(0x30A2)*100");
        monBRam.add(u16, "cfg_hold_ms",       "cal(0x3089)*100");
        monBRam.add(u16, "cfg_308f_ms",       "cal(0x308F)*20");
        monBRam.add(u16, "cfg_3090_ms",       "cal(0x3090)*20");
        monBRam.add(u16, "cfg_3091_ms",       "cal(0x3091)*20");
        monBRam.add(u16, "cfg_suba_ms",       "cal(0x3092)*100");
        monBRam.add(u16, "cfg_subb_ms",       "cal(0x3093)*100");
        monBRam.add(u16, "cfg_flt_ms",        "round(cal(0x308C)*200)");
        monBRam.add(u16, "cfg_act_ms",        "round(cal(0x3088)*100)");
        monBRam.add(u16, "cfg_308a_ms",       "cal(0x308A)*100");
        monBRam.add(u16, "cfg_tmo_5_ms",      "cal(0x30A6)*100");
        monBRam.add(u16, "cfg_out_deb_ms",    "cal(0x30B7)*100");
        monBRam.add(u32, "lim_32_ms",         "32-bit timeout limit");
        monBRam.add(u32, "run_tmr_32_ms",     "32-bit run timer");
        monBRam.add(new ArrayDataType(u8, 4, 1), "reserved_5c61", "Reserved");
        monBRam.add(u16, "lim_suba_ms",       "Sub-SM A limit");
        monBRam.add(u16, "lim_subb_ms",       "Sub-SM B limit");
        monBRam.add(u16, "lim_act_ms",        "Active timer limit");
        monBRam.add(u16, "lim_out_ms",        "Output debounce limit");
        monBRam.add(u16, "lim_hold_ms",       "Hold limit");
        monBRam.add(u16, "lim_flt_ms",        "Fault debounce limit");
        monBRam.add(u16, "lim_f0_ms",         "Limit F0");
        monBRam.add(u16, "lim_f6_ms",         "Limit F6");
        monBRam.add(u16, "lim_f2_ms",         "Limit F2");
        monBRam.add(u16, "lim_f4_ms",         "Limit F4");
        monBRam.add(u16, "lim_f5_ms",         "Limit F5");
        monBRam.add(u16, "lim_f1_ms",         "Limit F1");
        monBRam.add(u16, "lim_f3_ms",         "Limit F3");
        monBRam.add(u16, "tmr_out0_ms",       "Output 0 timer");
        monBRam.add(u16, "tmr_out1_ms",       "Output 1 timer");
        monBRam.add(u16, "tmr_out2_ms",       "Output 2 timer");
        monBRam.add(new ArrayDataType(u8, 2, 1), "reserved_5c85", "Reserved");
        monBRam.add(u16, "tmr_suba_out_ms",   "Sub-SM A output timer");
        monBRam.add(u16, "tmr_subb_out_ms",   "Sub-SM B output timer");
        monBRam.add(new ArrayDataType(u8, 6, 1), "reserved_5c8b", "Reserved");
        monBRam.add(u16, "tmr_suba_ms",       "Sub-SM A timer");
        monBRam.add(u16, "tmr_subb_ms",       "Sub-SM B timer");
        monBRam.add(u16, "tmr_act_ms",        "Active holdoff timer");
        monBRam.add(u16, "tmr_flt_ms",        "Fault debounce timer");
        monBRam.add(u16, "tmr_f5_ms",         "Timer F5");
        monBRam.add(u16, "tmr_hold0_ms",      "Hold timer 0");
        monBRam.add(u16, "tmr_hold1_ms",      "Hold timer 1");
        monBRam.add(u16, "tmr_hold2_ms",      "Hold timer 2");
        monBRam.add(u16, "tmr_f0_ms",         "Timer F0");
        monBRam.add(u16, "tmr_f6_ms",         "Timer F6");
        monBRam.add(u16, "tmr_f2_ms",         "Timer F2");
        monBRam.add(u16, "tmr_f4_ms",         "Timer F4");
        monBRam.add(u16, "tmr_f1_ms",         "Timer F1");
        monBRam.add(u16, "tmr_f3_ms",         "Timer F3");
        monBRam.add(u8,  "state_a",           "State bank A");
        monBRam.add(u8,  "state_b",           "State bank B");
        monBRam.add(u8,  "state_c",           "State bank C");
        monBRam.add(u8,  "tout_lo",           "Timeout flags lo");
        monBRam.add(u8,  "tout_hi",           "Timeout flags hi");
        monBRam.add(u8,  "reserved_5cb2",     "Reserved");
        monBRam.add(u8,  "init_gate",         "First-tick init gate");
        monBRam.add(u8,  "cal_reload",        "1=reload 14C095 cal");
        DataType dtMonBRam = register(monBRam);

        StructureDataType monCRam = newStruct("can_mon_c_ram_t");
        monCRam.add(u32, "cal_timeout_32_ms",  "cal(0x302D)*10000");
        monCRam.add(u16, "cfg_tmo_0_ms",       "cal(0x3268)*100");
        monCRam.add(u16, "cfg_tmo_8_ms",       "cal(0x3269)*100");
        monCRam.add(u16, "cfg_tmo_1_ms",       "cal(0x326A)*100");
        monCRam.add(u16, "cfg_tmo_2_ms",       "cal(0x326B)*100");
        monCRam.add(u16, "cfg_tmo_3_ms",       "cal(0x326C)*100");
        monCRam.add(u16, "cfg_tmo_5_ms",       "cal(0x326D)*100");
        monCRam.add(u16, "cfg_tmo_9_ms",       "cal(0x326E)*100");
        monCRam.add(u16, "cfg_tmo_6_ms",       "cal(0x326F)*100");
        monCRam.add(u16, "cfg_tmo_4_ms",       "cal(0x3270)*100");
        monCRam.add(u16, "cfg_tmo_7_ms",       "cal(0x309F)*100");
        monCRam.add(u16, "cfg_3271_ms",        "round(cal(0x3271)*100)");
        monCRam.add(u16, "cfg_hold_ms",        "round(cal(0x3274)*200)");
        monCRam.add(u16, "cfg_3273_ms",        "round(cal(0x3273)*100)");
        monCRam.add(u16, "cfg_327b_ms",        "round(cal(0x327B)*100)");
        monCRam.add(u16, "cfg_3279_ms",        "round(cal(0x3279)*100)");
        monCRam.add(u16, "cfg_sub1_ms",        "round(cal(0x3272)*100)");
        monCRam.add(u16, "cfg_min_3276_77_ms", "min(cfg_3276, cfg_3277)");
        monCRam.add(u16, "cfg_3276_ms",        "cal(0x3276)*20");
        monCRam.add(u16, "cfg_3277_ms",        "cal(0x3277)*20");
        monCRam.add(u16, "cfg_out_deb_ms",     "cal(0x30B7)*100");
        monCRam.add(u32, "lim_32_ms",          "32-bit timeout limit");
        monCRam.add(u32, "run_tmr_32_ms",      "32-bit run timer");
        monCRam.add(u16, "lim_f7_ms",          "Limit F7");
        monCRam.add(u16, "lim_f2_ms",          "Limit F2");
        monCRam.add(u16, "lim_f3_ms",          "Limit F3");
        monCRam.add(u16, "lim_f0_ms",          "Limit F0");
        monCRam.add(u16, "lim_f8_ms",          "Limit F8");
        monCRam.add(u16, "lim_f6_ms",          "Limit F6");
        monCRam.add(u16, "lim_f4_ms",          "Limit F4");
        monCRam.add(u16, "lim_f5_ms",          "Limit F5");
        monCRam.add(u16, "lim_f9_ms",          "Limit F9");
        monCRam.add(new ArrayDataType(u8, 2, 1), "reserved_5bdf", "Reserved");
        monCRam.add(u16, "lim_f10_ms",         "Limit F10");
        monCRam.add(u16, "lim_sw1_ms",         "Sub-SM sw1 limit");
        monCRam.add(new ArrayDataType(u8, 2, 1), "reserved_5be5", "Reserved");
        monCRam.add(u16, "lim_out_ms",         "Output debounce limit");
        monCRam.add(u16, "lim_sub1_ms",        "Sub-SM 1 limit");
        monCRam.add(new ArrayDataType(u8, 2, 1), "reserved_5beb", "Reserved");
        monCRam.add(u16, "lim_hold_ms",        "Hold limit");
        monCRam.add(u16, "lim_sw2_ms",         "Sub-SM sw2 limit");
        monCRam.add(u16, "tmr_out0_ms",        "Output 0 timer");
        monCRam.add(u16, "tmr_out1_ms",        "Output 1 timer");
        monCRam.add(u16, "tmr_out2_ms",        "Output 2 timer");
        monCRam.add(new ArrayDataType(u8, 4, 1), "reserved_5bf7", "Reserved");
        monCRam.add(u16, "tmr_14ce02_ms",      "Timer 0x14CE:02");
        monCRam.add(u16, "tmr_14ce01_ms",      "Timer 0x14CE:01");
        monCRam.add(u16, "tmr_131b04_ms",      "Timer 0x131B:04");
        monCRam.add(u16, "tmr_f7_ms",          "Timer F7");
        monCRam.add(u16, "tmr_f2_ms",          "Timer F2");
        monCRam.add(u16, "tmr_f3_ms",          "Timer F3");
        monCRam.add(u16, "tmr_f0_ms",          "Timer F0");
        monCRam.add(u16, "tmr_f8_ms",          "Timer F8");
        monCRam.add(u16, "tmr_f6_ms",          "Timer F6");
        monCRam.add(u16, "tmr_f4_ms",          "Timer F4");
        monCRam.add(u16, "tmr_f5_ms",          "Timer F5");
        monCRam.add(u16, "tmr_f9_ms",          "Timer F9");
        monCRam.add(new ArrayDataType(u8, 2, 1), "reserved_5c13", "Reserved");
        monCRam.add(u16, "tmr_f10_ms",         "Timer F10");
        monCRam.add(u16, "tmr_sw1_ms",         "Sub-SM sw1 timer");
        monCRam.add(new ArrayDataType(u8, 2, 1), "reserved_5c19", "Reserved");
        monCRam.add(u16, "tmr_sub1_ms",        "Sub-SM 1 timer");
        monCRam.add(new ArrayDataType(u8, 2, 1), "reserved_5c1d", "Reserved");
        monCRam.add(u16, "tmr_hold0_ms",       "Hold timer 0");
        monCRam.add(u16, "tmr_hold1_ms",       "Hold timer 1");
        monCRam.add(u16, "tmr_hold2_ms",       "Hold timer 2");
        monCRam.add(u16, "tmr_sw2_ms",         "Sub-SM sw2 timer");
        monCRam.add(u8,  "reserved_5c27",      "Reserved");
        monCRam.add(u8,  "state_a",            "State bank A");
        monCRam.add(u8,  "state_b",            "State bank B");
        monCRam.add(u8,  "state_c",            "State bank C");
        monCRam.add(u8,  "tout_lo",            "Timeout flags lo");
        monCRam.add(u8,  "tout_hi",            "Timeout flags hi");
        monCRam.add(u8,  "latch",              "Sub-group latches");
        monCRam.add(u8,  "reserved_5c2e",      "Reserved");
        monCRam.add(u8,  "init_gate",          "First-tick init gate");
        monCRam.add(u8,  "cal_reload",         "1=reload 14C095 cal");
        DataType dtMonCRam = register(monCRam);

        // Apply confirmed struct instances at Ghidra RAM / MMIO / ROM addresses
        println("Applying /BCMii structs to confirmed RAM/MMIO/ROM addresses...");
        applyAt("0x000140", dtMscan,    "MSCAN0_REGS");
        applyAt("0x000180", dtMscan,    "MSCAN1_REGS");
        applyAt("0x0001C0", dtMscan,    "MSCAN2_REGS");

        applyAt("0x7FC652", new ArrayDataType(dtCrgMode, 3, dtCrgMode.getLength()), "k_crg_clock_modes");
        applyAt("0x7FC661", dtCrgCfg,    "k_crg_mcu_cfg");

        applyAt("0x0F921A", dtRmonTupA,  "g_rmon_tuple_a");
        applyAt("0x0F921F", dtRmonTupB,  "g_rmon_tuple_b");
        applyAt("0x0F9467", dtRmonCnt,   "g_rmon_fault_counters");
        applyAt("0x0F9F56", dtUdsPdu,    "g_uds_rx_pdu");
        applyAt("0x0F9F64", dtUdsPdu,    "g_uds_tx_pdu");
        applyAt("0x0F9F72", dtUdsPdu,    "g_uds_req_pdu");
        applyAt("0x0F9F80", dtUdsPdu,    "g_uds_resp_pdu");

        applyAt("0x0FC294", dtCrgRam,    "g_crg_drv_ram");
        applyAt("0x0FC348", dtRxPayBank, "g_can_rx_payload_bank");
        applyAt("0x0FC4DA", dtFaultRing, "g_fault_log_ring");
        applyAt("0x0FC507", dtSchedCtx,  "g_sched_lifecycle_ctx");
        applyAt("0x0FC567", dtBistCtx,   "g_bist_ctx");
        applyAt("0x0FC577", new ArrayDataType(dtTraceSlot, 2, dtTraceSlot.getLength()), "g_os_trace_slots");
        applyAt("0x0FCFE3", dtDemQ,      "g_dem_dtc_event_queue");
        applyAt("0x0FD774", dtDetRec,    "g_det_last_error");
        applyAt("0x0FD99E", dtIpcSnap,   "g_ipc_tx_snapshot");
        applyAt("0x0FDB99", dtMonCRam,   "g_can_mon_c_ram");
        applyAt("0x0FDC33", dtMonBRam,   "g_can_mon_b_ram");
        applyAt("0x0FDCB7", dtMonARam,   "g_can_mon_a_ram");

        applyAt("0x0FEC0E", dtRmonRam,   "g_rmon_state_ram");

        // Ghidra HCS_HC12.sinc maps CPU 0x3000..0x3FFF to RAM_FIXED_FF (0x0FF000..0x0FFFFF)
        applyAt("0x0FF6B6", new ArrayDataType(dtTsSlot, 11, dtTsSlot.getLength()), "g_sched_timeslice_slots");
        applyAt("0x0FF919", dtTpTmr,     "g_isotp_timer_ctx");
        applyAt("0x0FF951", dtTpFrame,   "g_isotp_rx_frame");
        applyAt("0x0FF972", dtTpFrame,   "g_isotp_tx_frame");
        applyAt("0x0FFA00", dtT2Ram,     "g_task2_safety_ram");
        applyAt("0x0FFC00", dtXgMbox,    "g_xg_shared_mbox");
        applyAt("0x0FFCFA", dtSigRef,    "g_com_sig_refresh_ctx");

        println("ApplyBcmStructs complete: 31 /BCMii data types registered.");
    }
}
