# Focus MK3.5 FL (`ff35-fl-retrofit-kit`) DBCs vs. Focus MK3 Pre-FL (`BV6N`) Confirmed DBC

Comparison of the DBC suite in `third_party/ff35-fl-retrofit-kit/05_DBCS_AND_REAL_CAN_LOGS/dbcs/` (Focus MK3.5 Facelift `GV6T-14C094-AH` + `GV6T-14C403-AF`, Kuga Mk2.5 IPC `KJ5T`, FL PAM `F1ET`, FL HVAC `F1ET`, PCM `EDC17`, and live 3-bus logs) against our instruction-verified pre-FL BCMii DBC (`dbcs/focus_mk3_bcmii_confirmed.dbc`) and `BV6N-14C403-BA` SIGCFG.

---

## 1. Inventory & Scope Comparison

| DBC File | Bus / Scope | Messages | Signals | BCM-Sent Msgs | Update Bits (`_UB`) | Confidence Tags |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **`dbcs/focus_mk3_bcmii_confirmed.dbc`** (ours) | Flat (MS-CAN BCMii + UDS) | 13 | 20 | 11 | 0 | 100% instruction-confirmed (`BV6N` SIGCFG + `body_app`) |
| `FF35_C1MCA_HS.dbc` | HS-CAN (500 kbps) | 75 | 847 | 17 | 80 | `[B]` 473 / `[V]` 343 / `[H]` 31 (96.1% changing-bit cov.) |
| `FF35_C1MCA_MS.dbc` | MS-CAN (125 kbps) | 81 | 1,014 | 50 | 155 | `[B]` 507 / `[V]` 404 / `[H]` 103 (95.4% changing-bit cov.) |
| `FF35_C1MCA_I.dbc` | I-CAN (Infotainment) | 155 | 1,111 | 0 | 3 | `[B]` 657 / `[V]` 401 / `[H]` 53 (95.7% changing-bit cov.) |
| `FF35_C1MCA_ADAS_LIGHTING_EXTENDED.dbc` | Combined ADAS/Lighting subset | 110 | 509 | 48 | 2 | `[B]` 358 / `[V]` 38 |

---

## 2. Key Architectural & Methodology Knowledge Gained from `ff35-fl-retrofit-kit`

1. **Mandatory 3-Bus Separation (`HS` / `MS` / `I`) — Same CAN IDs Carry Unrelated Messages**:
   - C1CMA reuses identical CAN IDs on HS-CAN, MS-CAN, and I-CAN for completely different senders and payloads (e.g., `0x040` = MS BCM PATS/belts vs. HS CCM ACC target; `0x080` = MS BCM power/doors vs. HS PCM pedal/torque vs. I-CAN IPC RTC; `0x1A8` = MS BCM vs. HS CCM; `0x1E0` = MS BCM vs. HS ABS wheel ticks; `0x290` = MS BCM ambient/telltales vs. HS BCM AHB control vs. I-CAN APIM illum).
   - Only `0x400` (CCC), `0x405` (VIN/odometer/battery/tyre), and `0x40A` (GGCC) are gateway-forwarded identically across HS → MS → I-CAN.
   - All 8 non-UDS frames in our current `focus_mk3_bcmii_confirmed.dbc` belong to **MS-CAN** (`FF35_C1MCA_MS.dbc`).

2. **Discovery of Missing `BV6N-14C403-BA` HS-CAN and MSX-CAN TX Tables**:
   - Our `tools/build_confirmed_dbc.py` scanned `0x7C9000..0x7CD000`, which only captured the 40 MS-CAN TX frames (`flag = 0x239E..0x23A2`).
   - Scanning the full `BV6N-14C403-BA` SIGCFG image reveals:
     - **HS-CAN TX table at `0x7C69A4..0x7C6B64`** (`flag = 0x2020..0x2021`, **16 IDs**): `0x030 0x0C8 0x150 0x17E 0x260 0x290 0x310 0x360 0x380 0x3B4 0x400 0x405 0x40A 0x435 0x581 0x72E` — **16 of 17** `GV6T` HS-CAN TX IDs (only `0x420` is new on FL `GV6T`).
     - **MSX / BLIS CAN TX table** (`flag = 0x23E8`, **9 IDs**): `0x120 0x370 0x400 0x405 0x501 0x581 0x7C4 0x7C6 0x7DF` — **9 of 10** `GV6T` MSX TX IDs (only `0x380` is new on FL `GV6T`).
     - **MS-CAN TX table** (`flag = 0x239E..0x23A2`, **40 IDs**): all 36 non-diagnostic IDs are 100% present as BCM TX messages in `FF35_C1MCA_MS.dbc` (the remaining 4 are `0x690`, `0x72E`, `0x7CC`, `0x7CE`, explicitly noted as omitted diagnostic/test IDs in `CHANGELOG_DBC.md`).

3. **Volcano Update Bits (`_UB`) & Frame Clear-Masks**:
   - `FF35_C1MCA_MS.dbc` models 155 Volcano update bits (`*_UB` / `BcmUb*`) set on signal write and cleared after TX via the frame descriptor's 8-byte clear mask.
   - Our `BV6N` 12-byte SIGCFG descriptors store the exact same update-bit mask at byte `+8`, matching `FF35_C1MCA_MS.dbc` bit-for-bit on every tested signal:
     - `0x080`: `Vehicle_Mode` UB `4|1` (`BcmTx143970_UB`), `Power_Mode` UB `2|1` (`BcmUb080_b0_2`), `Door_Ajar_Bits` UB `0|1` (`BcmUb080_b0_0`), `Engine_Run_State` UB `6|1` (`BcmUb080_b0_6`).
     - `0x1E0`: `Int_Illum_Dimming_Level` UB `6|1` (`BcmTx144424_UB`).

4. **Compacted RAM Frame Buffers Warning**:
   - `CHANGELOG_DBC.md` documents that Volcano compacts some BCM TX frame buffers in RAM using a stored-byte mask (omitting unused bytes from RAM).
   - Inspecting `BV6N` HS-CAN `fbuf` spacing confirms `BV6N` also compacts buffers (e.g., `0x290` `fbuf=0x2625` → `0x030` `fbuf=0x262C` is 7 bytes; `0x17E` `0x266B` → `0x72E` `0x2670` is 5 bytes). None of our 8 confirmed MS-CAN frames were affected, but any future HS-CAN or full-SIGCFG extraction must account for the stored-byte mask.

5. **Multiplexed Config & Transport Decoding**:
   - `0x400` (CCC): `FF35_C1MCA_I.dbc` expands all 36 pages (`1..36`) into **252 multiplexed signals** (`Ccc1..Ccc252`, DID `0x8101 + n`).
   - `0x405`: Decoded pages `1` (power/mode + 32-bit 10 Hz counter), `2` (battery voltage `0.25 V/bit` + odometer in km), `5` (tyre circumference in mm), `0x10..0x12` (17-char ASCII VIN).
   - `0x40A` (GGCC): Split into 16-bit `GgccMuxId` (`7|16@0+`, e.g., `0xC000..0xC001`, `0xC100..0xC105` ASCII VIN, `0xFF00..0xFF21`) + 48-bit `GgccMuxData` (`23|48@0+`).
   - Note: `FF35` DBCs also include custom mod frames (`SAJAT MOD-keret`: HS `0x29A/0x29B/0x29F/0x3A0/0x3A2`, MS `0x281/0x3E2/0x3A0 b1.6`) that do not exist on stock cars.

---

## 3. Signal-by-Signal Comparison (`focus_mk3_bcmii_confirmed.dbc` vs. `FF35_C1MCA_MS.dbc`)

| CAN ID (MS) | Our Signal (`BV6N` Confirmed) | `FF35_C1MCA_MS.dbc` Match | Verdict & Gained Knowledge |
| :--- | :--- | :--- | :--- |
| **`0x040`** | `PATS_Auth_Status` `18\|3@0+` | `BcmTx143E20` `18\|3@0+` `[V]` | **Bit-exact match.** Our `BV6N` RE resolves `BcmTx143E20` ("meaning open") to Task 2 ASIL PATS auth status. |
| **`0x080`** | `Vehicle_Mode` `13\|4@0+` | `BcmTx143970` `13\|4@0+` `[V]` (+ UB `4\|1`) | **Bit-exact match.** Our `BV6N` RE resolves `BcmTx143970` to Vehicle Mode (`0=Normal, 3=Transport, 5=Crash`). |
| **`0x080`** | `Power_Mode` `20\|5@0+` | `PowerModeLow4` `19\|4@0+` `[B]` (+ UB `2\|1`) | **Width refinement:** `FF35` comment cites Kuga IPC RX #65 `20\|5` (confirming our 5-bit width); `PowerModeLow4` only covers lower 4 bits. |
| **`0x080`** | `Door_Ajar_Bits` `29\|6@0+` | 6× 1-bit signals `29\|1`..`24\|1` `[B]` (+ UB `0\|1`) | **Exact bit decomposition gained from FF35:** `29`=Hood, `28`=Trunk, `27`=RR, `26`=RL, `25`=Pass, `24`=Driver (`0=open, 1=closed`). |
| **`0x080`** | `Engine_Run_State` `44\|5@0+` | `PowerModeCopy` `43\|4@0+` `[V]` (+ UB `6\|1`) | **Width + semantic check:** `FF35` cites Kuga IPC RX #66 `44\|5` (confirming our 5-bit width); our `BV6N` RE shows RAM `0x1312` (`pwr_mode` engine run state), whereas `FF35` saw it track `PowerMode` on 3 values in 1 session. |
| **`0x110`** | `Vehicle_Motion_Flag` `9\|2@0+` | `BcmTx144884` `9\|2@0+` `[V]` | **Bit-exact match.** Our `BV6N` RE resolves `BcmTx144884` to `veh_spd_filter_run` motion flag. |
| **`0x110`** | `Vehicle_Speed_Filt` `55\|16@0+` (`0.01`) | `VehicleSpeed` `55\|16@0+` (`0.01 km/h`) `[B]` | **Bit-exact & scaling-exact match.** |
| **`0x1A8`** | `AC_Evap_Temp` `49\|10@0+` (`0.125, -50`) | `AmbientTempRawCopy` `49\|10@0+` (`1, 0`) `[B]` | **Semantic & scaling correction for FF35:** `FF35` correlated `HS 0x260`/`MS 0x1A8` (`raw 414..576`) against `IntakeAirTemp` with "offset open". Our `BV6N` M25 RE (`B1B71`/DID `411A`, distinct from ambient `0x1247`) proves it is **A/C Evaporator Temp** with `(0.125, -50) °C` (`414..576` = `+1.75..+22.0 °C`). |
| **`0x1A8`** | `AC_Evap_Temp_Qual` `54\|2@0+` | `BcmTx143C04` `54\|2@0+` `[V]` | **Bit-exact match.** Our `BV6N` RE resolves `BcmTx143C04` to evaporator temp qualifier. |
| **`0x1E0`** | `Int_Illum_Dimming_Level` `21\|4@0+` | `BcmTx144424` `21\|4@0+` `[V]` (+ UB `6\|1`) | **Bit-exact match.** Our `BV6N` RE resolves `BcmTx144424` (`JV6T DAT_40002e66`) to interior dimming level. |
| **`0x290`** | `Ext_Light_Telltale` `19\|4@0+` | `IpcFw133290193` `19\|3` `[H]` + `BcmTx144104_UB` `16\|1` `[B]` | **Pre-FL vs. FL layout difference:** `BV6N` SIGCFG `0x7C:260A` genuinely has mask `0x0F` (`19\|4`, no UB); `GV6T` split bit 16 into an UB and narrowed the field to 3 bits. |
| **`0x290`** | `ALS_Twilight_Level` `31\|8@0+` | `BcmTx1438E4` `27\|4` `[V]` + `IpcFw132290314` `31\|4` `[H]` | **Pre-FL vs. FL layout difference:** `BV6N` SIGCFG `0x7C:25E6` genuinely has mask `0xFF` (`31\|8`); `GV6T` split byte 3 into two 4-bit nibbles. |
| **`0x400`** | `CCC_Mux_Block_Index` `7\|8`, `CCC_Payload_Bytes` `15\|56` | `CccPageIdx` `7\|8`, `CccPageData` `15\|56` `[B]` | **Bit-exact match** on HS & MS; I-CAN expands all 252 CCC bytes. |
| **`0x40A`** | `VehicleGGCCData` `7\|64@0+` | `GgccMuxId` `7\|16` + `GgccMuxData` `23\|48` `[B]` | **Exact refinement gained from FF35:** splits our raw 64-bit blob into 16-bit mux ID + 48-bit payload. |
| **`0x726/72E/7CC/7CE/7DF`** | UDS/OBD diagnostic frames | Omitted (noted in `CHANGELOG_DBC.md`) | Present only in our DBC. |
