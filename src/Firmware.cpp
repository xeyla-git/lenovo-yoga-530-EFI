// Stage 5: firmware upload. Follows Linux ath10k core_probe_fw + core_start up to BMI_DONE
// (core.c, hw.c), for qca9377 hw1.1 over PCI. Firmware files are built into the kext
// (FirmwareBlobs.s) because OpenCore-injected kexts can't load bundle resources.
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>
#include <kern/clock.h>

#define LOG(fmt, ...) IOLog("AtherosWifi: " fmt "\n", ##__VA_ARGS__)
#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

extern "C" {
extern const uint8_t ath_fw_file[];
extern const uint32_t ath_fw_file_len;
extern const uint8_t ath_board_file[];
extern const uint32_t ath_board_file_len;
}

static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return OSSwapLittleToHostInt32(v); }
static inline uint32_t align4(uint32_t v) { return (v + 3) & ~3u; }

// firmware-6.bin: "QCA-ATH10K\0" padded to 4, then {id, len, data padded to 4} elements
// (core.c ath10k_core_fetch_firmware_api_n).
int AtherosWifi::parseFirmware(FwFile &fw) {
    static const char magic[] = "QCA-ATH10K";
    const uint8_t *d = ath_fw_file;
    uint32_t len = ath_fw_file_len;
    if (len < sizeof(magic) || memcmp(d, magic, sizeof(magic))) return -1;
    d += align4(sizeof(magic)); len -= align4(sizeof(magic));
    while (len > 8) {
        uint32_t id = rd32(d), n = rd32(d + 4);
        d += 8; len -= 8;
        if (n > len) return -2;
        switch (id) {
        case 0: if (n < sizeof(fw.version)) { memcpy(fw.version, d, n); fw.version[n] = 0; } break;
        case 2: for (uint32_t i = 0; i < n && i < 4; i++) fw.features |= (uint32_t)d[i] << (8 * i); break;
        case 3: fw.image = d; fw.imageLen = n; break;
        case 4: fw.otp = d; fw.otpLen = n; break;
        case 5: if (n == 4) fw.wmiOp = rd32(d); break;
        case 6: if (n == 4) fw.htcOp = rd32(d); break;
        case 7: return -3;            // code swap image: not supported (this firmware has none)
        default: break;
        }
        n = align4(n);
        if (n > len) break;
        d += n; len -= n;
    }
    return fw.image && fw.imageLen ? 0 : -4;
}

// board-2.bin: "QCA-ATH10K-BOARD\0" padded, then BOARD elements, each holding NAME and DATA
// sub-elements (core.c ath10k_core_search_bd / parse_bd_ie_board). Match on PCI ids.
int AtherosWifi::findBoardData(const uint8_t **data, uint32_t *dataLen, char *name, size_t nameLen) {
    snprintf(name, nameLen, "bus=pci,vendor=%04x,device=%04x,subsystem-vendor=%04x,subsystem-device=%04x",
             pci->configRead16(kIOPCIConfigVendorID), pci->configRead16(kIOPCIConfigDeviceID),
             pci->configRead16(kIOPCIConfigSubSystemVendorID), pci->configRead16(kIOPCIConfigSubSystemID));
    size_t nl = strlen(name);
    static const char magic[] = "QCA-ATH10K-BOARD";
    const uint8_t *d = ath_board_file;
    uint32_t len = ath_board_file_len;
    if (len < sizeof(magic) || memcmp(d, magic, sizeof(magic))) return -1;
    d += align4(sizeof(magic)); len -= align4(sizeof(magic));
    while (len > 8) {
        uint32_t id = rd32(d), n = rd32(d + 4);
        d += 8; len -= 8;
        if (align4(n) > len) return -2;
        if (id == 0) {                               // ATH10K_BD_IE_BOARD
            const uint8_t *s = d; uint32_t sl = n; bool match = false;
            while (sl > 8) {
                uint32_t sid = rd32(s), sn = rd32(s + 4);
                s += 8; sl -= 8;
                if (align4(sn) > sl) return -3;
                if (sid == 0 && sn == nl && !memcmp(s, name, nl)) match = true;
                if (sid == 1 && match) { *data = s; *dataLen = sn; return 0; }
                s += align4(sn); sl -= align4(sn);
            }
        }
        d += align4(n); len -= align4(n);
    }
    return -4;
}

// core.c ath10k_init_configure_target
int AtherosWifi::configureTarget() {
    int r;
    uint32_t flag = 0;
    if ((r = bmiWrite32(ath::HI_APP_HOST_INTEREST, ath::HTC_PROTOCOL_VERSION))) return r;
    if ((r = bmiRead32(ath::HI_OPTION_FLAG, &flag))) return r;
    flag |= 1u << ath::HI_OPTION_NUM_DEV_SHIFT;
    flag |= ath::HI_OPTION_FW_MODE_AP << ath::HI_OPTION_FW_MODE_SHIFT;
    flag |= 1u << ath::HI_OPTION_MAC_ADDR_METHOD_SHIFT;
    if ((r = bmiWrite32(ath::HI_OPTION_FLAG, flag))) return r;
    if ((r = bmiWrite32(ath::HI_BE, 0))) return r;
    if ((r = bmiWrite32(ath::HI_FW_SWAP, 0))) return r;
    return bmiWrite32(ath::HI_PWR_MGMT_PARAMS_EXT, ath::DEVICE_ID);
}

// hw.c ath10k_hw_qca6174_enable_pll_clock. Linux ignores failure here, and so do we.
int AtherosWifi::enablePllClock() {
    uint32_t v = 0;
    if (bmiReadSocReg(ath::T_RTC_SOC | ath::EFUSE_OFF, &v)) return -1;
    uint32_t xtal = (v & 0x700) >> 8;
    PROP("ath-pll-xtal-sel", xtal, 32);
    if (xtal >= 7) return -2;
    const ath::ClkParams &c = ath::QCA6174_CLK[xtal];

    if (bmiReadSocReg(ath::T_RTC_SOC | ath::BB_PLL_CONFIG_OFF, &v)) return -3;
    v &= ~(0x0003ffffu | 0x001c0000u);
    v |= (c.rnfrac & 0x3ffff) | ((c.outdiv << 18) & 0x1c0000);
    if (bmiWriteSocReg(ath::T_RTC_SOC | ath::BB_PLL_CONFIG_OFF, v)) return -4;

    if (bmiReadSocReg(ath::T_RTC_WMAC | ath::WLAN_PLL_SETTLE_OFF, &v)) return -5;
    v = (v & ~0x7ffu) | (c.settle & 0x7ff);
    if (bmiWriteSocReg(ath::T_RTC_WMAC | ath::WLAN_PLL_SETTLE_OFF, v)) return -6;

    if (bmiReadSocReg(ath::T_RTC_SOC | ath::SOC_CORE_CLK_CTRL_OFF, &v)) return -7;
    v = (v & ~0x7u) | 1;
    if (bmiWriteSocReg(ath::T_RTC_SOC | ath::SOC_CORE_CLK_CTRL_OFF, v)) return -8;

    uint32_t one = OSSwapHostToLittleInt32(1);
    if (bmiWriteMemory(ath::CORE_CLK_DIV_ADDR, &one, 4)) return -9;

    const uint32_t pllCtl = ath::T_RTC_WMAC | ath::WLAN_PLL_CONTROL_OFF;
    const uint32_t sync = ath::T_RTC_WMAC | ath::RTC_SYNC_STATUS_OFF;
    if (bmiReadSocReg(pllCtl, &v)) return -10;
    v |= ((c.refdiv << 10) & 0x3c00) | (c.div & 0x3ff) | (1u << 18);
    if (bmiWriteSocReg(pllCtl, v)) return -11;
    for (int i = 0; ; i++) {                       // PLL settles (max ~1 s)
        if (bmiReadSocReg(sync, &v)) return -12;
        if (!(v & 0x20)) break;
        if (i > 1000) return -13;
        IODelay(1000);
    }
    if (bmiReadSocReg(pllCtl, &v)) return -14;
    v &= ~0x10000u;                                  // clear bypass
    if (bmiWriteSocReg(pllCtl, v)) return -15;
    for (int i = 0; ; i++) {
        if (bmiReadSocReg(sync, &v)) return -16;
        if (!(v & 0x20)) break;
        if (i > 1000) return -17;
        IODelay(1000);
    }
    if (bmiReadSocReg(ath::T_RTC_SOC | ath::SOC_CPU_CLOCK_OFF, &v)) return -18;
    v = (v & ~0x3u) | 1;
    if (bmiWriteSocReg(ath::T_RTC_SOC | ath::SOC_CPU_CLOCK_OFF, v)) return -19;
    if (bmiReadSocReg(pllCtl, &v)) return -20;
    v &= ~(1u << 18);                                // clear nopwd
    if (bmiWriteSocReg(pllCtl, v)) return -21;

    if (bmiWriteMemory(ath::CPU_PLL_INIT_ADDR, &one, 4)) return -22;
    uint32_t freq = OSSwapHostToLittleInt32(ath::TARGET_CPU_FREQ);
    if (bmiWriteMemory(ath::CPU_SPEED_ADDR, &freq, 4)) return -23;
    return 0;
}

// core.c ath10k_download_board_data (+ ath10k_push_board_ext_data)
int AtherosWifi::downloadBoardData(const uint8_t *data, uint32_t len) {
    uint32_t extAddr = 0, boardAddr = 0;
    if (bmiRead32(ath::HI_BOARD_EXT_DATA, &extAddr)) return -1;
    PROP("ath-board-ext-addr", extAddr, 32);
    if (extAddr) {
        if (len != ath::BOARD_DATA_SZ + ath::BOARD_EXT_DATA_SZ) return -2;
        // ext size is 0 for qca9377, so only the config word is written
        if (bmiWrite32(ath::HI_BOARD_EXT_DATA_CONFIG, (ath::BOARD_EXT_DATA_SZ << 16) | 1)) return -3;
    }
    if (bmiRead32(ath::HI_BOARD_DATA, &boardAddr)) return -4;
    PROP("ath-board-addr", boardAddr, 32);
    if (!boardAddr) return -5;
    if (bmiWriteMemory(boardAddr, data, len < ath::BOARD_DATA_SZ ? len : ath::BOARD_DATA_SZ)) return -6;
    if (bmiWrite32(ath::HI_BOARD_DATA_INITIALIZED, 1)) return -7;
    return 0;
}

// hw.c ath10k_hw_diag_segment_download: addresses outside the first 1 MB of each window need
// CPU_ADDR_MSB (FW_RAM_CONFIG) pointed at their region; restore it to DRAM afterwards.
int AtherosWifi::diagSegmentDownload(const uint8_t *buf, uint32_t addr, uint32_t len) {
    if (addr < ath::DRAM_BASE + ath::REGION_LIMIT) return diagWriteMem(addr, buf, len);
    int r;
    uint32_t region = (addr >> 20) & 0xf;
    uint32_t off = addr & (ath::REGION_LIMIT - 1);
    write32(ath::FW_RAM_CONFIG, region);
    if (off + len > ath::REGION_LIMIT) {
        uint32_t first = ath::REGION_LIMIT - off;
        r = diagWriteMem(addr, buf, first);
        if (!r) {
            write32(ath::FW_RAM_CONFIG, region + 1);
            r = diagWriteMem(addr & ~(ath::REGION_LIMIT - 1), buf + first, len - first);
        }
    } else {
        r = diagWriteMem(addr, buf, len);
    }
    write32(ath::FW_RAM_CONFIG, (ath::DRAM_BASE >> 20) & 0xf);
    return r;
}

// hw.c ath10k_hw_diag_fast_download: "SGMT" file of {addr, len, data} segments.
int AtherosWifi::diagFastDownload(const uint8_t *buf, uint32_t len) {
    if (len < 8 || rd32(buf) != ath::SGMT_MAGIC) return -1;
    if (rd32(buf + 4) != 0) return -2;               // compressed: not supported
    const uint8_t *p = buf + 8;
    uint32_t left = len - 8, segs = 0;
    while (left) {
        if (left < 8) return -3;
        uint32_t addr = rd32(p), n = rd32(p + 4);
        p += 8; left -= 8;
        if (n == ath::SGMT_DONE) break;
        if (n == ath::SGMT_BEGINADDR) {
            PROP("ath-fw-start-addr", addr, 32);
            int r = bmiSetStart(addr);
            if (r) return -100 + r;
            continue;
        }
        if (n == ath::SGMT_BDDATA || n == ath::SGMT_EXEC) return -4;
        if (n > left) return -5;
        int r = diagSegmentDownload(p, addr, n);
        if (r) { PROP("ath-fw-bad-segment", addr, 32); return -200 + r; }
        segs++;
        p += n; left -= n;
    }
    PROP("ath-fw-segments", segs, 32);
    return 0;
}

// Whole sequence. Sets ath-fw-step to the step being run, so a failure shows where.
int AtherosWifi::bootFirmware() {
    int r;
    uint32_t t0 = 0, ms = 0;
    clock_sec_t s; clock_usec_t us;
    auto now = [&]() { clock_get_system_microtime(&s, &us); return (uint32_t)(s * 1000 + us / 1000); };
    #define STEP(name) do { setProperty("ath-fw-step", name); } while (0)

    STEP("parse firmware");
    FwFile fw;
    r = parseFirmware(fw);
    PROP("ath-fw-parse", (uint32_t)r, 32);
    if (r) return -1;
    setProperty("ath-fw-version", fw.version);
    PROP("ath-fw-features", fw.features, 32);
    PROP("ath-fw-wmi-op", fw.wmiOp, 32);
    PROP("ath-fw-htt-op", fw.htcOp, 32);

    STEP("find board data");
    const uint8_t *board = nullptr; uint32_t boardLen = 0; char name[128];
    r = findBoardData(&board, &boardLen, name, sizeof(name));
    setProperty("ath-board-name", name);
    PROP("ath-board-find", (uint32_t)r, 32);
    if (r) return -2;
    PROP("ath-board-len", boardLen, 32);

    STEP("configure target");
    if ((r = configureTarget())) { PROP("ath-fw-err", (uint32_t)r, 32); return -3; }

    STEP("pll clock");
    t0 = now();
    r = enablePllClock();
    PROP("ath-pll-result", (uint32_t)r, 32);          // not fatal, as in Linux
    PROP("ath-pll-ms", now() - t0, 32);

    STEP("board data");
    t0 = now();
    if ((r = downloadBoardData(board, boardLen))) { PROP("ath-fw-err", (uint32_t)r, 32); return -4; }
    PROP("ath-board-ms", now() - t0, 32);

    if (fw.otp && fw.otpLen) {
        STEP("otp upload");
        t0 = now();
        if ((r = bmiFastDownload(ath::PATCH_LOAD_ADDR, fw.otp, fw.otpLen))) { PROP("ath-fw-err", (uint32_t)r, 32); return -5; }
        PROP("ath-otp-upload-ms", now() - t0, 32);
        STEP("otp execute");
        uint32_t result = 0xffffffff;
        if ((r = bmiExecute(ath::PATCH_LOAD_ADDR, ath::OTP_EXE_PARAM, &result))) { PROP("ath-fw-err", (uint32_t)r, 32); return -6; }
        PROP("ath-otp-result", result, 32);               // firmware feature IGNORE_OTP_RESULT is set
    }
    PROP("diag-fw-ind-after-otp", read32(ath::FW_INDICATOR), 32);

    STEP("firmware upload");
    t0 = now();
    r = diagFastDownload(fw.image, fw.imageLen);
    PROP("ath-fw-upload-result", (uint32_t)r, 32);
    PROP("ath-fw-upload-ms", now() - t0, 32);
    if (r) {
        // Linux falls back to a BMI stream download if the diag path fails.
        STEP("firmware upload (BMI fallback)");
        t0 = now();
        r = bmiFastDownload(ath::PATCH_LOAD_ADDR, fw.image, fw.imageLen);
        PROP("ath-fw-bmi-upload-result", (uint32_t)r, 32);
        PROP("ath-fw-bmi-upload-ms", now() - t0, 32);
        if (r) return -7;
    }

    STEP("uart off");
    if ((r = bmiWrite32(ath::HI_SERIAL_ENABLE, 0))) { PROP("ath-fw-err", (uint32_t)r, 32); return -8; }

    STEP("bmi done");
    PROP("diag-fw-ind-before-done", read32(ath::FW_INDICATOR), 32);
    if ((r = bmiDone())) { PROP("ath-fw-err", (uint32_t)r, 32); return -9; }

    // The firmware now boots. Its first message is HTC READY on CE1 (Linux: hif_start posts
    // receive buffers, then htc_wait_target). Post one buffer and watch for it, max 3 s.
    STEP("wait for HTC ready");
    bzero(bmiResp.virt, bmiResp.len);
    if (!cePostRecv(ath::BMI_CE_TO_HOST, bmiResp.bus)) return -10;
    {
        struct { uint32_t ms, v; } tl[8]; uint32_t n = 0, prev = 0xdeadbeef, got = 0;
        bool rx = false;
        for (ms = 0; ms <= 3000; ms += 5) {
            uint32_t v = read32(ath::FW_INDICATOR);
            if (v != prev && n < 8) { tl[n++] = { ms, v }; prev = v; }
            if ((rx = ceRecvDone(ath::BMI_CE_TO_HOST, &got))) break;
            if (v & ath::FW_IND_EVENT_PENDING) break;
            IOSleep(5);
        }
        OSData *d = OSData::withBytes(tl, n * sizeof(tl[0]));
        if (d) { setProperty("ath-fw-boot-timeline", d); d->release(); }
        PROP("ath-htc-ready-ms", ms, 32);
        PROP("ath-htc-rx-len", got, 32);
        if (rx && got) {
            __sync_synchronize();
            htcReadyLen = got < sizeof(htcReadyMsg) ? got : sizeof(htcReadyMsg);
            memcpy(htcReadyMsg, bmiResp.virt, htcReadyLen);
            d = OSData::withBytes(htcReadyMsg, htcReadyLen);
            if (d) { setProperty("ath-htc-first-msg", d); d->release(); }
        }
        diagnoseFirmware("after-boot");
        if (!rx) return -11;
    }
    #undef STEP
    return 0;
}
