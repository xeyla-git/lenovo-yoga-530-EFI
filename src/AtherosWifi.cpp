#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>

#define LOG(fmt, ...) IOLog("AtherosWifi: " fmt "\n", ##__VA_ARGS__)
// Early-boot IOLog lines often aren't kept in the unified log, so also publish results
// as registry properties: `ioreg -rc AtherosWifi` can read them without root.
#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

OSDefineMetaClassAndStructors(AtherosWifi, IOService)

bool AtherosWifi::wake() {
    write32(ath::SOC_WAKE, ath::SOC_WAKE_V);
    for (int i = 0; i < 500; i++) {               // up to ~50 ms
        uint32_t s = read32(ath::RTC_STATE);
        if ((s & ath::RTC_STATE_MASK) == ath::RTC_STATE_ON) {
            LOG("SoC awake after %d polls (RTC_STATE=0x%08x)", i, s);
            PROP("ath-rtc-state", s, 32);
            PROP("ath-wake-polls", i, 32);
            setProperty("ath-awake", true);
            return true;
        }
        IODelay(100);
    }
    uint32_t s = read32(ath::RTC_STATE);
    LOG("SoC did not wake (RTC_STATE=0x%08x)", s);
    PROP("ath-rtc-state", s, 32);
    setProperty("ath-awake", false);
    return false;
}

// Diagnostics: PCI config state the chip sees.
void AtherosWifi::dumpPciState(const char *tag) {
    char key[64];
    uint8_t off = 0;
    snprintf(key, sizeof(key), "diag-%s-cmd-status", tag);
    PROP(key, pci->configRead32(kIOPCIConfigCommand), 32);
    if (pci->findPCICapability(kIOPCIPowerManagementCapability, &off) && off) {
        snprintf(key, sizeof(key), "diag-%s-pmcsr", tag);
        PROP(key, pci->configRead16(off + 4), 16);       // bits 1:0 = D-state
    }
    off = 0;
    if (pci->findPCICapability(kIOPCIPCIExpressCapability, &off) && off) {
        snprintf(key, sizeof(key), "diag-%s-devctl-devsta", tag);
        PROP(key, pci->configRead32(off + 0x08), 32);
        snprintf(key, sizeof(key), "diag-%s-lnkctl-lnksta", tag);
        PROP(key, pci->configRead32(off + 0x10), 32);   // low 2 bits = ASPM L0s/L1
    }
}

// Diagnostics: first 16 dwords of each register block we use, as raw little-endian data.
void AtherosWifi::dumpRegs(const char *tag) {
    static const struct { const char *name; uint32_t base; } blocks[] = {
        { "soc-reset-ctl", 0x00000000 }, // SOC_RESET_CONTROL etc. (RTC_SOC region is 0x800)
        { "rtc-soc",       0x00000800 },
        { "chip-id-area",  0x000008e0 },
        { "ce-wrapper",    0x00034000 },
        { "soc-core",      0x0003a000 },
        { "pcie-local",    0x00080000 },
    };
    char key[64];
    for (auto &b : blocks) {
        uint32_t v[16];
        for (uint32_t i = 0; i < 16; i++) v[i] = read32(b.base + i * 4);
        snprintf(key, sizeof(key), "diag-%s-%s", tag, b.name);
        OSData *d = OSData::withBytes(v, sizeof(v));
        if (d) { setProperty(key, d); d->release(); }
    }
}

// Diagnostics: the first 0x54 bytes of CE0, CE1 and the CE wrapper.
void AtherosWifi::dumpCe(const char *tag) {
    static const struct { const char *name; uint32_t base; } blocks[] = {
        { "ce0", 0x00034400 }, { "ce1", 0x00034800 }, { "ce-wrapper", 0x00034000 },
    };
    char key[64];
    for (auto &b : blocks) {
        uint32_t v[21];
        for (uint32_t i = 0; i < 21; i++) v[i] = read32(b.base + i * 4);
        snprintf(key, sizeof(key), "diag-%s-%s", tag, b.name);
        OSData *d = OSData::withBytes(v, sizeof(v));
        if (d) { setProperty(key, d); d->release(); }
    }
}

// Writes then a read-back to flush posted writes, as ath10k does.
void AtherosWifi::disableAndClearIntx() {
    write32(ath::PCIE_INTR_ENABLE, 0);
    write32(ath::PCIE_INTR_CLR, ath::PCIE_INTR_FW | ath::PCIE_INTR_CE_ALL);
    (void)read32(ath::PCIE_INTR_ENABLE);
}

void AtherosWifi::maskMsiFw() {
    write32(ath::CORE_CTRL, read32(ath::CORE_CTRL) & ~ath::CORE_CTRL_PCIE_REG_31);
}

// Pulse SOC_GLOBAL_RESET bit 0. The whole target, PCIe core included, goes into reset,
// so give the link 20 ms to settle on each edge before touching registers again.
bool AtherosWifi::coldReset() {
    uint32_t v = read32(ath::SOC_GLOBAL_RESET);
    PROP("ath-global-reset-before", v, 32);
    write32(ath::SOC_GLOBAL_RESET, v | 1);
    IOSleep(20);
    write32(ath::SOC_GLOBAL_RESET, v & ~1u);
    IOSleep(20);
    uint32_t after = read32(ath::SOC_GLOBAL_RESET);
    PROP("ath-global-reset-after", after, 32);
    if (after == 0xffffffff) { LOG("device fell off the bus after cold reset"); return false; }
    return true;
}

// Poll FW_INDICATOR until the ROM reports it has initialised (or crashed), max 3 s.
// Poll FW_INDICATOR every 10 ms (max 3 s) until the ROM reports init or a crash.
// Records each change of value with its time, plus MSI count, as "<tag>-timeline".
uint32_t AtherosWifi::waitForTargetInit(bool *ok, const char *tag) {
    struct { uint32_t ms, fwInd, irqs; } tl[12];
    uint32_t ntl = 0, v = 0, prev = 0xdeadbeef, waited = 0;
    *ok = false;
    for (; waited < ath::TARGET_WAIT_MS; waited += 10) {
        v = read32(ath::FW_INDICATOR);
        if (v != prev && ntl < 12) { tl[ntl++] = { waited, v, irqCount }; prev = v; }
        if (v != 0xffffffff &&
            (v & (ath::FW_IND_EVENT_PENDING | ath::FW_IND_INITIALIZED))) break;
        if (aborting()) break;
        IOSleep(10);
    }
    disableAndClearIntx();
    maskMsiFw();
    char key[64];
    snprintf(key, sizeof(key), "ath-%s-fw-indicator", tag);
    PROP(key, v, 32);
    snprintf(key, sizeof(key), "ath-%s-wait-ms", tag);
    PROP(key, waited, 32);
    snprintf(key, sizeof(key), "ath-%s-timeline", tag);
    OSData *d = OSData::withBytes(tl, ntl * sizeof(tl[0]));
    if (d) { setProperty(key, d); d->release(); }
    snprintf(key, sizeof(key), "ath-%s-irqs", tag);
    PROP(key, irqCount, 32);
    if (v == 0xffffffff)                    { LOG("%s: device is gone", tag); return v; }
    if (v & ath::FW_IND_EVENT_PENDING)      { LOG("%s: target crashed during init (0x%08x)", tag, v); return v; }
    if (!(v & ath::FW_IND_INITIALIZED))     { LOG("%s: target init timed out (0x%08x)", tag, v); return v; }
    LOG("%s: target initialised after %u ms (0x%08x)", tag, waited, v);
    *ok = true;
    return v;
}

// --- MSI ---------------------------------------------------------------------
// Runs at interrupt time: count, note the indicator, never schedule the action.
// MSI is edge-triggered, so returning false cannot cause an interrupt storm.
bool AtherosWifi::irqFilter(OSObject *owner, IOFilterInterruptEventSource *) {
    AtherosWifi *self = (AtherosWifi *)owner;
    self->irqCount++;
    if (self->mem) self->irqLastFwInd = self->read32(ath::FW_INDICATOR);
    return false;
}

// ath10k_pci_init_irq/request_irq in MSI mode. IOPCIFamily programs the MSI capability.
bool AtherosWifi::setupMsi() {
    for (int i = 0; i < 8; i++) {
        int type = 0;
        if (pci->getInterruptType(i, &type) != kIOReturnSuccess) break;
        if (type & kIOInterruptTypePCIMessaged) { msiIndex = i; break; }
    }
    PROP("ath-msi-index", (uint32_t)msiIndex, 32);
    if (msiIndex < 0) return false;

    workLoop = IOWorkLoop::workLoop();
    if (!workLoop) return false;
    irqSource = IOFilterInterruptEventSource::filterInterruptEventSource(
        this, &AtherosWifi::irqAction, &AtherosWifi::irqFilter, pci, msiIndex);
    if (!irqSource || workLoop->addEventSource(irqSource) != kIOReturnSuccess) {
        OSSafeReleaseNULL(irqSource);
        return false;
    }
    irqSource->enable();
    return true;
}

void AtherosWifi::teardownIrq() {
    if (irqSource) {
        irqSource->disable();
        if (workLoop) workLoop->removeEventSource(irqSource);
        OSSafeReleaseNULL(irqSource);
    }
    OSSafeReleaseNULL(workLoop);
}

// ath10k_ce_deinit_*_ring: zero every ring address/size so the target has no host memory to DMA into.
void AtherosWifi::ceDeinitAll() {
    for (uint32_t i = 0; i < ath::CE_COUNT; i++) {
        uint32_t b = ceBase(i);
        write32(b + ath::CE_SR_BASE_LO, 0);
        write32(b + ath::CE_SR_SIZE, 0);
        write32(b + ath::CE_CTRL1, read32(b + ath::CE_CTRL1) & ~ath::CE_LOW16);
        write32(b + ath::CE_SR_WATERMARK, read32(b + ath::CE_SR_WATERMARK) & ~ath::CE_LOW16);
        write32(b + ath::CE_DR_BASE_LO, 0);
        write32(b + ath::CE_DR_SIZE, 0);
        write32(b + ath::CE_DR_WATERMARK, read32(b + ath::CE_DR_WATERMARK) & ~ath::CE_LOW16);
    }
}

// Clear the "firmware ready/crashed" flags and kick the target CPU (ath10k_pci_warm_reset_cpu).
void AtherosWifi::warmResetCpu() {
    write32(ath::FW_INDICATOR, 0);
    write32(ath::SOC_RESET_CONTROL, read32(ath::SOC_RESET_CONTROL) | ath::SOC_RESET_CONTROL_CPU_WARM);
}

// ath10k_pci_warm_reset, in full. SI0 reset is a no-op on qca6174/qca9377 (mask 0).
bool AtherosWifi::warmReset() {
    bool ok;
    ceDisableInterrupts();
    disableAndClearIntx();
    maskMsiFw();

    warmResetCpu();
    ceInitAll();
    waitForTargetInit(&ok, "warm-1");          // Linux ignores this result

    write32(ath::SOC_LF_TIMER_CONTROL0, read32(ath::SOC_LF_TIMER_CONTROL0) & ~ath::SOC_LF_TIMER_ENABLE);
    uint32_t rc = read32(ath::SOC_RESET_CONTROL);
    write32(ath::SOC_RESET_CONTROL, rc | ath::SOC_RESET_CONTROL_CE_RST);
    IOSleep(10);
    write32(ath::SOC_RESET_CONTROL, rc & ~ath::SOC_RESET_CONTROL_CE_RST);
    warmResetCpu();
    ceInitAll();

    waitForTargetInit(&ok, "warm-2");          // this one must succeed
    PROP("ath-warm-reset-control", read32(ath::SOC_RESET_CONTROL), 32);
    return ok;
}

void AtherosWifi::sleep() {
    write32(ath::SOC_WAKE, ath::SOC_WAKE_RESET);
}

// Everything from waking the SoC to a finished scan: reset, BMI, firmware upload, HTC/WMI, HTT, scan.
// Runs at start, and again after the system wakes from sleep (the card loses power and firmware).
int AtherosWifi::chipStart(bool first) {
    // ath10k_pci_hif_power_up: ASPM off on the link.
    {
        uint8_t off = 0;
        if (pci->findPCICapability(kIOPCIPCIExpressCapability, &off) && off) {
            uint16_t lc = pci->configRead16(off + 0x10);
            if (first) { savedLinkCtl = lc; PROP("ath-aspm-saved", lc & 0x3, 32); }
            pci->configWrite16(off + 0x10, lc & ~0x3);
        }
    }

    if (!wake()) { setProperty("ath-stage", "1 failed: no wake"); return -1; }

    // ath10k_pci_probe order: CE deinit, interrupts quiet, bus master, MSI, chip reset.
    ceDeinitAll();
    ceDisableInterrupts();
    disableAndClearIntx();
    maskMsiFw();
    pci->setBusMasterEnable(true);
    if (first) {
        bool msi = setupMsi();
        setProperty("ath-msi", msi);
    }
    PROP("ath-pci-command", pci->configRead16(kIOPCIConfigCommand), 16);
    {
        uint8_t off = 0;
        if (pci->findPCICapability(kIOPCIMSICapability, &off) && off)
            PROP("ath-msi-control", pci->configRead16(off + 2), 16);   // bit 0 = MSI enabled
    }

    if (aborting()) return -99;                            // went back to sleep
    // ath10k_pci_qca6174_chip_reset: cold reset, wait, warm reset.
    if (!coldReset()) { setProperty("ath-stage", "2 failed: cold reset"); return -1; }
    if ((read32(ath::RTC_STATE) & ath::RTC_STATE_MASK) != ath::RTC_STATE_ON && !wake()) {
        setProperty("ath-stage", "2 failed: no wake after reset"); return -1;
    }
    bool ok;
    waitForTargetInit(&ok, "cold");
    PROP("ath-chip-id", read32(ath::SOC_CHIP_ID), 32);

    // Clear the firmware's crash pointer so any dump read later is from this boot.
    ceInitAll();
    {
        const uint32_t hiFail = ath::HOST_INTEREST + ath::HI_FAILURE_STATE;
        uint32_t before = 0, after = 0;
        int r1 = diagRead32(hiFail, &before);
        int r2 = diagWrite32(hiFail, 0);
        int r3 = diagRead32(hiFail, &after);
        PROP("diag-hi-failure-before-clear", before, 32);
        PROP("diag-hi-failure-after-clear", after, 32);
        PROP("diag-clear-results", ((uint32_t)(-r1) << 16) | ((uint32_t)(-r2) << 8) | (uint32_t)(-r3), 32);
    }

    ok = warmReset();

    // Does the ROM flag a crash by itself after initialising, before we touch anything?
    {
        struct { uint32_t ms, v; } tl[8]; uint32_t n = 0, prev = 0xdeadbeef;
        for (uint32_t ms = 0; ms <= 500; ms += 5) {
            uint32_t v = read32(ath::FW_INDICATOR);
            if (v != prev && n < 8) { tl[n++] = { ms, v }; prev = v; }
            IOSleep(5);
        }
        OSData *d = OSData::withBytes(tl, n * sizeof(tl[0]));
        if (d) { setProperty("diag-idle-500ms-timeline", d); d->release(); }
    }
    diagnoseFirmware("fw");
    PROP("ath-irq-count", irqCount, 32);
    PROP("ath-irq-last-fw-ind", irqLastFwInd, 32);

    if (!ok) { setProperty("ath-stage", "3 failed: target init after warm reset"); return -1; }

    if (aborting()) return -99;                            // went back to sleep
    // Stage 4: hand the target its CE layout, release its CPU, then talk to the boot loader.
    int r = initConfig();
    PROP("ath-init-config-result", (uint32_t)r, 32);
    if (r) { setProperty("ath-stage", "4 failed: init config"); return -1; }
    {
        // Confirm the target saw our config: read the flag back.
        uint32_t f2 = 0;
        diagRead32(ath::HOST_INTEREST + ath::HI_OPTION_FLAG2, &f2);
        PROP("diag-option-flag2", f2, 32);
    }
    dumpCe("before-wake");
    // Clear the crash pointer right before the wake: if it is set again afterwards,
    // the ROM recorded a crash after we released its CPU.
    PROP("diag-pre-wake-clear", (uint32_t)diagWrite32(ath::HOST_INTEREST + ath::HI_FAILURE_STATE, 0), 32);
    PROP("diag-fw-ind-before-wake", read32(ath::FW_INDICATOR), 32);
    wakeTargetCpu();
    PROP("diag-core-ctrl-after-wake", read32(ath::CORE_CTRL), 32);

    // For host->target CE0, the *target* programs CE0's destination ring once its BMI
    // loop is ready. Wait for that (max 2 s) and note how long it took.
    {
        uint32_t ms = 0;
        for (; ms < 2000; ms += 5) {
            if (read32(ceBase(0) + ath::CE_DR_SIZE)) break;
            IOSleep(5);
        }
        PROP("diag-ce0-target-ready-ms", ms, 32);
        PROP("diag-fw-ind-after-wake", read32(ath::FW_INDICATOR), 32);
    }
    dumpCe("after-wake");

    uint32_t version = 0, type = 0;
    r = bmiGetTargetInfo(&version, &type);
    PROP("ath-bmi-result", (uint32_t)r, 32);
    dumpCe("after-bmi");
    PROP("diag-fw-ind-after-bmi", read32(ath::FW_INDICATOR), 32);
    diagnoseFirmware("post-wake");
    if (r) { setProperty("ath-stage", "4 failed: BMI get target info"); return -1; }
    PROP("ath-target-version", version, 32);
    PROP("ath-target-type", type, 32);
    LOG("BMI target version 0x%08x type %u", version, type);
    // QCA9377_HW_1_1_DEV_VERSION = 0x05020001 (hw.h)
    if (version != ath::QCA9377_HW_1_1_DEV_VERSION) {
        setProperty("ath-stage", "4 stopped: unexpected target version");
        return -1;
    }

    if (aborting()) return -99;                            // went back to sleep
    // Stage 5: board data, OTP, firmware upload, BMI_DONE, wait for the firmware's first message.
    r = bootFirmware();
    PROP("ath-fw-result", (uint32_t)r, 32);
    PROP("diag-fw-ind-final", read32(ath::FW_INDICATOR), 32);
    if (r) { setProperty("ath-stage", "5 failed: see ath-fw-step"); return -1; }

    if (aborting()) return -99;                            // went back to sleep
    // Stage 6: HTC services, WMI service ready -> host memory -> init -> ready (MAC address).
    r = startWmi(htcReadyMsg, htcReadyLen);
    PROP("ath-wmi-result", (uint32_t)r, 32);
    publishHtcStats();
    PROP("diag-fw-ind-after-wmi", read32(ath::FW_INDICATOR), 32);
    if (r) diagnoseFirmware("after-wmi");
    if (r) { setProperty("ath-stage", "6 failed: see ath-wmi-step"); return -1; }

    if (aborting()) return -99;                            // went back to sleep
    // Stage 7: passive scan
    r = runScan();
    PROP("ath-scan-result", (uint32_t)r, 32);
    publishHtcStats();
    PROP("diag-fw-ind-after-scan", read32(ath::FW_INDICATOR), 32);
    {
        uint32_t ptr = 0;
        diagRead32(ath::HOST_INTEREST + ath::HI_FAILURE_STATE, &ptr);
        PROP("diag-fail-ptr-after-scan", ptr, 32);
        if (ptr) diagnoseFirmware("after-scan");
    }
    if (r) {
        setProperty("ath-stage", r == -6 ? "7 partial: scan ran but found no networks" : "7 failed: see ath-scan-step");
        return -1;
    }
    // ath10k_pci_hif_start -> ath10k_pci_enable_aspm: give the link its power saving back after boot.
    {
        uint8_t off = 0;
        if (pci->findPCICapability(kIOPCIPCIExpressCapability, &off) && off) {
            uint16_t lc = pci->configRead16(off + 0x10);
            pci->configWrite16(off + 0x10, (lc & ~0x3) | (savedLinkCtl & 0x3));
            PROP("ath-aspm-now", pci->configRead16(off + 0x10) & 0x3, 32);
        }
    }
    return 0;
}

bool AtherosWifi::start(IOService *provider) {
    if (!IOService::start(provider)) return false;

    pci = OSDynamicCast(IOPCIDevice, provider);
    if (!pci) { LOG("provider is not a PCI device"); return false; }
    pci->retain();
    if (!pci->open(this)) { LOG("could not open PCI device"); cleanup(); return false; }

    LOG("found %04x:%04x subsys %04x:%04x rev 0x%02x",
        pci->configRead16(kIOPCIConfigVendorID), pci->configRead16(kIOPCIConfigDeviceID),
        pci->configRead16(kIOPCIConfigSubSystemVendorID), pci->configRead16(kIOPCIConfigSubSystemID),
        pci->configRead8(kIOPCIConfigRevisionID));

    {
        static const uint8_t one = 1;                       // built-in device (matches OpenCore DeviceProperties)
        OSData *bi = OSData::withBytes(&one, 1);
        if (bi) { pci->setProperty("built-in", bi); bi->release(); }
    }
    pci->setMemoryEnable(true);

    map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress0);
    if (!map) { LOG("could not map BAR0"); cleanup(); return false; }
    mem = reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress());
    memLen = map->getLength();
    PROP("ath-bar0-length", memLen, 64);

    // ath10k_pci_alloc_pipes: host memory for every copy-engine ring, below 4 GB.
    if (!ceAllocAll()) { setProperty("ath-stage", "3 failed: DMA allocation"); goto done; }
    PROP("ath-ce7-src-ring-bus", pipes[ath::CE_DIAG].src.buf.bus, 32);

    if (chipStart(true) == 0) {
        // Stage 8c: wait for commands (atherosctl): scan / connect / disconnect / status.
        cmdLock = IOLockAlloc();
        if (cmdLock && workLoop) {
            pollTimer = IOTimerEventSource::timerEventSource(this, &AtherosWifi::pollTimerFired);
            if (pollTimer && workLoop->addEventSource(pollTimer) == kIOReturnSuccess) {
                pollTimer->setTimeoutMS(50);
                ctlReady = true;
            }
        }
        bool netOk = ctlReady && netStart();
        setProperty("ath-net", netOk);
        setProperty("ath-stage", !ctlReady ? "8d failed: control interface not set up" :
                                 netOk ? "8d ready: network interface up, use atherosctl to connect" :
                                         "8d partial: control works but the network interface failed");
        pmSetup();
    }

done:
    // Stay attached so nothing else grabs the card; no network interface yet.
    registerService();
    LOG("start finished");
    return true;
}

void AtherosWifi::cleanup() {
    teardownIrq();
    if (mem) {
        // Take every ring away from the chip before freeing its memory, then stop its DMA.
        ceDeinitAll();
        if (pci) pci->setBusMasterEnable(false);
    }
    htcFreeBuffers();
    httFree();
    ceFreeAll();
    OSSafeReleaseNULL(map);
    mem = nullptr;
    if (pci) {
        if (pci->isOpen(this)) pci->close(this);
        OSSafeReleaseNULL(pci);
    }
}

void AtherosWifi::stop(IOService *provider) {
    LOG("stopping");
    ctlReady = false;
    if (pmJoined) { PMstop(); pmJoined = false; }
    if (pollTimer) {
        pollTimer->cancelTimeout();
        if (workLoop) workLoop->removeEventSource(pollTimer);
        OSSafeReleaseNULL(pollTimer);
    }
    if (cmdLock) { IOLockLock(cmdLock); IOLockUnlock(cmdLock); }
    cleanup();
    IOService::stop(provider);
}
