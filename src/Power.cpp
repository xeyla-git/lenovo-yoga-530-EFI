// Sleep / wake. During system sleep the card loses power and its firmware, so on sleep the driver
// leaves the network politely and stops all DMA, and on wake it runs the whole chip start again
// (reset, firmware upload, HTC/WMI, HTT, scan) in a thread, then rejoins the remembered network.
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>
#include <kern/thread.h>

#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

static IOPMPowerState gPowerStates[2] = {
    { kIOPMPowerStateVersion1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    { kIOPMPowerStateVersion1, kIOPMPowerOn | kIOPMDeviceUsable, kIOPMPowerOn, kIOPMPowerOn, 0, 0, 0, 0, 0, 0, 0, 0 },
};

void AtherosWifi::pmSetup() {
    PMinit();
    pci->joinPMtree(this);
    powered = true;
    if (registerPowerDriver(this, gPowerStates, 2) == kIOReturnSuccess) {
        pmJoined = true;
        changePowerStateTo(1);
    }
    PROP("ath-pm-registered", pmJoined, 8);
}

IOReturn AtherosWifi::setPowerState(unsigned long state, IOService *) {
    if (state == 0 && powered) {
        pmGen++;
        powered = false;                                   // a running wake restart aborts at its next step
        pmSleep();
    } else if (state == 1 && !powered) {
        paused = false;
        pmGen++;
        powered = true;
        thread_t th;
        if (kernel_thread_start(&AtherosWifi::wakeThread, this, &th) == KERN_SUCCESS) thread_deallocate(th);
        else pm.wakeFail++;
    }
    return kIOPMAckImplied;
}

// Never holds up system sleep for long: waits at most 2 s for the card (a wake restart in progress
// aborts quickly because powered is already false), otherwise lets the power-down happen anyway.
void AtherosWifi::pmSleep() {
    if (!cmdLock) return;
    bool locked = false;
    for (uint32_t ms = 0; ms < 2000 && !(locked = IOLockTryLock(cmdLock)); ms += 10) IOSleep(10);
    bool wasUp = ctlReady;
    ctlReady = false;                                      // commands refuse, the timer stops polling
    link.connected = false;
    if (!locked) {
        pm.sleepNoLock++;
        PROP("ath-pm-sleep-nolock", pm.sleepNoLock, 32);
        setProperty("ath-stage", "8f: asleep (card was busy)");
        return;
    }
    if (wasUp && conn.assocResp && !conn.deauthRx) {       // one deauth so the AP drops us cleanly (no waiting)
        const auto &B = scan.bss[conn.target];
        uint8_t f[26] = {};
        f[0] = 0xc0;
        memcpy(f + 4, B.bssid, 6); memcpy(f + 10, readyEv.mac, 6); memcpy(f + 16, B.bssid, 6);
        f[24] = 3;
        pmQuickTx = true;
        httTxMgmt(f, 26);
        pmQuickTx = false;
    }
    link.connected = false;
    wpa.keysInstalled = false;
    if (mem) {
        ceDisableInterrupts();
        ceDeinitAll();
        pci->setBusMasterEnable(false);
    }
    pm.sleeps++;
    PROP("ath-pm-sleeps", pm.sleeps, 32);
    setProperty("ath-stage", "8f: asleep");
    IOLockUnlock(cmdLock);
}

// Fresh software state for a new firmware instance (DMA buffers are kept and reused).
void AtherosWifi::resetSoftState() {
    for (uint32_t i = 0; i < ath::HTC_EP_COUNT; i++) eps[i] = HtcEp();
    numMemChunks = 0; htcTotalCredits = 0; wmiEid = 0; htcCreditSize = 0;
    ctlRespLen = 0; ctlRespReady = false;
    htcStats = {}; wmiStats = {}; svcReady = {};
    uint8_t mac[6]; memcpy(mac, readyEv.mac, 6);
    readyEv = {};
    memcpy(readyEv.mac, mac, 6);
    svcRawLen = 0; initRawLen = 0; failLogN = 0; htcReadyLen = 0;
    htt = {}; httEid = 0; httRingIdx = 0; echoSeen = false; httTxId = 0; mgmtSeq = 0;
    wmiChanListActive = false;
    scan = {}; nChanInfo = 0; chanInfoLen = 0; scanPhase = 1;
    conn = {}; wpa = {}; link = {};
    bzero(txBusy, sizeof(txBusy)); txInFlight = 0; txNext = 0;
    if (txqLock) {
        for (;;) {
            mbuf_t m = nullptr;
            IOSimpleLockLock(txqLock);
            if (txqTail != txqHead) { m = txq[txqTail]; txq[txqTail] = nullptr; txqTail = (txqTail + 1) % ath::TXQ_LEN; }
            IOSimpleLockUnlock(txqLock);
            if (!m) break;
            mbuf_freem(m);
        }
    }
}

void AtherosWifi::wakeThread(void *arg, wait_result_t) {
    AtherosWifi *self = (AtherosWifi *)arg;
    uint32_t gen = self->pmGen;
    // Maintenance ("dark") wakes are often only a few seconds long: wait before restarting the card,
    // and give up if the system went back to sleep (or woke again, which starts a newer thread).
    for (uint32_t ms = 0; ms < 5000; ms += 100) {
        IOSleep(100);
        if (!self->powered || self->pmGen != gen) { self->pm.skippedWakes++; thread_terminate(current_thread()); return; }
    }
    IOLockLock(self->cmdLock);
    if (!self->powered || self->pmGen != gen || self->ctlReady) {
        if (!self->ctlReady) self->pm.skippedWakes++;
        IOLockUnlock(self->cmdLock);
        thread_terminate(current_thread());
        return;
    }
    self->activeGen = gen;
    self->pmBusy = true;
    self->setProperty("ath-stage", "8f: waking (restarting the card)");
    self->resetSoftState();
    int r = self->chipStart(false);
    self->pm.wakes++;
    self->pm.lastWake = r;
    if (r == 0 && self->aborting()) r = -99;
    if (r == 0) {
        self->ctlReady = true;
        self->setProperty("ath-stage", "8f: awake, card restarted");
        if (self->saved.have) {
            int j = self->joinSaved(nullptr);
            self->pm.lastRejoin = j;
            if (j == 0) self->pm.rejoins++;
        }
    } else if (r == -99) {
        self->pm.aborted++;
        self->setProperty("ath-stage", "8f: restart stopped (system went back to sleep)");
    } else {
        self->pm.wakeFail++;
    }
    self->pmBusy = false;
    self->setProperty("ath-pm-wakes", (unsigned long long)self->pm.wakes, 32);
    self->setProperty("ath-pm-last-wake", (unsigned long long)(uint32_t)r, 32);
    IOLockUnlock(self->cmdLock);
    thread_terminate(current_thread());
}
