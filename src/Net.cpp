// Stage 8d: a macOS network interface (enX) on top of the WPA2 connection. macOS speaks Ethernet; the
// firmware speaks "native wifi" (802.11 header without QoS, then LLC/SNAP). Frames are converted both ways
// here; the card does the CCMP encryption/decryption with the keys installed by the handshake.
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>
#include <IOKit/network/IOEthernetController.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#include <IOKit/network/IOOutputQueue.h>
#include <IOKit/network/IOBasicOutputQueue.h>
#include <kern/clock.h>

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return OSSwapLittleToHostInt16(v); }
static inline void wr16(uint8_t *p, uint16_t v) { v = OSSwapHostToLittleInt16(v); memcpy(p, &v, 2); }
static inline void wr32(uint8_t *p, uint32_t v) { v = OSSwapHostToLittleInt32(v); memcpy(p, &v, 4); }

constexpr uint32_t TX_SLOTS = ath::TX_SLOTS, TX_SLOT = 2048, TX_DESC = 64, TXQ = ath::TXQ_LEN;

class AtherosWifiNet : public IOEthernetController {
    OSDeclareDefaultStructors(AtherosWifiNet)
public:
    AtherosWifi *drv = nullptr;
    IOEthernetInterface *netif = nullptr;
    IONetworkMedium *medium = nullptr;

    bool start(IOService *provider) override {
        drv = OSDynamicCast(AtherosWifi, provider);
        if (!drv || !IOEthernetController::start(provider)) return false;
        OSDictionary *md = OSDictionary::withCapacity(1);
        medium = IONetworkMedium::medium(kIOMediumEthernetAuto, 0);
        if (md && medium) {
            IONetworkMedium::addMedium(md, medium);
            publishMediumDictionary(md);
            setCurrentMedium(medium);
        }
        OSSafeReleaseNULL(md);
        if (!attachInterface((IONetworkInterface **)&netif, false)) return false;
        // Built-in, primary interface (Apple Account sign-in expects a built-in en0). OpenCore also
        // sets "built-in" on the PCI device (DeviceProperties); both are set here for safety.
        netif->setProperty(kIOBuiltin, true);
        netif->setProperty(kIOPrimaryInterface, true);
        registerService();
        netif->registerService();
        return true;
    }
    void free() override { OSSafeReleaseNULL(medium); IOEthernetController::free(); }
    // A real output queue: when the driver's own queue is full it returns kIOReturnOutputStall and
    // macOS holds the packet until wake() (instead of the packet being dropped -> TCP stalls).
    IOOutputQueue *createOutputQueue() override { return IOBasicOutputQueue::withTarget(this, 64); }
    IOReturn enable(IONetworkInterface *) override {
        if (IOOutputQueue *q = getOutputQueue()) q->start();
        return kIOReturnSuccess;
    }
    IOReturn disable(IONetworkInterface *) override {
        if (IOOutputQueue *q = getOutputQueue()) { q->stop(); q->flush(); }
        return kIOReturnSuccess;
    }
    void wake() { if (IOOutputQueue *q = getOutputQueue()) q->service(IOBasicOutputQueue::kServiceAsync); }
    IOReturn getHardwareAddress(IOEthernetAddress *a) override {
        memcpy(a->bytes, drv->macAddr(), 6);
        return kIOReturnSuccess;
    }
    UInt32 outputPacket(mbuf_t m, void *) override { return drv->netOutput(m); }
    IOReturn setPromiscuousMode(bool) override { return kIOReturnSuccess; }
    IOReturn setMulticastMode(bool) override { return kIOReturnSuccess; }
    IOReturn setMulticastList(IOEthernetAddress *, UInt32) override { return kIOReturnSuccess; }
    IOReturn getMaxPacketSize(UInt32 *max) const override { *max = kIOEthernetMaxPacketSize; return kIOReturnSuccess; }
    void linkUp(bool up) {
        setLinkStatus(up ? (kIONetworkLinkValid | kIONetworkLinkActive) : kIONetworkLinkValid,
                      up ? medium : nullptr, up ? 54000000ULL : 0);
    }
    void deliver(const uint8_t *eth, uint32_t len) {
        mbuf_t m = allocatePacket(len);
        if (!m) return;
        if (mbuf_copyback(m, 0, len, eth, MBUF_DONTWAIT)) { freePacket(m); return; }
        netif->inputPacket(m, len, IONetworkInterface::kInputOptionQueuePacket);
    }
    void flush() { if (netif) netif->flushInputQueue(); }
    void drop(mbuf_t m) { freePacket(m); }
};
OSDefineMetaClassAndStructors(AtherosWifiNet, IOEthernetController)

bool AtherosWifi::netStart() {
    if (!dmaAlloc(txPool, TX_SLOTS * TX_SLOT) || !dmaAlloc(txDesc, TX_SLOTS * TX_DESC)) return false;
    txqLock = IOSimpleLockAlloc();
    if (!txqLock) return false;
    net = new AtherosWifiNet;
    if (!net) return false;
    if (!net->init(nullptr) || !net->attach(this)) { net->release(); net = nullptr; return false; }
    if (!net->start(this)) { net->detach(this); net->release(); net = nullptr; return false; }
    return true;
}

// htt_tx.c ath10k_htt_tx_32, native wifi, one of 128 rotating slots (msdu id = slot). Only EAPOL waits
// for the HTT tx completion; ordinary traffic just needs the copy engine to take the descriptor.
int AtherosWifi::httTxSlot(const uint8_t *frame, uint32_t len, uint32_t tid, bool wait, uint32_t *status) {
    if (!httEid || !txPool.virt || len > TX_SLOT) return -1;
    int fs = txFreeSlot();
    for (uint32_t ms = 0; fs < 0 && wait && ms < 500; ms += 2) { htcPoll(); IOSleep(2); fs = txFreeSlot(); }
    if (fs < 0) return -6;
    uint32_t slot = (uint32_t)fs;
    txNext = slot + 1;
    uint8_t *fv = (uint8_t *)txPool.virt + slot * TX_SLOT;
    uint32_t fb = txPool.bus + slot * TX_SLOT;
    uint8_t *h = (uint8_t *)txDesc.virt + slot * TX_DESC;
    uint32_t hb = txDesc.bus + slot * TX_DESC;
    memcpy(fv, frame, len);
    uint32_t prefetch = len < 50 ? len : 50;
    prefetch = (prefetch + 3) & ~3u;
    bzero(h, 48);
    wr32(h + 0, fb); wr32(h + 4, len);                     // frags[0]; frags[1] = 0 ends the list
    uint8_t *d = h + 16;
    d[0] = httEid;
    wr16(d + 2, (uint16_t)(1 + 15 + prefetch));
    d[8] = 0x01;                                           // HTT_H2T_MSG_TYPE_TX_FRM
    d[9] = 0x01 | (1 << 5);                                // MAC_HDR_PRESENT, NATIVE_WIFI
    wr16(d + 10, (uint16_t)(0 | (tid << 6) | (1u << 11))); // vdev 0, tid, POSTPONED
    wr16(d + 12, (uint16_t)len);
    wr16(d + 14, (uint16_t)slot);
    wr32(d + 16, hb);
    wr16(d + 20, 0xffff);
    wr16(d + 22, 0);
    __sync_synchronize();
    uint32_t pipe = eps[httEid].ulPipe;
    uint32_t done0 = netStats.dataCompl;
    // The descriptor and the frame are one GATHER pair: post both or neither, otherwise the next
    // frame's descriptor gets chained onto this one and the firmware stops completing tx.
    ceReapSend(pipe);
    if (ceSendFree(pipe) < 2) {
        netStats.ceFull++;
        if (!wait) return -2;
        for (uint32_t ms = 0; ceSendFree(pipe) < 2; ms += 1) {
            if (ms > 200) return -2;
            IOSleep(1);
            ceReapSend(pipe);
        }
    }
    txBusy[slot] = 1;
    clock_get_uptime(&txSentAt[slot]);
    txInFlight++;
    if (!ceSend(pipe, hb + 16, 24, 0x1 /* GATHER */) || !ceSend(pipe, fb, prefetch, 0)) {
        txBusy[slot] = 0; if (txInFlight) txInFlight--;   // cannot happen after the check above
        return -3;
    }
    if (!wait) return 0;
    for (uint32_t ms = 0; netStats.dataCompl == done0; ms += 2) {
        if (ms > 1500) return -5;
        htcPoll();
        IOSleep(2);
    }
    if (status) *status = conn.lastTxStatus;
    return 0;
}

// A slot is free once the firmware reported its completion (ids in TX_COMPL_IND). Linux never reuses
// an msdu id before that; a slot that has waited over 2 s is reclaimed (counted as stale).
int AtherosWifi::txFreeSlot() {
    uint64_t now = 0;
    for (uint32_t k = 0; k < TX_SLOTS; k++) {
        uint32_t s = (txNext + k) % TX_SLOTS;
        if (!txBusy[s]) return (int)s;
        if (!now) clock_get_uptime(&now);
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(now - txSentAt[s], &ns);
        if (ns > 2000000000ULL) { txBusy[s] = 0; if (txInFlight) txInFlight--; netStats.txStale++; return (int)s; }
    }
    return -1;
}

void AtherosWifi::txComplete(uint32_t id) {
    if (id < TX_SLOTS && txBusy[id]) { txBusy[id] = 0; if (txInFlight) txInFlight--; }
}

// Called by the network stack. Never blocks: queue, and send now if nothing else holds the card.
UInt32 AtherosWifi::netOutput(mbuf_t m) {
    if (!m) return kIOReturnOutputDropped;
    if (!link.connected || !txqLock) { netStats.txDropped++; net->drop(m); return kIOReturnOutputDropped; }
    IOSimpleLockLock(txqLock);
    uint32_t next = (txqHead + 1) % TXQ;
    bool full = next == txqTail;
    if (!full) { txq[txqHead] = m; txqHead = next; }
    IOSimpleLockUnlock(txqLock);
    if (full) { netStats.txStalls++; txStalled = true; return kIOReturnOutputStall; }   // macOS keeps it
    netStats.txQueued++;
    txWoke = true;
    if (idleTicks >= 30 && pollTimer) {                    // idle back-off: poll fast again for the reply
        idleTicks = 0;
        pollTimer->setTimeoutMS(5);
    }
    if (cmdLock && IOLockTryLock(cmdLock)) {
        netDrain();
        IOLockUnlock(cmdLock);
    }
    return kIOReturnOutputSuccess;
}

// Ethernet -> native wifi (ToDS, protected so the card encrypts it), under cmdLock.
void AtherosWifi::netDrain() {
    static uint8_t eth[1600], f[1700];
    for (uint32_t n = 0; n < TXQ; n++) {
        if (txqTail == txqHead) break;
        if (txFreeSlot() < 0) { netStats.txStall++; break; }   // wait for completions; keep the queue
        if (httEid) { uint32_t p = eps[httEid].ulPipe; ceReapSend(p); if (ceSendFree(p) < 2) { netStats.ceFull++; break; } }
        mbuf_t m = nullptr;
        IOSimpleLockLock(txqLock);
        if (txqTail != txqHead) { m = txq[txqTail]; txq[txqTail] = nullptr; txqTail = (txqTail + 1) % TXQ; }
        IOSimpleLockUnlock(txqLock);
        if (!m) break;
        size_t len = mbuf_pkthdr_len(m);
        if (!link.connected || len < 14 || len > 1514 || mbuf_copydata(m, 0, len, eth)) {
            net->drop(m); netStats.txDropped++; continue;
        }
        net->drop(m);
        const auto &B = scan.bss[conn.target];
        bzero(f, 32);
        f[0] = 0x08; f[1] = 0x41;                          // data; ToDS | Protected
        memcpy(f + 4, B.bssid, 6);                         // addr1: the access point
        memcpy(f + 10, eth + 6, 6);                        // addr2: source (us)
        memcpy(f + 16, eth, 6);                            // addr3: destination
        static const uint8_t llc[6] = { 0xaa, 0xaa, 0x03, 0, 0, 0 };
        memcpy(f + 24, llc, 6);
        memcpy(f + 30, eth + 12, (uint32_t)len - 12);      // ethertype + payload
        uint32_t flen = 30 + (uint32_t)len - 12;
        int r = httTxSlot(f, flen, conn.apWmm ? 0 : 16, false, nullptr);   // best effort TID
        if (r) netStats.txErr++; else netStats.txSent++;
    }
    if (txStalled) {                                       // room again: let macOS send what it held
        txStalled = false;
        net->wake();
    }
}

// Native wifi (decrypted) -> Ethernet. p is the 802.11 header, hl its length; LLC/SNAP already checked.
void AtherosWifi::netRx(const uint8_t *p, uint32_t len, uint32_t hl) {
    if (!net || !link.connected || !inTimerPoll) { netStats.rxDropped++; return; }
    uint16_t fc = rd16(p);
    if ((fc & 0x0300) != 0x0200) { netStats.rxDropped++; return; }   // FromDS only (from the AP)
    const uint8_t *da = p + 4, *sa = p + 16;
    if (!memcmp(sa, readyEv.mac, 6)) { netStats.rxOwn++; return; }  // our own broadcast echoed back
    uint32_t plen = len - hl - 6;                          // from the ethertype on
    if (plen < 2 || 12 + plen > 1514) { netStats.rxDropped++; return; }
    static uint8_t eth[1600];
    memcpy(eth, da, 6);
    memcpy(eth + 6, sa, 6);
    memcpy(eth + 12, p + hl + 6, plen);
    net->deliver(eth, 12 + plen);
    netStats.rxDelivered++;
}

void AtherosWifi::netUpdateLink() {
    if (!net) return;
    if (link.connected != netLinkUp) {
        netLinkUp = link.connected;
        net->linkUp(netLinkUp);
        netStats.linkChanges++;
    }
    net->flush();
}
