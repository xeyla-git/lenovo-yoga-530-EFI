// Stage 7b: HTT, the data-path message layer. The radio writes every frame it receives into a ring of
// host buffers; the firmware then tells the host which buffers it filled (RX_IN_ORD_PADDR_IND, because
// QCA9377 firmware does full rx reorder). Follows Linux ath10k htt.c, htt_tx.c and htt_rx.c.
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>

#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return OSSwapLittleToHostInt16(v); }
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return OSSwapLittleToHostInt32(v); }
static inline void wr16(uint8_t *p, uint16_t v) { v = OSSwapHostToLittleInt16(v); memcpy(p, &v, 2); }
static inline void wr32(uint8_t *p, uint32_t v) { v = OSSwapHostToLittleInt32(v); memcpy(p, &v, 4); }

bool AtherosWifi::httAlloc() {
    for (uint32_t c = 0; c < ath::HTT_CHUNKS; c++)
        if (!dmaAlloc(httChunks[c], ath::HTT_BUFS_PER_CHUNK * ath::HTT_BUF_SIZE)) return false;
    return dmaAlloc(httRing, ath::HTT_RING_SIZE * 4) && dmaAlloc(httIdx, 4096) &&
           dmaAlloc(httTxHdr, 4096) && dmaAlloc(httTxFrame, 4096);
}

void AtherosWifi::httFree() {
    for (uint32_t c = 0; c < ath::HTT_CHUNKS; c++) dmaFree(httChunks[c]);
    dmaFree(httRing);
    dmaFree(httIdx);
    dmaFree(httTxHdr);
    dmaFree(httTxFrame);
}

bool AtherosWifi::httBufByBus(uint32_t bus, uint8_t **virt) {
    for (uint32_t c = 0; c < ath::HTT_CHUNKS; c++) {
        const DmaBuffer &b = httChunks[c];
        if (!b.virt || bus < b.bus) continue;
        uint32_t off = bus - b.bus;
        if (off >= ath::HTT_BUFS_PER_CHUNK * ath::HTT_BUF_SIZE || (off % ath::HTT_BUF_SIZE)) continue;
        *virt = (uint8_t *)b.virt + off;
        return true;
    }
    return false;
}

// htt_rx.c __ath10k_htt_rx_ring_fill_n for one buffer: clear the attention word, put the address in the
// ring, then publish the new alloc index (the firmware reads it from host memory).
void AtherosWifi::httPostBuf(uint32_t bus) {
    uint8_t *v;
    if (!httBufByBus(bus, &v)) return;
    wr32(v + ath::RXD_ATTENTION, 0);
    wr32((uint8_t *)httRing.virt + httRingIdx * 4, bus);
    httRingIdx = (httRingIdx + 1) & (ath::HTT_RING_SIZE - 1);
    __sync_synchronize();
    wr32((uint8_t *)httIdx.virt, httRingIdx);
    __sync_synchronize();
    htt.posted++;
}

void AtherosWifi::httRx(const uint8_t *d, uint32_t n) {
    if (n < 1) return;
    uint8_t type = d[0];
    htt.msgs++;
    if (type < 32) htt.types[type]++;
    if (type == 0x0 && n >= 3) {                          // VERSION_CONF {type, minor, major}
        htt.verMinor = d[1]; htt.verMajor = d[2]; htt.verReady = true;
    } else if (type == 0x12) {                            // RX_IN_ORD_PADDR_IND
        httInOrd(d, n);
    } else if (type == 0x7) {                             // TX_COMPL_IND
        httTxCompl(d, n);
    } else if (type == 0xe) {                             // MGMT_TX_COMPL_IND (how mgmt tx is acknowledged)
        httMgmtTxCompl(d, n);
    } else if (type == 0x3 && n >= 4) {                   // PEER_MAP {type, vdev, le16 peer_id, mac[6]}
        conn.peerMapped = true;
        conn.peerId = rd16(d + 2);
    }
}

// htt_rx.c ath10k_htt_rx_in_ord_ind + ath10k_htt_rx_pop_paddr32_list. Management frames (beacons, probe
// responses) go to the scan list; every buffer goes straight back into the ring.
void AtherosWifi::httInOrd(const uint8_t *d, uint32_t n) {
    if (n < 8) return;
    uint8_t info = d[1];
    uint32_t count = rd16(d + 6);
    bool offload = info & 0x20;
    htt.inOrd++;
    const uint8_t *desc = d + 8;
    for (uint32_t i = 0; i < count && desc + 8 <= d + n; i++, desc += 8) {
        uint32_t bus = rd32(desc), len = rd16(desc + 4);
        uint8_t *v;
        if (!httBufByBus(bus, &v)) { htt.badPaddr++; continue; }
        htt.msdus++;
        __sync_synchronize();
        if (offload) {
            htt.offload++;
        } else {
            uint32_t att = rd32(v + ath::RXD_ATTENTION);
            if (!(att & 0x80000000u)) htt.notDone++;              // MSDU_DONE
            else if (att & (1u << 8)) {                           // MGMT_TYPE
                htt.mgmt++;
                if (len > ath::HTT_BUF_SIZE - ath::RXD_PAYLOAD) len = ath::HTT_BUF_SIZE - ath::RXD_PAYLOAD;
                if (!(att & (1u << 30))) {                        // skip FCS errors
                    uint8_t comb = v[ath::RXD_PPDU_START + 16];   // rx_ppdu_start.rssi_comb
                    int rssi = comb == 0x80 ? -100 : (int)comb - 95;
                    scanAddBss(v + ath::RXD_PAYLOAD, len, scan.lastFreq, rssi);
                }
            } else {                                              // data frame (stage 8b: EAPOL)
                if (len > ath::HTT_BUF_SIZE - ath::RXD_PAYLOAD) len = ath::HTT_BUF_SIZE - ath::RXD_PAYLOAD;
                if (att & (1u << 30)) conn.dataFcsErr++;
                else connDataRx(v, len);
            }
        }
        httPostBuf(bus);
    }
}

// core.c reset_rx_filter, htt_rx_ring_refill and htt.c ath10k_htt_setup (no frag desc bank on QCA9377).
int AtherosWifi::httSetup() {
    if (!httEid) return -1;
    if (!httAlloc()) return -2;
    httRingIdx = 0;
    wr32((uint8_t *)httIdx.virt, 0);
    for (uint32_t i = 0; i < ath::HTT_RING_FILL; i++) {
        uint32_t c = i / ath::HTT_BUFS_PER_CHUNK, k = i % ath::HTT_BUFS_PER_CHUNK;
        httPostBuf(httChunks[c].bus + k * ath::HTT_BUF_SIZE);
    }

    uint8_t ver[4] = { 0x00, 0, 0, 0 };                    // VERSION_REQ
    if (htcSend(httEid, ver, sizeof(ver))) return -3;
    for (uint32_t ms = 0; !htt.verReady; ms += 2) {
        if (ms > 3000) return -4;
        htcPoll();
        IOSleep(2);
    }
    PROP("ath-htt-version", ((uint32_t)htt.verMajor << 8) | htt.verMinor, 16);
    if (htt.verMajor != 2 && htt.verMajor != 3) return -5;  // ath10k_htt_verify_version

    uint8_t cfg[40] = {};
    cfg[0] = 0x02;                                         // RX_RING_CFG
    cfg[1] = 1;                                            // num_rings
    uint8_t *r = cfg + 4;
    wr32(r + 0, httIdx.bus);                               // fw_idx_shadow_reg_paddr
    wr32(r + 4, httRing.bus);                              // rx_ring_base_paddr
    wr16(r + 8, (uint16_t)ath::HTT_RING_SIZE);
    wr16(r + 10, (uint16_t)ath::HTT_BUF_SIZE);
    wr16(r + 12, 0xffff);                                  // every HTT_RX_RING_FLAGS_* bit, as Linux sets
    wr16(r + 14, (uint16_t)httRingIdx);                    // fw_idx_init_val
    static const uint16_t offs[10] = { 59, 75, 21, 31, 3, 20, 6, 10, 1, 2 };   // htt_rx_desc_v1 word offsets
    for (int i = 0; i < 10; i++) wr16(r + 16 + i * 2, offs[i]);
    if (htcSend(httEid, cfg, sizeof(cfg))) return -6;

    uint8_t aggr[3] = { 0x05, 64, 3 };                     // AGGR_CFG: ampdu 64, amsdu 3 (firmware defaults)
    if (htcSend(httEid, aggr, sizeof(aggr))) return -7;
    return 0;
}

int AtherosWifi::wmiVdevDelete(uint32_t vdevId) {
    uint8_t buf[8];
    wr16(buf, 4); wr16(buf + 2, ath::TLV_TAG_VDEV_DELETE_CMD); wr32(buf + 4, vdevId);
    return wmiSend(ath::WMI_TLV_VDEV_DELETE_CMDID, buf, sizeof(buf));
}

// wmi.c ath10k_wmi_barrier: an echo whose reply means earlier commands were processed.
int AtherosWifi::wmiBarrier() {
    uint8_t buf[8];
    wr16(buf, 4); wr16(buf + 2, ath::TLV_TAG_ECHO_CMD); wr32(buf + 4, 0x1234);
    echoSeen = false;
    if (int r = wmiSend(ath::WMI_TLV_ECHO_CMDID, buf, sizeof(buf))) return r;
    for (uint32_t ms = 0; !echoSeen; ms += 2) {
        if (ms > 5000) return -50;
        htcPoll();
        IOSleep(2);
    }
    return 0;
}
