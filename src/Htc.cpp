// Stage 6: HTC (host-target message layer) and the first WMI exchange.
// Follows Linux ath10k htc.c, wmi.c, wmi-tlv.c and core.c ath10k_core_start after BMI_DONE.
// Everything is polled; no interrupts are used yet.
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>

#define LOG(fmt, ...) IOLog("AtherosWifi: " fmt "\n", ##__VA_ARGS__)
#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return OSSwapLittleToHostInt16(v); }
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return OSSwapLittleToHostInt32(v); }
static inline void wr16(uint8_t *p, uint16_t v) { v = OSSwapHostToLittleInt16(v); memcpy(p, &v, 2); }
static inline void wr32(uint8_t *p, uint32_t v) { v = OSSwapHostToLittleInt32(v); memcpy(p, &v, 4); }

// Host-in pipes that get receive buffers (pci.c ath10k_pci_rx_post: every pipe with dest entries but CE7).
static const uint32_t RX_PIPES[ath::HTC_RX_PIPES] = { 1, 2 };   // CE5 is not a host rx pipe on QCA9377

bool AtherosWifi::htcAllocBuffers() {
    for (uint32_t p = 0; p < ath::HTC_RX_PIPES; p++)
        for (uint32_t i = 0; i < ath::HTC_RX_PER_PIPE; i++)
            if (!dmaAlloc(rxBufs[p][i], ath::HTC_RX_BUF_LEN)) return false;
    return dmaAlloc(txBufs[0], 2048) && dmaAlloc(txBufs[1], 2048);
}

void AtherosWifi::htcFreeBuffers() {
    for (uint32_t p = 0; p < ath::HTC_RX_PIPES; p++)
        for (uint32_t i = 0; i < ath::HTC_RX_PER_PIPE; i++) dmaFree(rxBufs[p][i]);
    dmaFree(txBufs[0]); dmaFree(txBufs[1]);
    for (uint32_t i = 0; i < numMemChunks; i++) dmaFree(memChunks[i]);
    numMemChunks = 0;
}

bool AtherosWifi::htcPostRx() {
    for (uint32_t p = 0; p < ath::HTC_RX_PIPES; p++)
        for (uint32_t i = 0; i < ath::HTC_RX_PER_PIPE; i++) {
            bzero(rxBufs[p][i].virt, ath::HTC_RX_BUF_LEN);
            if (!cePostRecv(RX_PIPES[p], rxBufs[p][i].bus)) return false;
        }
    return true;
}

// Drain every receive pipe once. Returns how many messages were handled.
uint32_t AtherosWifi::htcPoll() {
    uint32_t handled = 0;
    for (uint32_t p = 0; p < ath::HTC_RX_PIPES; p++) {
        uint32_t n, bus;
        while (ceRecvDoneBuf(RX_PIPES[p], &n, &bus)) {
            DmaBuffer *b = nullptr;
            for (uint32_t i = 0; i < ath::HTC_RX_PER_PIPE; i++)
                if (rxBufs[p][i].bus == bus) { b = &rxBufs[p][i]; break; }
            if (!b) { htcStats.unknownBuf++; continue; }
            __sync_synchronize();
            htcRx((const uint8_t *)b->virt, n);
            bzero(b->virt, ath::HTC_RX_BUF_LEN);
            cePostRecv(RX_PIPES[p], b->bus);
            handled++;
        }
    }
    return handled;
}

// htc.c ath10k_htc_rx_completion_handler + process_trailer (credit reports only)
void AtherosWifi::htcRx(const uint8_t *d, uint32_t n) {
    htcStats.rx++;
    if (n < 8) { htcStats.bad++; return; }
    uint8_t eid = d[0], flags = d[1];
    uint32_t len = rd16(d + 2);
    if (eid >= ath::HTC_EP_COUNT || len + 8 > n) { htcStats.bad++; return; }
    const uint8_t *payload = d + 8;
    uint32_t trailer = 0;
    if (flags & 0x02) {                                   // trailer present
        trailer = d[4];
        if (trailer < 4 || trailer > len) { htcStats.bad++; return; }
        const uint8_t *t = payload + len - trailer;
        uint32_t tl = trailer;
        while (tl >= 4) {
            uint8_t id = t[0], rl = t[1];
            if (rl + 4u > tl) break;
            if (id == 1)                                   // credit report: {eid, credits, pad, pad}
                for (uint32_t i = 0; i + 4 <= rl; i += 4) {
                    uint8_t ce = t[4 + i], cr = t[5 + i];
                    if (ce < ath::HTC_EP_COUNT) { eps[ce].credits += cr; htcStats.creditsBack += cr; }
                }
            t += 4 + rl; tl -= 4 + rl;
        }
    }
    if (len <= trailer) return;                           // credit-only packet
    len -= trailer;

    if (eid == 0) {                                       // HTC control
        uint32_t c = len < sizeof(ctlResp) ? len : sizeof(ctlResp);
        memcpy(ctlResp, payload, c);
        ctlRespLen = c;
        ctlRespReady = true;
        htcStats.ctl++;
    } else if (eid == wmiEid && wmiEid) {
        wmiRx(payload, len);
    } else if (eid == httEid && httEid) {
        httRx(payload, len);
    } else {
        htcStats.other++;                                 // HTT etc., ignored for now
        htcStats.lastOtherEid = eid;
    }
}

// Copy into the pipe's tx buffer, send, wait for the copy engine to finish (max 1 s).
int AtherosWifi::htcSend(uint8_t eid, const uint8_t *payload, uint32_t len) {
    HtcEp &ep = eps[eid];
    uint32_t pipe = ep.ulPipe;
    DmaBuffer &b = pipe == 0 ? txBufs[0] : txBufs[1];
    uint32_t total = len + 8;
    if (total > ath::CE_CONFIG[pipe].srcSzMax || total > b.len) return -1;

    if (ep.creditFlow) {
        uint32_t need = (total + htcCreditSize - 1) / htcCreditSize;
        for (uint32_t ms = 0; ep.credits < (int)need; ms += 2) {
            if (ms > 3000) return -2;
            htcPoll();
            IOSleep(2);
        }
        ep.credits -= need;
    }
    uint8_t *p = (uint8_t *)b.virt;
    bzero(p, 8);
    p[0] = eid;
    p[1] = (ep.creditFlow ? 0x01 : 0);                    // NEED_CREDIT_UPDATE
    wr16(p + 2, (uint16_t)len);
    p[5] = ep.seq++;
    memcpy(p + 8, payload, len);
    __sync_synchronize();
    if (!ceSend(pipe, b.bus, total, (uint16_t)((eid & 0x3fff) << 2))) return -3;
    for (uint32_t us = 0; !ceSendDone(pipe); us += 100) {
        if (us > 1000000) return -4;
        IODelay(100);
    }
    htcStats.tx++;
    return 0;
}

// htc.c ath10k_htc_connect_service. Returns the endpoint id or a negative error.
int AtherosWifi::htcConnect(uint16_t svc) {
    uint8_t msg[8] = {};
    uint16_t flags = 0;
    uint8_t alloc = svc == ath::SVC_WMI_CONTROL ? htcTotalCredits : 0;
    flags |= (uint16_t)alloc << 8;                        // RECV_ALLOC
    if (svc != ath::SVC_WMI_CONTROL) flags |= 1 << 3;     // DISABLE_CREDIT_FLOW_CTRL
    wr16(msg, 2);                                         // CONNECT_SERVICE
    wr16(msg + 2, svc);
    wr16(msg + 4, flags);
    ctlRespReady = false;
    int r = htcSend(0, msg, sizeof(msg));
    if (r) return -10 + r;
    for (uint32_t ms = 0; !ctlRespReady; ms += 2) {
        if (ms > 3000) return -20;
        htcPoll();
        IOSleep(2);
    }
    if (ctlRespLen < 8 || rd16(ctlResp) != 3) return -21;  // CONNECT_SERVICE_RESP
    uint8_t status = ctlResp[4], eid = ctlResp[5];
    uint16_t maxMsg = rd16(ctlResp + 6);
    if (status != 0) return -30 - status;
    if (eid >= ath::HTC_EP_COUNT || !maxMsg) return -40;
    HtcEp &ep = eps[eid];
    ep.svc = svc;
    ep.maxMsg = maxMsg;
    ep.credits = alloc;
    ep.creditFlow = svc == ath::SVC_WMI_CONTROL;
    // pci.c ath10k_pci_hif_map_service_to_pipe via the service map we gave the target
    for (const auto &m : ath::SVC_TO_PIPE) {
        if (m.svc != svc) continue;
        if (m.dir == ath::PIPEDIR_OUT) ep.ulPipe = (uint8_t)m.pipe;
        else if (m.dir == ath::PIPEDIR_IN) ep.dlPipe = (uint8_t)m.pipe;
    }
    return eid;
}

int AtherosWifi::htcSetupComplete() {
    uint8_t msg[12] = {};
    wr16(msg, 5);                                         // SETUP_COMPLETE_EX
    return htcSend(0, msg, sizeof(msg));
}

// --- WMI (TLV flavour, wmi op version 4) ---

int AtherosWifi::wmiSend(uint32_t cmdId, const uint8_t *body, uint32_t len) {
    uint8_t *buf = wmiTxBuf;
    if (len + 4 > sizeof(wmiTxBuf)) return -1;
    wr32(buf, cmdId & 0xffffff);
    memcpy(buf + 4, body, len);
    return htcSend(wmiEid, buf, len + 4);
}

void AtherosWifi::wmiRx(const uint8_t *d, uint32_t n) {
    if (n < 4) return;
    uint32_t id = rd32(d) & 0xffffff;
    d += 4; n -= 4;
    wmiStats.events++;
    {
        bool seen = false;
        for (uint32_t i = 0; i < wmiStats.nIds; i++) if (wmiStats.ids[i] == id) { seen = true; break; }
        if (!seen && wmiStats.nIds < 16) wmiStats.ids[wmiStats.nIds++] = id;
    }
    if (id == ath::WMI_TLV_SERVICE_READY_EVENTID) wmiServiceReady(d, n);
    else if (id == ath::WMI_TLV_READY_EVENTID) wmiReady(d, n);
    else if (id == ath::WMI_TLV_SCAN_EVENTID) wmiScanEvent(d, n);
    else if (id == ath::WMI_TLV_MGMT_RX_EVENTID) wmiMgmtRx(d, n);
    else if (id == ath::WMI_TLV_ECHO_EVENTID) echoSeen = true;
    else if (id == 0x4002) wmiChanInfo(d, n);              // CHAN_INFO
    else if (id == ath::WMI_TLV_VDEV_START_RESP_EVENTID) wmiVdevStartResp(d, n);
    else if (id == ath::WMI_TLV_PEER_STA_KICKOUT_EVENTID) conn.kickouts++;
}

// wmi-tlv.c ath10k_wmi_tlv_op_pull_svc_rdy_ev. TLV header is {le16 len, le16 tag}.
void AtherosWifi::wmiServiceReady(const uint8_t *d, uint32_t n) {
    svcRawLen = n < sizeof(svcRaw) ? n : sizeof(svcRaw);
    memcpy(svcRaw, d, svcRawLen);
    const uint8_t *ev = nullptr, *reg = nullptr, *bmap = nullptr, *reqs = nullptr;
    uint32_t evLen = 0, bmapLen = 0, reqsLen = 0;
    while (n >= 4) {
        uint16_t len = rd16(d), tag = rd16(d + 2);
        d += 4; n -= 4;
        if (len > n) { svcReady.err = -1; break; }
        if (tag == ath::TLV_TAG_SERVICE_READY_EVENT) { ev = d; evLen = len; }
        else if (tag == ath::TLV_TAG_HAL_REG_CAPABILITIES) reg = d;
        else if (tag == ath::TLV_TAG_ARRAY_STRUCT) { reqs = d; reqsLen = len; }
        else if (tag == ath::TLV_TAG_ARRAY_UINT32 && !bmap) { bmap = d; bmapLen = len; }
        d += len; n -= len;
    }
    if (!ev || !reg || !bmap || !reqs || evLen < 4 + 24 + 14 * 4) { if (!svcReady.err) svcReady.err = -2; svcReady.done = true; return; }

    svcReady.fwBuild = rd32(ev);
    for (int i = 0; i < 6; i++) svcReady.abi[i] = rd32(ev + 4 + 4 * i);
    const uint8_t *f = ev + 28;                           // after fw_build_vers + abi
    svcReady.phyCap = rd32(f + 0);
    svcReady.numRfChains = rd32(f + 8);
    svcReady.htCap = rd32(f + 12);
    svcReady.vhtCap = rd32(f + 16);
    svcReady.numMemReqs = rd32(f + 44);
    svcReady.eepromRd = rd32(reg);
    // WMI_SERVICE_IS_ENABLED uses 4 bits per 32-bit word (wmi.h); svc 65 = RX_FULL_REORDER
    const uint32_t svc = 65;
    svcReady.rxFullReorder = svc < bmapLen && (rd32(bmap + (svc / 4) * 4) & (1u << (svc % 4)));

    svcReady.nReqs = 0;
    while (reqsLen >= 4 && svcReady.nReqs < ath::WMI_MAX_MEM_REQS) {
        uint16_t len = rd16(reqs), tag = rd16(reqs + 2);
        reqs += 4; reqsLen -= 4;
        if (len > reqsLen || tag != ath::TLV_TAG_WLAN_HOST_MEM_REQ || len < 16) { svcReady.err = -3; break; }
        MemReq &m = svcReady.reqs[svcReady.nReqs++];
        m.reqId = rd32(reqs); m.unitSize = rd32(reqs + 4); m.unitInfo = rd32(reqs + 8); m.numUnits = rd32(reqs + 12);
        reqs += len; reqsLen -= len;
    }
    svcReady.done = true;
}

void AtherosWifi::wmiReady(const uint8_t *d, uint32_t n) {
    while (n >= 4) {
        uint16_t len = rd16(d), tag = rd16(d + 2);
        d += 4; n -= 4;
        if (len > n) break;
        if (tag == ath::TLV_TAG_READY_EVENT && len >= 24 + 8 + 4) {
            readyEv.swVersion = rd32(d);
            readyEv.abiVersion = rd32(d + 4);
            memcpy(readyEv.mac, d + 24, 6);
            readyEv.status = rd32(d + 32);
            readyEv.done = true;
            return;
        }
        d += len; n -= len;
    }
    readyEv.done = true;
    readyEv.status = 0xffffffff;
}

// wmi.c ath10k_wmi_event_service_ready_work: one physically contiguous chunk per request.
int AtherosWifi::wmiAllocHostMem() {
    for (uint32_t i = 0; i < svcReady.nReqs; i++) {
        const MemReq &m = svcReady.reqs[i];
        uint32_t units = m.numUnits;
        if (m.unitInfo & 0x4) units = ath::TLV_NUM_PEERS + 1;        // NUM_ACTIVE_PEERS (none set for TLV)
        else if (m.unitInfo & 0x2) units = ath::TLV_NUM_PEERS + 1;   // NUM_PEERS
        else if (m.unitInfo & 0x1) units = ath::TLV_NUM_VDEVS + 1;   // NUM_VDEVS
        uint32_t size = units * ((m.unitSize + 3) & ~3u);
        if (!size || size > 8 * 1024 * 1024) return -1;
        if (numMemChunks >= ath::WMI_MAX_MEM_REQS) return -2;
        if (!dmaAlloc(memChunks[numMemChunks], size)) return -3;
        memChunkReq[numMemChunks] = m.reqId;
        numMemChunks++;
    }
    return 0;
}

// wmi-tlv.c ath10k_wmi_tlv_op_gen_init
int AtherosWifi::wmiInit() {
    uint8_t buf[1024] = {};
    uint8_t *p = buf;
    auto tlv = [&](uint16_t tag, uint16_t len) { wr16(p, len); wr16(p + 2, tag); p += 4; };

    tlv(ath::TLV_TAG_INIT_CMD, 28);
    const uint32_t abi[6] = { 0x01000000, 53, 0x5F414351, 0x00004C4D, 0, 0 };
    for (int i = 0; i < 6; i++) wr32(p + 4 * i, abi[i]);
    wr32(p + 24, numMemChunks);
    p += 28;

    const uint32_t vdevs = ath::TLV_NUM_VDEVS;
    uint32_t cfg[44] = {        // struct wmi_tlv_resource_config, in field order
        vdevs, ath::TLV_NUM_PEERS,
        svcReady.rxFullReorder ? vdevs : 0, svcReady.rxFullReorder ? vdevs : 0,
        2, ath::TLV_NUM_PEERS * 2,        // num_peer_keys, num_tids
        0x10,                             // ast_skid_limit
        0x7, 0x7,                         // tx/rx chain mask
        0x64, 0x64, 0x64, 0x28,           // rx_timeout_pri
        1,                                // rx_decap_mode = native wifi
        4, vdevs, vdevs, 8,               // scan_max_pending, bmiss/roam offload vdevs, roam ap profiles
        0, 0, 0,                          // mcast groups/table/mcast2ucast
        0x400,                            // tx_dbg_log_size
        0x20,                             // num_wds_entries
        0, 0, 0, 0,                       // dma_burst, mac_aggr_delim, skip_defrag, vow_config
        2,                                // gtk_offload_max_vdev
        1024 + 32,                        // num_msdu_desc (TARGET_TLV_NUM_MSDU_DESC)
        2,                                // max_frag_entries
        1, 0x20,                          // tdls vdevs, tdls conn table entries
        2, 5,                             // beacon offload vdevs, multicast filter entries
        22,                               // num_wow_filters
        6, 0,                             // keep alive patterns, size
        1, 1,                             // tdls sleep/buffer sta
        0, 0, 0, 0,                       // wmi_send_separate, ocb vdevs/channels/schedules
        1u << 9,                          // host_capab = MGMT_BUNDLE_TX_COMPL
    };
    static_assert(sizeof(cfg) == 44 * 4, "resource config is 44 words");
    tlv(ath::TLV_TAG_RESOURCE_CONFIG, sizeof(cfg));
    for (uint32_t i = 0; i < 44; i++) wr32(p + 4 * i, cfg[i]);
    p += sizeof(cfg);

    tlv(ath::TLV_TAG_ARRAY_STRUCT, (uint16_t)(numMemChunks * (4 + 16)));
    for (uint32_t i = 0; i < numMemChunks; i++) {
        tlv(ath::TLV_TAG_WLAN_HOST_MEMORY_CHUNK, 16);
        wr32(p, memChunkReq[i]);
        wr32(p + 4, memChunks[i].bus);
        wr32(p + 8, (uint32_t)memChunks[i].len);
        wr32(p + 12, 0);                                   // ptr_high: all chunks are below 4 GB
        p += 16;
    }
    initRawLen = (uint32_t)(p - buf) < sizeof(initRaw) ? (uint32_t)(p - buf) : sizeof(initRaw);
    memcpy(initRaw, buf, initRawLen);
    return wmiSend(ath::WMI_TLV_INIT_CMDID, buf, (uint32_t)(p - buf));
}

// Diagnostics: the firmware's crash-record pointer (hi_failure_state) and FW_INDICATOR at a checkpoint.
void AtherosWifi::logFailPtr(uint32_t tag, uint32_t ms) {
    if (failLogN >= 16) return;
    uint32_t ptr = 0xffffffff;
    diagRead32(ath::HOST_INTEREST + ath::HI_FAILURE_STATE, &ptr);
    failLog[failLogN++] = { tag, ms, ptr, read32(ath::FW_INDICATOR) };
}

// The whole stage. Sets ath-wmi-step to the step being run.
int AtherosWifi::startWmi(const uint8_t *readyMsg, uint32_t readyLen) {
    #define STEP(name) setProperty("ath-wmi-step", name)
    int r;

    // HTC READY was received in stage 5 (htc.c ath10k_htc_wait_target)
    STEP("parse HTC ready");
    if (readyLen < 8 + 8 || rd16(readyMsg + 8) != 1) return -1;
    htcTotalCredits = (uint8_t)rd16(readyMsg + 10);
    htcCreditSize = rd16(readyMsg + 12);
    if (!htcTotalCredits || !htcCreditSize) return -2;
    eps[0].svc = ath::SVC_RSVD_CTRL; eps[0].ulPipe = 0; eps[0].dlPipe = 1; eps[0].maxMsg = 256;

    STEP("alloc + post rx buffers");
    if (!htcAllocBuffers()) return -3;
    if (!htcPostRx()) return -4;

    logFailPtr(1, 0);                                       // 1: before HTC connects
    STEP("connect HTT");
    r = htcConnect(ath::SVC_HTT_DATA);
    PROP("ath-htc-htt-eid", (uint32_t)r, 32);
    if (r < 0) return -5;
    httEid = (uint8_t)r;

    STEP("connect WMI");
    r = htcConnect(ath::SVC_WMI_CONTROL);
    PROP("ath-htc-wmi-eid", (uint32_t)r, 32);
    if (r < 0) return -6;
    wmiEid = (uint8_t)r;
    PROP("ath-htc-wmi-max-msg", eps[wmiEid].maxMsg, 32);

    logFailPtr(2, 0);                                       // 2: after both connects
    STEP("HTC setup complete");
    if ((r = htcSetupComplete())) { PROP("ath-wmi-err", (uint32_t)r, 32); return -7; }

    STEP("wait for service ready");
    for (uint32_t ms = 0; !svcReady.done; ms += 2) {
        if (ms > 5000) return -8;
        htcPoll();
        IOSleep(2);
    }
    logFailPtr(3, 0);                                       // 3: service ready received
    PROP("ath-svc-err", (uint32_t)svcReady.err, 32);
    PROP("ath-svc-num-mem-reqs-field", svcReady.numMemReqs, 32);
    {
        OSData *d = OSData::withBytes(svcRaw, svcRawLen);
        if (d) { setProperty("diag-svc-ready-raw", d); d->release(); }
    }
    PROP("ath-svc-fw-build", svcReady.fwBuild, 32);
    PROP("ath-svc-abi0", svcReady.abi[0], 32);
    PROP("ath-svc-abi-ns0", svcReady.abi[2], 32);
    PROP("ath-svc-phy-cap", svcReady.phyCap, 32);
    PROP("ath-svc-rf-chains", svcReady.numRfChains, 32);
    PROP("ath-svc-ht-cap", svcReady.htCap, 32);
    PROP("ath-svc-vht-cap", svcReady.vhtCap, 32);
    PROP("ath-svc-eeprom-rd", svcReady.eepromRd, 32);
    PROP("ath-svc-rx-full-reorder", svcReady.rxFullReorder, 8);
    PROP("ath-svc-mem-reqs", svcReady.nReqs, 32);
    {
        OSData *d = OSData::withBytes(svcReady.reqs, svcReady.nReqs * sizeof(MemReq));
        if (d) { setProperty("ath-svc-mem-req-list", d); d->release(); }
    }
    if (svcReady.err) return -9;
    // Linux refuses firmware with a different TLV ABI (namespace "QCA_ML", major 1)
    if (svcReady.abi[0] != 0x01000000 || svcReady.abi[2] != 0x5F414351 || svcReady.abi[3] != 0x00004C4D) return -10;

    STEP("allocate host memory");
    if ((r = wmiAllocHostMem())) { PROP("ath-wmi-err", (uint32_t)r, 32); return -11; }
    {
        uint32_t total = 0;
        for (uint32_t i = 0; i < numMemChunks; i++) total += (uint32_t)memChunks[i].len;
        PROP("ath-host-mem-bytes", total, 32);
    }

    // Let the firmware settle, then check it is still alive before sending INIT.
    for (uint32_t ms = 0; ms < 300; ms += 2) { htcPoll(); IOSleep(2); }
    logFailPtr(4, 300);                                     // 4: 300 ms after service ready, before INIT

    STEP("send WMI init");
    r = wmiInit();
    {
        OSData *d = OSData::withBytes(initRaw, initRawLen);
        if (d) { setProperty("diag-wmi-init-raw", d); d->release(); }
    }
    if (r) { PROP("ath-wmi-err", (uint32_t)r, 32); return -12; }
    logFailPtr(5, 0);                                       // 5: right after INIT was taken by the CE

    STEP("wait for WMI ready");
    {
        uint32_t ms = 0, next = 50;
        for (; !readyEv.done; ms += 2) {
            if (ms >= next) { logFailPtr(6, ms); next *= 4; }   // 6: at 50, 200, 800, 3200 ms
            if (ms > 10000) break;
            htcPoll();
            IOSleep(2);
        }
        PROP("ath-ready-wait-ms", ms, 32);
    }
    {
        OSData *d = OSData::withBytes(failLog, failLogN * sizeof(failLog[0]));
        if (d) { setProperty("diag-fail-ptr-log", d); d->release(); }
        uint32_t ce3[4] = { read32(ceBase(3) + ath::CE_SR_WR_INDEX), read32(ceBase(3) + ath::CE_CURRENT_SRRI),
                            read32(ceBase(2) + ath::CE_DST_WR_INDEX), read32(ceBase(2) + ath::CE_CURRENT_DRRI) };
        d = OSData::withBytes(ce3, sizeof(ce3));
        if (d) { setProperty("diag-ce3-wr-rri-ce2-wr-rri", d); d->release(); }
    }
    if (!readyEv.done) return -13;
    PROP("ath-ready-status", readyEv.status, 32);
    PROP("ath-ready-sw-version", readyEv.swVersion, 32);
    {
        char mac[18];
        snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", readyEv.mac[0], readyEv.mac[1],
                 readyEv.mac[2], readyEv.mac[3], readyEv.mac[4], readyEv.mac[5]);
        setProperty("ath-mac-address", mac);
    }
    STEP("done");
    #undef STEP
    return readyEv.status == 0 ? 0 : -14;
}

void AtherosWifi::publishHtcStats() {
    PROP("ath-htc-rx", htcStats.rx, 32);
    PROP("ath-htc-tx", htcStats.tx, 32);
    PROP("ath-htc-bad", htcStats.bad, 32);
    PROP("ath-htc-ctl", htcStats.ctl, 32);
    PROP("ath-htc-other", htcStats.other, 32);
    PROP("ath-htc-other-last-eid", htcStats.lastOtherEid, 32);
    PROP("ath-htc-credits-back", htcStats.creditsBack, 32);
    PROP("ath-htc-unknown-buf", htcStats.unknownBuf, 32);
    PROP("ath-wmi-events", wmiStats.events, 32);
    OSData *d = OSData::withBytes(wmiStats.ids, wmiStats.nIds * sizeof(uint32_t));
    if (d) { setProperty("ath-wmi-event-ids", d); d->release(); }
}
