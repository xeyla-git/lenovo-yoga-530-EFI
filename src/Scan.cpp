// Stage 7: a passive scan. Follows Linux ath10k mac.c (ath10k_regd_update, ath10k_update_channel_list,
// ath10k_add_interface -> vdev create, ath10k_hw_scan) and wmi-tlv.c command layouts.
// Every channel is marked passive and the scan is passive: the radio only listens.
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>

#define LOG(fmt, ...) IOLog("AtherosWifi: " fmt "\n", ##__VA_ARGS__)
#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return OSSwapLittleToHostInt16(v); }
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return OSSwapLittleToHostInt32(v); }
static inline void wr16(uint8_t *p, uint16_t v) { v = OSSwapHostToLittleInt16(v); memcpy(p, &v, 2); }
static inline void wr32(uint8_t *p, uint32_t v) { v = OSSwapHostToLittleInt32(v); memcpy(p, &v, 4); }

namespace {
// 2.4 GHz 1-13 and the 5 GHz channels in the card's range. DFS = radar-detection channels (52-144).
struct Chan { uint16_t mhz; bool dfs; };
const Chan CHANNELS[] = {
    {2412,0},{2417,0},{2422,0},{2427,0},{2432,0},{2437,0},{2442,0},{2447,0},{2452,0},{2457,0},{2462,0},{2467,0},{2472,0},
    {5180,0},{5200,0},{5220,0},{5240,0},{5260,1},{5280,1},{5300,1},{5320,1},
    {5500,1},{5520,1},{5540,1},{5560,1},{5580,1},{5600,1},{5620,1},{5640,1},{5660,1},{5680,1},{5700,1},{5720,1},
    {5745,0},{5765,0},{5785,0},{5805,0},{5825,0},
};
constexpr uint32_t N_CHANNELS = sizeof(CHANNELS) / sizeof(CHANNELS[0]);
}

struct TlvWriter {
    uint8_t *p;
    void tlv(uint16_t tag, uint16_t len) { wr16(p, len); wr16(p + 2, tag); p += 4; }
    void u32(uint32_t v) { wr32(p, v); p += 4; }
    void bytes(const void *b, uint32_t n) { memcpy(p, b, n); p += n; }
    void zero(uint32_t n) { bzero(p, n); p += n; }
};

// wmi-tlv.c ath10k_wmi_tlv_op_gen_pdev_set_rd. Region from the card's EEPROM, conformance limits from
// ath/regd_common.h (WORC_WORLD 0x6c -> NO_CTL, NO_CTL).
int AtherosWifi::wmiSetRegdomain(uint16_t rd, uint16_t ctl2g, uint16_t ctl5g) {
    uint8_t buf[4 + 24];
    TlvWriter w{buf};
    w.tlv(ath::TLV_TAG_PDEV_SET_REGDOMAIN_CMD, 24);
    w.u32(0); w.u32(rd); w.u32(rd); w.u32(rd); w.u32(ctl2g); w.u32(ctl5g);
    return wmiSend(ath::WMI_TLV_PDEV_SET_REGDOMAIN_CMDID, buf, sizeof(buf));
}

// ath10k_update_channel_list + ath10k_wmi_put_wmi_channel, all channels passive.
int AtherosWifi::wmiScanChanList() {
    uint8_t *buf = wmiScratch;
    TlvWriter w{buf};
    w.tlv(ath::TLV_TAG_SCAN_CHAN_LIST_CMD, 4);
    w.u32(N_CHANNELS);
    w.tlv(ath::TLV_TAG_ARRAY_STRUCT, (uint16_t)(N_CHANNELS * (4 + 24)));
    for (uint32_t i = 0; i < N_CHANNELS; i++) {
        const Chan &c = CHANNELS[i];
        bool g = c.mhz < 3000;
        bool passive = !wmiChanListActive || c.dfs;
        uint32_t flags = (passive ? (1u << 7) : 0)       // PASSIVE
                       | (1u << 11) | (1u << 12)         // ALLOW_HT, ALLOW_VHT
                       | (c.dfs ? (1u << 10) : 0);       // DFS
        uint32_t mode = g ? 1 : 0;                       // MODE_11G / MODE_11A
        uint8_t maxPow = 40;                              // 20 dBm in 0.5 dB units
        w.tlv(ath::TLV_TAG_CHANNEL, 24);
        w.u32(c.mhz); w.u32(c.mhz); w.u32(0);
        w.u32((flags & ~0x3fu) | (mode & 0x3f));          // mode shares the low 6 bits with flags
        w.u32((uint32_t)0 | ((uint32_t)maxPow << 8) | ((uint32_t)maxPow << 16));   // min, max, reg power, class
        w.u32((uint32_t)0 | ((uint32_t)maxPow << 8));     // byte 0 antenna_max (0 dBi), byte 1 max_tx_power
    }
    return wmiSend(ath::WMI_TLV_SCAN_CHAN_LIST_CMDID, buf, (uint32_t)(w.p - buf));
}

// wmi-tlv.c ath10k_wmi_tlv_op_gen_vdev_create: a station-mode virtual interface.
int AtherosWifi::wmiVdevCreate(uint32_t vdevId) {
    uint8_t buf[4 + 20];
    TlvWriter w{buf};
    w.tlv(ath::TLV_TAG_VDEV_CREATE_CMD, 20);
    w.u32(vdevId); w.u32(2 /* STA */); w.u32(0 /* subtype none */);
    w.bytes(readyEv.mac, 6); w.zero(2);
    return wmiSend(ath::WMI_TLV_VDEV_CREATE_CMDID, buf, sizeof(buf));
}

// ath10k_wmi_start_scan_init + ath10k_hw_scan (no SSIDs -> passive) + ath10k_wmi_tlv_op_gen_start_scan.
int AtherosWifi::wmiStartScan(uint32_t vdevId, uint32_t scanId, uint32_t firstCh, uint32_t nCh, uint32_t dwellPassive) {
    uint8_t *buf = wmiScratch;
    TlvWriter w{buf};
    w.tlv(ath::TLV_TAG_START_SCAN_CMD, 100);
    uint32_t ctrl = 0x10 /* CHAN_STAT_EVENT */ | 0x1 /* PASSIVE */;
    ctrl ^= 0x20;                                         // TLV inverts FILTER_PROBE_REQ (wmi-tlv.c)
    w.u32(0xA000 | scanId);                               // scan_id = prefix | id
    w.u32(0xA000 | 1);                                    // scan_req_id
    w.u32(vdevId);
    w.u32(1);                                             // WMI_SCAN_PRIORITY_LOW
    w.u32(0x11f);                                         // started|completed|bss ch|foreign ch|dequeued|foreign exit
    w.u32(50); w.u32(dwellPassive);                       // dwell active / passive (ms)
    w.u32(50); w.u32(500);                                // min / max rest time
    w.u32(0); w.u32(0); w.u32(0);                         // repeat probe, probe spacing, idle
    w.u32(20000);                                         // max scan time
    w.u32(5);                                             // probe delay
    w.u32(ctrl);
    w.u32(0);                                             // burst_duration_ms
    w.u32(nCh);
    w.u32(1);                                             // num_bssids (broadcast)
    w.u32(0);                                             // num_ssids
    w.u32(0);                                             // ie_len
    w.u32(3);                                             // num_probes
    w.zero(8); w.zero(8);                                 // mac_addr, mac_mask
    w.tlv(ath::TLV_TAG_ARRAY_UINT32, (uint16_t)(nCh * 4));
    for (uint32_t i = 0; i < nCh; i++) w.u32(CHANNELS[firstCh + i].mhz);
    w.tlv(ath::TLV_TAG_ARRAY_FIXED_STRUCT, 0);            // ssids
    w.tlv(ath::TLV_TAG_ARRAY_FIXED_STRUCT, 8);            // bssids
    static const uint8_t bcast[8] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0 };
    w.bytes(bcast, 8);
    w.tlv(ath::TLV_TAG_ARRAY_BYTE, 0);                    // ies
    return wmiSend(ath::WMI_TLV_START_SCAN_CMDID, buf, (uint32_t)(w.p - buf));
}

// wmi-tlv.c ath10k_wmi_tlv_op_pull_scan_ev
void AtherosWifi::wmiScanEvent(const uint8_t *d, uint32_t n) {
    while (n >= 4) {
        uint16_t len = rd16(d), tag = rd16(d + 2);
        d += 4; n -= 4;
        if (len > n) return;
        if (tag == ath::TLV_TAG_SCAN_EVENT && len >= 24) {
            uint32_t type = rd32(d), reason = rd32(d + 4), freq = rd32(d + 8);
            scan.events++;
            scan.lastType = type; scan.lastReason = reason;
            if (type & 0x01) scan.started = true;                     // STARTED
            if (type & 0x02) scan.completed = true;                   // COMPLETED
            if (type & 0x40) { scan.startFailed = true; scan.completed = true; }   // START_FAILED
            if (type & 0x08) { scan.channels++; scan.lastFreq = freq; }           // FOREIGN_CHANNEL
            return;
        }
        d += len; n -= len;
    }
}

// wmi-tlv.c ath10k_wmi_tlv_op_pull_mgmt_rx_ev + a minimal beacon/probe-response parser.
void AtherosWifi::wmiMgmtRx(const uint8_t *d, uint32_t n) {
    const uint8_t *hdr = nullptr, *frame = nullptr;
    uint32_t frameLen = 0;
    while (n >= 4) {
        uint16_t len = rd16(d), tag = rd16(d + 2);
        d += 4; n -= 4;
        if (len > n) break;
        if (tag == ath::TLV_TAG_MGMT_RX_HDR && len >= 24) hdr = d;
        else if (tag == ath::TLV_TAG_ARRAY_BYTE) { frame = d; frameLen = len; }
        d += len; n -= len;
    }
    scan.mgmtRx++;
    if (!hdr || !frame) { scan.mgmtBad++; return; }
    uint32_t chan = rd32(hdr), snr = rd32(hdr + 4), bufLen = rd32(hdr + 16), status = rd32(hdr + 20);
    if (bufLen < frameLen) frameLen = bufLen;
    if (status & 0x01) { scan.mgmtErr++; return; }                   // WMI_RX_STATUS_ERR_CRC: Linux drops these
    scanAddBss(frame, frameLen, chan, (int)snr - 95);
}

static uint32_t freqToChan(uint32_t f) {
    if (f == 2484) return 14;
    if (f >= 2412 && f < 2484) return (f - 2407) / 5;
    if (f >= 5000 && f < 6000) return (f - 5000) / 5;
    return f;
}

// Beacon / probe response -> scan list. chanHint is a frequency (MHz) or a channel number.
void AtherosWifi::scanAddBss(const uint8_t *frame, uint32_t frameLen, uint32_t chanHint, int rssi) {
    if (frameLen < 24) return;
    uint16_t fc = rd16(frame);
    uint32_t type = (fc >> 2) & 3, subtype = (fc >> 4) & 0xf;
    if (type == 0 && subtype != 8 && subtype != 5) { connMgmtRx(frame, frameLen); return; }
    if (frameLen < 24 + 12) return;
    if (type != 0) { scan.mgmtOther++; return; }          // beacon / probe resp only
    scan.beacons++;
    const uint8_t *bssid = frame + 16;
    char ssid[33] = {};
    uint8_t ssidLen = 0;
    bool haveSsid = false;
    uint32_t chan = freqToChan(chanHint);
    const uint8_t *rsn = nullptr;
    const uint8_t *ie = frame + 24 + 12, *end = frame + frameLen;
    while (ie + 2 <= end && ie + 2 + ie[1] <= end) {
        if (ie[0] == 0 && !haveSsid) { ssidLen = ie[1] > 32 ? 32 : ie[1]; memcpy(ssid, ie + 2, ssidLen); haveSsid = true; }
        else if (ie[0] == 3 && ie[1] >= 1) chan = ie[2];          // DS parameter set (2.4 GHz)
        else if (ie[0] == 61 && ie[1] >= 1) chan = ie[2];         // HT operation: primary channel
        else if (ie[0] == 48) rsn = ie;                            // RSN (WPA2/WPA3)
        ie += 2 + ie[1];
    }
    for (uint32_t i = 0; i < scan.nBss; i++) {
        if (!memcmp(scan.bss[i].bssid, bssid, 6)) {
            scan.bss[i].seen++;
            if (rssi > scan.bss[i].rssi) scan.bss[i].rssi = rssi;
            return;
        }
    }
    if (scan.nBss >= ath::SCAN_MAX_BSS) return;
    auto &b = scan.bss[scan.nBss++];
    memcpy(b.bssid, bssid, 6);
    memcpy(b.ssid, ssid, sizeof(ssid));
    b.ssidLen = ssidLen;
    b.chan = chan; b.rssi = rssi; b.seen = 1;
    b.bcnInt = rd16(frame + 24 + 8);
    b.capInfo = rd16(frame + 24 + 10);
    b.rsnLen = 0;
    if (rsn && 2u + rsn[1] <= sizeof(b.rsn)) { b.rsnLen = (uint8_t)(2 + rsn[1]); memcpy(b.rsn, rsn, b.rsnLen); }
}

// wmi-tlv.h wmi_tlv_chan_info_event: per-channel noise floor, busy time and frames received.
void AtherosWifi::wmiChanInfo(const uint8_t *d, uint32_t n) {
    while (n >= 4) {
        uint16_t len = rd16(d), tag = rd16(d + 2);
        d += 4; n -= 4;
        if (len > n) return;
        if (tag == 38 /* CHAN_INFO_EVENT */ && len >= 24) {
            chanInfoLen = len;
            if (nChanInfo >= 128) return;
            ChanInfo &c = chanInfo[nChanInfo++];
            c.phase = (uint8_t)scanPhase;
            c.freq = (uint16_t)rd32(d + 4);
            c.flags = (uint8_t)rd32(d + 8);
            c.nf = (int32_t)rd32(d + 12);
            c.rxClear = rd32(d + 16);
            c.cycle = rd32(d + 20);
            c.rxFrames = len >= 36 ? rd32(d + 32) : 0xffffffff;
            return;
        }
        d += len; n -= len;
    }
}

int AtherosWifi::scanWait(uint32_t *startedMs) {
    uint32_t ms = 0;
    *startedMs = 0;
    for (; ms < 25000 && !scan.completed && !aborting(); ms += 5) {
        htcPoll();
        if (!*startedMs && scan.started) *startedMs = ms;
        if (ms >= 1000 && !scan.started) break;          // Linux waits 1 s for STARTED
        IOSleep(5);
    }
    for (uint32_t i = 0; i < 20; i++) { htcPoll(); IOSleep(5); }
    return (int)ms;
}

int AtherosWifi::runScan() {
    #define STEP(name) setProperty("ath-scan-step", name)
    int r;
    // core.c ath10k_core_reset_rx_filter (hw_filter_reset_required on QCA9377)
    STEP("rx filter reset: vdev create");
    if ((r = wmiVdevCreate(0))) { PROP("ath-scan-err", (uint32_t)r, 32); return -10; }
    STEP("rx filter reset: vdev delete");
    if ((r = wmiVdevDelete(0))) { PROP("ath-scan-err", (uint32_t)r, 32); return -11; }
    STEP("rx filter reset: echo barrier");
    if ((r = wmiBarrier())) { PROP("ath-scan-err", (uint32_t)r, 32); return -12; }
    STEP("htt setup");
    r = httSetup();
    PROP("ath-htt-setup", (uint32_t)r, 32);
    if (r) return -13;
    for (uint32_t i = 0; i < 20; i++) { htcPoll(); IOSleep(5); }

    STEP("set regdomain");
    if ((r = wmiSetRegdomain((uint16_t)svcReady.eepromRd, 0xff, 0xff))) { PROP("ath-scan-err", (uint32_t)r, 32); return -1; }
    STEP("channel list");
    if ((r = wmiScanChanList())) { PROP("ath-scan-err", (uint32_t)r, 32); return -2; }
    STEP("vdev create");
    if ((r = wmiVdevCreate(0))) { PROP("ath-scan-err", (uint32_t)r, 32); return -3; }
    STEP("start scan");
    scanPhase = 1;
    if ((r = wmiStartScan(0, 0, 0, N_CHANNELS, 150))) { PROP("ath-scan-err", (uint32_t)r, 32); return -4; }
    STEP("scanning");
    uint32_t startedMs;
    uint32_t ms = (uint32_t)scanWait(&startedMs);
    bool firstStarted = scan.started;

    if (aborting()) return -99;
    // Scan 2: 2.4 GHz only (channels 1-13), listening twice as long per channel
    STEP("scan 2: 2.4 GHz");
    scan.started = scan.completed = false;
    scanPhase = 2;
    uint32_t b0 = scan.beacons;
    if ((r = wmiStartScan(0, 1, 0, 13, 300))) PROP("ath-scan2-err", (uint32_t)r, 32);
    else {
        uint32_t s2 = 0;
        uint32_t ms2 = (uint32_t)scanWait(&s2);
        PROP("ath-scan2-started", scan.started, 8);
        PROP("ath-scan2-completed", scan.completed, 8);
        PROP("ath-scan2-ms", ms2, 32);
        PROP("ath-scan2-beacons", scan.beacons - b0, 32);
    }
    scan.started = firstStarted;

    PROP("ath-chan-info-tlv-len", chanInfoLen, 32);
    {
        OSArray *ci = OSArray::withCapacity(nChanInfo);
        if (ci) {
            for (uint32_t i = 0; i < nChanInfo; i++) {
                const ChanInfo &c = chanInfo[i];
                char line[96];
                snprintf(line, sizeof(line), "s%u %4u f%u nf %4d busy %u/%u frames %d", c.phase, c.freq, c.flags,
                         c.nf, c.rxClear, c.cycle, (int)c.rxFrames);
                OSString *o = OSString::withCString(line);
                if (o) { ci->setObject(o); o->release(); }
            }
            setProperty("diag-chan-info", ci);
            ci->release();
        }
    }

    PROP("ath-scan-started", scan.started, 8);
    PROP("ath-scan-started-ms", startedMs, 32);
    PROP("ath-scan-completed", scan.completed, 8);
    PROP("ath-scan-start-failed", scan.startFailed, 8);
    PROP("ath-scan-ms", ms, 32);
    PROP("ath-scan-events", scan.events, 32);
    PROP("ath-scan-last-event", scan.lastType, 32);
    PROP("ath-scan-last-reason", scan.lastReason, 32);
    PROP("ath-scan-channels-visited", scan.channels, 32);
    PROP("ath-scan-mgmt-rx", scan.mgmtRx, 32);
    PROP("ath-scan-mgmt-bad", scan.mgmtBad, 32);
    PROP("ath-scan-mgmt-err", scan.mgmtErr, 32);
    PROP("ath-scan-mgmt-other", scan.mgmtOther, 32);
    PROP("ath-scan-beacons", scan.beacons, 32);
    PROP("ath-scan-networks", scan.nBss, 32);
    PROP("ath-htt-msgs", htt.msgs, 32);
    PROP("ath-htt-in-ord", htt.inOrd, 32);
    PROP("ath-htt-msdus", htt.msdus, 32);
    PROP("ath-htt-offload", htt.offload, 32);
    PROP("ath-htt-mgmt", htt.mgmt, 32);
    PROP("ath-htt-not-done", htt.notDone, 32);
    PROP("ath-htt-bad-paddr", htt.badPaddr, 32);
    PROP("ath-htt-posted", htt.posted, 32);
    PROP("ath-htt-alloc-idx", httRingIdx, 32);
    {
        OSData *t = OSData::withBytes(htt.types, sizeof(htt.types));
        if (t) { setProperty("diag-htt-msg-types", t); t->release(); }
    }

    publishScanList();
    STEP("done");
    #undef STEP
    if (!scan.started) return -5;
    return scan.nBss ? 0 : -6;
}

void AtherosWifi::publishScanList() {
    OSArray *list = OSArray::withCapacity(scan.nBss);
    if (!list) return;
    for (uint32_t i = 0; i < scan.nBss; i++) {
        const auto &b = scan.bss[i];
        char line[96], name[33];
        for (uint32_t k = 0; k < b.ssidLen; k++) name[k] = (b.ssid[k] >= 0x20 && b.ssid[k] < 0x7f) ? b.ssid[k] : '?';
        name[b.ssidLen] = 0;
        snprintf(line, sizeof(line), "%-32s %02x:%02x:%02x:%02x:%02x:%02x ch %3u %4d dBm x%u",
                 b.ssidLen ? name : "(hidden)", b.bssid[0], b.bssid[1], b.bssid[2], b.bssid[3], b.bssid[4],
                 b.bssid[5], b.chan, b.rssi, b.seen);
        OSString *s = OSString::withCString(line);
        if (s) { list->setObject(s); s->release(); }
    }
    setProperty("ath-scan-results", list);
    list->release();
}

// One line per network name (strongest access point), strongest first, with its security.
uint32_t AtherosWifi::formatScanList(char *out, uint32_t cap) {
    uint32_t o = 0;
    bool done[ath::SCAN_MAX_BSS] = {};
    for (;;) {
        int best = -1;
        for (uint32_t i = 0; i < scan.nBss; i++) {
            const auto &b = scan.bss[i];
            if (done[i] || !b.ssidLen) continue;
            if (best < 0 || b.rssi > scan.bss[best].rssi) best = (int)i;
        }
        if (best < 0) break;
        const auto &B = scan.bss[best];
        bool g = false, a = false;
        for (uint32_t i = 0; i < scan.nBss; i++) {
            const auto &b = scan.bss[i];
            if (b.ssidLen != B.ssidLen || memcmp(b.ssid, B.ssid, B.ssidLen)) continue;
            done[i] = true;
            if (b.chan > 14) a = true; else g = true;
        }
        char name[33];
        for (uint32_t k = 0; k < B.ssidLen; k++) name[k] = (B.ssid[k] >= 0x20 && B.ssid[k] < 0x7f) ? B.ssid[k] : '?';
        name[B.ssidLen] = 0;
        const char *sec = B.rsnLen ? "WPA2" : ((B.capInfo & 0x10) ? "WEP/WPA" : "open");
        if (o + 96 >= cap) break;
        o += (uint32_t)snprintf(out + o, cap - o, "%-32s %4d dBm  %-7s %s%s%s\n", name, B.rssi, sec,
                                g ? "2.4" : "", (g && a) ? "+" : "", a ? "5 GHz" : " GHz");
    }
    if (!o && cap > 20) o = (uint32_t)snprintf(out, cap, "no networks found\n");
    return o;
}

// Scan again at runtime: all channels, then 2.4 GHz with longer listening (see stage 7c).
int AtherosWifi::rescan() {
    scan.nBss = 0;
    scan.started = scan.completed = scan.startFailed = false;
    scanPhase = 1;
    int r = wmiStartScan(0, nextScanId++, 0, N_CHANNELS, 150);
    if (r) return -4;
    uint32_t startedMs;
    scanWait(&startedMs);
    scan.started = scan.completed = false;
    scanPhase = 2;
    if (!wmiStartScan(0, nextScanId++, 0, 13, 300)) scanWait(&startedMs);
    publishScanList();
    return scan.nBss ? 0 : -6;
}
