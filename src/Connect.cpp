// Stage 8a: tune to the chosen access point's channel and do 802.11 open-system authentication
// (no password involved yet). Follows Linux ath10k mac.c (ath10k_vdev_start, ath10k_peer_create,
// ath10k_mac_txpower_setup) and htt_tx.c ath10k_htt_tx_32 for sending management frames.
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>

#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

static inline uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return OSSwapLittleToHostInt16(v); }
static inline uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return OSSwapLittleToHostInt32(v); }
static inline void wr16(uint8_t *p, uint16_t v) { v = OSSwapHostToLittleInt16(v); memcpy(p, &v, 2); }
static inline void wr32(uint8_t *p, uint32_t v) { v = OSSwapHostToLittleInt32(v); memcpy(p, &v, 4); }

static uint32_t chanToFreq(uint32_t ch) {
    if (ch == 14) return 2484;
    if (ch < 14) return 2407 + 5 * ch;
    return 5000 + 5 * ch;
}

int AtherosWifi::wmiPdevSetParam(uint32_t param, uint32_t value) {
    uint8_t b[16];
    wr16(b, 12); wr16(b + 2, 82 /* PDEV_SET_PARAM_CMD */);
    wr32(b + 4, 0); wr32(b + 8, param); wr32(b + 12, value);
    return wmiSend(ath::WMI_TLV_PDEV_SET_PARAM_CMDID, b, sizeof(b));
}

// wmi-tlv.c ath10k_wmi_tlv_op_gen_vdev_start (station: no SSID, no NoA)
int AtherosWifi::wmiVdevStart(uint32_t vdevId, uint32_t freq, uint32_t bcnInt) {
    uint8_t b[4 + 72 + 4 + 24 + 4] = {};
    uint8_t *p = b;
    wr16(p, 72); wr16(p + 2, ath::TLV_TAG_VDEV_START_REQUEST_CMD); p += 4;
    wr32(p + 0, vdevId);
    wr32(p + 8, bcnInt ? bcnInt : 100);
    wr32(p + 12, 1);                                       // dtim_period
    p += 72;
    wr16(p, 24); wr16(p + 2, ath::TLV_TAG_CHANNEL); p += 4;
    bool g = freq < 3000;
    uint32_t mode = g ? 5 : 4;                             // MODE_11NG_HT20 / MODE_11NA_HT20
    uint32_t flags = (1u << 11);                           // ALLOW_HT
    wr32(p + 0, freq); wr32(p + 4, freq); wr32(p + 8, 0);
    wr32(p + 12, (flags & ~0x3fu) | mode);
    wr32(p + 16, (40u << 8) | (40u << 16));                // max power, reg power (0.5 dBm)
    wr32(p + 20, 40u << 8);                                // max tx power
    p += 24;
    wr16(p, 0); wr16(p + 2, ath::TLV_TAG_ARRAY_STRUCT);    // no NoA descriptors
    return wmiSend(ath::WMI_TLV_VDEV_START_REQUEST_CMDID, b, sizeof(b));
}

void AtherosWifi::wmiVdevStartResp(const uint8_t *d, uint32_t n) {
    if (n < 4 + 16) return;
    if (rd16(d + 2) != ath::TLV_TAG_VDEV_START_RESPONSE_EVENT) return;
    conn.vdevStartStatus = rd32(d + 4 + 12);
    conn.vdevStartResp = true;
}

int AtherosWifi::wmiPeerCreate(uint32_t vdevId, const uint8_t *mac) {
    uint8_t b[4 + 16] = {};
    wr16(b, 16); wr16(b + 2, ath::TLV_TAG_PEER_CREATE_CMD);
    wr32(b + 4, vdevId);
    memcpy(b + 8, mac, 6);
    wr32(b + 16, 0);                                       // WMI_PEER_TYPE_DEFAULT
    return wmiSend(ath::WMI_TLV_PEER_CREATE_CMDID, b, sizeof(b));
}

// htt_tx.c ath10k_htt_tx_32, txmode MGMT: a 24-byte HTC+HTT descriptor gathered with the frame's first
// bytes; the firmware fetches the whole frame from frags_paddr. Waits for the HTT tx completion.
int AtherosWifi::httTxMgmt(const uint8_t *frame, uint32_t len) {
    if (!httEid || len > 2048) return -1;
    memcpy(httTxFrame.virt, frame, len);
    uint32_t prefetch = len < 50 ? len : 50;
    prefetch = (prefetch + 3) & ~3u;
    uint16_t id = (uint16_t)(0x300 | (httTxId++ & 0xff));   // data frames use ids 0-255
    uint8_t *h = (uint8_t *)httTxHdr.virt;
    bzero(h, 24);
    h[0] = httEid;                                         // HTC header (creditless endpoint)
    wr16(h + 2, (uint16_t)(1 + 15 + prefetch));
    h[8] = 0x01;                                           // HTT_H2T_MSG_TYPE_TX_FRM
    h[9] = 0x01 | (3 << 5);                                // MAC_HDR_PRESENT, pkt type MGMT
    wr16(h + 10, (uint16_t)(0 /* vdev */ | (17u << 6) /* EXT_TID_MGMT */ | (1u << 11) /* POSTPONED */));
    wr16(h + 12, (uint16_t)len);
    wr16(h + 14, id);
    wr32(h + 16, httTxFrame.bus);
    wr16(h + 20, 0xffff);                                  // peer id: invalid
    wr16(h + 22, 0);                                       // freq: 0 = current channel
    __sync_synchronize();
    uint32_t pipe = eps[httEid].ulPipe;
    uint32_t done0 = conn.txCompl;
    ceReapSend(pipe);
    for (uint32_t ms = 0; ceSendFree(pipe) < 2; ms++) {   // both halves of the GATHER pair, or neither
        if (ms > 500 || pmQuickTx) return -2;
        IOSleep(1);
        ceReapSend(pipe);
    }
    if (!ceSend(pipe, httTxHdr.bus, 24, 0x1 /* GATHER */) || !ceSend(pipe, httTxFrame.bus, prefetch, 0)) return -3;
    if (pmQuickTx) return 0;
    for (uint32_t ms = 0; conn.txCompl == done0; ms += 2) {
        if (ms > 1000 || aborting()) return -5;
        htcPoll();
        IOSleep(2);
    }
    return 0;
}

// htt_rx.c ath10k_htt_rx_tx_compl_ind: {type, flags(status:3), num_msdus, flags2, le16 msdu ids...}
void AtherosWifi::httTxCompl(const uint8_t *d, uint32_t n) {
    if (n < 4) return;
    uint32_t status = d[1] & 0x7, num = d[2];
    netStats.dataCompl++;
    if (status == 0) netStats.dataOk += num;
    else if (status == 1) netStats.dataDiscard += num;
    else if (status == 2) netStats.dataNoAck += num;
    else netStats.dataOther += num;
    conn.lastTxStatus = status;
    if (num && n >= 6) conn.lastTxId = rd16(d + 4);
    for (uint32_t i = 0; i < num && 4 + 2 * i + 2 <= n; i++) txComplete(rd16(d + 4 + 2 * i));
    conn.txCompl++;
    if (status == 0) conn.txOk++;
    else if (status == 1) conn.txDiscard++;
    else if (status == 2) conn.txNoAck++;
    else conn.txOther++;
}

// Management frames other than beacons / probe responses.
void AtherosWifi::connMgmtRx(const uint8_t *f, uint32_t len) {
    if (len < 24 || memcmp(f + 4, readyEv.mac, 6)) return;   // addr1 must be us
    conn.mgmtToUs++;
    uint32_t subtype = (rd16(f) >> 4) & 0xf;
    if (subtype == 11 && len >= 30) {                       // authentication
        conn.authAlg = rd16(f + 24); conn.authSeq = rd16(f + 26); conn.authStatus = rd16(f + 28);
        conn.authResp = true;
    } else if ((subtype == 1 || subtype == 3) && len >= 30 && !conn.assocResp) {   // (re)association response
        conn.apCap = rd16(f + 24); conn.assocStatus = rd16(f + 26); conn.aid = rd16(f + 28) & 0x3fff;
        for (uint32_t o = 30; o + 2 <= len; ) {
            uint8_t id = f[o], l = f[o + 1];
            if (o + 2 + l > len) break;
            const uint8_t *e = f + o + 2;
            if (id == 45 && l >= 26) { conn.apHt = true; conn.apHtCap = rd16(e); conn.apAmpdu = e[2]; }
            if (id == 221 && l >= 7 && e[0] == 0x00 && e[1] == 0x50 && e[2] == 0xf2 && e[3] == 2) conn.apWmm = true;
            o += 2 + l;
        }
        conn.assocResp = true;
    } else if ((subtype == 12 || subtype == 10) && len >= 26) {   // deauth / disassoc
        conn.deauthRx++;
        conn.deauthReason = rd16(f + 24);
    }
}

// htt_rx.c HTT_T2H_MSG_TYPE_MGMT_TX_COMPLETION: {type, rsvd0, rsvd1, flags, le32 desc_id, le32 status, ...}
void AtherosWifi::httMgmtTxCompl(const uint8_t *d, uint32_t n) {
    if (n < 12) return;
    uint32_t status = rd32(d + 8);
    conn.mgmtTxCompl++;
    conn.lastTxId = rd32(d + 4);
    conn.lastTxStatus = status;
    conn.txCompl++;
    if (status == 0) conn.txOk++;                          // acked
    else if (status == 1) conn.txNoAck++;                  // retries exhausted
    else if (status == 2) conn.txDiscard++;                // dropped
    else conn.txOther++;
}

// A received data frame (rx descriptor + payload). Before the WPA2 handshake the access point should
// only send EAPOL (ethertype 0x888e); keep the first few frames and the first EAPOL for inspection.
void AtherosWifi::connDataRx(const uint8_t *rxd, uint32_t len) {
    const uint8_t *p = rxd + ath::RXD_PAYLOAD;
    conn.dataFrames++;
    if (conn.nDataDump < 4 && !wpa.keysInstalled) {
        uint8_t *dst = conn.dataDump[conn.nDataDump++];
        wr16(dst, (uint16_t)len);
        wr16(dst + 2, rd16(rxd + ath::RXD_ATTENTION));
        uint32_t c = len < 68 ? len : 68;
        memcpy(dst + 4, p, c);
    }
    // Native wifi: 802.11 header (24 bytes, 30 with a 4th address), then LLC/SNAP and the ethertype.
    if (len < 32) return;
    uint32_t hl = ((rd16(p) & 0x0300) == 0x0300) ? 30 : 24;
    if (len < hl + 8) return;
    const uint8_t *l = p + hl;
    if (!(l[0] == 0xaa && l[1] == 0xaa && l[2] == 0x03 && l[3] == 0 && l[4] == 0 && l[5] == 0)) return;
    uint16_t et = (uint16_t)((l[6] << 8) | l[7]);
    if (wpa.keysInstalled) {
        link.dataAfterKeys++;
        uint32_t i = 0;
        for (; i < link.nEtype && link.etype[i] != et; i++) {}
        if (i == link.nEtype && i < 8) { link.etype[i] = et; link.nEtype++; }
        if (i < 8) link.etypeCount[i]++;
    }
    if (et != 0x888e) {
        if (wpa.keysInstalled) {
            uint32_t att = rd32(rxd + ath::RXD_ATTENTION);
            // decrypt / MIC / length errors, null data
            if (att & ((1u << 29) | (1u << 28) | (1u << 27) | (1u << 17) | (1u << 7))) netStats.rxBad++;
            else netRx(p, len, hl);
        }
        return;
    }
    conn.eapolFrames++;
    const uint8_t *e = l + 8;
    uint32_t n = len - hl - 8;
    if (!conn.eapolLen) {
        uint32_t c = n < sizeof(conn.eapol) ? n : sizeof(conn.eapol);
        memcpy(conn.eapol, e, c);
        conn.eapolLen = c;
    }
    if (n >= 4) {                                          // trim to the EAPOL length field
        uint32_t el = 4u + (uint32_t)((e[2] << 8) | e[3]);
        if (el < n) n = el;
    }
    if (!wpa.pending && n <= sizeof(wpa.pend)) {           // handled outside the rx path (it transmits)
        memcpy(wpa.pend, e, n);
        wpa.pendLen = n;
        wpa.pending = true;
    }
}

// Association request (mac80211 mlme.c ieee80211_send_assoc): 1 stream HT20, WMM, WPA2-PSK CCMP.
uint32_t AtherosWifi::buildAssocReq(uint8_t *f, uint32_t cap) {
    const auto &B = scan.bss[conn.target];
    bool g = conn.freq < 3000;
    uint32_t o = 0;
    wr16(f, 0x0000); wr16(f + 2, 0);                       // assoc request
    memcpy(f + 4, B.bssid, 6); memcpy(f + 10, readyEv.mac, 6); memcpy(f + 16, B.bssid, 6);
    wr16(f + 22, (uint16_t)(mgmtSeq++ << 4));
    wr16(f + 24, (uint16_t)cap);
    wr16(f + 26, 5);                                       // listen interval (ath10k max_listen_interval)
    o = 28;
    f[o++] = 0; f[o++] = B.ssidLen; memcpy(f + o, B.ssid, B.ssidLen); o += B.ssidLen;
    if (g) {
        static const uint8_t r[] = { 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24 };
        static const uint8_t x[] = { 0x30, 0x48, 0x60, 0x6c };
        f[o++] = 1; f[o++] = sizeof(r); memcpy(f + o, r, sizeof(r)); o += sizeof(r);
        f[o++] = 50; f[o++] = sizeof(x); memcpy(f + o, x, sizeof(x)); o += sizeof(x);
    } else {
        static const uint8_t r[] = { 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c };
        f[o++] = 1; f[o++] = sizeof(r); memcpy(f + o, r, sizeof(r)); o += sizeof(r);
    }
    if (cap & 0x0100) {                                    // spectrum management: power cap + channels
        f[o++] = 33; f[o++] = 2; f[o++] = 0; f[o++] = 20;
        static const uint8_t ch[] = { 36, 4, 52, 4, 100, 12, 149, 5 };
        f[o++] = 36; f[o++] = sizeof(ch); memcpy(f + o, ch, sizeof(ch)); o += sizeof(ch);
    }
    {                                                      // RSN: group from the AP, CCMP pairwise, PSK
        uint8_t grp[4] = { 0x00, 0x0f, 0xac, 0x04 };
        if (B.rsnLen >= 8) memcpy(grp, B.rsn + 4, 4);
        uint8_t rsn[] = { 48, 20, 1, 0, grp[0], grp[1], grp[2], grp[3], 1, 0, 0x00, 0x0f, 0xac, 0x04,
                          1, 0, 0x00, 0x0f, 0xac, 0x02, 0, 0 };
        memcpy(f + o, rsn, sizeof(rsn)); o += sizeof(rsn);
        memcpy(wpa.ourRsn, rsn, sizeof(rsn)); wpa.ourRsnLen = sizeof(rsn);
    }
    f[o++] = 45; f[o++] = 26;                              // HT capabilities
    bzero(f + o, 26);
    wr16(f + o, 0x0020 | 0x000c);                          // SGI20, SM power save disabled
    f[o + 2] = 0x03 | (6 << 2);                            // max A-MPDU 64K, density 8 us (ath10k)
    f[o + 3] = 0xff;                                       // rx MCS 0-7
    f[o + 3 + 12] = 0x01;                                  // tx MCS set defined
    o += 26;
    static const uint8_t wmm[] = { 221, 7, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00 };
    memcpy(f + o, wmm, sizeof(wmm)); o += sizeof(wmm);
    return o;
}

// mac.c ath10k_peer_assoc_prepare for a station's access point; wmi-tlv.c gen_peer_assoc.
int AtherosWifi::wmiPeerAssoc(const uint8_t *bssid, uint32_t freq) {
    bool g = freq < 3000;
    static const uint8_t ofdm[] = { 12, 18, 24, 36, 48, 72, 96, 108 };
    static const uint8_t cck[] = { 0x82, 0x84, 0x8b, 0x96 };
    uint8_t legacy[12]; uint32_t nl = 0;
    if (g) { memcpy(legacy, cck, 4); nl = 4; }
    memcpy(legacy + nl, ofdm, 8); nl += 8;
    uint32_t nh = conn.apHt ? 8 : 0;
    uint32_t lpad = (nl + 3) & ~3u, hpad = (nh + 3) & ~3u;
    uint8_t *b = wmiScratch;
    uint32_t len = 4 + 76 + 4 + lpad + 4 + hpad + 4 + 16;
    bzero(b, len);
    uint8_t *p = b;
    wr16(p, 76); wr16(p + 2, ath::TLV_TAG_PEER_ASSOC_COMPLETE_CMD); p += 4;
    memcpy(p, bssid, 6);
    uint32_t flags = 0x1 /* AUTH */ | 0x4 /* NEED_PTK_4_WAY */;
    if (conn.apWmm) flags |= 0x2;                          // QOS
    uint32_t rateCaps = 0, htCaps = 0, maxMpdu = 0, density = 0, mode = g ? 1 /* 11G */ : 0 /* 11A */;
    if (conn.apHt) {
        flags |= 0x1000;                                   // HT
        htCaps = conn.apHtCap & (0x0020 | 0x000c);         // what we share: SGI20, SMPS field
        rateCaps = 0x08 | ((conn.apHtCap & 0x20) ? 0x04 : 0);   // WMI_RC_HT_FLAG, SGI
        uint32_t factor = conn.apAmpdu & 3;                // ours is 3, so the AP's is the limit
        maxMpdu = (1u << (13 + factor)) - 1;
        static const uint8_t dens[8] = { 0, 1, 1, 1, 2, 4, 8, 16 };
        uint32_t d = (conn.apAmpdu >> 2) & 7; if (d < 6) d = 6;   // ours is 8 us
        density = dens[d];
        mode = g ? 5 : 4;                                  // 11NG_HT20 / 11NA_HT20
    }
    wr32(p + 8, 0);                                        // vdev_id
    wr32(p + 12, 1);                                       // new_assoc
    wr32(p + 16, conn.aid);
    wr32(p + 20, flags);
    wr32(p + 24, conn.apCap);
    wr32(p + 28, 5);                                       // listen interval
    wr32(p + 32, htCaps);
    wr32(p + 36, maxMpdu);
    wr32(p + 40, density);
    wr32(p + 44, rateCaps);
    wr32(p + 48, 1);                                       // nss
    wr32(p + 52, 0);                                       // vht caps
    wr32(p + 56, mode);
    wr32(p + 68, nl);
    wr32(p + 72, nh);
    p += 76;
    wr16(p, (uint16_t)lpad); wr16(p + 2, ath::TLV_TAG_ARRAY_BYTE); p += 4;
    memcpy(p, legacy, nl); p += lpad;
    wr16(p, (uint16_t)hpad); wr16(p + 2, ath::TLV_TAG_ARRAY_BYTE); p += 4;
    for (uint32_t i = 0; i < nh; i++) p[i] = (uint8_t)i; p += hpad;
    wr16(p, 16); wr16(p + 2, ath::TLV_TAG_VHT_RATE_SET); p += 4;
    return wmiSend(ath::WMI_TLV_PEER_ASSOC_CMDID, b, len);
}

int AtherosWifi::wmiVdevUp(uint32_t vdevId, uint32_t aid, const uint8_t *bssid) {
    uint8_t b[4 + 16] = {};
    wr16(b, 16); wr16(b + 2, ath::TLV_TAG_VDEV_UP_CMD);
    wr32(b + 4, vdevId); wr32(b + 8, aid); memcpy(b + 12, bssid, 6);
    return wmiSend(ath::WMI_TLV_VDEV_UP_CMDID, b, sizeof(b));
}

int AtherosWifi::wmiVdevSimple(uint32_t cmdId, uint16_t tag, uint32_t vdevId) {
    uint8_t b[8];
    wr16(b, 4); wr16(b + 2, tag); wr32(b + 4, vdevId);
    return wmiSend(cmdId, b, sizeof(b));
}

int AtherosWifi::wmiPeerDelete(uint32_t vdevId, const uint8_t *mac) {
    uint8_t b[4 + 12] = {};
    wr16(b, 12); wr16(b + 2, ath::TLV_TAG_PEER_DELETE_CMD);
    wr32(b + 4, vdevId); memcpy(b + 8, mac, 6);
    return wmiSend(ath::WMI_TLV_PEER_DELETE_CMDID, b, sizeof(b));
}

// Join one network from the scan list. With a PMK, runs the WPA2 handshake (Control.cpp) and stays
// connected; without one (diagnostics), associates, listens for EAPOL and leaves.
int AtherosWifi::connectTo(int t, const uint8_t *pmk, const uint8_t *snonce) {
    #define STEP(name) setProperty("ath-conn-step", name)
    int r;
    if (t < 0 || (uint32_t)t >= scan.nBss) return -1;
    conn = {};
    wpa = {};
    link = {};
    if (pmk) memcpy(wpa.pmk, pmk, 32);
    if (snonce) memcpy(wpa.snonce, snonce, 32);
    const auto &B = scan.bss[t];
    conn.target = t;
    conn.freq = chanToFreq(B.chan);
    {
        char line[96];
        snprintf(line, sizeof(line), "%s %02x:%02x:%02x:%02x:%02x:%02x ch %u (%u MHz) %d dBm bcn %u cap 0x%04x",
                 B.ssid, B.bssid[0], B.bssid[1], B.bssid[2], B.bssid[3], B.bssid[4], B.bssid[5],
                 B.chan, conn.freq, B.rssi, B.bcnInt, B.capInfo);
        setProperty("ath-conn-target", line);
        if (B.rsnLen) {
            OSData *rsn = OSData::withBytes(B.rsn, B.rsnLen);
            if (rsn) { setProperty("ath-conn-target-rsn", rsn); rsn->release(); }
        }
    }

    STEP("channel list (transmit allowed)");
    if (!wmiChanListActive) {
        wmiChanListActive = true;
        if ((r = wmiScanChanList())) { PROP("ath-conn-err", (uint32_t)r, 32); return -2; }
        wmiPdevSetParam(3, 40);                            // TXPOWER_LIMIT2G, 20 dBm (0.5 dB units)
        wmiPdevSetParam(4, 40);                            // TXPOWER_LIMIT5G
    }

    STEP("vdev start");
    if ((r = wmiVdevStart(0, conn.freq, B.bcnInt))) { PROP("ath-conn-err", (uint32_t)r, 32); return -3; }
    for (uint32_t ms = 0; !conn.vdevStartResp && ms < 3000 && !aborting(); ms += 2) { htcPoll(); IOSleep(2); }
    if (!conn.vdevStartResp || conn.vdevStartStatus) { publishConn(); return -4; }

    STEP("peer create");
    if ((r = wmiPeerCreate(0, B.bssid))) { PROP("ath-conn-err", (uint32_t)r, 32); disconnectNow(); return -5; }
    for (uint32_t ms = 0; !conn.peerMapped && ms < 1000 && !aborting(); ms += 2) { htcPoll(); IOSleep(2); }

    // Clear any session the access point still keeps for us (e.g. after a reboot or a dropped link).
    uint8_t f[64] = {};
    wr16(f, 0x00c0);
    memcpy(f + 4, B.bssid, 6); memcpy(f + 10, readyEv.mac, 6); memcpy(f + 16, B.bssid, 6);
    wr16(f + 22, (uint16_t)(mgmtSeq++ << 4));
    wr16(f + 24, 3);
    httTxMgmt(f, 26);
    for (uint32_t i = 0; i < 25; i++) { htcPoll(); IOSleep(2); }
    conn.deauthRx = 0; conn.mgmtToUs = 0;

    STEP("authenticate");
    for (conn.authTries = 1; conn.authTries <= 4 && !conn.authResp; conn.authTries++) {
        bzero(f, sizeof(f));
        wr16(f, 0x00b0);                                   // management, subtype 11 (authentication)
        memcpy(f + 4, B.bssid, 6); memcpy(f + 10, readyEv.mac, 6); memcpy(f + 16, B.bssid, 6);
        wr16(f + 22, (uint16_t)(mgmtSeq++ << 4));
        wr16(f + 24, 0); wr16(f + 26, 1); wr16(f + 28, 0); // open system, transaction 1, status 0
        httTxMgmt(f, 30);
        for (uint32_t ms = 0; !conn.authResp && ms < 500 && !aborting(); ms += 2) { htcPoll(); IOSleep(2); }
    }
    conn.authTries--;
    if (!conn.authResp) { disconnectNow(); publishConn(); return -6; }
    if (conn.authStatus) { disconnectNow(); publishConn(); return -7; }

    uint32_t cap = 0x0001 | (B.capInfo & 0x0010);          // ESS, privacy
    if (conn.freq > 3000) cap |= B.capInfo & 0x0100;       // spectrum management (5 GHz)
    else cap |= B.capInfo & 0x0420;                        // short slot, short preamble
    STEP("associate");
    static uint8_t af[256];
    for (conn.assocTries = 1; conn.assocTries <= 3 && !conn.assocResp; conn.assocTries++) {
        uint32_t alen = buildAssocReq(af, cap);
        httTxMgmt(af, alen);
        for (uint32_t ms = 0; !conn.assocResp && ms < 500 && !aborting(); ms += 2) { htcPoll(); IOSleep(2); }
    }
    conn.assocTries--;
    if (!conn.assocResp) { disconnectNow(); publishConn(); return -8; }
    if (conn.assocStatus) { disconnectNow(); publishConn(); return -9; }

    // The AP starts the WPA2 handshake right away: tell the firmware about the association quickly.
    STEP("peer assoc");
    conn.peerAssocResult = (uint32_t)wmiPeerAssoc(B.bssid, conn.freq);
    STEP("vdev up");
    conn.vdevUpResult = (uint32_t)wmiVdevUp(0, conn.aid, B.bssid);

    if (!pmk) {                                            // diagnostics: listen only
        STEP("listen for EAPOL");
        for (uint32_t ms = 0; ms < 6000 && !conn.deauthRx; ms += 2) { htcPoll(); IOSleep(2); }
        disconnectNow();
        publishConn();
        return conn.eapolFrames ? 0 : -10;
    }
    STEP("WPA2 handshake");
    r = wpaHandshake();
    publishConn();
    if (r) { disconnectNow(); return r; }
    link.connected = true;
    STEP("connected");
    #undef STEP
    return 0;
}

// Leave politely, then remove the association from the firmware (mac.c ath10k_bss_disassoc order).
void AtherosWifi::disconnectNow() {
    if (conn.target < 0 || (uint32_t)conn.target >= scan.nBss) return;
    const auto &B = scan.bss[conn.target];
    uint8_t f[32] = {};
    if (conn.authResp && !conn.deauthRx) {
        wr16(f, 0x00c0);
        memcpy(f + 4, B.bssid, 6); memcpy(f + 10, readyEv.mac, 6); memcpy(f + 16, B.bssid, 6);
        wr16(f + 22, (uint16_t)(mgmtSeq++ << 4));
        wr16(f + 24, 3);                                   // reason: station leaving
        httTxMgmt(f, 26);
    }
    if (conn.assocResp && conn.assocStatus == 0) wmiVdevSimple(ath::WMI_TLV_VDEV_DOWN_CMDID, ath::TLV_TAG_VDEV_DOWN_CMD, 0);
    if (conn.peerMapped) wmiPeerDelete(0, B.bssid);
    if (conn.vdevStartResp) wmiVdevSimple(ath::WMI_TLV_VDEV_STOP_CMDID, ath::TLV_TAG_VDEV_STOP_CMD, 0);
    for (uint32_t i = 0; i < 50; i++) { htcPoll(); IOSleep(4); }
    link.connected = false;
    wpa.keysInstalled = false;
    conn.vdevStartResp = conn.peerMapped = false;
    conn.assocResp = conn.authResp = false;
}

void AtherosWifi::publishConn() {
    PROP("ath-conn-vdev-start-resp", conn.vdevStartResp, 8);
    PROP("ath-conn-vdev-start-status", conn.vdevStartStatus, 32);
    PROP("ath-conn-peer-mapped", conn.peerMapped, 8);
    PROP("ath-conn-peer-id", conn.peerId, 16);
    PROP("ath-conn-auth-tries", conn.authTries, 32);
    PROP("ath-conn-auth-status", conn.authStatus, 16);
    PROP("ath-conn-assoc-tries", conn.assocTries, 32);
    PROP("ath-conn-assoc-status", conn.assocStatus, 16);
    PROP("ath-conn-aid", conn.aid, 16);
    PROP("ath-conn-ap-ht-cap", conn.apHtCap, 16);
    PROP("ath-conn-ap-wmm", conn.apWmm, 8);
    PROP("ath-conn-tx-ok", conn.txOk, 32);
    PROP("ath-conn-tx-noack", conn.txNoAck, 32);
    PROP("ath-conn-tx-discard", conn.txDiscard, 32);
    PROP("ath-conn-data-frames", conn.dataFrames, 32);
    PROP("ath-conn-eapol-frames", conn.eapolFrames, 32);
    PROP("ath-conn-deauth-rx", conn.deauthRx, 32);
    PROP("ath-conn-deauth-reason", conn.deauthReason, 16);
    PROP("ath-wpa-msg1", wpa.msg1, 32);
    PROP("ath-wpa-msg3", wpa.msg3, 32);
    PROP("ath-wpa-mic-fail", wpa.micFail, 32);
    PROP("ath-wpa-state", wpa.state, 32);
    PROP("ath-wpa-err", wpa.err, 32);
    PROP("ath-wpa-tx2", (uint32_t)wpa.tx2, 32);
    PROP("ath-wpa-tx4", (uint32_t)wpa.tx4, 32);
    PROP("ath-wpa-install-ptk", (uint32_t)wpa.installPtk, 32);
    PROP("ath-wpa-install-gtk", (uint32_t)wpa.installGtk, 32);
    PROP("ath-wpa-authorize", (uint32_t)wpa.authorize, 32);
}
