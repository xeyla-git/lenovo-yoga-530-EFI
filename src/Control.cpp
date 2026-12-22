// Stage 8c: the WPA2-PSK 4-way handshake (IEEE 802.11-2016 12.7.6, as wpa_supplicant does it), key
// installation (ath10k mac.c ath10k_install_key), and the runtime control interface used by atherosctl:
// scan / connect / disconnect / status, so networks can be chosen while macOS is running.
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>
#include <libkern/crypto/sha1.h>
#include <libkern/crypto/aes.h>
#include <sys/random.h>
#include <kern/thread.h>

#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

static inline void wr16(uint8_t *p, uint16_t v) { v = OSSwapHostToLittleInt16(v); memcpy(p, &v, 2); }
static inline void wr32(uint8_t *p, uint32_t v) { v = OSSwapHostToLittleInt32(v); memcpy(p, &v, 4); }
static inline uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline void wbe16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline uint64_t be64(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[i]; return v; }

// ---- crypto -------------------------------------------------------------------------------------
static void hmacSha1(const uint8_t *key, size_t keyLen, const uint8_t *const *parts, const size_t *lens, int n,
                     uint8_t out[20]) {
    uint8_t k[64] = {}, pad[64], inner[20];
    SHA1_CTX c;
    if (keyLen > 64) { SHA1Init(&c); SHA1Update(&c, key, keyLen); SHA1Final(k, &c); }
    else memcpy(k, key, keyLen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    SHA1Init(&c); SHA1Update(&c, pad, 64);
    for (int i = 0; i < n; i++) SHA1Update(&c, parts[i], lens[i]);
    SHA1Final(inner, &c);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    SHA1Init(&c); SHA1Update(&c, pad, 64); SHA1Update(&c, inner, 20); SHA1Final(out, &c);
}

// IEEE 802.11 PRF (SHA-1): HMAC(K, label || 0 || data || i) for i = 0, 1, ...
static void prfSha1(const uint8_t *key, size_t keyLen, const char *label, const uint8_t *data, size_t dataLen,
                    uint8_t *out, size_t outLen) {
    uint8_t h[20], ctr = 0;
    for (size_t pos = 0; pos < outLen; ctr++) {
        const uint8_t *parts[3] = { (const uint8_t *)label, data, &ctr };
        size_t lens[3] = { strlen(label) + 1, dataLen, 1 };
        hmacSha1(key, keyLen, parts, lens, 3, h);
        size_t c = outLen - pos < 20 ? outLen - pos : 20;
        memcpy(out + pos, h, c);
        pos += c;
    }
}

// RFC 3394 AES key unwrap with a 128-bit KEK. out gets len - 8 bytes.
static bool aesUnwrap(const uint8_t kek[16], const uint8_t *in, size_t len, uint8_t *out) {
    if (len % 8 || len < 24) return false;
    size_t n = len / 8 - 1;
    uint8_t a[8], b[16], o[16];
    memcpy(a, in, 8);
    memcpy(out, in + 8, n * 8);
    aes_decrypt_ctx ctx[1];
    aes_decrypt_key128(kek, ctx);
    for (int j = 5; j >= 0; j--)
        for (size_t i = n; i >= 1; i--) {
            uint64_t t = (uint64_t)n * (uint64_t)j + i;
            memcpy(b, a, 8);
            for (int k = 0; k < 8; k++) b[7 - k] ^= (uint8_t)(t >> (8 * k));
            memcpy(b + 8, out + (i - 1) * 8, 8);
            aes_decrypt(b, o, ctx);
            memcpy(a, o, 8);
            memcpy(out + (i - 1) * 8, o + 8, 8);
        }
    for (int k = 0; k < 8; k++) if (a[k] != 0xa6) return false;
    return true;
}

// EAPOL-Key frame offsets (from the EAPOL version byte)
enum { EK_INFO = 5, EK_KEYLEN = 7, EK_REPLAY = 9, EK_NONCE = 17, EK_RSC = 65, EK_MIC = 81, EK_KDLEN = 97, EK_KD = 99 };
enum { KI_PAIRWISE = 0x0008, KI_INSTALL = 0x0040, KI_ACK = 0x0080, KI_MIC = 0x0100, KI_SECURE = 0x0200,
       KI_ENCDATA = 0x1000 };

int AtherosWifi::eapolSend(const uint8_t *e, uint32_t n, uint32_t *status) {
    const auto &B = scan.bss[conn.target];
    uint8_t f[24 + 8 + 300];
    if (n > 300) return -20;
    bzero(f, 32);
    f[0] = 0x08; f[1] = 0x01;                              // data, ToDS
    memcpy(f + 4, B.bssid, 6); memcpy(f + 10, readyEv.mac, 6); memcpy(f + 16, B.bssid, 6);
    static const uint8_t llc[8] = { 0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e };
    memcpy(f + 24, llc, 8);
    memcpy(f + 32, e, n);
    return httTxSlot(f, 32 + n, conn.apWmm ? 7 : 16, true, status);   // voice TID like mac80211, else NON_QOS
}

int AtherosWifi::wmiInstallKey(const uint8_t *mac, uint32_t idx, uint32_t flags, const uint8_t *key, uint32_t keyLen) {
    uint8_t *b = wmiScratch;
    uint32_t kpad = (keyLen + 3) & ~3u, len = 4 + 92 + 4 + kpad;
    bzero(b, len);
    wr16(b, 92); wr16(b + 2, ath::TLV_TAG_VDEV_INSTALL_KEY_CMD);
    uint8_t *p = b + 4;
    wr32(p + 0, 0);                                        // vdev
    memcpy(p + 4, mac, 6);
    wr32(p + 12, idx);
    wr32(p + 16, flags);                                   // 0 pairwise, 1 group
    wr32(p + 20, 4);                                       // WMI_TLV_CIPHER_AES_CCM
    wr32(p + 80, keyLen);
    p += 92;
    wr16(p, (uint16_t)kpad); wr16(p + 2, ath::TLV_TAG_ARRAY_BYTE);
    memcpy(p + 4, key, keyLen);
    return wmiSend(ath::WMI_TLV_VDEV_INSTALL_KEY_CMDID, b, len);
}

int AtherosWifi::wmiPeerSetParam(const uint8_t *mac, uint32_t param, uint32_t value) {
    uint8_t b[4 + 20] = {};
    wr16(b, 20); wr16(b + 2, ath::TLV_TAG_PEER_SET_PARAM_CMD);
    wr32(b + 4, 0); memcpy(b + 8, mac, 6); wr32(b + 16, param); wr32(b + 20, value);
    return wmiSend(ath::WMI_TLV_PEER_SET_PARAM_CMDID, b, sizeof(b));
}

// ---- 4-way handshake ----------------------------------------------------------------------------
void AtherosWifi::wpaProcess(const uint8_t *e, uint32_t n) {
    const auto &B = scan.bss[conn.target];
    if (n < EK_KD || e[1] != 3 || e[4] != 2) { wpa.badFrame++; return; }   // EAPOL-Key, RSN descriptor
    uint16_t ki = be16(e + EK_INFO);
    if ((ki & 7) != 2) { wpa.err = 1; return; }            // only HMAC-SHA1 + AES key wrap (WPA2 CCMP)
    if (!(ki & KI_PAIRWISE)) return;                       // group rekey: not handled yet
    uint64_t rc = be64(e + EK_REPLAY);
    if (wpa.replayValid && rc <= wpa.replay) return;
    uint32_t kdl = be16(e + EK_KDLEN);
    if (EK_KD + kdl > n) { wpa.badFrame++; return; }

    if ((ki & KI_ACK) && !(ki & KI_MIC)) {                 // message 1: ANonce
        wpa.msg1++;
        memcpy(wpa.anonce, e + EK_NONCE, 32);
        uint8_t data[76];
        const uint8_t *aa = B.bssid, *spa = readyEv.mac;
        bool aFirst = memcmp(aa, spa, 6) < 0;
        memcpy(data, aFirst ? aa : spa, 6); memcpy(data + 6, aFirst ? spa : aa, 6);
        bool nFirst = memcmp(wpa.anonce, wpa.snonce, 32) < 0;
        memcpy(data + 12, nFirst ? wpa.anonce : wpa.snonce, 32);
        memcpy(data + 44, nFirst ? wpa.snonce : wpa.anonce, 32);
        prfSha1(wpa.pmk, 32, "Pairwise key expansion", data, sizeof(data), wpa.ptk, 48);
        wpa.havePtk = true;

        uint8_t m[EK_KD + 24] = {};
        uint32_t ml = EK_KD + wpa.ourRsnLen;
        m[0] = 1; m[1] = 3; wbe16(m + 2, (uint16_t)(ml - 4));
        m[4] = 2;
        wbe16(m + EK_INFO, KI_MIC | KI_PAIRWISE | 2);
        memcpy(m + EK_REPLAY, e + EK_REPLAY, 8);
        memcpy(m + EK_NONCE, wpa.snonce, 32);
        wbe16(m + EK_KDLEN, (uint16_t)wpa.ourRsnLen);
        memcpy(m + EK_KD, wpa.ourRsn, wpa.ourRsnLen);
        uint8_t mic[20];
        const uint8_t *parts[1] = { m }; size_t lens[1] = { ml };
        hmacSha1(wpa.ptk, 16, parts, lens, 1, mic);        // KCK
        memcpy(m + EK_MIC, mic, 16);
        wpa.tx2 = eapolSend(m, ml, &wpa.tx2Status);
        wpa.state = 2;
        return;
    }
    if ((ki & (KI_ACK | KI_MIC | KI_INSTALL)) == (KI_ACK | KI_MIC | KI_INSTALL)) {   // message 3
        wpa.msg3++;
        if (!wpa.havePtk || memcmp(wpa.anonce, e + EK_NONCE, 32)) { wpa.err = 2; return; }
        static uint8_t c[600];
        memcpy(c, e, n);
        bzero(c + EK_MIC, 16);
        uint8_t mic[20];
        const uint8_t *parts[1] = { c }; size_t lens[1] = { n };
        hmacSha1(wpa.ptk, 16, parts, lens, 1, mic);
        if (memcmp(mic, e + EK_MIC, 16)) { wpa.micFail++; return; }   // wrong password gives this
        wpa.replay = rc; wpa.replayValid = true;

        // Key data: RSN IE + GTK KDE, AES-key-wrapped with the KEK.
        static uint8_t kd[512];
        uint32_t kdLen = 0;
        if (ki & KI_ENCDATA) {
            if (kdl < 24 || kdl - 8 > sizeof(kd) || !aesUnwrap(wpa.ptk + 16, e + EK_KD, kdl, kd)) { wpa.err = 3; return; }
            kdLen = kdl - 8;
        } else { wpa.err = 4; return; }
        const uint8_t *gtk = nullptr; uint32_t gtkLen = 0, gtkIdx = 0;
        for (uint32_t o = 0; o + 2 <= kdLen; ) {
            uint8_t id = kd[o], l = kd[o + 1];
            if (id == 0xdd && l == 0) break;               // padding
            if (o + 2 + l > kdLen) break;
            const uint8_t *v = kd + o + 2;
            if (id == 0xdd && l >= 6 + 16 && v[0] == 0x00 && v[1] == 0x0f && v[2] == 0xac && v[3] == 1) {
                gtkIdx = v[4] & 3; gtk = v + 6; gtkLen = l - 6;
            }
            o += 2 + l;
        }
        if (!gtk || gtkLen != 16) { wpa.err = 5; return; } // CCMP group key expected

        uint8_t m[EK_KD] = {};
        m[0] = 1; m[1] = 3; wbe16(m + 2, EK_KD - 4);
        m[4] = 2;
        wbe16(m + EK_INFO, KI_SECURE | KI_MIC | KI_PAIRWISE | 2);
        memcpy(m + EK_REPLAY, e + EK_REPLAY, 8);
        const uint8_t *p2[1] = { m }; size_t l2[1] = { EK_KD };
        hmacSha1(wpa.ptk, 16, p2, l2, 1, mic);
        memcpy(m + EK_MIC, mic, 16);
        wpa.tx4 = eapolSend(m, EK_KD, &wpa.tx4Status);     // waits for its tx completion

        // Keys only after message 4 has left (it must go out unencrypted).
        wpa.installPtk = wmiInstallKey(B.bssid, 0, 0, wpa.ptk + 32, 16);
        wpa.installGtk = wmiInstallKey(B.bssid, gtkIdx, 1, gtk, 16);
        wpa.gtkIdx = gtkIdx; wpa.gtkLen = gtkLen;
        bzero(kd, sizeof(kd)); bzero(c, sizeof(c));
        for (uint32_t i = 0; i < 25; i++) { htcPoll(); IOSleep(2); }
        wpa.authorize = wmiPeerSetParam(B.bssid, 3 /* WMI_TLV_PEER_AUTHORIZE */, 1);
        wpa.keysInstalled = !wpa.installPtk && !wpa.installGtk;
        wpa.state = 4;
    }
}

int AtherosWifi::wpaHandshake() {
    for (uint32_t ms = 0; ms < 10000; ms += 2) {
        htcPoll();
        if (wpa.pending) {
            static uint8_t e[600];
            uint32_t n = wpa.pendLen;
            memcpy(e, wpa.pend, n);
            wpa.pending = false;
            wpaProcess(e, n);
            bzero(e, sizeof(e));
            if (wpa.state == 4) return wpa.keysInstalled ? 0 : -12;
        }
        if (conn.deauthRx || aborting()) break;
        if (wpa.err) return -13;
        IOSleep(2);
    }
    if (wpa.micFail) return -14;                           // most likely a wrong password
    return wpa.msg1 ? -15 : -11;
}

// ---- runtime control ----------------------------------------------------------------------------
void AtherosWifi::pollTimerFired(OSObject *owner, IOTimerEventSource *src) {
    AtherosWifi *self = OSDynamicCast(AtherosWifi, owner);
    if (!self) return;
    if (self->cmdLock && IOLockTryLock(self->cmdLock)) {
        if (!self->ctlReady || !self->powered) {           // asleep or restarting: do not touch the card
            self->netUpdateLink();
            IOLockUnlock(self->cmdLock);
            src->setTimeoutMS(self->paused ? 1000 : 50);
            return;
        }
        self->inTimerPoll = true;
        bool work = false;
        for (int i = 0; i < 4 && self->htcPoll(); i++) work = true;
        self->inTimerPoll = false;
        if (work || self->txWoke) self->idleTicks = 0; else if (self->idleTicks < 1000) self->idleTicks++;
        self->txWoke = false;
        if (self->link.connected && (self->conn.deauthRx || self->conn.kickouts)) {
            self->link.connected = false;
            self->wpa.keysInstalled = false;
            self->drop.drops++;
            if (self->conn.kickouts) self->drop.kickouts++;
            else { self->drop.deauths++; self->drop.lastReason = self->conn.deauthReason; }
            if (self->saved.have && !self->reconnecting) {
                thread_t th;
                self->reconnecting = true;
                if (kernel_thread_start(&AtherosWifi::reconnectThread, self, &th) == KERN_SUCCESS) thread_deallocate(th);
                else self->reconnecting = false;
            }
        }
        // While uploading: keep reaping tx completions (they free slots) and refilling, within this tick.
        if (self->txqLock) {
            self->netDrain();
            for (int r = 0; r < 8 && self->txqHead != self->txqTail; r++) {
                self->inTimerPoll = true;
                bool got = self->htcPoll();
                self->inTimerPoll = false;
                if (!got) break;
                self->netDrain();
            }
        }
        self->netUpdateLink();
        IOLockUnlock(self->cmdLock);
    }
    // Fast (5 ms) while traffic flows; after ~150 ms idle back off to 30 ms so the CPU can rest.
    // Sending a packet (netOutput) sets txWoke and re-arms the timer at 5 ms.
    // 1 ms while packets are waiting to be sent, 5 ms with traffic, 30 ms when idle.
    bool backlog = self->txqHead != self->txqTail || self->txStalled;
    src->setTimeoutMS(!self->link.connected ? 50 : backlog ? 1 : (self->idleTicks < 30 ? 5 : 30));
}

// Join the remembered network: best access point with that name (5 GHz preferred when similar).
// An access point that still holds our old session answers the first attempt with a disassociation,
// so one quick retry follows a failed attempt that the AP ended.
int AtherosWifi::joinSaved(const uint8_t *snonce) {
    int r = -1;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (aborting()) return -99;
        if (link.connected || conn.vdevStartResp) disconnectNow();
        int t = -1, best = -1000;
        for (uint32_t i = 0; i < scan.nBss; i++) {
            const auto &b = scan.bss[i];
            if (b.ssidLen != saved.sl || memcmp(b.ssid, saved.ssid, saved.sl)) continue;
            int score = b.rssi + (b.chan > 14 ? 8 : 0);
            if (score > best) { best = score; t = (int)i; }
        }
        uint8_t sn[32];
        if (attempt == 0 && snonce) memcpy(sn, snonce, 32); else read_random(sn, sizeof(sn));
        r = connectTo(t, saved.pmk, sn);
        if (r == 0 || r == -1 || r == -14) break;          // done, unknown network, or wrong password
        drop.retries++;
        IOSleep(1000);
    }
    return r;
}

void AtherosWifi::reconnectThread(void *arg, wait_result_t) {
    AtherosWifi *self = (AtherosWifi *)arg;
    for (uint32_t attempt = 1; attempt <= 6; attempt++) {
        IOSleep(attempt == 1 ? 300 : 2000);
        IOLockLock(self->cmdLock);
        if (!self->saved.have || self->link.connected || !self->ctlReady) { IOLockUnlock(self->cmdLock); break; }
        if (attempt >= 3) { self->disconnectNow(); self->rescan(); }
        int r = self->joinSaved(nullptr);
        IOLockUnlock(self->cmdLock);
        if (r == 0) { self->drop.reconnects++; break; }
        self->drop.reconnectFails++;
    }
    self->reconnecting = false;
    thread_terminate(current_thread());
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static bool parseHex32(const char *s, uint32_t n, uint8_t out[32]) {
    if (n != 64) return false;
    for (int i = 0; i < 32; i++) {
        int h = hexval(s[2 * i]), l = hexval(s[2 * i + 1]);
        if (h < 0 || l < 0) return false;
        out[i] = (uint8_t)((h << 4) | l);
    }
    return true;
}

static const char *connectError(int r) {
    switch (r) {
    case -1: return "network not found in the last scan";
    case -2: return "could not send the channel list";
    case -3: case -4: return "could not tune to the network's channel";
    case -5: return "could not register the access point with the firmware";
    case -6: return "no answer to authentication";
    case -7: return "authentication refused";
    case -8: return "no answer to association";
    case -9: return "association refused";
    case -11: return "the access point never started the WPA2 handshake";
    case -12: return "handshake done but installing the keys failed";
    case -13: return "unsupported or malformed WPA2 handshake";
    case -14: return "wrong password (handshake check failed)";
    case -15: return "the access point did not continue the handshake (wrong password?)";
    default: return "failed";
    }
}

// Text protocol: "scan", "status", "disconnect", "connect\n<ssid>\n<pmk hex>\n<snonce hex>".
uint32_t AtherosWifi::command(const char *in, uint32_t inLen, char *out, uint32_t cap) {
    if (!cap) return 0;
    out[0] = 0;
    // Power test: "pause" releases the card completely (no polling, SoC allowed to sleep), "resume" restarts it.
    if (inLen >= 5 && !strncmp(in, "pause", 5)) {
        if (paused || !powered) return (uint32_t)snprintf(out, cap, "already paused\n");
        paused = true;
        pmGen++;
        powered = false;
        pmSleep();
        sleep();                                           // let the SoC sleep (SOC_WAKE released)
        setProperty("ath-stage", "paused (power test)");
        return (uint32_t)snprintf(out, cap, "paused: Wi-Fi off, card asleep; run 'atherosctl resume' to restart\n");
    }
    if (inLen >= 6 && !strncmp(in, "resume", 6)) {
        if (!paused) return (uint32_t)snprintf(out, cap, "not paused\n");
        paused = false;
        pmGen++;
        powered = true;
        thread_t th;
        if (kernel_thread_start(&AtherosWifi::wakeThread, this, &th) == KERN_SUCCESS) thread_deallocate(th);
        return (uint32_t)snprintf(out, cap, "resuming: card restarts in about 5 s, then rejoins\n");
    }
    if (!ctlReady) return (uint32_t)snprintf(out, cap, "error: driver not ready (see ath-stage)\n");
    char line[4][80] = {};
    uint32_t li = 0, k = 0;
    for (uint32_t i = 0; i < inLen && in[i] && li < 4; i++) {
        if (in[i] == '\n') { line[li][k] = 0; li++; k = 0; continue; }
        if (k < 79) line[li][k++] = in[i];
    }
    if (li < 4) line[li][k] = 0;
    uint32_t o = 0;
    IOLockLock(cmdLock);
    if (!strcmp(line[0], "scan")) {
        if (link.connected) o = (uint32_t)snprintf(out, cap, "showing the last scan (disconnect to scan again)\n");
        else {
            int r = rescan();
            if (r && r != -6) o = (uint32_t)snprintf(out, cap, "error: scan failed (%d)\n", r);
        }
        if (o < cap) o += formatScanList(out + o, cap - o);
    } else if (!strcmp(line[0], "connect")) {
        uint8_t pmk[32], sn[32];
        const char *ssid = line[1];
        uint32_t sl = (uint32_t)strlen(ssid);
        if (!sl || sl > 32 || !parseHex32(line[2], (uint32_t)strlen(line[2]), pmk) ||
            !parseHex32(line[3], (uint32_t)strlen(line[3]), sn)) {
            o = (uint32_t)snprintf(out, cap, "error: bad connect request\n");
        } else {
            memcpy(saved.ssid, ssid, sl); saved.ssid[sl] = 0; saved.sl = sl;
            memcpy(saved.pmk, pmk, 32);
            saved.have = true;
            int r = joinSaved(sn);
            if (r) { saved.have = false; bzero(saved.pmk, 32); }
            int t = conn.target;
            bzero(pmk, sizeof(pmk));
            link.lastConnect = r;
            PROP("ath-conn-result", (uint32_t)r, 32);
            if (r == 0) {
                const auto &b = scan.bss[t];
                o = (uint32_t)snprintf(out, cap, "connected to %s (channel %u, %d dBm)\n", b.ssid, b.chan, b.rssi);
                setProperty("ath-stage", "8d: connected with WPA2, network interface active");
            } else {
                o = (uint32_t)snprintf(out, cap, "error: %s (code %d)\n", connectError(r), r);
                setProperty("ath-stage", "8d: connect failed, see ath-conn-result");
            }
        }
        bzero(line, sizeof(line));
    } else if (!strcmp(line[0], "disconnect")) {
        saved.have = false;
        bzero(saved.pmk, sizeof(saved.pmk));
        disconnectNow();
        o = (uint32_t)snprintf(out, cap, "disconnected\n");
    } else if (!strcmp(line[0], "status")) {
        if (link.connected && conn.target >= 0) {
            const auto &b = scan.bss[conn.target];
            o = (uint32_t)snprintf(out, cap, "connected to %s (channel %u)\nencrypted frames received since connecting: %u\n",
                                   b.ssid, b.chan, link.dataAfterKeys);
            for (uint32_t i = 0; i < link.nEtype && o < cap; i++)
                o += (uint32_t)snprintf(out + o, cap - o, "  ethertype 0x%04x: %u\n", link.etype[i], link.etypeCount[i]);
            if (o < cap)
                o += (uint32_t)snprintf(out + o, cap - o,
                    "network interface: %s, link %s\n"
                    "  to macOS: %u delivered, %u dropped, %u bad crypto, %u own echoes\n"
                    "  from macOS: %u queued, %u sent, %u dropped, %u held back (queue full), %u send errors\n"
                    "  tx completions: %u (ok %u, no ack %u, discarded %u, other %u)\n",
                    net ? "up" : "missing", netLinkUp ? "active" : "down",
                    netStats.rxDelivered, netStats.rxDropped, netStats.rxBad, netStats.rxOwn,
                    netStats.txQueued, netStats.txSent, netStats.txDropped, netStats.txStalls, netStats.txErr,
                    netStats.dataCompl, netStats.dataOk, netStats.dataNoAck, netStats.dataDiscard, netStats.dataOther);
        } else {
            o = (uint32_t)snprintf(out, cap, "not connected\n");
            if (conn.deauthRx && o < cap)
                o += (uint32_t)snprintf(out + o, cap - o, "last disconnect by the access point, reason %u\n", conn.deauthReason);
        }
        if (o < cap)
            o += (uint32_t)snprintf(out + o, cap - o,
                "link drops: %u (firmware kickouts %u, AP disconnects %u, last reason %u); auto-reconnects %u, failed %u, retries %u%s\n"
                "tx slots in flight: %u, waits for free slots: %u, reclaimed stale: %u, copy engine full: %u\n"
                "sleep/wake: %u sleeps, %u wakes (%u failed, %u stopped by sleep, %u short wakes skipped, last result %d), %u rejoins after wake (last %d)\n",
                drop.drops, drop.kickouts, drop.deauths, drop.lastReason, drop.reconnects, drop.reconnectFails,
                drop.retries, reconnecting ? " (reconnecting now)" : "", txInFlight, netStats.txStall, netStats.txStale, netStats.ceFull,
                pm.sleeps, pm.wakes, pm.wakeFail, pm.aborted, pm.skippedWakes, pm.lastWake, pm.rejoins, pm.lastRejoin);
    } else {
        o = (uint32_t)snprintf(out, cap, "usage: scan | status | connect <name> | disconnect\n");
    }
    IOLockUnlock(cmdLock);
    if (o >= cap) o = cap - 1;
    return o;
}

// ---- user client ----------------------------------------------------------------------------------
class AtherosWifiUserClient : public IOUserClient {
    OSDeclareDefaultStructors(AtherosWifiUserClient)
    AtherosWifi *drv = nullptr;
public:
    bool start(IOService *provider) override {
        drv = OSDynamicCast(AtherosWifi, provider);
        return drv && IOUserClient::start(provider);
    }
    IOReturn clientClose() override { terminate(); return kIOReturnSuccess; }
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *a, IOExternalMethodDispatch *,
                            OSObject *, void *) override {
        if (selector != 0 || !drv) return kIOReturnBadArgument;
        if (!a->structureInput || a->structureInputSize > 1024 || !a->structureOutput || a->structureOutputDescriptor)
            return kIOReturnBadArgument;
        uint32_t n = a->structureInputSize;
        uint32_t cap = a->structureOutputSize;
        if (cap > 4096) cap = 4096;
        // Commands are serialized by the driver's lock; this copy is only touched under it.
        char *local = (char *)IOMalloc(n + 1);
        if (!local) return kIOReturnNoMemory;
        memcpy(local, a->structureInput, n);
        local[n] = 0;
        uint32_t o = drv->command(local, n, (char *)a->structureOutput, cap);
        bzero(local, n + 1);
        IOFree(local, n + 1);
        a->structureOutputSize = o;
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(AtherosWifiUserClient, IOUserClient)
