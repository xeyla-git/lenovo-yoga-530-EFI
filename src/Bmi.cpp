// Final setup before the boot loader (pci.c ath10k_pci_init_config, ath10k_pci_wake_target_cpu)
// and the BMI message exchange (pci.c ath10k_pci_hif_exchange_bmi_msg, bmi.c).
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>

#define LOG(fmt, ...) IOLog("AtherosWifi: " fmt "\n", ##__VA_ARGS__)
#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

static uint32_t hiItem(uint32_t off) { return ath::HOST_INTEREST + off; }

// Tell the target firmware how the host has laid out the copy engines and which
// service uses which pipe. Returns 0 or a negative step number.
int AtherosWifi::initConfig() {
    uint32_t pcieState = 0, pipeCfg = 0, svcMap = 0, flags = 0, ealloc = 0, flag2 = 0;

    if (diagRead32(hiItem(ath::HI_INTERCONNECT_STATE), &pcieState)) return -1;
    PROP("ath-cfg-pcie-state", pcieState, 32);
    if (!pcieState) return -2;

    if (diagRead32(pcieState + ath::PCIE_STATE_PIPE_CFG, &pipeCfg)) return -3;
    PROP("ath-cfg-pipe-cfg", pipeCfg, 32);
    if (!pipeCfg) return -4;
    {
        uint32_t w[sizeof(ath::TARGET_CE_CONFIG) / 4];
        const uint32_t *src = (const uint32_t *)ath::TARGET_CE_CONFIG;
        for (uint32_t i = 0; i < sizeof(w) / 4; i++) w[i] = OSSwapHostToLittleInt32(src[i]);
        if (diagWriteMem(pipeCfg, w, sizeof(w))) return -5;
    }

    if (diagRead32(pcieState + ath::PCIE_STATE_SVC_TO_PIPE, &svcMap)) return -6;
    PROP("ath-cfg-svc-map", svcMap, 32);
    if (!svcMap) return -7;
    {
        uint32_t w[sizeof(ath::SVC_TO_PIPE) / 4];
        const uint32_t *src = (const uint32_t *)ath::SVC_TO_PIPE;
        for (uint32_t i = 0; i < sizeof(w) / 4; i++) w[i] = OSSwapHostToLittleInt32(src[i]);
        if (diagWriteMem(svcMap, w, sizeof(w))) return -8;
    }

    if (diagRead32(pcieState + ath::PCIE_STATE_CONFIG_FLAGS, &flags)) return -9;
    if (diagWrite32(pcieState + ath::PCIE_STATE_CONFIG_FLAGS, flags & ~ath::PCIE_CONFIG_FLAG_ENABLE_L1)) return -10;

    if (diagRead32(hiItem(ath::HI_EARLY_ALLOC), &ealloc)) return -11;
    ealloc |= (ath::HI_EARLY_ALLOC_MAGIC << 16) & 0xffff0000;
    ealloc |= ath::QCA9377_IRAM_BANKS & 0xf;
    if (diagWrite32(hiItem(ath::HI_EARLY_ALLOC), ealloc)) return -12;

    if (diagRead32(hiItem(ath::HI_OPTION_FLAG2), &flag2)) return -13;
    if (diagWrite32(hiItem(ath::HI_OPTION_FLAG2), flag2 | ath::HI_OPTION_EARLY_CFG_DONE)) return -14;
    return 0;
}

void AtherosWifi::wakeTargetCpu() {
    write32(ath::CORE_CTRL, read32(ath::CORE_CTRL) | ath::CORE_CTRL_CPU_INTR);
}

// Send one BMI command on CE0 and, if a response is wanted, receive it on CE1. Polls, max 3 s.
// Returns 0, or a negative step number.
int AtherosWifi::bmiExchange(const void *req, uint32_t reqLen, void *resp, uint32_t *respLen) {
    if (reqLen > ath::BMI_BUF_LEN || (resp && (!respLen || !*respLen || *respLen > ath::BMI_BUF_LEN)))
        return -1;
    memcpy(bmiReq.virt, req, reqLen);
    if (resp) {
        bzero(bmiResp.virt, *respLen);
        if (!cePostRecv(ath::BMI_CE_TO_HOST, bmiResp.bus)) return -2;
    }
    __sync_synchronize();
    // transfer_id -1 -> meta-data bits 15:2 all set (ce.c SM(transfer_id, CE_DESC_FLAGS_META_DATA))
    if (!ceSend(ath::BMI_CE_TO_TARGET, bmiReq.bus, reqLen, 0xfffc)) return -3;

    bool txDone = false, rxDone = !resp;
    uint32_t got = 0;
    for (uint32_t ms = 0; ms < ath::BMI_TIMEOUT_MS && !(txDone && rxDone); ms++) {
        if (!txDone) txDone = ceSendDone(ath::BMI_CE_TO_TARGET);
        if (!rxDone) rxDone = ceRecvDone(ath::BMI_CE_TO_HOST, &got);
        if (!(txDone && rxDone)) IOSleep(1);
    }
    if (!txDone) return -4;
    if (!rxDone) return -5;
    if (resp) {
        __sync_synchronize();
        if (got < *respLen) *respLen = got;
        memcpy(resp, bmiResp.virt, *respLen);
    }
    return 0;
}

int AtherosWifi::bmiGetTargetInfo(uint32_t *version, uint32_t *type) {
    uint32_t cmd = OSSwapHostToLittleInt32(ath::BMI_GET_TARGET_INFO);
    uint32_t resp[3] = {};                          // len, version, type
    uint32_t respLen = sizeof(resp);
    int r = bmiExchange(&cmd, sizeof(cmd), resp, &respLen);
    PROP("ath-bmi-resp-len", respLen, 32);
    if (r) return r;
    if (respLen < sizeof(resp)) return -6;
    *version = OSSwapLittleToHostInt32(resp[1]);
    *type    = OSSwapLittleToHostInt32(resp[2]);
    return 0;
}

// --- The rest of the BMI commands (bmi.c). All values are little-endian on the wire. ---
static inline uint32_t le(uint32_t v) { return OSSwapHostToLittleInt32(v); }

int AtherosWifi::bmiDone() {
    uint32_t cmd = le(ath::BMI_DONE);
    return bmiExchange(&cmd, sizeof(cmd), nullptr, nullptr);
}

int AtherosWifi::bmiReadMemory(uint32_t addr, void *buf, uint32_t len) {
    uint8_t *out = (uint8_t *)buf;
    while (len) {
        uint32_t n = len < ath::BMI_MAX_DATA_SIZE ? len : ath::BMI_MAX_DATA_SIZE;
        uint32_t cmd[3] = { le(ath::BMI_READ_MEMORY), le(addr), le(n) };
        uint32_t got = n;
        int r = bmiExchange(cmd, sizeof(cmd), out, &got);
        if (r) return r;
        if (got < n) return -6;
        addr += n; out += n; len -= n;
    }
    return 0;
}

int AtherosWifi::bmiWriteMemory(uint32_t addr, const void *buf, uint32_t len) {
    const uint8_t *in = (const uint8_t *)buf;
    uint8_t cmd[ath::BMI_MAX_DATA_SIZE];
    const uint32_t hdr = 12;
    while (len) {
        uint32_t n = len < ath::BMI_MAX_DATA_SIZE - hdr ? len : ath::BMI_MAX_DATA_SIZE - hdr;
        uint32_t padded = (n + 3) & ~3u;
        bzero(cmd, sizeof(cmd));
        uint32_t h[3] = { le(ath::BMI_WRITE_MEMORY), le(addr), le(padded) };
        memcpy(cmd, h, hdr);
        memcpy(cmd + hdr, in, n);
        int r = bmiExchange(cmd, hdr + padded, nullptr, nullptr);
        if (r) return r;
        addr += n; in += n; len -= n;
    }
    return 0;
}

int AtherosWifi::bmiRead32(uint32_t hiOff, uint32_t *v) {
    uint32_t x = 0;
    int r = bmiReadMemory(ath::HOST_INTEREST + hiOff, &x, 4);
    if (!r) *v = OSSwapLittleToHostInt32(x);
    return r;
}

int AtherosWifi::bmiWrite32(uint32_t hiOff, uint32_t v) {
    uint32_t x = le(v);
    return bmiWriteMemory(ath::HOST_INTEREST + hiOff, &x, 4);
}

int AtherosWifi::bmiReadSocReg(uint32_t addr, uint32_t *v) {
    uint32_t cmd[2] = { le(ath::BMI_READ_SOC_REGISTER), le(addr) };
    uint32_t resp = 0, got = sizeof(resp);
    int r = bmiExchange(cmd, sizeof(cmd), &resp, &got);
    if (r) return r;
    if (got < sizeof(resp)) return -6;
    *v = OSSwapLittleToHostInt32(resp);
    return 0;
}

int AtherosWifi::bmiWriteSocReg(uint32_t addr, uint32_t v) {
    uint32_t cmd[3] = { le(ath::BMI_WRITE_SOC_REGISTER), le(addr), le(v) };
    return bmiExchange(cmd, sizeof(cmd), nullptr, nullptr);
}

int AtherosWifi::bmiExecute(uint32_t addr, uint32_t param, uint32_t *result) {
    uint32_t cmd[3] = { le(ath::BMI_EXECUTE), le(addr), le(param) };
    uint32_t resp = 0, got = sizeof(resp);
    int r = bmiExchange(cmd, sizeof(cmd), &resp, &got);
    if (r) return r;
    if (got < sizeof(resp)) return -6;
    *result = OSSwapLittleToHostInt32(resp);
    return 0;
}

int AtherosWifi::bmiSetStart(uint32_t addr) {
    uint32_t cmd[2] = { le(ath::BMI_SET_APP_START), le(addr) };
    return bmiExchange(cmd, sizeof(cmd), nullptr, nullptr);
}

int AtherosWifi::bmiLzStreamStart(uint32_t addr) {
    uint32_t cmd[2] = { le(ath::BMI_LZ_STREAM_START), le(addr) };
    return bmiExchange(cmd, sizeof(cmd), nullptr, nullptr);
}

// len must be a multiple of 4
int AtherosWifi::bmiLzData(const void *buf, uint32_t len) {
    const uint8_t *in = (const uint8_t *)buf;
    uint8_t cmd[ath::BMI_MAX_DATA_SIZE];
    const uint32_t hdr = 8;
    while (len) {
        uint32_t n = len < ath::BMI_MAX_DATA_SIZE - hdr ? len : ath::BMI_MAX_DATA_SIZE - hdr;
        uint32_t h[2] = { le(ath::BMI_LZ_DATA), le(n) };
        memcpy(cmd, h, hdr);
        memcpy(cmd + hdr, in, n);
        int r = bmiExchange(cmd, hdr + n, nullptr, nullptr);
        if (r) return r;
        in += n; len -= n;
    }
    return 0;
}

// bmi.c ath10k_bmi_fast_download (uncompressed "LZ" stream; qca9377 has no large-size download)
int AtherosWifi::bmiFastDownload(uint32_t addr, const void *buf, uint32_t len) {
    uint32_t head = len & ~3u, tail = len - head;
    int r = bmiLzStreamStart(addr);
    if (r) return r;
    r = bmiLzData(buf, head);
    if (r) return r;
    if (tail) {
        uint8_t t[4] = {};
        memcpy(t, (const uint8_t *)buf + head, tail);
        r = bmiLzData(t, 4);
        if (r) return r;
    }
    // Close the stream and open a fake one, which flushes the target's caches.
    return bmiLzStreamStart(0);
}
