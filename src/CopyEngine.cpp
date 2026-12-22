// Copy engines: the DMA rings that carry everything between the host and the QCA9377.
// Ported from Linux ath10k ce.c / pci.c (32-bit descriptors, qcax register layout).
#include "AtherosWifi.hpp"
#include <IOKit/IOLib.h>
#include <kern/task.h>

#define LOG(fmt, ...) IOLog("AtherosWifi: " fmt "\n", ##__VA_ARGS__)
#define PROP(key, val, bits) setProperty(key, (unsigned long long)(val), bits)

// ath10k sets a 32-bit DMA mask for this chip: every buffer must sit below 4 GB.
bool AtherosWifi::dmaAlloc(DmaBuffer &b, size_t len) {
    if (b.md && b.virt && b.len >= len) {                  // already allocated (restart after wake): reuse
        bzero(b.virt, b.len);
        return true;
    }
    b.len = len;
    b.md = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous,
        len, 0x00000000FFFFF000ULL);                        // < 4 GB, page aligned
    if (!b.md) return false;
    b.virt = b.md->getBytesNoCopy();
    bzero(b.virt, len);

    b.cmd = IODMACommand::withSpecification(kIODMACommandOutputHost64, 32, 0,
                                            IODMACommand::kMapped, 0, 1);
    if (!b.cmd || b.cmd->setMemoryDescriptor(b.md) != kIOReturnSuccess) { dmaFree(b); return false; }

    IODMACommand::Segment64 seg;
    UInt32 nseg = 1;
    UInt64 off = 0;
    if (b.cmd->gen64IOVMSegments(&off, &seg, &nseg) != kIOReturnSuccess || nseg != 1 ||
        seg.fLength < len || (seg.fIOVMAddr + len) > 0x100000000ULL) {
        dmaFree(b);
        return false;
    }
    b.bus = (uint32_t)seg.fIOVMAddr;
    return true;
}

void AtherosWifi::dmaFree(DmaBuffer &b) {
    if (b.cmd) { b.cmd->clearMemoryDescriptor(); OSSafeReleaseNULL(b.cmd); }
    OSSafeReleaseNULL(b.md);
    b.virt = nullptr; b.bus = 0; b.len = 0;
}

static uint32_t roundupPow2(uint32_t n) { uint32_t p = 1; while (p < n) p <<= 1; return p; }

bool AtherosWifi::ceAllocAll() {
    for (uint32_t i = 0; i < ath::CE_COUNT; i++) {
        const ath::CeAttr &a = ath::CE_CONFIG[i];
        CeRing *rings[2] = { &pipes[i].src, &pipes[i].dst };
        uint32_t counts[2] = { a.srcEntries, a.destEntries };
        for (int r = 0; r < 2; r++) {
            if (!counts[r]) continue;
            CeRing &ring = *rings[r];
            ring.nentries = roundupPow2(counts[r]);
            ring.mask = ring.nentries - 1;
            if (!dmaAlloc(ring.buf, ring.nentries * sizeof(CeDesc))) {
                LOG("CE%u %s ring alloc failed", i, r ? "dest" : "src");
                return false;
            }
            ring.desc = (volatile CeDesc *)ring.buf.virt;
        }
    }
    return dmaAlloc(diagBuf, ath::DIAG_TRANSFER_LIMIT) &&
           dmaAlloc(bmiReq, ath::BMI_BUF_LEN) && dmaAlloc(bmiResp, ath::BMI_BUF_LEN);
}

void AtherosWifi::ceFreeAll() {
    for (auto &p : pipes) { dmaFree(p.src.buf); dmaFree(p.dst.buf); p.src.desc = p.dst.desc = nullptr; }
    dmaFree(diagBuf);
    dmaFree(bmiReq);
    dmaFree(bmiResp);
}

// ath10k_ce_disable_interrupts: copy-complete, watermark and error interrupts off on every CE.
void AtherosWifi::ceDisableInterrupts() {
    for (uint32_t i = 0; i < ath::CE_COUNT; i++) {
        uint32_t b = ceBase(i);
        write32(b + ath::CE_HOST_IE, read32(b + ath::CE_HOST_IE) & ~0x1fu);
        write32(b + ath::CE_MISC_IE, read32(b + ath::CE_MISC_IE) & ~ath::CE_MISC_ERR_MASK);
    }
}

// ath10k_pci_init_pipes -> ath10k_ce_init_src_ring / ath10k_ce_init_dest_ring
void AtherosWifi::ceInitAll() {
    for (uint32_t i = 0; i < ath::CE_COUNT; i++) {
        const ath::CeAttr &a = ath::CE_CONFIG[i];
        uint32_t b = ceBase(i);
        CeRing &s = pipes[i].src, &d = pipes[i].dst;
        if (a.srcEntries) {
            bzero(s.buf.virt, s.buf.len);
            s.swIndex = read32(b + ath::CE_CURRENT_SRRI) & s.mask;
            s.hwIndex = s.swIndex;
            s.writeIndex = read32(b + ath::CE_SR_WR_INDEX) & s.mask;
            write32(b + ath::CE_SR_BASE_LO, s.buf.bus);
            write32(b + ath::CE_SR_SIZE, s.nentries);
            uint32_t c = read32(b + ath::CE_CTRL1);
            c = (c & ~ath::CE_LOW16) | (a.srcSzMax & ath::CE_LOW16);
            write32(b + ath::CE_CTRL1, c & ~ath::CE_CTRL1_SRC_BYTE_SWAP);
            write32(b + ath::CE_SR_WATERMARK, (s.nentries & ath::CE_LOW16));  // low mark 0, high = n
        }
        if (a.destEntries) {
            bzero(d.buf.virt, d.buf.len);
            d.swIndex = read32(b + ath::CE_CURRENT_DRRI) & d.mask;
            d.writeIndex = read32(b + ath::CE_DST_WR_INDEX) & d.mask;
            write32(b + ath::CE_DR_BASE_LO, d.buf.bus);
            write32(b + ath::CE_DR_SIZE, d.nentries);
            write32(b + ath::CE_CTRL1, read32(b + ath::CE_CTRL1) & ~ath::CE_CTRL1_DST_BYTE_SWAP);
            write32(b + ath::CE_DR_WATERMARK, (d.nentries & ath::CE_LOW16));
        }
    }
}

// ath10k_pci_qca6174_targ_cpu_to_ce_addr
uint32_t AtherosWifi::targCpuToCeAddr(uint32_t addr) {
    uint32_t v = (read32(ath::CORE_CTRL) & 0x7ff) << 21;
    return v | ((addr >= 0x100000) ? 0x100000 : 0) | (addr & 0xfffff);
}

// One CE7 transfer (ath10k_pci_diag_read_mem / _write_mem): post dstAddr as the receive
// buffer, send n bytes from srcAddr, wait for both to complete. Addresses are CE-space:
// our bounce buffer's bus address on the host side, targCpuToCeAddr() on the target side.
// Returns 0, or a negative step number showing where it stopped.
int AtherosWifi::diagTransfer(uint32_t srcAddr, uint32_t dstAddr, uint32_t n) {
    CeRing &s = pipes[ath::CE_DIAG].src, &d = pipes[ath::CE_DIAG].dst;
    uint32_t b = ceBase(ath::CE_DIAG);

    if (((d.writeIndex + 1) & d.mask) == d.swIndex) return -1;
    d.desc[d.writeIndex].addr = dstAddr;
    d.desc[d.writeIndex].nbytes = 0;
    d.desc[d.writeIndex].flags = 0;
    __sync_synchronize();
    d.writeIndex = (d.writeIndex + 1) & d.mask;
    write32(b + ath::CE_DST_WR_INDEX, d.writeIndex);

    if (((s.writeIndex + 1) & s.mask) == s.swIndex) return -2;
    s.desc[s.writeIndex].addr = srcAddr;
    s.desc[s.writeIndex].nbytes = (uint16_t)n;
    s.desc[s.writeIndex].flags = 0;
    __sync_synchronize();
    s.writeIndex = (s.writeIndex + 1) & s.mask;
    write32(b + ath::CE_SR_WR_INDEX, s.writeIndex);

    uint32_t waited = 0;
    for (;;) {
        uint32_t ri = read32(b + ath::CE_CURRENT_SRRI);
        if (ri == 0xffffffff) return -3;
        if ((ri & s.mask) != s.swIndex) break;
        if (waited > ath::DIAG_TIMEOUT_US) return -4;
        IODelay(50); waited += 50;
    }
    s.desc[s.swIndex].nbytes = 0;
    s.swIndex = (s.swIndex + 1) & s.mask;

    waited = 0;
    uint16_t got;
    while ((got = d.desc[d.swIndex].nbytes) == 0) {
        if (waited > ath::DIAG_TIMEOUT_US) return -5;
        IODelay(50); waited += 50;
    }
    d.desc[d.swIndex].nbytes = 0;
    d.swIndex = (d.swIndex + 1) & d.mask;
    if (got != n) return -6;
    __sync_synchronize();
    return 0;
}

int AtherosWifi::diagReadMem(uint32_t addr, void *out, uint32_t nbytes) {
    uint8_t *dst = (uint8_t *)out;
    uint32_t ceAddr = targCpuToCeAddr(addr);
    while (nbytes) {
        uint32_t n = nbytes < ath::DIAG_TRANSFER_LIMIT ? nbytes : ath::DIAG_TRANSFER_LIMIT;
        bzero(diagBuf.virt, n);
        int r = diagTransfer(ceAddr, diagBuf.bus, n);
        if (r) return r;
        memcpy(dst, diagBuf.virt, n);
        dst += n; ceAddr += n; nbytes -= n;
    }
    return 0;
}

int AtherosWifi::diagWrite32(uint32_t addr, uint32_t value) {
    uint32_t le = OSSwapHostToLittleInt32(value);
    memcpy(diagBuf.virt, &le, 4);
    __sync_synchronize();
    return diagTransfer(diagBuf.bus, targCpuToCeAddr(addr), 4);
}

int AtherosWifi::diagWriteMem(uint32_t addr, const void *data, uint32_t nbytes) {
    const uint8_t *src = (const uint8_t *)data;
    uint32_t ceAddr = targCpuToCeAddr(addr);
    while (nbytes) {
        uint32_t n = nbytes < ath::DIAG_TRANSFER_LIMIT ? nbytes : ath::DIAG_TRANSFER_LIMIT;
        memcpy(diagBuf.virt, src, n);
        __sync_synchronize();
        int r = diagTransfer(diagBuf.bus, ceAddr, n);
        if (r) return r;
        src += n; ceAddr += n; nbytes -= n;
    }
    return 0;
}

// --- Generic ring operations (ce.c _ath10k_ce_send_nolock, __ath10k_ce_rx_post_buf,
//     _ath10k_ce_completed_send_next_nolock, _ath10k_ce_completed_recv_next_nolock) ---
bool AtherosWifi::ceSend(uint32_t ce, uint32_t bus, uint32_t n, uint16_t flags) {
    CeRing &s = pipes[ce].src;
    if (!s.desc || ((s.writeIndex + 1) & s.mask) == s.swIndex) return false;
    s.desc[s.writeIndex].addr = bus;
    s.desc[s.writeIndex].nbytes = (uint16_t)n;
    s.desc[s.writeIndex].flags = flags;
    __sync_synchronize();
    s.writeIndex = (s.writeIndex + 1) & s.mask;
    write32(ceBase(ce) + ath::CE_SR_WR_INDEX, s.writeIndex);
    return true;
}

// Free source-ring entries (one slot always stays empty to tell full from empty).
uint32_t AtherosWifi::ceSendFree(uint32_t ce) {
    CeRing &s = pipes[ce].src;
    if (!s.desc) return 0;
    return (s.swIndex - s.writeIndex - 1) & s.mask;
}

// Reap every entry the copy engine has already consumed (ath10k reaps lazily, never spins per packet).
uint32_t AtherosWifi::ceReapSend(uint32_t ce) {
    uint32_t n = 0;
    while (ceSendDone(ce)) n++;
    return n;
}

bool AtherosWifi::cePostRecv(uint32_t ce, uint32_t bus) {
    CeRing &d = pipes[ce].dst;
    if (!d.desc || ((d.writeIndex + 1) & d.mask) == d.swIndex) return false;
    d.desc[d.writeIndex].addr = bus;
    d.desc[d.writeIndex].nbytes = 0;
    d.desc[d.writeIndex].flags = 0;
    __sync_synchronize();
    d.writeIndex = (d.writeIndex + 1) & d.mask;
    write32(ceBase(ce) + ath::CE_DST_WR_INDEX, d.writeIndex);
    return true;
}

bool AtherosWifi::ceSendDone(uint32_t ce) {
    CeRing &s = pipes[ce].src;
    if (s.hwIndex == s.swIndex) {
        uint32_t ri = read32(ceBase(ce) + ath::CE_CURRENT_SRRI);
        if (ri == 0xffffffff) return false;
        s.hwIndex = ri & s.mask;
    }
    if (s.hwIndex == s.swIndex) return false;
    s.desc[s.swIndex].nbytes = 0;
    s.swIndex = (s.swIndex + 1) & s.mask;
    return true;
}

bool AtherosWifi::ceRecvDone(uint32_t ce, uint32_t *nbytes) {
    CeRing &d = pipes[ce].dst;
    uint16_t n = d.desc[d.swIndex].nbytes;
    if (!n) return false;
    d.desc[d.swIndex].nbytes = 0;
    d.swIndex = (d.swIndex + 1) & d.mask;
    *nbytes = n;
    return true;
}

bool AtherosWifi::ceRecvDoneBuf(uint32_t ce, uint32_t *nbytes, uint32_t *bus) {
    CeRing &d = pipes[ce].dst;
    uint16_t n = d.desc[d.swIndex].nbytes;
    if (!n) return false;
    *bus = d.desc[d.swIndex].addr;
    d.desc[d.swIndex].nbytes = 0;
    d.swIndex = (d.swIndex + 1) & d.mask;
    *nbytes = n;
    return true;
}

int AtherosWifi::diagRead32(uint32_t addr, uint32_t *out) {
    uint32_t v;
    int r = diagReadMem(addr, &v, 4);
    if (!r) *out = OSSwapLittleToHostInt32(v);
    return r;
}

// Read the host-interest area and, if the firmware recorded a crash, its register dump.
void AtherosWifi::diagnoseFirmware(const char *tag) {
    char key[64];
    uint32_t hi[16];
    int r = diagReadMem(ath::HOST_INTEREST, hi, sizeof(hi));
    snprintf(key, sizeof(key), "diag-%s-read-result", tag);
    PROP(key, (uint32_t)r, 32);
    if (r) { LOG("diag read of host interest failed at step %d", -r); return; }

    snprintf(key, sizeof(key), "diag-%s-host-interest", tag);
    OSData *d = OSData::withBytes(hi, sizeof(hi));
    if (d) { setProperty(key, d); d->release(); }

    uint32_t failState = OSSwapLittleToHostInt32(hi[ath::HI_FAILURE_STATE / 4]);
    snprintf(key, sizeof(key), "diag-%s-failure-state-ptr", tag);
    PROP(key, failState, 32);
    if (failState && failState != 0xffffffff) {
        uint32_t regs[ath::REG_DUMP_COUNT];
        r = diagReadMem(failState, regs, sizeof(regs));
        snprintf(key, sizeof(key), "diag-%s-crash-regs", tag);
        if (!r) {
            d = OSData::withBytes(regs, sizeof(regs));
            if (d) { setProperty(key, d); d->release(); }
        } else {
            PROP(key, (uint32_t)r, 32);
        }
    }
}
