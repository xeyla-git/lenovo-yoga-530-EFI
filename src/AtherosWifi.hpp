// AtherosWifi: experimental macOS driver for the QCA9377, ported from Linux ath10k.
// Register addresses come from Linux ath10k (reference/ath10k: hw.c qca6174_regs/qca6174_values, pci.c).
#pragma once
#include <IOKit/IOService.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOFilterInterruptEventSource.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOUserClient.h>
#include <sys/kpi_mbuf.h>

// QCA9377 uses the qca6174 register map
namespace ath {
constexpr uint32_t PCIE_LOCAL_BASE  = 0x00080000;
constexpr uint32_t RTC_STATE        = PCIE_LOCAL_BASE + 0x0000;
constexpr uint32_t RTC_STATE_MASK   = 0x7;
constexpr uint32_t RTC_STATE_ON     = 3;
constexpr uint32_t SOC_WAKE         = PCIE_LOCAL_BASE + 0x0004;
constexpr uint32_t SOC_WAKE_V       = 0x1;
constexpr uint32_t SOC_WAKE_RESET   = 0x0;
constexpr uint32_t RTC_SOC_BASE     = 0x00000800;
constexpr uint32_t SOC_CHIP_ID      = RTC_SOC_BASE + 0x00f0;
constexpr uint32_t CHIP_ID_REV_MASK = 0x00000f00;
constexpr uint32_t CHIP_ID_REV_LSB  = 8;

// Stage 2: chip reset (pci.c ath10k_pci_cold_reset / ath10k_pci_wait_for_target_init)
constexpr uint32_t SOC_GLOBAL_RESET = PCIE_LOCAL_BASE + 0x0008;
constexpr uint32_t SOC_CORE_BASE    = 0x0003a000;
constexpr uint32_t CORE_CTRL        = SOC_CORE_BASE + 0x0000;
constexpr uint32_t CORE_CTRL_PCIE_REG_31 = 0x00000800;
constexpr uint32_t PCIE_INTR_ENABLE = SOC_CORE_BASE + 0x0008;
constexpr uint32_t PCIE_INTR_CLR    = SOC_CORE_BASE + 0x0014;
constexpr uint32_t PCIE_INTR_FW     = 0x00000400;
constexpr uint32_t PCIE_INTR_CE_ALL = 0x0007f800;
constexpr uint32_t FW_INDICATOR     = 0x0003a028;
constexpr uint32_t FW_IND_EVENT_PENDING = 1;   // firmware crashed
constexpr uint32_t FW_IND_INITIALIZED   = 2;   // ROM boot code is up
constexpr uint32_t TARGET_WAIT_MS   = 3000;

// Warm reset (pci.c ath10k_pci_warm_reset*), SoC registers relative to RTC_SOC_BASE
constexpr uint32_t SOC_RESET_CONTROL          = RTC_SOC_BASE + 0x0000;
constexpr uint32_t SOC_RESET_CONTROL_CE_RST   = 0x00000001;  // qca6174 value
constexpr uint32_t SOC_RESET_CONTROL_CPU_WARM = 0x00000040;
constexpr uint32_t SOC_LF_TIMER_CONTROL0      = RTC_SOC_BASE + 0x0050;
constexpr uint32_t SOC_LF_TIMER_ENABLE        = 0x00000004;

// Copy engines (hw.c qca6174_regs ce*_base_address, qcax_ce_regs)
constexpr uint32_t CE_COUNT        = 8;
constexpr uint32_t CE0_BASE        = 0x00034400;   // CEn = CE0_BASE + n * 0x400
constexpr uint32_t CE_STRIDE       = 0x400;
constexpr uint32_t CE_SR_BASE_LO   = 0x00;
constexpr uint32_t CE_SR_SIZE      = 0x04;
constexpr uint32_t CE_DR_BASE_LO   = 0x08;
constexpr uint32_t CE_DR_SIZE      = 0x0c;
constexpr uint32_t CE_CTRL1        = 0x10;          // bits 15:0 = DMAX
constexpr uint32_t CE_SR_WATERMARK = 0x4c;          // bits 15:0 = high mark
constexpr uint32_t CE_DR_WATERMARK = 0x50;
constexpr uint32_t CE_LOW16        = 0x0000ffff;
constexpr uint32_t CE_HOST_IE      = 0x2c;          // bit0 copy complete, bits 4:1 watermark
constexpr uint32_t CE_MISC_IE      = 0x34;
constexpr uint32_t CE_MISC_ERR_MASK = 0x000007e0;
constexpr uint32_t CE_SR_WR_INDEX  = 0x3c;
constexpr uint32_t CE_DST_WR_INDEX = 0x40;
constexpr uint32_t CE_CURRENT_SRRI = 0x44;
constexpr uint32_t CE_CURRENT_DRRI = 0x48;
constexpr uint32_t CE_CTRL1_SRC_BYTE_SWAP = 1u << 16;
constexpr uint32_t CE_CTRL1_DST_BYTE_SWAP = 1u << 17;

// Host-side CE config (pci.c pci_host_ce_config_wlan, first 8 = qca6174 ce_count)
struct CeAttr { uint32_t srcEntries, srcSzMax, destEntries; };
constexpr CeAttr CE_CONFIG[CE_COUNT] = {
    {   16,  256,   0 },  // CE0 host->target HTC control
    {    0, 2048, 512 },  // CE1 target->host HTT + HTC control
    {    0, 2048, 128 },  // CE2 target->host WMI
    {   32, 2048,   0 },  // CE3 host->target WMI
    { 8192,  256,   0 },  // CE4 host->target HTT
    {    0,    0,   0 },  // CE5 unused by host on QCA6174/9377 (pci.c ath10k_pci_override_ce_config)
    {    0,    0,   0 },  // CE6 target autonomous
    {    2, 2048,   2 },  // CE7 diagnostic window
};
constexpr uint32_t CE_DIAG = 7;
constexpr uint32_t DIAG_TRANSFER_LIMIT = 2048;
constexpr uint32_t DIAG_TIMEOUT_US = 10000;

// Target memory (targaddrs.h)
constexpr uint32_t HOST_INTEREST    = 0x00400800;
constexpr uint32_t HI_FAILURE_STATE = 0x04;   // pointer to register dump on firmware crash
constexpr uint32_t REG_DUMP_COUNT   = 60;
constexpr uint32_t HI_OPTION_FLAG2       = 0xcc;
constexpr uint32_t HI_INTERCONNECT_STATE = 0xf8;
constexpr uint32_t HI_EARLY_ALLOC        = 0x100;
constexpr uint32_t HI_OPTION_EARLY_CFG_DONE = 0x10;
constexpr uint32_t HI_EARLY_ALLOC_MAGIC  = 0x6d8a;   // << 16
constexpr uint32_t QCA9377_IRAM_BANKS    = 9;        // pci.c ath10k_pci_get_num_banks
constexpr uint32_t CORE_CTRL_CPU_INTR    = 0x00002000;

// pci.h struct pcie_state
constexpr uint32_t PCIE_STATE_PIPE_CFG     = 0x00;
constexpr uint32_t PCIE_STATE_SVC_TO_PIPE  = 0x04;
constexpr uint32_t PCIE_STATE_CONFIG_FLAGS = 0x20;
constexpr uint32_t PCIE_CONFIG_FLAG_ENABLE_L1 = 0x1;

// Target-side CE config (pci.c pci_target_ce_config_wlan; qca6174 sends the first 7)
constexpr uint32_t PIPEDIR_IN = 1, PIPEDIR_OUT = 2, PIPEDIR_INOUT = 3;
struct TargetPipeCfg { uint32_t pipenum, pipedir, nentries, nbytesMax, flags, reserved; };
constexpr TargetPipeCfg TARGET_CE_CONFIG[7] = {
    { 0, PIPEDIR_OUT,   32,  256, 0, 0 },
    { 1, PIPEDIR_IN,    32, 2048, 0, 0 },
    { 2, PIPEDIR_IN,    64, 2048, 0, 0 },
    { 3, PIPEDIR_OUT,   32, 2048, 0, 0 },
    { 4, PIPEDIR_OUT,  256,  256, 0, 0 },
    { 5, PIPEDIR_OUT,   32, 2048, 0, 0 },   // overridden for QCA6174/9377 (ath10k_pci_override_ce_config)
    { 6, PIPEDIR_INOUT, 32, 4096, 0, 0 },
};
// HTC service id -> pipe (pci.c pci_target_service_to_ce_map_wlan). SVC(group, idx) = group << 8 | idx
struct SvcToPipe { uint32_t svc, dir, pipe; };
constexpr SvcToPipe SVC_TO_PIPE[17] = {
    { 0x104, PIPEDIR_OUT, 3 }, { 0x104, PIPEDIR_IN, 2 },   // WMI data VO
    { 0x102, PIPEDIR_OUT, 3 }, { 0x102, PIPEDIR_IN, 2 },   // WMI data BK
    { 0x101, PIPEDIR_OUT, 3 }, { 0x101, PIPEDIR_IN, 2 },   // WMI data BE
    { 0x103, PIPEDIR_OUT, 3 }, { 0x103, PIPEDIR_IN, 2 },   // WMI data VI
    { 0x100, PIPEDIR_OUT, 3 }, { 0x100, PIPEDIR_IN, 2 },   // WMI control
    { 0x001, PIPEDIR_OUT, 0 }, { 0x001, PIPEDIR_IN, 1 },   // HTC reserved control
    { 0xfe00, PIPEDIR_OUT, 0 }, { 0xfe00, PIPEDIR_IN, 1 }, // test raw streams
    { 0x300, PIPEDIR_OUT, 4 }, { 0x300, PIPEDIR_IN, 1 },   // HTT data (IN moved CE5 -> CE1 for QCA6174/9377)
    { 0, 0, 0 },                                           // terminator
};

// BMI: the ROM boot loader's command protocol (bmi.h), over CE0 (out) / CE1 (in)
constexpr uint32_t BMI_CE_TO_TARGET = 0;
constexpr uint32_t BMI_CE_TO_HOST   = 1;
constexpr uint32_t BMI_GET_TARGET_INFO = 8;
constexpr uint32_t BMI_TIMEOUT_MS   = 3000;
constexpr uint32_t BMI_BUF_LEN      = 4096;
// bmi.h command ids and limits
constexpr uint32_t BMI_DONE = 1, BMI_READ_MEMORY = 2, BMI_WRITE_MEMORY = 3, BMI_EXECUTE = 4,
                   BMI_SET_APP_START = 5, BMI_READ_SOC_REGISTER = 6, BMI_WRITE_SOC_REGISTER = 7,
                   BMI_LZ_STREAM_START = 13, BMI_LZ_DATA = 14;
constexpr uint32_t BMI_MAX_DATA_SIZE = 256;

// Stage 5: firmware upload (core.c, hw.c; values for qca9377 hw1.1 / qca6174_regs)
constexpr uint32_t QCA9377_HW_1_1_DEV_VERSION = 0x05020001;
constexpr uint32_t PATCH_LOAD_ADDR   = 0x1234;      // QCA9377_HW_1_0_PATCH_LOAD_ADDR
constexpr uint32_t OTP_EXE_PARAM     = 0;
constexpr uint32_t BOARD_DATA_SZ     = 8124;        // QCA9377_BOARD_DATA_SZ
constexpr uint32_t BOARD_EXT_DATA_SZ = 0;
constexpr uint32_t HTC_PROTOCOL_VERSION = 0x0002;   // wmi.h
constexpr uint32_t DEVICE_ID         = 0x0042;
constexpr uint32_t TARGET_CPU_FREQ   = 176000000;
// host_interest offsets (targaddrs.h)
constexpr uint32_t HI_APP_HOST_INTEREST = 0x00, HI_OPTION_FLAG = 0x10, HI_SERIAL_ENABLE = 0x14,
                   HI_BE = 0x44, HI_BOARD_DATA = 0x54, HI_BOARD_DATA_INITIALIZED = 0x58,
                   HI_BOARD_EXT_DATA = 0xac, HI_BOARD_EXT_DATA_CONFIG = 0xb0,
                   HI_PWR_MGMT_PARAMS_EXT = 0xbc, HI_FW_SWAP = 0x104;
constexpr uint32_t HI_OPTION_NUM_DEV_SHIFT = 9, HI_OPTION_FW_MODE_AP = 2, HI_OPTION_FW_MODE_SHIFT = 12,
                   HI_OPTION_MAC_ADDR_METHOD_SHIFT = 3;
// Diag-CE firmware download (hw.c ath10k_hw_diag_fast_download)
constexpr uint32_t SGMT_MAGIC = 0x544d4753;          // "SGMT"
constexpr uint32_t SGMT_DONE = 0xffffffff, SGMT_BDDATA = 0xfffffffe, SGMT_BEGINADDR = 0xfffffffd, SGMT_EXEC = 0xfffffffc;
constexpr uint32_t DRAM_BASE = 0x00400000;
constexpr uint32_t REGION_LIMIT = 0x100000;
constexpr uint32_t FW_RAM_CONFIG = SOC_CORE_BASE + 0x18;   // CPU_ADDR_MSB
// PLL setup through BMI (hw.c ath10k_hw_qca6174_enable_pll_clock); target SoC addresses
constexpr uint32_t T_RTC_SOC = 0x800, T_RTC_WMAC = 0x1000;
constexpr uint32_t EFUSE_OFF = 0x32c, BB_PLL_CONFIG_OFF = 0x2f4, WLAN_PLL_SETTLE_OFF = 0x18,
                   SOC_CORE_CLK_CTRL_OFF = 0x114, WLAN_PLL_CONTROL_OFF = 0x14, RTC_SYNC_STATUS_OFF = 0x244,
                   SOC_CPU_CLOCK_OFF = 0x20;
constexpr uint32_t CPU_PLL_INIT_ADDR = 0x00404020, CPU_SPEED_ADDR = 0x00404024, CORE_CLK_DIV_ADDR = 0x00404028;
struct ClkParams { uint32_t div, rnfrac, settle, refdiv, outdiv; };
// Stage 6: HTC + WMI (htc.h, wmi-tlv.h, hw.h TARGET_TLV_*)
constexpr uint32_t HTC_EP_COUNT = 8;
constexpr uint32_t HTC_RX_PIPES = 2, HTC_RX_PER_PIPE = 16, HTC_RX_BUF_LEN = 2048;
constexpr uint16_t SVC_RSVD_CTRL = 0x0001, SVC_WMI_CONTROL = 0x0100, SVC_HTT_DATA = 0x0300;
constexpr uint32_t WMI_TLV_INIT_CMDID = 0x1;
constexpr uint32_t WMI_TLV_SERVICE_READY_EVENTID = 0x1, WMI_TLV_READY_EVENTID = 0x2;
constexpr uint16_t TLV_TAG_ARRAY_UINT32 = 16, TLV_TAG_ARRAY_STRUCT = 18,
                   TLV_TAG_SERVICE_READY_EVENT = 32, TLV_TAG_HAL_REG_CAPABILITIES = 33,
                   TLV_TAG_WLAN_HOST_MEM_REQ = 34, TLV_TAG_READY_EVENT = 35,
                   TLV_TAG_INIT_CMD = 74, TLV_TAG_RESOURCE_CONFIG = 75, TLV_TAG_WLAN_HOST_MEMORY_CHUNK = 76;
constexpr uint32_t WMI_MAX_MEM_REQS = 16;
// Stage 7: scanning (wmi-tlv.h enums, computed)
constexpr uint32_t WMI_TLV_PDEV_SET_REGDOMAIN_CMDID = 0x4001, WMI_TLV_SCAN_CHAN_LIST_CMDID = 0x3003,
                   WMI_TLV_VDEV_CREATE_CMDID = 0x5001, WMI_TLV_START_SCAN_CMDID = 0x3001;
constexpr uint32_t WMI_TLV_SCAN_EVENTID = 0x3001, WMI_TLV_MGMT_RX_EVENTID = 0x7001;
constexpr uint16_t TLV_TAG_ARRAY_BYTE = 17, TLV_TAG_ARRAY_FIXED_STRUCT = 19, TLV_TAG_SCAN_EVENT = 36,
                   TLV_TAG_MGMT_RX_HDR = 44, TLV_TAG_START_SCAN_CMD = 77, TLV_TAG_SCAN_CHAN_LIST_CMD = 79,
                   TLV_TAG_CHANNEL = 80, TLV_TAG_PDEV_SET_REGDOMAIN_CMD = 81, TLV_TAG_VDEV_CREATE_CMD = 86;
constexpr uint32_t SCAN_MAX_BSS = 48;
constexpr uint32_t WMI_TLV_VDEV_START_REQUEST_CMDID = 0x5003, WMI_TLV_PEER_CREATE_CMDID = 0x6001, WMI_TLV_PDEV_SET_PARAM_CMDID = 0x4003,
                   WMI_TLV_VDEV_START_RESP_EVENTID = 0x5001, WMI_TLV_PEER_STA_KICKOUT_EVENTID = 0x6001;
constexpr uint32_t WMI_TLV_PEER_ASSOC_CMDID = 0x6005, WMI_TLV_PEER_DELETE_CMDID = 0x6002, WMI_TLV_VDEV_UP_CMDID = 0x5005,
                   WMI_TLV_VDEV_STOP_CMDID = 0x5006, WMI_TLV_VDEV_DOWN_CMDID = 0x5007;
constexpr uint16_t TLV_TAG_PEER_ASSOC_COMPLETE_CMD = 101, TLV_TAG_VHT_RATE_SET = 102, TLV_TAG_VDEV_UP_CMD = 92,
                   TLV_TAG_VDEV_STOP_CMD = 93, TLV_TAG_VDEV_DOWN_CMD = 94, TLV_TAG_PEER_DELETE_CMD = 98;
constexpr uint32_t TX_SLOTS = 256, TXQ_LEN = 64;
constexpr uint32_t WMI_TLV_VDEV_INSTALL_KEY_CMDID = 0x5009, WMI_TLV_PEER_SET_PARAM_CMDID = 0x6004;
constexpr uint16_t TLV_TAG_VDEV_INSTALL_KEY_CMD = 96, TLV_TAG_PEER_SET_PARAM_CMD = 100;
constexpr uint16_t TLV_TAG_VDEV_START_REQUEST_CMD = 88, TLV_TAG_VDEV_START_RESPONSE_EVENT = 40,
                   TLV_TAG_PEER_CREATE_CMD = 97;
constexpr uint32_t WMI_TLV_VDEV_DELETE_CMDID = 0x5002, WMI_TLV_ECHO_CMDID = 0x1d001, WMI_TLV_ECHO_EVENTID = 0x1d001;
constexpr uint16_t TLV_TAG_VDEV_DELETE_CMD = 87, TLV_TAG_ECHO_CMD = 149;
// HTT receive ring (htt.h / htt_rx.c, QCA9377: 32-bit paddrs, full rx reorder, qca988x rx descriptor)
constexpr uint32_t HTT_RING_SIZE = 1024, HTT_RING_FILL = HTT_RING_SIZE / 2 - 1;   // Linux keeps the ring half empty
constexpr uint32_t HTT_BUF_SIZE = 2048, HTT_BUFS_PER_CHUNK = 32, HTT_CHUNKS = 16;   // 512 buffers in 64 KB chunks
constexpr uint32_t HTT_NUM_BUFS = HTT_BUFS_PER_CHUNK * HTT_CHUNKS;
constexpr uint32_t RXD_ATTENTION = 4, RXD_PPDU_START = 84, RXD_HDR_STATUS = 236, RXD_PAYLOAD = 300;  // bytes

constexpr uint32_t TLV_NUM_VDEVS = 4, TLV_NUM_PEERS = 33;
constexpr ClkParams QCA6174_CLK[7] = {
    { 0x0e, 0x2aaa8, 2400, 0, 1 }, { 0x24, 0x2aaa8,  960, 0, 1 }, { 0x1d, 0x15551, 1200, 0, 1 },
    { 0x1b, 0x04ec4, 1300, 0, 1 }, { 0x12, 0x34b49, 1870, 0, 1 }, { 0x12, 0x15551, 1920, 0, 1 },
    { 0x12, 0x26665, 2000, 0, 1 },
};
}

// Descriptor shared with the chip: 32-bit address, length, flags.
struct __attribute__((packed)) CeDesc {
    uint32_t addr;
    uint16_t nbytes;
    uint16_t flags;
};

// A physically contiguous, 32-bit-addressable buffer the chip can DMA to/from.
struct DmaBuffer {
    IOBufferMemoryDescriptor *md = nullptr;
    IODMACommand *cmd = nullptr;
    void    *virt = nullptr;
    uint32_t bus = 0;
    size_t   len = 0;
};

struct CeRing {
    DmaBuffer buf;
    volatile CeDesc *desc = nullptr;
    uint32_t nentries = 0, mask = 0;
    uint32_t swIndex = 0, writeIndex = 0, hwIndex = 0;
};

struct CePipe {
    CeRing src, dst;
};

class AtherosWifiNet;

class AtherosWifi : public IOService {
    OSDeclareDefaultStructors(AtherosWifi)

    IOPCIDevice  *pci = nullptr;
    IOMemoryMap  *map = nullptr;
    volatile uint8_t *mem = nullptr;
    IOByteCount   memLen = 0;

    uint32_t read32(uint32_t off)            { return OSReadLittleInt32(mem, off); }
    void     write32(uint32_t off, uint32_t v) { OSWriteLittleInt32(mem, off, v); }
    bool     wake();
    void     disableAndClearIntx();
    void     maskMsiFw();
    bool     coldReset();
    void     dumpPciState(const char *tag);
    void     dumpRegs(const char *tag);
    void     dumpCe(const char *tag);
    uint32_t waitForTargetInit(bool *ok, const char *tag);
    void     warmResetCpu();
    void     ceDeinitAll();
    void     ceDisableInterrupts();

    // Copy engines (CopyEngine.cpp)
    CePipe   pipes[ath::CE_COUNT];
    DmaBuffer diagBuf;
    bool     dmaAlloc(DmaBuffer &b, size_t len);
    void     dmaFree(DmaBuffer &b);
    bool     ceAllocAll();
    void     ceFreeAll();
    void     ceInitAll();
    uint32_t ceBase(uint32_t ce) { return ath::CE0_BASE + ce * ath::CE_STRIDE; }
    uint32_t targCpuToCeAddr(uint32_t addr);
    int      diagTransfer(uint32_t srcAddr, uint32_t dstAddr, uint32_t n);
    int      diagReadMem(uint32_t addr, void *out, uint32_t nbytes);
    int      diagWrite32(uint32_t addr, uint32_t value);
    int      diagWriteMem(uint32_t addr, const void *data, uint32_t nbytes);

    // Generic CE ring operations
    bool     ceSend(uint32_t ce, uint32_t bus, uint32_t n, uint16_t flags);
    bool     cePostRecv(uint32_t ce, uint32_t bus);
    bool     ceSendDone(uint32_t ce);
    uint32_t  ceSendFree(uint32_t ce);
    uint32_t  ceReapSend(uint32_t ce);
    bool     ceRecvDone(uint32_t ce, uint32_t *nbytes);
    bool     ceRecvDoneBuf(uint32_t ce, uint32_t *nbytes, uint32_t *bus);

    // Boot loader (Bmi.cpp)
    DmaBuffer bmiReq, bmiResp;
    int      initConfig();
    void     wakeTargetCpu();
    int      bmiExchange(const void *req, uint32_t reqLen, void *resp, uint32_t *respLen);
    int      bmiGetTargetInfo(uint32_t *version, uint32_t *type);
    int      bmiDone();
    int      bmiReadMemory(uint32_t addr, void *buf, uint32_t len);
    int      bmiWriteMemory(uint32_t addr, const void *buf, uint32_t len);
    int      bmiRead32(uint32_t hiOff, uint32_t *v);
    int      bmiWrite32(uint32_t hiOff, uint32_t v);
    int      bmiReadSocReg(uint32_t addr, uint32_t *v);
    int      bmiWriteSocReg(uint32_t addr, uint32_t v);
    int      bmiExecute(uint32_t addr, uint32_t param, uint32_t *result);
    int      bmiSetStart(uint32_t addr);
    int      bmiLzStreamStart(uint32_t addr);
    int      bmiLzData(const void *buf, uint32_t len);
    int      bmiFastDownload(uint32_t addr, const void *buf, uint32_t len);

    // Firmware upload (Firmware.cpp)
    struct FwFile { const uint8_t *otp = nullptr, *image = nullptr; uint32_t otpLen = 0, imageLen = 0;
                    uint32_t features = 0, wmiOp = 0, htcOp = 0; char version[64] = {}; };
    int      parseFirmware(FwFile &fw);
    int      findBoardData(const uint8_t **data, uint32_t *len, char *name, size_t nameLen);
    int      configureTarget();
    int      enablePllClock();
    int      downloadBoardData(const uint8_t *data, uint32_t len);
    int      diagSegmentDownload(const uint8_t *buf, uint32_t addr, uint32_t len);
    int      diagFastDownload(const uint8_t *buf, uint32_t len);
    int      bootFirmware();
    uint8_t  htcReadyMsg[64] = {};
    uint32_t htcReadyLen = 0;

    // HTC + WMI (Htc.cpp)
    struct HtcEp { uint16_t svc = 0, maxMsg = 0; uint8_t ulPipe = 0, dlPipe = 0, seq = 0; bool creditFlow = false; int credits = 0; };
    struct MemReq { uint32_t reqId, unitSize, unitInfo, numUnits; };
    HtcEp    eps[ath::HTC_EP_COUNT];
    DmaBuffer rxBufs[ath::HTC_RX_PIPES][ath::HTC_RX_PER_PIPE];
    DmaBuffer txBufs[2];                                    // CE0 (HTC control), CE3 (WMI)
    DmaBuffer memChunks[ath::WMI_MAX_MEM_REQS];
    uint32_t memChunkReq[ath::WMI_MAX_MEM_REQS] = {};
    uint32_t numMemChunks = 0;
    uint8_t  htcTotalCredits = 0, wmiEid = 0;
    uint16_t htcCreditSize = 0;
    uint8_t  ctlResp[256] = {};
    uint32_t ctlRespLen = 0;
    volatile bool ctlRespReady = false;
    struct { uint32_t rx, tx, bad, ctl, other, lastOtherEid, creditsBack, unknownBuf; } htcStats = {};
    struct { uint32_t events, nIds, ids[16]; } wmiStats = {};
    struct { bool done; int err; uint32_t fwBuild, abi[6], phyCap, numRfChains, htCap, vhtCap, numMemReqs, eepromRd;
             bool rxFullReorder; uint32_t nReqs; MemReq reqs[ath::WMI_MAX_MEM_REQS]; } svcReady = {};
    struct { bool done; uint32_t swVersion, abiVersion, status; uint8_t mac[6]; } readyEv = {};
    uint8_t  svcRaw[1024] = {}; uint32_t svcRawLen = 0;     // diagnostics: raw SERVICE_READY payload
    uint8_t  initRaw[512] = {}; uint32_t initRawLen = 0;    // diagnostics: WMI INIT body as sent
    struct { uint32_t tag, ms, ptr, fwInd; } failLog[16] = {}; uint32_t failLogN = 0;
    void     logFailPtr(uint32_t tag, uint32_t ms);
    bool     htcAllocBuffers();
    void     htcFreeBuffers();
    bool     htcPostRx();
    uint32_t htcPoll();
    void     htcRx(const uint8_t *d, uint32_t n);
    int      htcSend(uint8_t eid, const uint8_t *payload, uint32_t len);
    int      htcConnect(uint16_t svc);
    int      htcSetupComplete();
    int      wmiSend(uint32_t cmdId, const uint8_t *body, uint32_t len);
    void     wmiRx(const uint8_t *d, uint32_t n);
    void     wmiServiceReady(const uint8_t *d, uint32_t n);
    void     wmiReady(const uint8_t *d, uint32_t n);
    int      wmiAllocHostMem();
    int      wmiInit();
    int      startWmi(const uint8_t *readyMsg, uint32_t readyLen);
    void     publishHtcStats();
    uint8_t  wmiScratch[2048] = {};                         // command build buffer (too big for the stack)
    uint8_t  wmiTxBuf[2048] = {};

    // Scanning (Scan.cpp)
    struct ScanBss { uint8_t bssid[6]; char ssid[33]; uint8_t ssidLen; uint32_t chan; int rssi; uint32_t seen;
                     uint16_t capInfo, bcnInt; uint8_t rsn[64]; uint8_t rsnLen; };
    struct { bool started, completed, startFailed; uint32_t events, lastType, lastReason, lastFreq, channels,
             mgmtRx, mgmtBad, mgmtErr, mgmtOther, beacons, nBss; ScanBss bss[ath::SCAN_MAX_BSS]; } scan = {};
    int      wmiSetRegdomain(uint16_t rd, uint16_t ctl2g, uint16_t ctl5g);
    int      wmiScanChanList();
    int      wmiVdevCreate(uint32_t vdevId);
    int      wmiStartScan(uint32_t vdevId, uint32_t scanId, uint32_t firstCh, uint32_t nCh, uint32_t dwellPassive);
    struct ChanInfo { uint8_t phase; uint16_t freq; uint8_t flags; int32_t nf; uint32_t rxClear, cycle, rxFrames; };
    ChanInfo chanInfo[128] = {};
    uint32_t nChanInfo = 0, chanInfoLen = 0, scanPhase = 1;
    void     wmiChanInfo(const uint8_t *d, uint32_t n);
    int      scanWait(uint32_t *startedMs);
    void     wmiScanEvent(const uint8_t *d, uint32_t n);
    void     wmiMgmtRx(const uint8_t *d, uint32_t n);
    int      runScan();

    // HTT (Htt.cpp)
    uint8_t   httEid = 0;
    DmaBuffer httChunks[ath::HTT_CHUNKS];
    DmaBuffer httRing, httIdx;
    uint32_t  httRingIdx = 0;
    struct { bool verReady; uint8_t verMajor, verMinor; uint32_t msgs, inOrd, msdus, offload, mgmt, notDone,
             badPaddr, posted, types[32]; } htt = {};
    bool      echoSeen = false;
    bool      httAlloc();
    void      httFree();
    void      httPostBuf(uint32_t bus);
    bool      httBufByBus(uint32_t bus, uint8_t **virt);
    void      httRx(const uint8_t *d, uint32_t n);
    void      httInOrd(const uint8_t *d, uint32_t n);
    int       httSetup();
    int       wmiVdevDelete(uint32_t vdevId);
    int       wmiBarrier();
    void      scanAddBss(const uint8_t *frame, uint32_t len, uint32_t chanHint, int rssi);
    bool      wmiChanListActive = false;                   // stage 8: non-radar channels may transmit
    // Connecting (Connect.cpp)
    DmaBuffer httTxHdr, httTxFrame;
    uint16_t  httTxId = 0, mgmtSeq = 0;
    struct { int target; uint32_t freq; bool vdevStartResp; uint32_t vdevStartStatus; bool peerMapped;
             uint16_t peerId; uint32_t txCompl, txOk, txNoAck, txDiscard, txOther, lastTxStatus, lastTxId;
             bool authResp; uint16_t authAlg, authSeq, authStatus; uint32_t authTries, mgmtToUs, deauthRx;
             uint16_t deauthReason;
             // stage 8b: association
             bool assocResp; uint16_t assocStatus, aid, apCap, apHtCap; uint8_t apAmpdu; bool apHt, apWmm;
             uint32_t assocTries, peerAssocResult, vdevUpResult, dataFrames, dataFcsErr, eapolFrames,
                      mgmtTxCompl, kickouts;
             uint8_t dataDump[4][72]; uint32_t nDataDump; uint8_t eapol[128]; uint32_t eapolLen; } conn = {};
    int       wmiPeerAssoc(const uint8_t *bssid, uint32_t freq);
    int       wmiVdevUp(uint32_t vdevId, uint32_t aid, const uint8_t *bssid);
    int       wmiVdevSimple(uint32_t cmdId, uint16_t tag, uint32_t vdevId);
    int       wmiPeerDelete(uint32_t vdevId, const uint8_t *mac);
    void      httMgmtTxCompl(const uint8_t *d, uint32_t n);
    void      connDataRx(const uint8_t *rxd, uint32_t len);
    uint32_t  buildAssocReq(uint8_t *f, uint32_t cap);
    int       wmiPdevSetParam(uint32_t param, uint32_t value);
    int       wmiVdevStart(uint32_t vdevId, uint32_t freq, uint32_t bcnInt);
    int       wmiPeerCreate(uint32_t vdevId, const uint8_t *mac);
    int       httTxMgmt(const uint8_t *frame, uint32_t len);
    void      httTxCompl(const uint8_t *d, uint32_t n);
    void      connMgmtRx(const uint8_t *frame, uint32_t len);
    void      wmiVdevStartResp(const uint8_t *d, uint32_t n);
    // Stage 8c: WPA2-PSK handshake and runtime control (Control.cpp)
    struct { uint8_t pmk[32], snonce[32], anonce[32], ptk[64]; bool havePtk, keysInstalled;
             uint64_t replay; bool replayValid; uint32_t msg1, msg3, micFail, badFrame, state, err;
             uint8_t pend[600]; uint32_t pendLen; bool pending; uint8_t ourRsn[24]; uint32_t ourRsnLen;
             int tx2, tx4; uint32_t tx2Status, tx4Status; int installPtk, installGtk, authorize;
             uint32_t gtkIdx, gtkLen; } wpa = {};
    struct { bool connected; uint32_t dataAfterKeys, nEtype; uint16_t etype[8]; uint32_t etypeCount[8];
             int lastConnect; } link = {};
    IOLock   *cmdLock = nullptr;
    IOTimerEventSource *pollTimer = nullptr;
    uint32_t  nextScanId = 2;
    bool      ctlReady = false;
    int       connectTo(int target, const uint8_t *pmk, const uint8_t *snonce);
    void      disconnectNow();
    void      publishConn();
    int       wpaHandshake();
    void      wpaProcess(const uint8_t *e, uint32_t n);
    int       eapolSend(const uint8_t *e, uint32_t n, uint32_t *status);
    int       wmiInstallKey(const uint8_t *mac, uint32_t idx, uint32_t flags, const uint8_t *key, uint32_t keyLen);
    int       wmiPeerSetParam(const uint8_t *mac, uint32_t param, uint32_t value);
    int       rescan();
    uint32_t  formatScanList(char *out, uint32_t cap);
    void      publishScanList();
    static void pollTimerFired(OSObject *owner, IOTimerEventSource *src);
    // Remembered network for automatic reconnects (cleared by "disconnect").
    struct { bool have; char ssid[33]; uint32_t sl; uint8_t pmk[32]; } saved = {};
    volatile bool reconnecting = false;
    struct { uint32_t drops, kickouts, deauths, lastReason, reconnects, reconnectFails, retries; } drop = {};
    int       joinSaved(const uint8_t *snonce);
    static void reconnectThread(void *arg, wait_result_t w);
    // Sleep / wake (Power.cpp)
    bool      powered = false, pmJoined = false;
    volatile bool txWoke = false;                          // netOutput saw traffic: poll fast again
    uint32_t  idleTicks = 0;
    volatile bool paused = false;
    volatile bool txStalled = false;                       // macOS is holding packets for us                          // 'atherosctl pause' power test
    uint16_t  savedLinkCtl = 0;                            // PCIe link control before bring-up (ASPM bits)
    volatile uint32_t pmGen = 0, activeGen = 0;            // power-change generation / the wake thread's
    volatile bool pmBusy = false;                          // a wake restart is running
    bool      aborting() const { return pmBusy && (!powered || pmGen != activeGen); }
    struct { uint32_t sleeps, wakes, wakeFail, rejoins, skippedWakes, aborted, sleepNoLock; int lastWake, lastRejoin; } pm = {};
    bool      pmQuickTx = false;                         // send without waiting for the tx completion
    int       chipStart(bool first);
    void      pmSetup();
    void      pmSleep();
    void      resetSoftState();
    static void wakeThread(void *arg, wait_result_t w);
    // Stage 8d: network interface (Net.cpp)
    AtherosWifiNet *net = nullptr;
    DmaBuffer txPool, txDesc;                              // 128 tx slots: frame (2048) + frags/descriptor (64)
    uint32_t  txNext = 0;
    struct { uint32_t txQueued, txSent, txDropped, txStalls, ceFull, txErr, rxDelivered, rxDropped, rxOwn, rxBad, dataCompl,
             dataOk, dataNoAck, dataDiscard, dataOther, linkChanges, txStall, txStale; } netStats = {};
    uint8_t   txBusy[ath::TX_SLOTS] = {};
    uint64_t  txSentAt[ath::TX_SLOTS] = {};
    uint32_t  txInFlight = 0;
    int       txFreeSlot();
    void      txComplete(uint32_t id);
    mbuf_t    txq[ath::TXQ_LEN] = {};
    uint32_t  txqHead = 0, txqTail = 0;
    IOSimpleLock *txqLock = nullptr;
    bool      netLinkUp = false, inTimerPoll = false;
    bool      netStart();
    void      netDrain();
    void      netRx(const uint8_t *p, uint32_t len, uint32_t hl);
    void      netUpdateLink();
    int       httTxSlot(const uint8_t *frame, uint32_t len, uint32_t tid, bool wait, uint32_t *status);
public:
    uint32_t  command(const char *in, uint32_t inLen, char *out, uint32_t outCap);
    UInt32    netOutput(mbuf_t m);
    const uint8_t *macAddr() const { return readyEv.mac; }
    IOReturn  setPowerState(unsigned long state, IOService *device) override;
    IOWorkLoop *getWorkLoop() const override { return workLoop ? workLoop : IOService::getWorkLoop(); }
private:

    // Interrupts (MSI). The filter only counts; nothing is scheduled.
    IOWorkLoop *workLoop = nullptr;
    IOFilterInterruptEventSource *irqSource = nullptr;
    volatile uint32_t irqCount = 0;
    volatile uint32_t irqLastFwInd = 0;
    int      msiIndex = -1;
    bool     setupMsi();
    void     teardownIrq();
    static bool irqFilter(OSObject *owner, IOFilterInterruptEventSource *src);
    static void irqAction(OSObject *owner, IOInterruptEventSource *src, int count) {}
    int      diagRead32(uint32_t addr, uint32_t *out);
    void     diagnoseFirmware(const char *tag);
    bool     warmReset();
    void     sleep();
    void     cleanup();

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
};
