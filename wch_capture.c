/*
 * wch_capture - cross-platform CLI for the WCH BLE Analyzer Pro
 */

/*
 *
 * Usage:
 *   wch_capture [OPTIONS]
 *
 * Options:
 *   -v            Verbose: print every packet to stdout
 *   -w FILE.pcap  Write captured packets to a PCAP file
 *   -p PHY        PHY mode: 1=1M (default), 2=2M, 3=CodedS8, 4=CodedS2
 *   -i ADDR       Initiator MAC filter  (e.g. AA:BB:CC:DD:EE:FF)
 *   -a ADDR       Advertiser MAC filter (e.g. AA:BB:CC:DD:EE:FF)
 *   -k KEY        LTK for decryption    (32 hex chars)
 *   -K PASSKEY    BLE pass key (6-digit decimal)
 *   -2            Custom 2.4G mode (default: BLE monitor)
 *   -c CHAN       2.4G channel 0-39     (default 37)
 *   -A AADDR      2.4G access address   (hex, e.g. 8E89BED6)
 *   -C CRCINIT    2.4G CRC init         (6 hex chars, e.g. 555555)
 *   -W WHITEN     2.4G whitening init   (hex byte)
 *   -h            Show this help
 *
 * Signals:
 *   SIGINT / SIGTERM   Stop capture and exit cleanly.
 *
 * PCAP output uses DLT_BLUETOOTH_LE_LL_WITH_PHDR (256), which Wireshark
 * decodes natively.  The pseudo-header is 10 bytes:
 *
 *   uint8_t  rf_channel          (0-39)
 *   int8_t   signal_power        (RSSI dBm, or 0x80 = invalid)
 *   int8_t   noise_power         (0x80 = invalid)
 *   uint8_t  access_address_offenses
 *   uint32_t reference_access_address (LE)
 *   uint16_t flags               (LE)
 *
 * Flags bit assignments (Wireshark packet-btle.h):
 *   bit 0: DEWHITENED      – data already de-whitened by hardware (MUST be 1)
 *   bit 1: SIGPOWER_VALID  – signal_power field is valid
 *   bit 2: NOISE_VALID     – noise_power field is valid
 *   bit 3: DECRYPTED       – payload was decrypted
 *   bit 4: REF_AA_VALID    – reference_access_address is valid
 *   bit 5: AA_OFFENSES_VALID
 *   bit 6: LE_PHYS_CODING_VALID
 *   bit 7: MIC_CHECKED_OK
 */

#include "wch_ble_analyzer.h"
#include "wch_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <signal.h>
#include <errno.h>

/* ── BLE channel → RF channel conversion ────────────────────────────────── */

/*
 * DLT_BLUETOOTH_LE_LL_WITH_PHDR rf_channel field is the PHYSICAL RF channel
 * index where 0 = 2402 MHz, 1 = 2404 MHz, ..., n = 2402+2n MHz.
 * This is NOT the same as the BLE logical channel index (0-39):
 *   BLE ch 37 → RF ch  0  (2402 MHz, advertising)
 *   BLE ch 38 → RF ch 12  (2426 MHz, advertising)
 *   BLE ch 39 → RF ch 39  (2480 MHz, advertising)
 *   BLE ch  0 → RF ch  1  (2404 MHz, data)
 *   BLE ch 1-10 → RF ch 2-11
 *   BLE ch 11-36 → RF ch 13-38
 */
static uint8_t ble_ch_to_rf_ch(uint8_t ch)
{
    if (ch == 37) return 0;
    if (ch == 38) return 12;
    if (ch == 39) return 39;
    if (ch <= 10) return ch + 1;
    return ch + 2;
}

/* ── PCAP file format ───────────────────────────────────────────────────── */

#define PCAP_MAGIC        0xa1b2c3d4u
#define PCAP_VERSION_MAJ  2
#define PCAP_VERSION_MIN  4
#define PCAP_SNAPLEN      65535
#define PCAP_DLT_BLE_LL_WITH_PHDR  256   /* Wireshark DLT for BLE LL + phdr */

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
} pcap_file_hdr_t;

typedef struct {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcap_rec_hdr_t;

/* DLT_BLUETOOTH_LE_LL_WITH_PHDR pseudo-header (10 bytes) */
typedef struct {
    uint8_t  rf_channel;
    int8_t   signal_power;
    int8_t   noise_power;
    uint8_t  access_address_offenses;
    uint32_t reference_access_address;
    uint16_t flags;
} ble_phdr_t;
#pragma pack(pop)

/* ── Globals ────────────────────────────────────────────────────────────── */

static volatile sig_atomic_t g_stop = 0;

static void sig_handler(int sig)
{
    (void)sig;
    g_stop = 1;
}

static FILE    *g_pcap_file   = NULL;
static bool     g_verbose     = false;
static uint64_t g_pkt_count   = 0;

/* ── PCAP helpers ───────────────────────────────────────────────────────── */

static bool pcap_open(const char *path)
{
    g_pcap_file = fopen(path, "wb");
    if (!g_pcap_file) {
        perror(path);
        return false;
    }

    pcap_file_hdr_t fh;
    memset(&fh, 0, sizeof(fh));
    fh.magic = PCAP_MAGIC;
    fh.version_major = PCAP_VERSION_MAJ;
    fh.version_minor = PCAP_VERSION_MIN;
    fh.snaplen = PCAP_SNAPLEN;
    fh.network = PCAP_DLT_BLE_LL_WITH_PHDR;
    fwrite(&fh, sizeof(fh), 1, g_pcap_file);
    fflush(g_pcap_file);
    return true;
}

static void pcap_write_packet(const wch_pkt_hdr_t *hdr,
                              const uint8_t       *pdu,
                              int                  pdu_len)
{
    if (!g_pcap_file)
        return;

    /*
     * Build the BLE LL pseudo-header.
     * DEWHITENED (0x0001) MUST be set: the CH582F hardware de-whitens all
     * received PDUs before sending them over USB.  Without this bit Wireshark
     * would try to re-apply whitening, producing garbled PDU type fields.
     * SIGPOWER_VALID (0x0002): RSSI from device is always valid.
     * REF_AA_VALID   (0x0010): reference_access_address is 0x8E89BED6 (adv AA).
     */
    uint16_t flags = 0x0001   /* DEWHITENED         */
                   | 0x0002   /* SIGPOWER_VALID     */
                   | 0x0010   /* REF_AA_VALID       */
                   | 0x0400   /* CHECKSUM_INSPECTED */
                   | 0x0800;  /* CHECKSUM_VALID     */

    ble_phdr_t ph;
    memset(&ph, 0, sizeof(ph));
    ph.rf_channel = ble_ch_to_rf_ch(hdr->channel_index);
    ph.signal_power = (int8_t)hdr->rssi;
    ph.noise_power = (int8_t)0x80; /* unknown */
    ph.reference_access_address = hdr->access_addr;
    ph.flags = flags;

    /*
     * Use wall-clock time for pcap timestamps so that packets from all three
     * MCUs have monotonically increasing, comparable timestamps.  The device's
     * own 32-bit μs clock (hdr->timestamp_us) is per-MCU-boot and cannot be
     * compared across devices without synchronisation.
     */
    uint32_t ts_sec;
    uint32_t ts_usec;
    wch_platform_wall_clock(&ts_sec, &ts_usec);

    /*
     * Per pcap-linktype(7) for LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (256),
     * the packet data after the 10-byte PHDR is:
     *   [Access Address 4 B] [BLE LL PDU 2+N B] [CRC 3 B]
     * Wireshark uses the Access Address to determine advertising vs. data
     * channel and routes to the correct dissector.
     */
    uint32_t aa_le = hdr->access_addr;  /* already LE uint32 */

    /*
     * CRC: The CH582F hardware validates and strips CRC bytes before USB
     * delivery — we never see the actual on-air CRC.  Write zeros so it's
     * obvious this isn't a real captured checksum, while CHECKSUM_INSPECTED
     * + CHECKSUM_VALID in the PHDR flags keeps Wireshark happy.
     */
    uint8_t  crc[3] = {0, 0, 0};

    uint32_t data_len = (uint32_t)(sizeof(ph) + 4 + pdu_len + 3);

    pcap_rec_hdr_t rh;
    rh.ts_sec = ts_sec;
    rh.ts_usec = ts_usec;
    rh.incl_len = data_len;
    rh.orig_len = data_len;

    fwrite(&rh,    sizeof(rh),  1, g_pcap_file);
    fwrite(&ph,    sizeof(ph),  1, g_pcap_file);
    fwrite(&aa_le, 4,           1, g_pcap_file);  /* access address */
    if (pdu && pdu_len > 0)
        fwrite(pdu, 1, pdu_len, g_pcap_file);     /* BLE LL PDU     */
    fwrite(crc, 3, 1, g_pcap_file);               /* CRC-24         */
    fflush(g_pcap_file);                          /* ensure each complete record hits disk */
}

/* ── Packet callback ────────────────────────────────────────────────────── */

static void on_packet(const wch_pkt_hdr_t *hdr,
                      const uint8_t       *pdu,
                      int                  pdu_len,
                      void                *ctx)
{
    (void)ctx;
    g_pkt_count++;

    if (g_verbose)
        wch_print_packet(hdr, pdu, pdu_len);

    pcap_write_packet(hdr, pdu, pdu_len);
}

/* ── MAC address parsing ─────────────────────────────────────────────────── */

static bool parse_mac(const char *str, uint8_t out[6])
{
    /* Accept "AA:BB:CC:DD:EE:FF" or "AABBCCDDEEFF" */
    unsigned v[6];
    if (sscanf(str, "%02x:%02x:%02x:%02x:%02x:%02x",
               &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) == 6 ||
        sscanf(str, "%02x%02x%02x%02x%02x%02x",
               &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) == 6) {
        /* Convert from display order (MSB first) to wire order (LSB first) */
        for (int i = 0; i < 6; i++)
            out[5 - i] = (uint8_t)v[i];
        return true;
    }
    return false;
}

static bool parse_ltk(const char *str, uint8_t out[16])
{
    if (strlen(str) != 32)
        return false;
    for (int i = 0; i < 16; i++) {
        unsigned v;
        if (sscanf(str + i * 2, "%02x", &v) != 1)
            return false;
        out[i] = (uint8_t)v;
    }
    return true;
}

/* ── Usage ───────────────────────────────────────────────────────────────── */

static void usage(const char *prog)
{
    fprintf(stderr,
        "WCH BLE Analyzer Pro cross-platform capture tool\n\n"
        "Usage: %s [OPTIONS]\n"
        "\n"
        "Options:\n"
        "  -v, --verbose Print packets to stdout\n"
        "  -w, --write F Write PCAP (DLT 256, BLE LL + phdr)\n"
        "  -p, --phy PHY PHY: 1=1M (default), 2=2M, 3=CodedS8, 4=CodedS2\n"
        "  -i ADDR       Reserved initiator MAC filter\n"
        "  -a ADDR       Reserved advertiser MAC filter\n"
        "  -k KEY        Reserved LTK, 32 hex chars\n"
        "  -K PASSKEY    Reserved BLE passkey\n"
        "  -2            Reserved custom 2.4G mode\n"
        "  -c, --channel Channel 0-39: 0=auto per MCU; 2.4G raw\n"
        "  -A AADDR      Reserved 2.4G access address\n"
        "  -C CRCINIT    Reserved 2.4G CRC init\n"
        "  -W WHITEN     Reserved 2.4G whitening init\n"
        "  -h, --help    Show this help\n"
        "\n"
        "Capture stops on SIGINT (Ctrl+C) or SIGTERM.\n",
        prog);
}

static bool parse_u32(const char *text, int base, uint32_t max_value,
                      uint32_t *result)
{
    char *end = NULL;
    unsigned long value;

    if (!text || !*text || *text == '-')
        return false;

    errno = 0;
    value = strtoul(text, &end, base);
    if (errno != 0 || !end || *end != '\0' || value > max_value)
        return false;

    *result = (uint32_t)value;
    return true;
}

static const char *option_value(int argc, char *argv[], int *index)
{
    if (*index + 1 >= argc) {
        fprintf(stderr, "Option %s requires a value.\n", argv[*index]);
        return NULL;
    }
    (*index)++;
    return argv[*index];
}

/* Returns 0 on success, 1 for --help, and -1 for invalid arguments. */
static int parse_options(int argc, char *argv[], wch_capture_config_t *cfg,
                         const char **pcap_path)
{
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *value;
        uint32_t parsed;

        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0)
            return 1;
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            g_verbose = true;
            continue;
        }
        if (strcmp(arg, "-2") == 0) {
            cfg->mode = MODE_CUSTOM_2G4;
            continue;
        }

        if (strcmp(arg, "-w") != 0 && strcmp(arg, "--write") != 0 &&
                strcmp(arg, "-p") != 0 && strcmp(arg, "--phy") != 0 &&
                strcmp(arg, "-i") != 0 && strcmp(arg, "-a") != 0 &&
                strcmp(arg, "-k") != 0 && strcmp(arg, "-K") != 0 &&
                strcmp(arg, "-c") != 0 && strcmp(arg, "--channel") != 0 &&
                strcmp(arg, "-A") != 0 && strcmp(arg, "-C") != 0 &&
                strcmp(arg, "-W") != 0) {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return -1;
        }

        value = option_value(argc, argv, &i);
        if (!value)
            return -1;

        if (strcmp(arg, "-w") == 0 || strcmp(arg, "--write") == 0) {
            *pcap_path = value;
        } else if (strcmp(arg, "-p") == 0 || strcmp(arg, "--phy") == 0) {
            if (!parse_u32(value, 10, PHY_CODED_S2, &parsed) ||
                    parsed < PHY_1M) {
                fprintf(stderr, "Invalid PHY: %s (expected 1-4)\n", value);
                return -1;
            }
            cfg->phy = (uint8_t)parsed;
        } else if (strcmp(arg, "-i") == 0) {
            if (!parse_mac(value, cfg->initiator_addr)) {
                fprintf(stderr, "Invalid initiator MAC: %s\n", value);
                return -1;
            }
        } else if (strcmp(arg, "-a") == 0) {
            if (!parse_mac(value, cfg->adv_addr)) {
                fprintf(stderr, "Invalid advertiser MAC: %s\n", value);
                return -1;
            }
        } else if (strcmp(arg, "-k") == 0) {
            if (!parse_ltk(value, cfg->ltk)) {
                fprintf(stderr, "Invalid LTK (need 32 hex chars): %s\n", value);
                return -1;
            }
        } else if (strcmp(arg, "-K") == 0) {
            if (!parse_u32(value, 10, 999999, &cfg->pass_key)) {
                fprintf(stderr, "Invalid BLE passkey: %s\n", value);
                return -1;
            }
        } else if (strcmp(arg, "-c") == 0 || strcmp(arg, "--channel") == 0) {
            if (!parse_u32(value, 10, 39, &parsed)) {
                fprintf(stderr, "Channel out of range (0-39): %s\n", value);
                return -1;
            }
            cfg->channel = (uint8_t)parsed;
            cfg->ble_channel = (uint8_t)parsed;
        } else if (strcmp(arg, "-A") == 0) {
            if (!parse_u32(value, 16, UINT32_MAX, &cfg->access_addr_24g)) {
                fprintf(stderr, "Invalid access address: %s\n", value);
                return -1;
            }
        } else if (strcmp(arg, "-C") == 0) {
            unsigned crc[3];
            if (strlen(value) != 6 ||
                    sscanf(value, "%02x%02x%02x",
                           &crc[0], &crc[1], &crc[2]) != 3) {
                fprintf(stderr, "Invalid CRC init (need 6 hex chars): %s\n",
                        value);
                return -1;
            }
            cfg->crc_init[0] = (uint8_t)crc[0];
            cfg->crc_init[1] = (uint8_t)crc[1];
            cfg->crc_init[2] = (uint8_t)crc[2];
        } else if (strcmp(arg, "-W") == 0) {
            if (!parse_u32(value, 16, UINT8_MAX, &parsed)) {
                fprintf(stderr, "Invalid whitening byte: %s\n", value);
                return -1;
            }
            cfg->whitening = (uint8_t)parsed;
        } else {
            fprintf(stderr, "Unknown option: %s\n", arg);
            return -1;
        }
    }
    return 0;
}

/* ── main ────────────────────────────────────────────────────────────────── */

int main(int argc, char *argv[])
{
    wch_capture_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mode = MODE_BLE_MONITOR;
    cfg.phy  = PHY_1M;

    const char *pcap_path = NULL;
    int options_result = parse_options(argc, argv, &cfg, &pcap_path);
    if (options_result != 0) {
        usage(argv[0]);
        return options_result > 0 ? 0 : 1;
    }

    if (!g_verbose && !pcap_path) {
        fprintf(stderr, "Nothing to do – use -v and/or -w FILE.pcap\n");
        usage(argv[0]);
        return 1;
    }

    if (!wch_platform_install_signal_handlers(sig_handler)) {
        fprintf(stderr, "Warning: could not install all signal handlers.\n");
    }

    /* Initialise libusb */
    libusb_context *ctx = NULL;
    int r = wch_init(&ctx);
    if (r != 0) {
        fprintf(stderr, "libusb_init: %s\n", libusb_error_name(r));
        return 1;
    }

    /* Find MCU devices */
    wch_device_t devs[MAX_MCU_DEVICES];
    int ndev = wch_find_devices(ctx, devs);
    if (ndev <= 0) {
        fprintf(stderr, "No WCH BLE Analyzer MCUs found "
                "(VID 0x%04X / PID 0x%04X).\n"
                "%s\n",
                WCH_VID, WCH_PID_BLE_MCU, wch_platform_access_hint());
        wch_exit(ctx);
        return 1;
    }
    fprintf(stderr, "Found %d MCU device(s).\n", ndev);

    /* Open all found devices */
    int opened = 0;
    for (int i = 0; i < ndev; i++) {
        r = wch_open_device(&devs[i]);
        if (r != 0) {
            fprintf(stderr, "open bus=%d addr=%d: %s\n",
                    devs[i].bus, devs[i].addr, libusb_error_name(r));
        } else {
            fprintf(stderr, "Opened bus=%d addr=%d\n",
                    devs[i].bus, devs[i].addr);
            opened++;
        }
    }
    if (opened == 0) {
        fprintf(stderr, "Could not open any device.\n");
        wch_exit(ctx);
        return 1;
    }

    /* Open PCAP output file */
    if (pcap_path && !pcap_open(pcap_path)) {
        for (int i = 0; i < ndev; i++)
            wch_close_device(&devs[i]);
        wch_exit(ctx);
        return 1;
    }

    /*
     * Send start command to all open devices.
     *
     * Channel assignment for BLE monitor mode:
     *   The hardware has 3 independent CH582F MCUs, one per BLE advertising
     *   channel (37 / 38 / 39).  Assign a different channel to each MCU so
     *   all three advertising channels are captured simultaneously.
     *   Confirmed by RE of BleAnalyzer64.exe (AA81 payload byte [2] = channel).
     */
    static const uint8_t adv_ch[3] = {37, 38, 39};

    for (int i = 0; i < ndev; i++) {
        if (!devs[i].is_open)
            continue;

        wch_capture_config_t dev_cfg = cfg;
        /* Auto-assign one adv channel per MCU unless user pinned a channel */
        if (cfg.mode == MODE_BLE_MONITOR && ndev > 1 && cfg.ble_channel == 0)
            dev_cfg.ble_channel = (i < 3) ? adv_ch[i] : 0;

        r = wch_start_capture(&devs[i], &dev_cfg);
        if (r != 0)
            fprintf(stderr, "start_capture bus=%d addr=%d: %s\n",
                    devs[i].bus, devs[i].addr, libusb_error_name(r));
        else if (cfg.mode == MODE_BLE_MONITOR)
            fprintf(stderr, "  MCU %d (bus=%d addr=%d): BLE ch%d\n",
                    i, devs[i].bus, devs[i].addr, dev_cfg.ble_channel ? dev_cfg.ble_channel : 37);
    }

    /* Allocate bulk read buffers – one per device */
    uint8_t *bufs[MAX_MCU_DEVICES] = {NULL};
    for (int i = 0; i < ndev; i++) {
        if (devs[i].is_open) {
            bufs[i] = malloc(BULK_TRANSFER_SIZE);
            if (!bufs[i]) {
                fprintf(stderr, "Out of memory\n");
                g_stop = 1;
                break;
            }
        }
    }

    fprintf(stderr, "Capturing… press Ctrl+C to stop.\n");

    /*
     * Main capture loop.
     *
     * Strategy: drain each MCU's USB buffer completely before moving on.
     * This prevents the artificial 1:1:1 channel ratio caused by reading
     * exactly one bulk transfer per MCU per loop iteration.
     *
     * DRAIN_POLL_MS: short timeout used to drain buffered packets quickly.
     *   Returning 0 (timeout) means the MCU's kernel buffer is empty.
     *
     * IDLE_WAIT_MS: longer timeout used when all MCUs are quiet to avoid
     *   busy-looping while still waking up promptly when traffic arrives.
     */
#define DRAIN_POLL_MS  5    /* quick drain: check for already-buffered data  */
#define IDLE_WAIT_MS   100  /* idle wait: block until traffic arrives (per MCU) */

    while (!g_stop) {
        bool any_data = false;

        /* Phase 1: drain each MCU until its buffer is empty */
        for (int i = 0; i < ndev && !g_stop; i++) {
            if (!devs[i].is_open || !bufs[i])
                continue;
            for (;;) {
                int n = wch_read_packets(&devs[i], bufs[i], on_packet, NULL,
                                         DRAIN_POLL_MS);
                if (n > 0) { any_data = true; continue; }
                break;  /* n == 0 → timeout, buffer empty */
            }
        }

        /* Phase 2: when all MCUs are idle, do a longer blocking wait
         * on each MCU to reduce CPU usage until traffic resumes. */
        if (!any_data && !g_stop) {
            for (int i = 0; i < ndev && !g_stop; i++) {
                if (!devs[i].is_open || !bufs[i])
                    continue;
                wch_read_packets(&devs[i], bufs[i], on_packet, NULL,
                                 IDLE_WAIT_MS);
            }
        }
    }

    /* Stop and clean up */
    fprintf(stderr, "\nStopping capture (%llu packets)…\n",
            (unsigned long long)g_pkt_count);

    for (int i = 0; i < ndev; i++) {
        if (!devs[i].is_open)
            continue;
        wch_stop_capture(&devs[i]);
        fprintf(stderr, "  bus=%d addr=%d: rx=%llu err=%llu\n",
                devs[i].bus, devs[i].addr,
                (unsigned long long)devs[i].rx_count,
                (unsigned long long)devs[i].err_count);
        wch_close_device(&devs[i]);
        free(bufs[i]);
    }

    if (g_pcap_file) {
        fflush(g_pcap_file);
        fclose(g_pcap_file);
        fprintf(stderr, "PCAP written to %s\n", pcap_path);
    }

    wch_exit(ctx);
    return 0;
}
