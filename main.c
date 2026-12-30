/*
 * E104-BT5040UA custom BLE sniffer firmware (clean-room, bare-metal nRF52840)
 *
 * Implements the Nordic nRF Sniffer UART protocol (v2 framed SLIP, 1 Mbaud, HW flow control)
 * with:
 *   - continuous advertising scan on channels 37/38/39 (own timed channel hopping)
 *   - software address filtered follow (advertising -> scan req/rsp -> connect)
 *   - data channel following with CSA#1 and CSA#2, 1M and 2M PHY, LL connection/channel-map/PHY
 *     update handling, supervision timeout and automatic fallback to advertisements
 *   - host commands: REQ_FOLLOW, REQ_SCAN_CONT, SET_TEMPORARY_KEY, PING_REQ,
 *     SWITCH_BAUD_RATE_REQ, SET_ADV_CHANNEL_HOP_SEQ, REQ_VERSION, REQ_TIMESTAMP, GO_IDLE
 *
 * This firmware is written from scratch; it does not contain code copied from the vendor
 * application or from Nordic's 4.1.1 firmware.
 */
#include "regs.h"
#include <stddef.h>

/* -------------------------------------------------------------------------- */
/* libc-free runtime helpers                                                   */
/* -------------------------------------------------------------------------- */
void *memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    while (n--) {
        *d++ = (uint8_t)c;
    }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) {
        while (n--) {
            *d++ = *s++;
        }
    } else {
        d += n;
        s += n;
        while (n--) {
            *--d = *--s;
        }
    }
    return dst;
}

/* Compiler/ARM EABI helper entry points */
void __aeabi_memcpy(void *dst, const void *src, size_t n) { (void)memcpy(dst, src, n); }
void __aeabi_memcpy4(void *dst, const void *src, size_t n) { (void)memcpy(dst, src, n); }
void __aeabi_memcpy8(void *dst, const void *src, size_t n) { (void)memcpy(dst, src, n); }
void __aeabi_memmove(void *dst, const void *src, size_t n) { (void)memmove(dst, src, n); }
void __aeabi_memset(void *dst, size_t n, int c) { (void)memset(dst, c, n); }
void __aeabi_memset4(void *dst, size_t n, int c) { (void)memset(dst, c, n); }
void __aeabi_memset8(void *dst, size_t n, int c) { (void)memset(dst, c, n); }
void __aeabi_memclr(void *dst, size_t n) { (void)memset(dst, 0, n); }
void __aeabi_memclr4(void *dst, size_t n) { (void)memset(dst, 0, n); }
void __aeabi_memclr8(void *dst, size_t n) { (void)memset(dst, 0, n); }

/* -------------------------------------------------------------------------- */
/* Tunables                                                                   */
/* -------------------------------------------------------------------------- */
#define OUR_PPM                 50U
#define LISTEN_TIMEOUT_US       5000UL     /* dwell per advertising channel */
#define REPORT_SLOT_SIZE        300U
#define REPORT_QDEPTH           64U
#define REPORT_QMASK            (REPORT_QDEPTH - 1U)
#define TX_RING_SIZE            32768U
#define TX_RING_MASK            (TX_RING_SIZE - 1U)
/* Keep TX DMA chunks small: uart_tx_start_next() refills the staging buffer
 * from inside UARTE0_IRQHandler.  With the 2-byte ping-pong RX buffers the
 * CPU has about 20 us at 1 Mbaud before an incoming byte overwrites the
 * previous one; a 64-byte refill copy can approach that budget when an ENDTX
 * interrupt coincides with a host command burst.  16 bytes keeps the refill
 * work a few microseconds. */
#define TX_CHUNK                16U
/* Raw RX bytes are staged in this ring from the UARTE ISR and parsed by the
 * main loop.  Decoupling the ISR from SLIP parsing keeps the per-byte ENDRX
 * handler well under one 1 Mbaud byte time (10 us). */
#define RX_RING_SIZE            512U
#define RX_RING_MASK            (RX_RING_SIZE - 1U)
#define CMD_QDEPTH              8U
/* Full host command frame capacity (6-byte frame header included).  274 B
 * is the largest command built by the host: REQ_TX_RAW with a 251-byte BLE
 * PDU payload (6 + 17 + 251).  Host frames with payload <=255 use proto-1
 * framing (single-byte payload length); larger frames use proto-2 host
 * framing (16-bit payload length) to match this buffer. */
#define CMD_QMAX                274U
#define SLIP_MAX                274U
#define EVENT_QDEPTH            8U
#define EVENT_QMASK             (EVENT_QDEPTH - 1U)
#define EVENT_PAYLOAD_LEN       32U

#define SLIP_START              0xABU
#define SLIP_END                0xBCU
#define SLIP_ESC                0xCDU
#define SLIP_ESC_START          0xACU
#define SLIP_ESC_END            0xBDU
#define SLIP_ESC_ESC            0xCEU

/* Host protocol IDs */
#define ID_REQ_FOLLOW           0x00U
#define ID_EVENT_FOLLOW         0x01U
#define ID_EVENT_ADV_PDU        0x02U
#define ID_EVENT_CONNECT        0x05U
#define ID_EVENT_DATA_PDU       0x06U
#define ID_REQ_SCAN_CONT        0x07U
#define ID_EVENT_DISCONNECT     0x09U
#define ID_PING_REQ             0x0DU
#define ID_PING_RESP            0x0EU
#define ID_SWITCH_BAUD_REQ      0x13U
#define ID_SWITCH_BAUD_RESP     0x14U
#define ID_SET_ADV_HOP_SEQ      0x17U
#define ID_REQ_VERSION          0x1BU
#define ID_RESP_VERSION         0x1CU
#define ID_REQ_TIMESTAMP        0x1DU
#define ID_RESP_TIMESTAMP       0x1EU

/* Clean-room AI/automation extension command IDs (outside Nordic's range). */
#define ID_REQ_CAPABILITIES     0x40U
#define ID_RESP_CAPABILITIES    0x41U
#define ID_REQ_STATUS           0x42U
#define ID_RESP_STATUS          0x43U
#define ID_REQ_STATS            0x44U
#define ID_RESP_STATS           0x45U
#define ID_RESET_STATS          0x46U
#define ID_RESP_RESET_STATS     0x47U
#define ID_SET_FILTER           0x48U
#define ID_RESP_FILTER          0x49U
#define ID_SET_CAPTURE_CFG      0x4AU
#define ID_RESP_CAPTURE_CFG     0x4BU
#define ID_EVENT_STATE          0x4CU
#define ID_REQ_SELFTEST         0x4DU
#define ID_RESP_SELFTEST        0x4EU

/* Active TX extension (CUSTOM-1.2). */
#define ID_REQ_TX_RAW           0x50U
#define ID_RESP_TX_RAW          0x51U
#define ID_REQ_SET_TX_POWER     0x52U
#define ID_RESP_SET_TX_POWER    0x53U
#define ID_REQ_TX_ABORT         0x54U
#define ID_RESP_TX_ABORT        0x55U
#define ID_REQ_CONN_INJECT      0x56U
#define ID_RESP_CONN_INJECT     0x57U
#define ID_REQ_TX_STATUS        0x58U
#define ID_RESP_TX_STATUS       0x59U

/* Multi-protocol extension (CUSTOM-1.3): IEEE 802.15.4 and ESB/proprietary. */
#define ID_REQ_PROTO_CFG        0x5AU
#define ID_RESP_PROTO_CFG       0x5BU
#define ID_REQ_154_TX           0x5CU
#define ID_RESP_154_TX          0x5DU
#define ID_REQ_ESB_TX           0x5EU
#define ID_RESP_ESB_TX          0x5FU
#define ID_EVENT_154            0x60U
#define ID_EVENT_ESB            0x62U

#define ID_GO_IDLE              0xFEU

/* Capability bitmap (ID_RESP_CAPABILITIES). */
#define FEAT_STATUS_QUERY       (1UL << 0)
#define FEAT_STATS_QUERY        (1UL << 1)
#define FEAT_FILTER_ADDR        (1UL << 2)
#define FEAT_FILTER_ADV_TYPE    (1UL << 3)
#define FEAT_FILTER_RSSI        (1UL << 4)
#define FEAT_CAPTURE_LIMIT      (1UL << 5)
#define FEAT_STATE_EVENTS       (1UL << 6)
#define FEAT_SELFTEST           (1UL << 7)
#define FEAT_WATCHDOG           (1UL << 8)
#define FEAT_LL_ENCRYPTION_DETECT (1UL << 9)
#define FEAT_DATA_PHY_2M        (1UL << 10)
#define FEAT_CSA1_CSA2          (1UL << 11)
#define FEAT_TX_RAW             (1UL << 12)
#define FEAT_TX_SCHED           (1UL << 13)
#define FEAT_CONN_INJECT        (1UL << 14)
#define FEAT_PROTO_154_RX       (1UL << 15)
#define FEAT_PROTO_154_TX       (1UL << 16)
#define FEAT_PROTO_ESB_RX       (1UL << 17)
#define FEAT_PROTO_ESB_TX       (1UL << 18)
#define FEAT_PROTO_CFG          (1UL << 19)
#define CAPABILITY_BITS         (FEAT_STATUS_QUERY | FEAT_STATS_QUERY | \
                                 FEAT_FILTER_ADDR | FEAT_FILTER_ADV_TYPE | \
                                 FEAT_FILTER_RSSI | FEAT_CAPTURE_LIMIT | \
                                 FEAT_STATE_EVENTS | FEAT_SELFTEST | \
                                 FEAT_WATCHDOG | FEAT_LL_ENCRYPTION_DETECT | \
                                 FEAT_DATA_PHY_2M | FEAT_CSA1_CSA2 | \
                                 FEAT_TX_RAW | FEAT_TX_SCHED | FEAT_CONN_INJECT | \
                                 FEAT_PROTO_154_RX | FEAT_PROTO_154_TX | \
                                 FEAT_PROTO_ESB_RX | FEAT_PROTO_ESB_TX | \
                                 FEAT_PROTO_CFG)

/* State event codes (ID_EVENT_STATE, 32-byte payload). */
#define EV_CONNECTED            1U
#define EV_DISCONNECTED         2U
#define EV_CAPTURE_LIMIT        3U
#define EV_TX_DONE              4U

/* Disconnect reason codes carried in EV_DISCONNECTED[1]. */
#define DISC_REASON_HOST        0U /* host switched mode / stopped / idle */
#define DISC_REASON_LL_TERM     1U /* LL_TERMINATE_IND observed */
#define DISC_REASON_TIMEOUT     2U /* supervision / connection event timeout */
#define DISC_REASON_LIMIT       3U /* capture packet limit reached */

/* Status flag bits (ID_RESP_STATUS[4..7]). */
#define STATUS_F_TARGET_KNOWN   (1UL << 0)
#define STATUS_F_CONN_ACTIVE    (1UL << 1)
#define STATUS_F_CONN_ENCRYPTED (1UL << 2)
#define STATUS_F_CSA2           (1UL << 3)
#define STATUS_F_LIMIT_ACTIVE   (1UL << 4)
#define STATUS_F_LIMIT_REACHED  (1UL << 5)
#define STATUS_F_EVENTS_ENABLED (1UL << 6)
#define STATUS_F_BAUD_460800    (1UL << 7)
#define STATUS_F_FILTER_ADDR    (1UL << 8)
#define STATUS_F_FILTER_TYPE    (1UL << 9)
#define STATUS_F_FILTER_RSSI    (1UL << 10)
#define STATUS_F_WDT_RUNNING    (1UL << 11)

/* Runtime statistics (ID_RESP_STATS, 16 x little-endian u32). */
static volatile uint32_t stat_total_air;
static volatile uint32_t stat_crc_ok;
static volatile uint32_t stat_crc_bad;
static volatile uint32_t stat_reports_accepted;
static volatile uint32_t stat_reports_sent;
static volatile uint32_t stat_reports_filtered;
static volatile uint32_t stat_report_queue_drops;
static volatile uint32_t stat_cmd_queue_drops;
static volatile uint32_t stat_slip_rx_overflows;
static volatile uint32_t stat_uart_errors;
static volatile uint32_t stat_connections_started;
static volatile uint32_t stat_connections_ended;
static volatile uint32_t stat_connection_timeouts;
static volatile uint32_t stat_ll_terminate;
static volatile uint32_t stat_state_event_drops;
static volatile uint32_t stat_capture_limit_hits;
static volatile uint32_t stat_tx_sent;
static volatile uint32_t stat_tx_failed;
static volatile uint32_t stat_tx_aborted;
static volatile uint32_t stat_tx_after_rx;
static volatile uint32_t stat_tx_conn_injected;

/* Keepalive/connection lifecycle and host capture configuration. */
static volatile uint32_t session_accepted;
static volatile uint32_t capture_limit;
static volatile uint8_t  capture_limit_reached;
static volatile uint8_t  capture_stop_pending;
static volatile uint8_t  state_events_enabled = 1U;
static volatile uint8_t  filter_flags; /* bit0 addr, bit1 adv type, bit2 RSSI */
static uint8_t           filter_addr_air[6];
static uint8_t           filter_addr_type = 2U; /* 0/1, 2 = any */
static uint16_t          filter_type_mask;
static int8_t            filter_rssi_min; /* dBm, e.g. -70; 0 = off */

/* Radio states */
enum {
    ST_IDLE = 0,
    ST_SCAN = 1,
    ST_SCAN_WAIT_REQ = 2,
    ST_SCAN_WAIT_RSP = 3,
    ST_FOLLOW_ADV = 4,
    ST_FOLLOW_WAIT_CONN = 5,
    ST_FOLLOW_WAIT_RSP = 6,
    ST_CONN_EVENT_WAIT = 7,
    ST_CONN_NEXT_PACKET = 8,
    /* Active TX states: radio is transmitting (or waiting for TIMER0 CC3
       to trigger TXEN) rather than receiving. */
    ST_TX_SCHEDULED = 9,
    ST_TX_AFTER_RX_ADV = 10,
    ST_CONN_TX_AFTER_RX = 11,
    ST_CONN_TX_ANCHOR = 12,
    /* Multi-protocol capture states (CUSTOM-1.3). */
    ST_154_RX = 13,
    ST_ESB_RX = 14
};

static int radio_state_is_tx(uint8_t st)
{
    return (st >= ST_TX_SCHEDULED && st <= ST_CONN_TX_ANCHOR) ? 1 : 0;
}

/* -------------------------------------------------------------------------- */
/* Forward declarations                                                       */
/* -------------------------------------------------------------------------- */
static void radio_irq_dispatch(uint32_t evmask, int has_end, int crc_ok, uint8_t rssi,
                               uint32_t cc0, uint32_t cc1);
static void uart_apply(uint32_t baud_reg);
static void start_scan_main(void);
static void start_follow_main(void);
static void host_handle_frame(const uint8_t *f, uint16_t len);
static uint32_t timer_now(void);
static void enqueue_state_event(uint8_t code, uint8_t reason);
static void tx_irq_complete(void);
static void conn_tx_complete_resume_rx(uint32_t cc1_end_raw);
static void adv_hop_and_listen(uint8_t st);
static void arm_154_listen(uint8_t ch);
static void arm_esb_listen(uint8_t ch);
static void proto_enqueue_report(uint8_t proto, uint8_t flags, uint8_t rssi,
                                 uint32_t cc1, const uint8_t *frame, uint8_t frame_len);

/* -------------------------------------------------------------------------- */
/* UART + SLIP                                                                */
/* -------------------------------------------------------------------------- */
/* Two 1-byte EasyDMA landing buffers used in ping-pong.  The nRF52840 UARTE
 * RXD.PTR/MAXCNT registers are double-buffered: UARTE0_IRQHandler reads the
 * buffer that just filled and queues it for the byte after next, while the
 * previously queued buffer receives the byte currently on the wire.  This
 * gives the CPU two byte times (20 us at 1 Mbaud) of slack per interrupt
 * instead of one. */
static volatile uint8_t  rx_dma_buf[2] __attribute__((aligned(4)));
static volatile uint8_t  rx_buf_idx;
static uint8_t           rx_ring[RX_RING_SIZE];
static volatile uint16_t rx_head, rx_tail;
static uint8_t           tx_ring[TX_RING_SIZE];
static volatile uint16_t tx_head, tx_tail;
static volatile uint8_t  tx_dma[2][TX_CHUNK] __attribute__((aligned(4)));
static volatile uint8_t  tx_dma_cur;
static volatile uint8_t  tx_active;
static uint8_t           slip_tx_tmp[600];
static uint32_t          current_baud = 1000000UL;
static volatile uint32_t pending_baud;
static volatile uint8_t  pending_baud_active;

static uint8_t           slip_rx_buf[SLIP_MAX];
static uint16_t          slip_rx_len;
static volatile uint8_t  slip_rx_in;
static volatile uint8_t  slip_rx_esc;
static volatile uint8_t  slip_rx_overflow;

static uint8_t           cmd_q[CMD_QDEPTH][CMD_QMAX];
static volatile uint16_t cmd_q_len[CMD_QDEPTH];
static volatile uint16_t cmd_wr, cmd_rd;

static void uart_tx_start_next(uint8_t buf_idx)
{
    uint16_t avail = (uint16_t)(tx_head - tx_tail);
    uint16_t chunk, i;

    if (avail == 0) {
        tx_active = 0;
        return;
    }
    if (avail > TX_CHUNK) {
        chunk = TX_CHUNK;
    } else {
        chunk = avail;
    }
    for (i = 0; i < chunk; i++) {
        tx_dma[buf_idx][i] = tx_ring[(uint16_t)(tx_tail + i) & TX_RING_MASK];
    }
    __asm volatile("dsb sy" ::: "memory");
    tx_tail = (uint16_t)(tx_tail + chunk);
    UARTE_TXD_PTR = (uint32_t)&tx_dma[buf_idx][0];
    UARTE_TXD_MAXCNT = chunk;
    tx_dma_cur = buf_idx;
    tx_active = 1;
    UARTE_EVENTS_ENDTX = 0;
    UARTE_TASKS_STARTTX = 1;
}

static int uart_slip_send_reserve(const uint8_t *data, uint16_t len, uint16_t reserve)
{
    uint16_t o = 0;
    uint16_t i;
    uint32_t free_space;
    uint32_t primask;

    if (len > 281U) {
        return 0;
    }
    slip_tx_tmp[o++] = SLIP_START;
    for (i = 0; i < len; i++) {
        uint8_t b = data[i];
        if (b == SLIP_START) {
            slip_tx_tmp[o++] = SLIP_ESC;
            slip_tx_tmp[o++] = SLIP_ESC_START;
        } else if (b == SLIP_END) {
            slip_tx_tmp[o++] = SLIP_ESC;
            slip_tx_tmp[o++] = SLIP_ESC_END;
        } else if (b == SLIP_ESC) {
            slip_tx_tmp[o++] = SLIP_ESC;
            slip_tx_tmp[o++] = SLIP_ESC_ESC;
        } else {
            slip_tx_tmp[o++] = b;
        }
    }
    slip_tx_tmp[o++] = SLIP_END;

    /* Check free space, copy the frame into the ring, and only then commit
     * tx_head — all without holding interrupts off during the copy. This
     * routine is only called from the main loop (single producer), and the TX
     * consumer only reads up to tx_head, so writing at/after tx_head without
     * advancing it yet is safe. Keeping the critical section tiny avoids
     * delaying the UARTE RX interrupt, which loses bytes at 1 Mbaud if it is
     * not serviced within 10 us (RXD.MAXCNT = 1). */
    primask = irq_lock();
    free_space = TX_RING_SIZE - (uint16_t)(tx_head - tx_tail);
    if ((uint32_t)o + (uint32_t)reserve > free_space) {
        irq_unlock(primask);
        return 0;
    }
    irq_unlock(primask);

    for (i = 0; i < o; i++) {
        tx_ring[(uint16_t)(tx_head + i) & TX_RING_MASK] = slip_tx_tmp[i];
    }

    primask = irq_lock();
    tx_head = (uint16_t)(tx_head + o);
    if (!tx_active) {
        uart_tx_start_next(0);
    }
    irq_unlock(primask);
    return 1;
}

static int uart_slip_send(const uint8_t *data, uint16_t len)
{
    return uart_slip_send_reserve(data, len, 0U);
}

static int uart_tx_is_idle(void)
{
    return (tx_active == 0) && (tx_head == tx_tail);
}

static void slip_rx_byte(uint8_t b)
{
    if (!slip_rx_in) {
        if (b == SLIP_START) {
            slip_rx_in = 1;
            slip_rx_len = 0;
            slip_rx_esc = 0;
            slip_rx_overflow = 0;
        }
        return;
    }
    if (slip_rx_esc) {
        uint8_t v;
        slip_rx_esc = 0;
        if (b == SLIP_ESC_START) {
            v = SLIP_START;
        } else if (b == SLIP_ESC_END) {
            v = SLIP_END;
        } else if (b == SLIP_ESC_ESC) {
            v = SLIP_ESC;
        } else {
            slip_rx_in = 0;
            stat_slip_rx_overflows++;
            return;
        }
        if (slip_rx_len < SLIP_MAX) {
            slip_rx_buf[slip_rx_len++] = v;
        } else {
            slip_rx_overflow = 1;
        }
        return;
    }
    if (b == SLIP_START) {
        slip_rx_len = 0;
        slip_rx_overflow = 0;
        return;
    }
    if (b == SLIP_ESC) {
        slip_rx_esc = 1;
        return;
    }
    if (b == SLIP_END) {
        slip_rx_in = 0;
        if (slip_rx_overflow) {
            stat_slip_rx_overflows++;
            return;
        }
        if (slip_rx_len >= 6) {
            uint16_t used = (uint16_t)(cmd_wr - cmd_rd);
            if (used < CMD_QDEPTH) {
                uint16_t idx = (uint16_t)(cmd_wr & (CMD_QDEPTH - 1U));
                uint16_t i;
                for (i = 0; i < slip_rx_len; i++) {
                    cmd_q[idx][i] = slip_rx_buf[i];
                }
                cmd_q_len[idx] = slip_rx_len;
                __asm volatile("" ::: "memory");
                cmd_wr = (uint16_t)(cmd_wr + 1);
            } else {
                stat_cmd_queue_drops++;
            }
        }
        return;
    }
    if (slip_rx_len < SLIP_MAX) {
        slip_rx_buf[slip_rx_len++] = b;
    } else {
        slip_rx_overflow = 1;
    }
}

static void uart_apply(uint32_t baud_reg)
{
    /* P0.05=RTS (out), P0.06=TXD (out), P0.07=CTS (in, pull-down fallback),
       P0.08=RXD (in, pull-up). PIN_CNF: dir bit0, input bit1 (1=disconnect),
       pull bits2..3 (1=pull-down, 3=pull-up). */
    PIN_CNF(5) = 0x00000003UL;
    PIN_CNF(6) = 0x00000003UL;
    PIN_CNF(7) = 0x00000004UL;
    PIN_CNF(8) = 0x0000000CUL;

    UARTE_ENABLE = 0;
    UARTE_PSEL_RTS = 5UL;
    UARTE_PSEL_TXD = 6UL;
    UARTE_PSEL_CTS = 7UL;
    UARTE_PSEL_RXD = 8UL;
    UARTE_CONFIG = 1UL;         /* HW flow control enabled */
    UARTE_BAUDRATE = baud_reg;
    UARTE_SHORTS = (1UL << 5);  /* ENDRX_STARTRX */

    rx_buf_idx = 0;
    UARTE_RXD_PTR = (uint32_t)&rx_dma_buf[0];
    UARTE_RXD_MAXCNT = 1UL;
    UARTE_TXD_PTR = (uint32_t)&tx_dma[0][0];
    UARTE_TXD_MAXCNT = 0UL;

    UARTE_EVENTS_ENDRX = 0;
    UARTE_EVENTS_ENDTX = 0;
    UARTE_EVENTS_ERROR = 0;
    UARTE_EVENTS_RXSTARTED = 0;
    UARTE_EVENTS_TXSTOPPED = 0;
    UARTE_ERRORSRC = 0xFFFFFFFFUL;

    UARTE_INTEN = 0;
    /* ENDRX | ENDTX | ERROR | RXSTARTED */
    UARTE_INTENSET = (1UL << 4) | (1UL << 8) | (1UL << 9) | (1UL << 19);

    NVIC_ICPR0 = (1UL << 2); /* drop any stale UARTE IRQ before starting RX */
    UARTE_ENABLE = UARTE_ENABLE_ON;
    UARTE_TASKS_STARTRX = 1;

    tx_active = 0;
    tx_dma_cur = 0;
    tx_head = 0;
    tx_tail = 0;

    rx_head = 0;
    rx_tail = 0;
    slip_rx_in = 0;
    slip_rx_len = 0;
    slip_rx_esc = 0;
    slip_rx_overflow = 0;
}

static void uart_apply_pending_baud_now(void)
{
    uint32_t primask;
    if (!pending_baud_active) {
        return;
    }
    primask = irq_lock();
    if (!pending_baud_active || !uart_tx_is_idle()) {
        irq_unlock(primask);
        return;
    }
    {
        uint32_t baud = pending_baud;
        uint32_t reg = (baud == 460800UL) ? UARTE_BAUD_460800 : UARTE_BAUD_1M;
        uint32_t t0;
        /* Let the final stop bit leave the wire before changing the rate.
         * Keep this short (a few bit times, not a busy-wait of hundreds of
         * microseconds): the host switches baud immediately after receiving
         * the response and may send its next command right away. */
        t0 = timer_now();
        while ((uint32_t)(timer_now() - t0) < 32UL) {
        }
        uart_apply(reg);
        current_baud = baud;
        pending_baud_active = 0;
    }
    irq_unlock(primask);
}

static void uart_rx_drain(void)
{
    while (rx_tail != rx_head) {
        uint8_t b = rx_ring[(uint16_t)(rx_tail & RX_RING_MASK)];
        rx_tail = (uint16_t)(rx_tail + 1U);
        slip_rx_byte(b);
    }
}

void UARTE0_IRQHandler(void)
{
    if (UARTE_EVENTS_ENDRX) {
        uint8_t b;
        UARTE_EVENTS_ENDRX = 0;
        b = rx_dma_buf[rx_buf_idx & 1U];
        rx_buf_idx++;
        if ((uint16_t)(rx_head - rx_tail) < RX_RING_SIZE) {
            rx_ring[(uint16_t)(rx_head & RX_RING_MASK)] = b;
            __asm volatile("" ::: "memory");
            rx_head = (uint16_t)(rx_head + 1U);
        } else {
            stat_slip_rx_overflows++;
        }
    }
    if (UARTE_EVENTS_RXSTARTED) {
        /* A STARTRX (either explicit or via the ENDRX_STARTRX short) has
         * just armed reception.  Queue the free landing buffer for the
         * byte after the one currently being received. */
        UARTE_EVENTS_RXSTARTED = 0;
        UARTE_RXD_PTR = (uint32_t)&rx_dma_buf[(rx_buf_idx ^ 1U) & 1U];
        UARTE_RXD_MAXCNT = 1UL;
    }
    if (UARTE_EVENTS_ENDTX) {
        UARTE_EVENTS_ENDTX = 0;
        if ((uint16_t)(tx_head - tx_tail) != 0) {
            uart_tx_start_next((uint8_t)(1U - tx_dma_cur));
        } else {
            tx_active = 0;
        }
    }
    if (UARTE_EVENTS_ERROR) {
        UARTE_EVENTS_ERROR = 0;
        UARTE_ERRORSRC = 0xFFFFFFFFUL;
        stat_uart_errors++;
        UARTE_EVENTS_ENDRX = 0;
        UARTE_EVENTS_RXSTARTED = 0;
        rx_buf_idx = 0;
        UARTE_RXD_PTR = (uint32_t)&rx_dma_buf[0];
        UARTE_RXD_MAXCNT = 1UL;
        UARTE_TASKS_STARTRX = 1;
    }
}

/* -------------------------------------------------------------------------- */
/* Report queue                                                               */
/* -------------------------------------------------------------------------- */
static uint8_t report_q[REPORT_QDEPTH][REPORT_SLOT_SIZE] __attribute__((aligned(4)));
static uint8_t discard_slot[REPORT_SLOT_SIZE] __attribute__((aligned(4)));
static volatile uint16_t report_head, report_tail;
static uint8_t *current_rx_base;
static volatile uint8_t current_rx_is_discard;
static uint16_t proto_counter;

static uint8_t bitrev8(uint8_t b);

static void arm_rx_buffer(void)
{
    uint16_t used = (uint16_t)(report_tail - report_head);
    if (used < REPORT_QDEPTH) {
        uint16_t idx = (uint16_t)(report_tail & REPORT_QMASK);
        current_rx_base = report_q[idx];
        current_rx_is_discard = 0;
    } else {
        current_rx_base = discard_slot;
        current_rx_is_discard = 1;
    }
    RADIO_PACKETPTR = (uint32_t)(current_rx_base + 20U);
}

static int enqueue_report(uint8_t flags, uint8_t channel, uint8_t rssi,
                          uint16_t event_counter, uint32_t delta,
                          const uint8_t aa[4])
{
    uint8_t *r;
    uint8_t len;
    uint16_t plen;

    if (capture_limit != 0U && session_accepted >= capture_limit) {
        return 0;
    }
    if (current_rx_is_discard) {
        stat_report_queue_drops++;
        return 0;
    }
    r = current_rx_base;
    len = r[21];
    plen = (uint16_t)len + 20U;

    r[0] = (uint8_t)(plen & 0xFFU);
    r[1] = (uint8_t)((plen >> 8) & 0xFFU);
    r[2] = 2U;
    r[3] = 0U;
    r[4] = 0U;
    r[5] = ID_EVENT_DATA_PDU; /* v2 protocol uses id 0x06 for all captured PDUs */
    r[6] = 10U;
    r[7] = flags;
    r[8] = channel;
    r[9] = rssi;
    r[10] = (uint8_t)(event_counter & 0xFFU);
    r[11] = (uint8_t)((event_counter >> 8) & 0xFFU);
    r[12] = (uint8_t)(delta & 0xFFU);
    r[13] = (uint8_t)((delta >> 8) & 0xFFU);
    r[14] = (uint8_t)((delta >> 16) & 0xFFU);
    r[15] = (uint8_t)((delta >> 24) & 0xFFU);
    r[16] = aa[0];
    r[17] = aa[1];
    r[18] = aa[2];
    r[19] = aa[3];
    /* Trailing on-air CRC field: original firmware reads RADIO->RXCRC,
       byte-swaps the 24-bit value and bit-reverses each octet (sub_1F72). */
    {
        uint32_t rx_crc = RADIO_RXCRC & 0xFFFFFFUL;
        r[(uint16_t)len + 23U] = bitrev8((uint8_t)((rx_crc >> 16) & 0xFFU));
        r[(uint16_t)len + 24U] = bitrev8((uint8_t)((rx_crc >> 8) & 0xFFU));
        r[(uint16_t)len + 25U] = bitrev8((uint8_t)(rx_crc & 0xFFU));
    }
    __asm volatile("" ::: "memory");
    report_tail = (uint16_t)(report_tail + 1U);
    stat_reports_accepted++;
    session_accepted++;
    if (capture_limit != 0U && session_accepted >= capture_limit) {
        capture_limit_reached = 1U;
        capture_stop_pending = 1U;
    }
    return 1;
}

static int send_device_frame(uint8_t id, const uint8_t *payload, uint16_t plen)
{
    uint8_t frame[176]; /* enough for 6 B header + 160 B proto report */
    uint16_t c;
    if (plen > (sizeof(frame) - 6U)) {
        return 0;
    }
    frame[0] = (uint8_t)(plen & 0xFFU);
    frame[1] = (uint8_t)((plen >> 8) & 0xFFU);
    frame[2] = 2U; /* protocol version 2 */
    c = proto_counter;
    frame[3] = (uint8_t)(c & 0xFFU);
    frame[4] = (uint8_t)((c >> 8) & 0xFFU);
    frame[5] = id;
    memcpy(frame + 6, payload, plen);
    if (uart_slip_send(frame, (uint16_t)(6U + plen))) {
        proto_counter = (uint16_t)(c + 1U);
        return 1;
    }
    return 0;
}

static int send_one_report(void)
{
    uint16_t idx;
    uint8_t *buf;
    uint8_t len;
    uint16_t plen;
    uint16_t c;

    if (report_head == report_tail) {
        return 0;
    }
    idx = (uint16_t)(report_head & REPORT_QMASK);
    buf = report_q[idx];
    len = buf[21];
    plen = (uint16_t)len + 20U;
    buf[0] = (uint8_t)(plen & 0xFFU);
    buf[1] = (uint8_t)((plen >> 8) & 0xFFU);
    buf[2] = 2U;
    c = proto_counter;
    buf[3] = (uint8_t)(c & 0xFFU);
    buf[4] = (uint8_t)((c >> 8) & 0xFFU);
    buf[5] = ID_EVENT_DATA_PDU;
    buf[6] = 10U;
    if (uart_slip_send_reserve(buf, (uint16_t)(6U + plen), 2048U)) {
        proto_counter = (uint16_t)(c + 1U);
        report_head = (uint16_t)(report_head + 1U);
        stat_reports_sent++;
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Timer / PPI / RADIO low-level helpers                                      */
/* -------------------------------------------------------------------------- */
static volatile uint8_t radio_state = ST_IDLE;
static uint8_t radio_current_phy = 1; /* 1 = 1M, 2 = 2M */
static uint8_t radio_channel = 37;
static uint8_t radio_mode_is_adv = 1;

/* Board/RF front-end control pins: original init (sub_2CB8 + table @0x5129)
   drives P0.13..P0.16 as outputs high before bringing up the radio. */
static void board_pins_init(void)
{
    static const uint8_t pins[4] = {13U, 14U, 15U, 16U};
    uint32_t i;
    for (i = 0; i < 4U; i++) {
        uint32_t mask = 1UL << pins[i];
        GPIO_DIRSET = mask;
        GPIO_OUTSET = mask;
    }
}

/* Original firmware drives P0.14 low while following a connection and
   restores it high during advertising scan/follow (board LED on DK layout). */
static void board_conn_indicator(int active)
{
    const uint32_t mask = 1UL << 14;
    if (active) {
        GPIO_OUTCLR = mask;
    } else {
        GPIO_OUTSET = mask;
    }
}

static void timer_init(void)
{
    TIMER0_TASKS_STOP = 1;
    TIMER0_TASKS_CLEAR = 1;
    TIMER0_MODE = 0;
    TIMER0_BITMODE = 3;
    TIMER0_PRESCALER = 4; /* 16 MHz / 16 = 1 MHz */
    TIMER0_SHORTS = 0;
    TIMER0_TASKS_START = 1;

    /* TIMER0 is used by the radio state machine (32-bit mode; only CC[0..3]
     * are usable). Give the generic wall-clock timer_now() its own dedicated
     * 32-bit timer so capturing does not touch any radio CC register. */
    TIMER1_TASKS_STOP = 1;
    TIMER1_TASKS_CLEAR = 1;
    TIMER1_MODE = 0;
    TIMER1_BITMODE = 3;
    TIMER1_PRESCALER = 4; /* 16 MHz / 16 = 1 MHz */
    TIMER1_SHORTS = 0;
    TIMER1_TASKS_START = 1;
}

static uint32_t timer_now(void)
{
    /* Old code used TIMER0 TASKS_CAPTURE(4)/CC(4); CC[4] is not a valid
     * capture register in 32-bit mode (only CC[0..3] exist), so timer_now()
     * always returned 0: selftest timer_advances failed, STATUS/event timer_us
     * was 0, radio listen timeouts never re-armed, and the 32 us baud-switch
     * wait in uart_apply_pending_baud_now() spun forever. TIMER1 CC[0] is a
     * plain 32-bit capture register and is always available. */
    TIMER1_TASKS_CAPTURE(0) = 1;
    return TIMER1_CC(0);
}

/* TIMER0-timeline "now" used to arm TIMER0 CC3 TX triggers. Capturing on
   CC0 is only safe when CC0 is free (scheduled raw TX / TX abort paths). */
static uint32_t timer0_now(void)
{
    TIMER0_TASKS_CAPTURE(0) = 1;
    return TIMER0_CC(0);
}

static void timer_set_cc(uint8_t idx, uint32_t val)
{
    /* Write CC before clearing the event so an old compare value that has
     * just elapsed cannot immediately reassert the event after the clear. */
    TIMER0_CC(idx) = val;
    TIMER0_EVENTS_COMPARE(idx) = 0;
}

static void timer_clear_compare_events(void)
{
    TIMER0_EVENTS_COMPARE(0) = 0;
    TIMER0_EVENTS_COMPARE(2) = 0;
    TIMER0_EVENTS_COMPARE(3) = 0;
}

static void ppi_init(void)
{
    PPI_CHEN = 0;
    PPI_CH_EEP(0) = PPI_EEP_RADIO_ADDRESS;
    PPI_CH_TEP(0) = PPI_TEP_TIMER0_CAPTURE0;
    PPI_CH_EEP(1) = PPI_EEP_RADIO_END;
    PPI_CH_TEP(1) = PPI_TEP_TIMER0_CAPTURE1;
    PPI_CH_EEP(2) = PPI_EEP_TIMER0_COMPARE2;
    PPI_CH_TEP(2) = PPI_TEP_RADIO_RXEN;
    PPI_CH_EEP(3) = PPI_EEP_TIMER0_COMPARE0;
    PPI_CH_TEP(3) = PPI_TEP_RADIO_DISABLE;
    PPI_CH_EEP(4) = PPI_EEP_TIMER0_COMPARE3;
    PPI_CH_TEP(4) = PPI_TEP_RADIO_TXEN;
    PPI_CH_EEP(5) = PPI_EEP_RADIO_DEVMISS;
    PPI_CH_TEP(5) = PPI_TEP_RADIO_DISABLE;
    /* Capture channels 0 and 1 are permanently enabled. */
    PPI_CHEN = (1UL << 0) | (1UL << 1);
}

static void ppi_enable_window(void)
{
    PPI_CHENCLR = (1UL << 3);
    PPI_CHENSET = (1UL << 2) | (1UL << 3);
}

static void ppi_enable_timeout_only(void)
{
    PPI_CHENCLR = (1UL << 2);
    PPI_CHENSET = (1UL << 3);
}

static void ppi_disable_timer_channels(void)
{
    PPI_CHENCLR = (1UL << 2) | (1UL << 3) | (1UL << 4);
}

static void ppi_enable_tx_trigger(void)
{
    PPI_CHENCLR = (1UL << 2) | (1UL << 3);
    PPI_CHENSET = (1UL << 4);
}

static void clear_radio_events(void)
{
    RADIO_EVENTS_READY = 0;
    RADIO_EVENTS_ADDRESS = 0;
    RADIO_EVENTS_PAYLOAD = 0;
    RADIO_EVENTS_END = 0;
    RADIO_EVENTS_DISABLED = 0;
    RADIO_EVENTS_DEVMATCH = 0;
    RADIO_EVENTS_DEVMISS = 0;
    RADIO_EVENTS_RSSIEND = 0;
    RADIO_EVENTS_BCMATCH = 0;
    RADIO_EVENTS_CRCOK = 0;
    RADIO_EVENTS_CRCERROR = 0;
    RADIO_EVENTS_TXREADY = 0;
    RADIO_EVENTS_RXREADY = 0;
    RADIO_EVENTS_PHYEND = 0;
}

static void radio_init(void)
{
    uint32_t v;
    RADIO_POWER = 1;
    v = RADIO_UNDOC_774;
    v = (v & 0xFEFFFFFEUL) | 0x01000000UL;
    RADIO_UNDOC_774 = v;
    RADIO_SHORTS = RADIO_SHORTS_BASE;
    RADIO_TXPOWER = 0;
    RADIO_TXADDRESS = 0;
    RADIO_RXADDRESSES = 1;
    clear_radio_events();
    RADIO_INTENCLR = 0xFFFFFFFFUL;
    RADIO_INTENSET = RADIO_INT_DISABLED;
}

static void radio_configure_adv(void)
{
    /* Advertising Access Address on air: D6 BE 89 8E */
    RADIO_MODE = 3;
    RADIO_PCNF0 = RADIO_PCNF0_ADV;
    RADIO_PCNF1 = RADIO_PCNF1_ADV;
    RADIO_BASE0 = 0x89BED600UL;
    RADIO_PREFIX0 = 0x0000008EUL;
    RADIO_CRCCNF = RADIO_CRCCNF_BLE;
    RADIO_CRCPOLY = RADIO_CRCPOLY_BLE;
    RADIO_CRCINIT = RADIO_CRCINIT_ADV;
    RADIO_TXADDRESS = 0;
    RADIO_RXADDRESSES = 1;
    RADIO_DACNF = 0;
    RADIO_SHORTS = RADIO_SHORTS_BASE;
    RADIO_MODECNF0 = 1; /* fast ramp-up */
    radio_current_phy = 1;
    radio_mode_is_adv = 1;
}

static void radio_set_channel(uint8_t ch)
{
    uint32_t freq;
    ch = (uint8_t)(ch % 40U);
    if (ch == 37U) {
        freq = 2UL;
    } else if (ch == 38U) {
        freq = 26UL;
    } else if (ch == 39U) {
        freq = 80UL;
    } else {
        freq = 2UL * ((uint32_t)ch + (ch > 10U ? 1UL : 0UL)) + 4UL;
    }
    RADIO_FREQUENCY = freq;
    RADIO_DATAWHITEIV = ch;
    radio_channel = ch;
}

static void radio_apply_data_phy(uint8_t phy)
{
    if (phy != 2U) {
        phy = 1U;
    }
    RADIO_MODE = (phy == 2U) ? 4UL : 3UL;
    RADIO_PCNF0 = (phy == 2U) ? RADIO_PCNF0_DATA_2M : RADIO_PCNF0_DATA_1M;
    RADIO_PCNF1 = RADIO_PCNF1_DATA;
    radio_current_phy = phy;
    radio_mode_is_adv = 0;
}

static void radio_data_setup(const uint8_t aa[4], uint32_t crcinit_reg, uint8_t phy)
{
    RADIO_BASE0 = ((uint32_t)aa[2] << 24) | ((uint32_t)aa[1] << 16) | ((uint32_t)aa[0] << 8);
    RADIO_PREFIX0 = (uint32_t)aa[3];
    RADIO_CRCCNF = RADIO_CRCCNF_BLE;
    RADIO_CRCPOLY = RADIO_CRCPOLY_BLE;
    RADIO_CRCINIT = crcinit_reg;
    RADIO_CRCPOLY = RADIO_CRCPOLY_BLE;
    RADIO_TXADDRESS = 0;
    RADIO_RXADDRESSES = 1;
    RADIO_DACNF = 0;
    RADIO_SHORTS = RADIO_SHORTS_BASE;
    RADIO_MODECNF0 = 1;
    radio_apply_data_phy(phy);
}

static void radio_stop_hw(void)
{
    if (RADIO_STATE != 0) {
        uint32_t saved_shorts = RADIO_SHORTS;
        RADIO_INTENCLR = RADIO_INT_DISABLED;
        RADIO_SHORTS = 0;
        RADIO_EVENTS_DISABLED = 0;
        RADIO_TASKS_DISABLE = 1;
        {
            uint32_t guard = 100000UL;
            while (RADIO_EVENTS_DISABLED == 0 && guard-- != 0UL) {
            }
        }
        RADIO_EVENTS_DISABLED = 0;
        RADIO_SHORTS = saved_shorts;
        RADIO_INTENSET = RADIO_INT_DISABLED;
    }
    clear_radio_events();
}


/* -------------------------------------------------------------------------- */
/* Advertising hop sequence and scan/follow                                   */
/* -------------------------------------------------------------------------- */
static uint8_t adv_hop_seq[3] = {37, 38, 39};
static uint8_t adv_hop_len = 3;
static uint8_t adv_channel = 37;
static uint8_t target_air[6];
static uint8_t target_known;
static uint8_t follow_only_adv;
static uint8_t follow_addr_type;
static uint8_t target_chsel_adv;
static uint8_t target_adv_hdr;
static uint32_t last_end_est;
static const uint8_t aa_adv[4] = {0xD6, 0xBE, 0x89, 0x8E};

static uint8_t adv_hop_next(void)
{
    uint8_t i;
    for (i = 0; i < adv_hop_len; i++) {
        if (adv_hop_seq[i] == adv_channel) {
            return adv_hop_seq[(uint8_t)((i + 1U) % adv_hop_len)];
        }
    }
    return adv_hop_seq[0];
}

static void arm_adv_listen(uint8_t st, uint32_t timeout_us)
{
    /* radio must be disabled and configured for advertising PHY */
    ppi_enable_timeout_only();
    arm_rx_buffer();
    timer_clear_compare_events();
    timer_set_cc(0, timer_now() + timeout_us);
    clear_radio_events();
    radio_state = st;
    RADIO_TASKS_RXEN = 1;
}

static void adv_hop_and_listen(uint8_t st)
{
    adv_channel = adv_hop_next();
    radio_set_channel(adv_channel);
    arm_adv_listen(st, LISTEN_TIMEOUT_US);
}

static void adv_schedule_window(uint32_t cc1_raw, uint8_t next_state)
{
    /* Open RX at CC1+95 us (ready well before T_IFS = 150 us). CC0 is only a
       no-response timeout: it must stay well past the end of a full CONNECT_IND
       (39 octets air time ~ 312 us, ending around CC1+461) or max SCAN_RSP
       (~CC1+520). SHORTS END_DISABLE already disables the radio at packet END.
       The old CC0 = CC1+196 cut the receiver off ~55 us into the packet. */
    arm_rx_buffer();
    timer_set_cc(2, cc1_raw + 95UL);
    timer_set_cc(0, cc1_raw + 800UL);
    ppi_enable_window();
    radio_state = next_state;
}

static int air_mac_eq(const uint8_t *a, const uint8_t *b);

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static int rssi_filter_passes(uint8_t raw)
{
    int16_t limit_raw;
    if ((filter_flags & 0x04U) == 0U || filter_rssi_min == 0) {
        return 1;
    }
    /* RADIO_RSSISAMPLE / host rawRSSI is positive magnitude; host RSSI = -raw.
       filter_rssi_min is a negative dBm threshold, e.g. -70 => raw <= 70. */
    limit_raw = -(int16_t)filter_rssi_min;
    return ((int16_t)raw <= limit_raw);
}

static int adv_report_passes_filter(uint8_t hdr, const uint8_t *payload,
                                    uint8_t len, uint8_t rssi)
{
    uint8_t type = (uint8_t)(hdr & 0x0FU);

    if ((filter_flags & 0x02U) != 0U && filter_type_mask != 0U) {
        if ((filter_type_mask & (uint16_t)(1U << type)) == 0U) {
            return 0;
        }
    }
    if ((filter_flags & 0x01U) != 0U) {
        const uint8_t *addr = NULL;
        uint8_t atyp;
        if (type == 0U || type == 1U || type == 2U || type == 4U || type == 6U) {
            if (len >= 6U) {
                addr = payload;
                atyp = (uint8_t)((hdr >> 6) & 1U); /* TxAdd = AdvA type */
            }
        } else if (type == 3U || type == 5U) {
            if (len >= 12U) {
                addr = payload + 6U;              /* AdvA of Scan/Connect IND */
                atyp = (uint8_t)((hdr >> 7) & 1U); /* RxAdd = AdvA type */
            }
        }
        if (addr == NULL || !air_mac_eq(addr, filter_addr_air)) {
            return 0;
        }
        if (filter_addr_type != 2U && atyp != filter_addr_type) {
            return 0;
        }
    }
    return rssi_filter_passes(rssi);
}

static void report_adv(uint32_t cc0, uint32_t cc1, int crc_ok, uint8_t rssi)
{
    uint8_t *pdu = current_rx_base + 20U;
    uint8_t hdr = pdu[0];
    uint8_t len = pdu[1];
    const uint8_t *payload = pdu + 3U;
    uint32_t start_est = cc0 - 9UL;
    uint32_t end_est = cc1 - 9UL;
    uint32_t delta = start_est - 40UL - last_end_est;
    uint8_t flags = crc_ok ? 1U : 0U;
    if (!adv_report_passes_filter(hdr, payload, len, rssi)) {
        stat_reports_filtered++;
        return;
    }
    if (enqueue_report(flags, radio_channel, rssi, 0, delta, aa_adv)) {
        last_end_est = end_est;
    }
}

static int air_mac_eq(const uint8_t *a, const uint8_t *b)
{
    uint8_t i;
    for (i = 0; i < 6U; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

static int adv_matches_target(uint8_t hdr, const uint8_t *payload, uint8_t len)
{
    uint8_t type = hdr & 0x0FU;
    if (!target_known) {
        return 0;
    }
    if (type == 0U || type == 2U || type == 4U || type == 6U) {
        if (len < 6U) {
            return 0;
        }
        return air_mac_eq(payload, target_air);
    }
    if (type == 1U) {
        if (len < 6U) {
            return 0;
        }
        if (air_mac_eq(payload, target_air)) {
            return 1;
        }
        if (len >= 12U && air_mac_eq(payload + 6, target_air)) {
            return 1;
        }
        return 0;
    }
    if (type == 3U || type == 5U) {
        if (len < 12U) {
            return 0;
        }
        return air_mac_eq(payload, target_air) || air_mac_eq(payload + 6, target_air);
    }
    return 0;
}

static int connect_ind_matches(uint8_t hdr, const uint8_t *payload, uint8_t len)
{
    (void)hdr;
    if (!target_known || len < 12U) {
        return 0;
    }
    return air_mac_eq(payload, target_air) || air_mac_eq(payload + 6, target_air);
}

/* -------------------------------------------------------------------------- */
/* Connection following: CSA#1/#2, timing, LL control, state 7/8              */
/* -------------------------------------------------------------------------- */
typedef struct {
    uint8_t active;
    uint8_t aa[4];
    uint32_t crcinit_reg;
    uint8_t hop;
    uint8_t sca;
    uint8_t chm[5];
    uint8_t csa2;
    uint8_t phy_c2p; /* raw PHY value: 1=1M, 2=2M */
    uint8_t phy_p2c;
    uint16_t event_counter;
    uint8_t used[37];
    uint8_t used_count;
    uint8_t last_unmapped;
    uint8_t terminate_pending;
    uint8_t encrypted;

    uint8_t  upd_conn_pending;
    uint16_t upd_conn_instant;
    uint8_t  new_winsize;
    uint16_t new_winoffset;
    uint16_t new_interval;
    uint16_t new_latency;
    uint16_t new_timeout;

    uint8_t  upd_chm_pending;
    uint16_t upd_chm_instant;
    uint8_t  new_chm[5];

    uint8_t  upd_phy_pending;
    uint16_t upd_phy_instant;
    uint8_t  new_phy_c2p;
    uint8_t  new_phy_p2c;

    uint32_t serial;       /* incremented for every followed connection */
    uint32_t report_count; /* accepted reports for the current connection */
} conn_ctx_t;

typedef struct {
    uint32_t base;
    uint32_t interval_us;
    uint32_t delay_us;
    uint32_t win_offset_us;
    uint32_t win_size_us;
    uint32_t event_count;
    uint32_t prev_interval_us;
    uint32_t prev_event_count;
    uint32_t timeout_us;
    uint32_t last_base;
    uint16_t sca_ppm;
    uint8_t  pending;
} conn_timing_t;

static conn_ctx_t conn;
static conn_timing_t timing;
static uint8_t direction = 1; /* 1 = central->peripheral (first packet), 0 = peripheral->central */

/* Asynchronous state-event ring (filled from RADIO ISR, drained by main). */
static uint8_t event_q[EVENT_QDEPTH][EVENT_PAYLOAD_LEN];
static volatile uint16_t event_head, event_tail;

static void enqueue_state_event(uint8_t code, uint8_t reason)
{
    uint8_t payload[EVENT_PAYLOAD_LEN];
    uint16_t used;
    uint16_t idx;
    uint16_t i;
    uint32_t primask = irq_lock();

    if (!state_events_enabled) {
        irq_unlock(primask);
        return;
    }
    memset(payload, 0, EVENT_PAYLOAD_LEN);
    payload[0] = code;
    payload[1] = reason;
    payload[2] = radio_channel;
    payload[3] = radio_current_phy;
    put_le32(payload + 4, conn.serial);
    put_le32(payload + 8, stat_reports_accepted);
    put_le32(payload + 12, conn.report_count);
    put_le32(payload + 16, capture_limit);
    put_le32(payload + 20, timer_now());
    if (target_known) {
        for (i = 0; i < 6U; i++) {
            payload[24U + i] = target_air[5U - i]; /* host display order */
        }
        payload[30] = follow_addr_type;
    } else {
        payload[30] = 0U;
    }
    payload[31] = radio_state;

    used = (uint16_t)(event_tail - event_head);
    if (used >= EVENT_QDEPTH) {
        stat_state_event_drops++;
        irq_unlock(primask);
        return;
    }
    idx = (uint16_t)(event_tail & EVENT_QMASK);
    memcpy(event_q[idx], payload, EVENT_PAYLOAD_LEN);
    __asm volatile("" ::: "memory");
    event_tail = (uint16_t)(event_tail + 1U);
    irq_unlock(primask);
}

static int send_one_event(void)
{
    uint8_t payload[EVENT_PAYLOAD_LEN];
    uint16_t idx;
    uint16_t i;

    if (event_head == event_tail) {
        return 0;
    }
    idx = (uint16_t)(event_head & EVENT_QMASK);
    for (i = 0; i < EVENT_PAYLOAD_LEN; i++) {
        payload[i] = event_q[idx][i];
    }
    if (send_device_frame(ID_EVENT_STATE, payload, EVENT_PAYLOAD_LEN)) {
        event_head = (uint16_t)(event_head + 1U);
        return 1;
    }
    return 0;
}

static void notify_disconnect(uint8_t reason)
{
    if (conn.active) {
        stat_connections_ended++;
        enqueue_state_event(EV_DISCONNECTED, reason);
        conn.terminate_pending = 0;
        conn.report_count = 0;
        conn.encrypted = 0;
        conn.csa2 = 0;
        conn.event_counter = 0;
        conn.hop = 0;
        conn.sca = 0;
        conn.phy_c2p = 1;
        conn.phy_p2c = 1;
        conn.used_count = 0;
        conn.last_unmapped = 0;
        conn.upd_conn_pending = 0;
        conn.upd_chm_pending = 0;
        conn.upd_phy_pending = 0;
        memset(conn.aa, 0, sizeof(conn.aa));
        memset(conn.chm, 0, sizeof(conn.chm));
        direction = 1;
    }
}

static const uint16_t sca_ppm_table[8] = {500, 250, 150, 100, 75, 50, 30, 20};

/* BLE CSA#2 reverses the bits inside each octet, keeping octet positions. */
static uint8_t bitrev8(uint8_t b)
{
    b = (uint8_t)(((b & 0x55U) << 1) | ((b >> 1) & 0x55U));
    b = (uint8_t)(((b & 0x33U) << 2) | ((b >> 2) & 0x33U));
    b = (uint8_t)(((b & 0x0FU) << 4) | ((b >> 4) & 0x0FU));
    return b;
}

static uint16_t csa2_octet_bitrev(uint16_t v)
{
    return (uint16_t)((uint16_t)bitrev8((uint8_t)(v & 0xFFU)) |
                      ((uint16_t)bitrev8((uint8_t)(v >> 8)) << 8));
}

static void conn_rebuild_used(void)
{
    uint8_t ch;
    uint8_t n = 0;
    for (ch = 0; ch < 37U; ch++) {
        if (conn.chm[ch >> 3] & (1U << (ch & 7U))) {
            conn.used[n++] = ch;
        }
    }
    if (n == 0U) {
        conn.used[0] = 0U;
        n = 1U;
    }
    conn.used_count = n;
}

static uint8_t channel_for_event(uint16_t event_counter)
{
    if (!conn.used_count) {
        conn_rebuild_used();
    }
    if (conn.csa2) {
        uint16_t v1 = (uint16_t)((uint16_t)(conn.aa[0] ^ conn.aa[2]) |
                                 ((uint16_t)(conn.aa[1] ^ conn.aa[3]) << 8));
        uint16_t v2 = (uint16_t)(event_counter ^ v1);
        uint16_t v4;
        uint8_t ch;
        uint8_t i;
        for (i = 0; i < 3U; i++) {
            v2 = (uint16_t)(17U * csa2_octet_bitrev(v2) + v1);
        }
        v4 = (uint16_t)(v1 ^ v2);
        ch = (uint8_t)(v4 % 37U);
        if (ch < 37U && (conn.chm[ch >> 3] & (1U << (ch & 7U)))) {
            return ch;
        }
        return conn.used[((uint32_t)conn.used_count * (uint32_t)v4) >> 16];
    } else {
        uint8_t unmapped = (uint8_t)((uint8_t)(conn.last_unmapped + conn.hop) % 37U);
        conn.last_unmapped = unmapped;
        if (unmapped < 37U && (conn.chm[unmapped >> 3] & (1U << (unmapped & 7U)))) {
            return unmapped;
        }
        return conn.used[unmapped % conn.used_count];
    }
}

static uint32_t interval_to_us(uint16_t raw)
{
    if (raw <= 0x0D00U) {
        return 1250UL * (uint32_t)raw;
    }
    return 1000UL * ((uint32_t)raw - 3328UL);
}

static void timing_init(uint32_t base, const uint8_t *payload)
{
    uint16_t winsize = payload[19];
    uint16_t winoffset = (uint16_t)(payload[20] | ((uint16_t)payload[21] << 8));
    uint16_t interval = (uint16_t)(payload[22] | ((uint16_t)payload[23] << 8));
    uint16_t timeout = (uint16_t)(payload[26] | ((uint16_t)payload[27] << 8));
    uint8_t sca = (uint8_t)(payload[33] >> 5);

    timing.base = base;
    timing.interval_us = interval_to_us(interval);
    timing.delay_us = 1250UL;
    timing.win_offset_us = 1250UL * (uint32_t)winoffset;
    timing.win_size_us = 1250UL * (uint32_t)winsize;
    timing.timeout_us = 10000UL * (uint32_t)timeout;
    timing.event_count = 0;
    timing.prev_interval_us = 0;
    timing.prev_event_count = 0;
    timing.pending = 0;
    timing.last_base = base;
    timing.sca_ppm = sca_ppm_table[sca & 7U];
}

static void timing_reset_after_packet(uint32_t base)
{
    timing.event_count = 0;
    timing.delay_us = 0;
    timing.win_size_us = 0;
    timing.win_offset_us = 0;
    timing.prev_interval_us = 0;
    timing.prev_event_count = 0;
    timing.base = base;
    timing.pending = 1;
    timing.last_base = base;
}

static uint32_t timing_v0(void)
{
    return (uint32_t)(timing.prev_interval_us * (timing.prev_event_count + 1UL) +
                      timing.interval_us * ((uint32_t)timing.pending + timing.event_count) +
                      timing.delay_us + timing.win_offset_us);
}

static uint32_t timing_drift(uint32_t v0)
{
    uint64_t p = (uint64_t)(timing.sca_ppm + OUR_PPM) * (uint64_t)v0;
    return (uint32_t)((p + 999999ULL) / 1000000ULL);
}

static void timing_get_window(uint32_t *start, uint32_t *end)
{
    uint32_t v0 = timing_v0();
    uint32_t drift = timing_drift(v0);
    *start = timing.base + v0 - drift - 32UL;
    *end = timing.base + timing.win_size_us + v0 + drift + 32UL;
}

static int timing_timeout_expired(void)
{
    if (timing.pending) {
        uint32_t elapsed = (uint32_t)((timing.prev_interval_us * (timing.prev_event_count + 1UL)) +
                                      (timing.interval_us * (timing.event_count + timing.pending)) +
                                      timing.delay_us + timing.win_offset_us +
                                      timing.base - timing.last_base);
        return timing.timeout_us <= elapsed;
    }
    return timing.event_count >= 6UL;
}

static void conn_apply_pending_updates(void)
{
    if (conn.upd_chm_pending && conn.upd_chm_instant == conn.event_counter) {
        uint8_t i;
        for (i = 0; i < 5U; i++) {
            conn.chm[i] = conn.new_chm[i];
        }
        conn_rebuild_used();
        conn.upd_chm_pending = 0;
    }
    if (conn.upd_conn_pending && conn.upd_conn_instant == conn.event_counter) {
        timing.prev_interval_us = timing.interval_us;
        timing.prev_event_count = timing.event_count;
        timing.interval_us = interval_to_us(conn.new_interval);
        timing.win_offset_us = 1250UL * (uint32_t)conn.new_winoffset;
        timing.win_size_us = 1250UL * (uint32_t)conn.new_winsize;
        timing.timeout_us = 10000UL * (uint32_t)conn.new_timeout;
        timing.event_count = 0;
        timing.pending = 0;
        conn.upd_conn_pending = 0;
    }
    if (conn.upd_phy_pending && conn.upd_phy_instant == conn.event_counter) {
        if (conn.new_phy_c2p == 1U || conn.new_phy_c2p == 2U) {
            conn.phy_c2p = conn.new_phy_c2p;
        }
        if (conn.new_phy_p2c == 1U || conn.new_phy_p2c == 2U) {
            conn.phy_p2c = conn.new_phy_p2c;
        }
        conn.upd_phy_pending = 0;
    }
}

static int instant_is_future(uint16_t instant)
{
    uint16_t diff = (uint16_t)(instant - conn.event_counter);
    return (diff != 0U) && (diff < 0x8000U);
}

/* -------------------------------------------------------------------------- */
/* Active TX engine (CUSTOM-1.2)                                              */
/* -------------------------------------------------------------------------- */
#define TX_PDU_MAX              260U   /* room for 4-byte S0/LEN/S1 header + payload */
#define TX_DEFAULT_TRIGGER      95UL   /* CC1 capture -> TIFS trigger offset */
#define TX_MIN_TRIGGER          85UL
#define TX_MAX_TRIGGER          2000UL

#define TX_MODE_NONE            0U
#define TX_MODE_ADV_AFTER_RX    1U
#define TX_MODE_CONN_AFTER_RX   2U
#define TX_MODE_CONN_ANCHOR     3U

#define TX_STATUS_OK            0U
#define TX_STATUS_BUSY          1U
#define TX_STATUS_BAD_PARAM     2U
#define TX_STATUS_TIMEOUT       3U
#define TX_STATUS_BAD_STATE     4U
#define TX_STATUS_NOTHING       5U

/* RADIO packet RAM layout is identical to the RX layout the firmware already
   parses: [S0 header][length][S1/X byte = 0][payload...]. */
static uint8_t  tx_buf[4U + TX_PDU_MAX] __attribute__((aligned(4)));
static uint8_t  tx_buf_len;
static volatile uint8_t  tx_after_rx_armed;
static uint32_t tx_after_rx_offset = TX_DEFAULT_TRIGGER;
static volatile uint8_t  conn_tx_pending;
static uint32_t conn_tx_offset = TX_DEFAULT_TRIGGER;
static uint8_t  tx_resume_adv_state = ST_SCAN;
static int8_t   tx_default_power;
static volatile uint8_t tx_done_reason;

/* nRF52840 supported TXPOWER levels; register encoding matches two's
   complement dBm for all values in the list. */
static int8_t tx_power_quantize(int8_t dbm)
{
    static const int8_t levels[] = {8, 7, 6, 5, 4, 3, 2, 0, -4, -8, -12, -16, -20, -40};
    int8_t best = levels[0];
    int best_diff = 1000;
    uint32_t i;
    for (i = 0; i < sizeof(levels); i++) {
        int diff = (int)dbm - (int)levels[i];
        if (diff < 0) {
            diff = -diff;
        }
        if (diff < best_diff) {
            best_diff = diff;
            best = levels[i];
        }
    }
    return best;
}

static uint32_t tx_power_reg(uint8_t dbm_byte)
{
    return (uint32_t)(uint8_t)tx_power_quantize((int8_t)dbm_byte);
}

static uint32_t tx_clamp_trigger(uint32_t off)
{
    if (off == 0UL) {
        return TX_DEFAULT_TRIGGER;
    }
    if (off < TX_MIN_TRIGGER) {
        return TX_MIN_TRIGGER;
    }
    if (off > TX_MAX_TRIGGER) {
        return TX_MAX_TRIGGER;
    }
    return off;
}

static int tx_build_pdu(uint8_t hdr, const uint8_t *payload, uint8_t plen)
{
    if (plen > 251U) {
        return 0;
    }
    tx_buf[0] = hdr;
    tx_buf[1] = plen;
    tx_buf[2] = 0U;
    if (plen != 0U && payload != 0) {
        memcpy(&tx_buf[3], payload, plen);
    }
    tx_buf_len = plen;
    return 1;
}

static void tx_radio_prepare_adv(uint8_t ch, uint8_t dbm_byte)
{
    radio_configure_adv();
    radio_set_channel(ch);
    RADIO_TXPOWER = tx_power_reg(dbm_byte);
    RADIO_PACKETPTR = (uint32_t)&tx_buf[0];
}

static void tx_radio_prepare_custom(const uint8_t aa[4], uint32_t crcinit_reg,
                                    uint8_t phy, uint8_t ch, uint8_t dbm_byte)
{
    radio_data_setup(aa, crcinit_reg, phy);
    radio_set_channel(ch);
    RADIO_TXPOWER = tx_power_reg(dbm_byte);
    RADIO_PACKETPTR = (uint32_t)&tx_buf[0];
}

/* Blocking one-shot TX from the main loop (radio must be configured and
   PACKETPTR set, radio disabled, PPI timer channels off). */
static uint8_t tx_radio_send_blocking(void)
{
    uint32_t guard = 200000UL;
    clear_radio_events();
    RADIO_TASKS_TXEN = 1;
    while (RADIO_EVENTS_DISABLED == 0 && guard-- != 0UL) {
    }
    if (RADIO_EVENTS_DISABLED == 0) {
        uint32_t g2 = 100000UL;
        RADIO_TASKS_DISABLE = 1;
        while (RADIO_STATE != 0 && g2-- != 0UL) {
        }
        clear_radio_events();
        stat_tx_failed++;
        return TX_STATUS_TIMEOUT;
    }
    clear_radio_events();
    stat_tx_sent++;
    return TX_STATUS_OK;
}

/* Arm TXEN at TIMER0 CC3 (PPI channel 4). offset is relative to the RAW
   TIMER0 CC1 capture value, matching the firmware's existing TIFS constant
   (cc1 + 95 ~= 150 us TIFS including 40 us TX ramp). */
static void tx_arm_trigger(uint32_t compare_value)
{
    ppi_disable_timer_channels();
    timer_clear_compare_events();
    RADIO_PACKETPTR = (uint32_t)&tx_buf[0];
    timer_set_cc(3, compare_value);
    ppi_enable_tx_trigger();
}

static void tx_irq_complete(void)
{
    uint32_t cc1 = TIMER0_CC(1);
    uint8_t st = radio_state;
    ppi_disable_timer_channels();
    timer_clear_compare_events();
    stat_tx_sent++;
    switch (st) {
    case ST_TX_SCHEDULED:
        radio_state = ST_IDLE;
        enqueue_state_event(EV_TX_DONE, tx_done_reason);
        break;
    case ST_TX_AFTER_RX_ADV:
        stat_tx_after_rx++;
        radio_state = ST_IDLE;
        enqueue_state_event(EV_TX_DONE, 1U);
        if (radio_mode_is_adv && !conn.active) {
            adv_hop_and_listen(tx_resume_adv_state);
        }
        break;
    case ST_CONN_TX_AFTER_RX:
    case ST_CONN_TX_ANCHOR:
        stat_tx_conn_injected++;
        radio_state = ST_IDLE;
        enqueue_state_event(EV_TX_DONE, (st == ST_CONN_TX_ANCHOR) ? 3U : 2U);
        if (conn.active) {
            conn_tx_complete_resume_rx(cc1);
        }
        break;
    default:
        radio_state = ST_IDLE;
        break;
    }
}


/* -------------------------------------------------------------------------- */
/* Multi-protocol engine: IEEE 802.15.4 and ESB/private 2.4G (CUSTOM-1.3)     */
/* -------------------------------------------------------------------------- */
#define PROTO_BLE               0U
#define PROTO_154               1U
#define PROTO_ESB               2U
#define PROTO_MODE_STOP         0U
#define PROTO_MODE_FIXED        1U
#define PROTO_MODE_SCAN         2U
#define PROTO_QDEPTH            16U
#define PROTO_QMASK             (PROTO_QDEPTH - 1U)
#define PROTO_FRAME_SIZE        160U  /* 16-byte metadata + <=144 frame bytes */
#define PROTO_DWELL_US          15000UL
#define ESB_DWELL_US            10000UL
#define ESB_MAX_PAYLOAD         32U

static volatile uint8_t  proto_mode;          /* active protocol 0/1/2 */
static uint8_t           proto_scan;          /* auto channel scan flag */
static uint8_t           proto_154_flags;     /* bit0 = PAN ID filter */
static uint16_t          proto_154_pan_id;
static uint8_t           proto_154_channel;
static uint8_t           proto_esb_addr_len;
static uint8_t           proto_esb_addr[5];
static uint8_t           proto_esb_channel;

static uint8_t proto_q[PROTO_QDEPTH][PROTO_FRAME_SIZE] __attribute__((aligned(4)));
static uint8_t proto_rx_buf[PROTO_FRAME_SIZE] __attribute__((aligned(4)));
static volatile uint16_t proto_head, proto_tail;
static uint32_t proto_last_end;

/* Report layout (event ID 0x60 for 802.15.4, 0x62 for ESB):
   [0] proto, [1] flags, [2] channel, [3] rssi_raw,
   [4..7] timestamp_us, [8..11] delta_us, [12..13] frame_len,
   [14..15] reserved, [16..] frame (802.15.4: MAC frame without FCS;
   ESB: payload only; flags carry PID in bits2..3 and ack bit in bit4). */
static int proto_154_pan_passes(const uint8_t *frame, uint8_t flen)
{
    uint16_t fcf;
    uint8_t dm;
    uint8_t sm;
    uint8_t comp;
    uint8_t ver;
    uint16_t pan;

    if ((proto_154_flags & 0x01U) == 0U || flen < 5U) {
        return 1;
    }
    fcf = (uint16_t)(frame[0] | ((uint16_t)frame[1] << 8));
    dm = (uint8_t)((fcf >> 10) & 0x03U);
    sm = (uint8_t)((fcf >> 14) & 0x03U);
    comp = (uint8_t)((fcf >> 6) & 0x01U);
    ver = (uint8_t)((fcf >> 12) & 0x03U);
    if (dm == 0U && sm == 0U) {
        return 1;
    }
    if (ver >= 2U && comp != 0U && dm != 0U && sm != 0U) {
        return 1; /* 2015 PAN-less compressed form: let host decide */
    }
    pan = (uint16_t)(frame[3] | ((uint16_t)frame[4] << 8));
    return (pan == proto_154_pan_id) ? 1 : 0;
}

static void proto_enqueue_report(uint8_t proto, uint8_t flags, uint8_t rssi,
                                 uint32_t cc1, const uint8_t *frame, uint8_t frame_len)
{
    uint16_t used;
    uint16_t idx;
    uint8_t *p;
    uint32_t delta;
    uint32_t ts;

    if (frame_len > (PROTO_FRAME_SIZE - 16U)) {
        frame_len = PROTO_FRAME_SIZE - 16U;
    }
    if (capture_limit != 0U && session_accepted >= capture_limit) {
        return;
    }
    used = (uint16_t)(proto_tail - proto_head);
    if (used >= PROTO_QDEPTH) {
        stat_report_queue_drops++;
        return;
    }
    idx = (uint16_t)(proto_tail & PROTO_QMASK);
    p = proto_q[idx];
    delta = (proto_last_end != 0U) ? (cc1 - proto_last_end) : 0U;
    proto_last_end = cc1;
    ts = timer_now();
    p[0] = proto;
    p[1] = flags;
    p[2] = radio_channel;
    p[3] = rssi;
    put_le32(p + 4, ts);
    put_le32(p + 8, delta);
    put_le16(p + 12, frame_len);
    p[14] = 0U;
    p[15] = 0U;
    if (frame_len != 0U) {
        memcpy(p + 16, frame, frame_len);
    }
    __asm volatile("" ::: "memory");
    proto_tail = (uint16_t)(proto_tail + 1U);
    stat_reports_accepted++;
    session_accepted++;
    if (capture_limit != 0U && session_accepted >= capture_limit) {
        capture_limit_reached = 1U;
        capture_stop_pending = 1U;
    }
}

static int send_one_proto_report(void)
{
    uint16_t idx;
    uint8_t *p;
    uint16_t plen;
    uint8_t id;

    if (proto_head == proto_tail) {
        return 0;
    }
    idx = (uint16_t)(proto_head & PROTO_QMASK);
    p = proto_q[idx];
    id = (p[0] == PROTO_154) ? ID_EVENT_154 : ID_EVENT_ESB;
    plen = (uint16_t)(16U + ((uint16_t)p[12] | ((uint16_t)p[13] << 8)));
    if (send_device_frame(id, p, plen)) {
        proto_head = (uint16_t)(proto_head + 1U);
        stat_reports_sent++;
        return 1;
    }
    return 0;
}

static void conn_parse_ll_control(const uint8_t *payload, uint8_t len)
{
    uint8_t op;
    if (len < 1U || conn.encrypted) {
        return;
    }
    op = payload[0];
    /*
     * Encryption handshake PDUs are transmitted in clear. Once we see any of
     * LL_ENC_REQ/RSP or LL_START_ENC_REQ/RSP, stop interpreting control
     * payloads: subsequent LL control PDUs are encrypted and would look like
     * random opcodes (which could spuriously change timing or terminate the
     * connection). We do not implement link-layer decryption.
     */
    if (op >= 0x03U && op <= 0x06U) {
        conn.encrypted = 1;
        return;
    }
    if (op == 0x0AU || op == 0x0BU) {
        /* LL_PAUSE_ENC_REQ/RSP: encryption is or was active. */
        conn.encrypted = 1;
        return;
    }
    if (op == 0x00U) {
        uint16_t instant;
        uint16_t interval;
        uint16_t latency;
        uint16_t timeout;
        if (len != 12U) {
            return;
        }
        interval = (uint16_t)(payload[4] | ((uint16_t)payload[5] << 8));
        latency = (uint16_t)(payload[6] | ((uint16_t)payload[7] << 8));
        timeout = (uint16_t)(payload[8] | ((uint16_t)payload[9] << 8));
        if (interval < 6U || interval > 3200U ||
            latency > 499U || timeout < 10U || timeout > 3200U) {
            return;
        }
        instant = (uint16_t)(payload[10] | ((uint16_t)payload[11] << 8));
        if (instant_is_future(instant)) {
            conn.new_winsize = payload[1];
            conn.new_winoffset = (uint16_t)(payload[2] | ((uint16_t)payload[3] << 8));
            conn.new_interval = interval;
            conn.new_latency = latency;
            conn.new_timeout = timeout;
            conn.upd_conn_instant = instant;
            conn.upd_conn_pending = 1;
        }
    } else if (op == 0x01U) {
        uint16_t instant;
        uint8_t i;
        uint8_t used_bits = 0;
        if (len != 8U) {
            return;
        }
        for (i = 0; i < 5U; i++) {
            uint8_t b = payload[1U + i];
            /* Only channels 0..36 exist for data; bits 37..39 must be zero. */
            if (i == 4U && (b & 0xE0U) != 0U) {
                return;
            }
            b &= 0x1FU;
            while (b) {
                used_bits += (uint8_t)(b & 1U);
                b >>= 1;
            }
        }
        if (used_bits < 2U) {
            return;
        }
        instant = (uint16_t)(payload[6] | ((uint16_t)payload[7] << 8));
        if (instant_is_future(instant)) {
            for (i = 0; i < 5U; i++) {
                conn.new_chm[i] = payload[1U + i];
            }
            conn.upd_chm_instant = instant;
            conn.upd_chm_pending = 1;
        }
    } else if (op == 0x02U) {
        if (len == 2U) {
            if (!conn.terminate_pending) {
                stat_ll_terminate++;
            }
            conn.terminate_pending = 1;
        }
    } else if (op == 0x18U) {
        uint16_t instant;
        if (len != 5U) {
            return;
        }
        if ((payload[1] & 0xF8U) != 0U || (payload[2] & 0xF8U) != 0U) {
            return;
        }
        if (payload[1] == 0U && payload[2] == 0U) {
            return;
        }
        instant = (uint16_t)(payload[3] | ((uint16_t)payload[4] << 8));
        if (instant_is_future(instant)) {
            conn.new_phy_c2p = payload[1];
            conn.new_phy_p2c = payload[2];
            conn.upd_phy_instant = instant;
            conn.upd_phy_pending = 1;
        }
    }
}

static uint8_t conn_phy_for_direction(uint8_t dir)
{
    return dir ? conn.phy_c2p : conn.phy_p2c;
}

static void conn_schedule_event_from_timing(void)
{
    uint32_t ws, we;
    uint8_t phy;
    uint32_t cc2, cc0;

    phy = conn_phy_for_direction(direction);
    if (phy != 2U) {
        phy = 1U;
    }
    radio_apply_data_phy(phy);
    timing_get_window(&ws, &we);
    cc2 = ws - 40UL;
    /* CC0 is a fallback timeout for "no packet completed in this event". A full
       data PDU (up to 251 B payload: 256 octets on air = ~2048 us at 1M, ~1024 us
       at 2M) must be allowed to finish via SHORTS END_DISABLE before CC0 fires. */
    if (phy == 2U) {
        cc0 = we + 1300UL;
    } else {
        cc0 = we + 2400UL;
    }
    if (conn.active && conn_tx_pending == TX_MODE_CONN_ANCHOR) {
        /* Transmit our queued PDU at the connection event anchor (master
           slot) instead of opening the RX window; the normal TIFS RX window
           is armed from the TX END timestamp once the packet completes. */
        conn_tx_pending = TX_MODE_NONE;
        tx_arm_trigger(cc2);
        radio_state = ST_CONN_TX_ANCHOR;
        return;
    }
    arm_rx_buffer();
    ppi_disable_timer_channels();
    timer_clear_compare_events();
    timer_set_cc(2, cc2);
    timer_set_cc(0, cc0);
    ppi_enable_window();
    radio_state = ST_CONN_EVENT_WAIT;
}

static void revert_to_follow_adv(uint8_t reason)
{
    if (conn.active) {
        notify_disconnect(reason);
    }
    conn.active = 0;
    conn.terminate_pending = 0;
    conn_tx_pending = TX_MODE_NONE;
    board_conn_indicator(0);
    radio_configure_adv();
    adv_channel = adv_hop_seq[0];
    radio_set_channel(adv_channel);
    if (target_known) {
        arm_adv_listen(ST_FOLLOW_ADV, LISTEN_TIMEOUT_US);
    } else {
        arm_adv_listen(ST_SCAN, LISTEN_TIMEOUT_US);
    }
}

static void conn_schedule_next_event(void)
{
    /* Called on timeout of a connection event or intra-event window. */
    ppi_disable_timer_channels();
    timer_clear_compare_events();

    conn.event_counter = (uint16_t)(conn.event_counter + 1U);
    conn_apply_pending_updates();
    direction = 1;

    if (conn.terminate_pending) {
        revert_to_follow_adv(DISC_REASON_LL_TERM);
        return;
    }
    if (timing_timeout_expired()) {
        stat_connection_timeouts++;
        revert_to_follow_adv(DISC_REASON_TIMEOUT);
        return;
    }

    {
        uint8_t ch = channel_for_event(conn.event_counter);
        radio_set_channel(ch);
    }
    conn_schedule_event_from_timing();
}

static void conn_start_from_connect_ind(uint32_t cc1_end_raw, const uint8_t *pdu)
{
    const uint8_t *p = pdu + 3;
    uint8_t ch;
    uint8_t i;

    conn.active = 1;
    for (i = 0; i < 4U; i++) {
        conn.aa[i] = p[12U + i];
    }
    conn.crcinit_reg = (uint32_t)p[16] | ((uint32_t)p[17] << 8) | ((uint32_t)p[18] << 16);
    conn.hop = (uint8_t)(p[33] & 0x1FU);
    conn.sca = (uint8_t)(p[33] >> 5);
    for (i = 0; i < 5U; i++) {
        conn.chm[i] = p[28U + i];
    }
    conn.csa2 = (((pdu[0] & 0x20U) != 0) && ((target_chsel_adv & 0x20U) != 0)) ? 1U : 0U;
    conn.phy_c2p = 1;
    conn.phy_p2c = 1;
    conn.event_counter = 0;
    conn.last_unmapped = 0;
    conn.terminate_pending = 0;
    conn.encrypted = 0;
    conn.upd_conn_pending = 0;
    conn.upd_chm_pending = 0;
    conn.upd_phy_pending = 0;
    conn.report_count = 0;
    conn.serial++;
    conn_rebuild_used();
    board_conn_indicator(1);
    stat_connections_started++;

    timing_init(cc1_end_raw - 9UL, p);
    direction = 1;

    radio_data_setup(conn.aa, conn.crcinit_reg, 1);
    ch = channel_for_event(0);
    radio_set_channel(ch);
    conn_schedule_event_from_timing();
    enqueue_state_event(EV_CONNECTED, 0U);
}

static void handle_data_packet(uint32_t cc0, uint32_t cc1, int crc_ok, uint8_t rssi)
{
    uint8_t *pdu = current_rx_base + 20U;
    uint8_t hdr = pdu[0];
    uint8_t len = pdu[1];
    const uint8_t *payload = pdu + 3U;
    uint8_t phy_cur = radio_current_phy;
    uint32_t v2 = (phy_cur == 2U) ? 5UL : 9UL;
    uint32_t margin = (phy_cur == 2U) ? 24UL : 40UL;
    uint32_t start_est = cc0 - v2;
    uint32_t end_est = cc1 - v2;
    uint32_t delta;
    uint8_t flags;
    uint8_t cur_dir;
    uint8_t next_phy;
    uint32_t cc2, cc0_close;

    if (crc_ok && ((hdr & 3U) == 3U) && len >= 1U) {
        conn_parse_ll_control(payload, len);
    }

    delta = start_est - margin - last_end_est;
    flags = crc_ok ? 1U : 0U;
    if (direction) {
        flags |= 2U;
    }
    if (phy_cur == 2U) {
        flags |= (1U << 4);
    }
    if (!rssi_filter_passes(rssi)) {
        stat_reports_filtered++;
    } else if (enqueue_report(flags, radio_channel, rssi, conn.event_counter, delta, conn.aa)) {
        last_end_est = end_est;
        conn.report_count++;
    }

    cur_dir = direction;
    direction ^= 1U;
    next_phy = cur_dir ? conn.phy_p2c : conn.phy_c2p;
    if (next_phy != 2U) {
        next_phy = 1U;
    }
    radio_apply_data_phy(next_phy);
    if (conn_tx_pending == TX_MODE_CONN_AFTER_RX) {
        /* Send the queued PDU in the reply slot (PHY already applied for
           the next expected direction) at TIFS after this packet. */
        conn_tx_pending = TX_MODE_NONE;
        tx_arm_trigger(cc1 + tx_clamp_trigger(conn_tx_offset));
        radio_state = ST_CONN_TX_AFTER_RX;
        return;
    }
    /* Open RX at end_est + 104 us (before T_IFS = 150 us) and only use CC0 as a
       fallback timeout past a maximum-size reply PDU; never cut a packet that
       is still on air. Absolute anchor timing keeps the next event on schedule. */
    cc2 = end_est + 104UL;
    if (next_phy == 2U) {
        cc0_close = end_est + 1400UL;
    } else {
        cc0_close = end_est + 2600UL;
    }
    arm_rx_buffer();
    timer_set_cc(2, cc2);
    timer_set_cc(0, cc0_close);
    ppi_enable_window();
    radio_state = ST_CONN_NEXT_PACKET;
}

/* After our own TX packet consumed a connection slot, continue the normal
   data-channel state machine by opening the RX window at TIFS after our TX
   END timestamp (CC1 is captured from the TX END event via PPI channel 1). */
static void conn_tx_complete_resume_rx(uint32_t cc1_end_raw)
{
    uint8_t phy_cur = radio_current_phy;
    uint32_t v2 = (phy_cur == 2U) ? 5UL : 9UL;
    uint32_t end_est = cc1_end_raw - v2;
    uint8_t cur_dir = direction;
    uint8_t next_phy;
    uint32_t cc2, cc0_close;

    direction ^= 1U;
    next_phy = cur_dir ? conn.phy_p2c : conn.phy_c2p;
    if (next_phy != 2U) {
        next_phy = 1U;
    }
    radio_apply_data_phy(next_phy);
    /* Open RX at end_est + 104 us (before T_IFS = 150 us) and only use CC0 as a
       fallback timeout past a maximum-size reply PDU; never cut a packet that
       is still on air. Absolute anchor timing keeps the next event on schedule. */
    cc2 = end_est + 104UL;
    if (next_phy == 2U) {
        cc0_close = end_est + 1400UL;
    } else {
        cc0_close = end_est + 2600UL;
    }
    arm_rx_buffer();
    timer_clear_compare_events();
    timer_set_cc(2, cc2);
    timer_set_cc(0, cc0_close);
    ppi_enable_window();
    radio_state = ST_CONN_NEXT_PACKET;
}

/* -------------------------------------------------------------------------- */
/* RADIO interrupt dispatch                                                   */
/* -------------------------------------------------------------------------- */
static void radio_irq_dispatch(uint32_t evmask, int has_end, int crc_ok, uint8_t rssi,
                               uint32_t cc0, uint32_t cc1)
{
    uint8_t *pdu = current_rx_base + 20U;
    uint8_t hdr = pdu[0];
    uint8_t len = pdu[1];
    uint8_t type = (uint8_t)(hdr & 0x0FU);
    const uint8_t *payload = pdu + 3U;

    /* Active TX states: END belongs to our own transmitted packet and is not
       a received frame; DISABLED completes the TX slot. The COMPARE3 check
       rejects a trailing DISABLED event from the RX packet's END_DISABLE that
       was still pending when the TX state was armed inside the ISR. */
    if (radio_state_is_tx(radio_state)) {
        if ((evmask & 0x10U) != 0U && TIMER0_EVENTS_COMPARE(3) != 0U) {
            tx_irq_complete();
        }
        return;
    }

    if (has_end) {
        stat_total_air++;
        if (crc_ok) {
            stat_crc_ok++;
        } else {
            stat_crc_bad++;
        }
    }

    switch (radio_state) {
    case ST_SCAN:
        if (has_end) {
            report_adv(cc0, cc1, crc_ok, rssi);
            if (crc_ok && tx_after_rx_armed && radio_mode_is_adv) {
                tx_after_rx_armed = 0U;
                tx_resume_adv_state = ST_SCAN;
                tx_arm_trigger(cc1 + tx_clamp_trigger(tx_after_rx_offset));
                radio_state = ST_TX_AFTER_RX_ADV;
                break;
            }
            if (crc_ok && (type == 0U || type == 6U)) {
                adv_schedule_window(cc1, ST_SCAN_WAIT_REQ);
            } else {
                adv_hop_and_listen(ST_SCAN);
            }
        } else {
            adv_hop_and_listen(ST_SCAN);
        }
        break;

    case ST_SCAN_WAIT_REQ:
        if (has_end) {
            report_adv(cc0, cc1, crc_ok, rssi);
            if (crc_ok && tx_after_rx_armed && radio_mode_is_adv) {
                tx_after_rx_armed = 0U;
                tx_resume_adv_state = ST_SCAN;
                tx_arm_trigger(cc1 + tx_clamp_trigger(tx_after_rx_offset));
                radio_state = ST_TX_AFTER_RX_ADV;
                break;
            }
            if (crc_ok && type == 3U) {
                adv_schedule_window(cc1, ST_SCAN_WAIT_RSP);
            } else {
                adv_hop_and_listen(ST_SCAN);
            }
        } else {
            adv_hop_and_listen(ST_SCAN);
        }
        break;

    case ST_SCAN_WAIT_RSP:
        if (has_end) {
            report_adv(cc0, cc1, crc_ok, rssi);
            if (crc_ok && tx_after_rx_armed && radio_mode_is_adv) {
                tx_after_rx_armed = 0U;
                tx_resume_adv_state = ST_SCAN;
                tx_arm_trigger(cc1 + tx_clamp_trigger(tx_after_rx_offset));
                radio_state = ST_TX_AFTER_RX_ADV;
                break;
            }
        }
        adv_hop_and_listen(ST_SCAN);
        break;

    case ST_FOLLOW_ADV:
        if (has_end) {
            int addr_match = adv_matches_target(hdr, payload, len);
            int valid_match = crc_ok && addr_match;
            if (addr_match) {
                /* Like the original hardware-filter path, report even a
                   CRC-failed packet whose address matches, but only advance
                   into a response window on a valid packet. */
                report_adv(cc0, cc1, crc_ok, rssi);
            }
            if (valid_match) {
                target_chsel_adv = hdr & 0x20U;
                target_adv_hdr = hdr;
                if (tx_after_rx_armed && radio_mode_is_adv) {
                    tx_after_rx_armed = 0U;
                    tx_resume_adv_state = ST_FOLLOW_ADV;
                    tx_arm_trigger(cc1 + tx_clamp_trigger(tx_after_rx_offset));
                    radio_state = ST_TX_AFTER_RX_ADV;
                    break;
                }
                if (type == 0U || type == 1U || type == 3U || type == 6U) {
                    adv_schedule_window(cc1, ST_FOLLOW_WAIT_CONN);
                } else {
                    adv_hop_and_listen(ST_FOLLOW_ADV);
                }
            } else {
                adv_hop_and_listen(ST_FOLLOW_ADV);
            }
        } else {
            adv_hop_and_listen(ST_FOLLOW_ADV);
        }
        break;

    case ST_FOLLOW_WAIT_CONN:
        if (has_end) {
            report_adv(cc0, cc1, crc_ok, rssi);
            if (crc_ok && type == 5U && len >= 34U &&
                connect_ind_matches(hdr, payload, len) && !follow_only_adv) {
                conn_start_from_connect_ind(cc1, pdu);
            } else if (crc_ok && tx_after_rx_armed && radio_mode_is_adv) {
                tx_after_rx_armed = 0U;
                tx_resume_adv_state = ST_FOLLOW_ADV;
                tx_arm_trigger(cc1 + tx_clamp_trigger(tx_after_rx_offset));
                radio_state = ST_TX_AFTER_RX_ADV;
            } else if (crc_ok && type == 3U) {
                adv_schedule_window(cc1, ST_FOLLOW_WAIT_RSP);
            } else {
                adv_hop_and_listen(ST_FOLLOW_ADV);
            }
        } else {
            adv_hop_and_listen(ST_FOLLOW_ADV);
        }
        break;

    case ST_FOLLOW_WAIT_RSP:
        if (has_end) {
            report_adv(cc0, cc1, crc_ok, rssi);
            if (crc_ok && tx_after_rx_armed && radio_mode_is_adv) {
                tx_after_rx_armed = 0U;
                tx_resume_adv_state = ST_FOLLOW_ADV;
                tx_arm_trigger(cc1 + tx_clamp_trigger(tx_after_rx_offset));
                radio_state = ST_TX_AFTER_RX_ADV;
                break;
            }
        }
        adv_hop_and_listen(ST_FOLLOW_ADV);
        break;

    case ST_CONN_EVENT_WAIT:
        if (has_end) {
            uint8_t phy = radio_current_phy;
            uint32_t v2 = (phy == 2U) ? 5UL : 9UL;
            uint32_t margin = (phy == 2U) ? 24UL : 40UL;
            uint32_t base = (cc0 - v2) - margin;
            timing_reset_after_packet(base);
            handle_data_packet(cc0, cc1, crc_ok, rssi);
        } else {
            timing.event_count++;
            ppi_disable_timer_channels();
            timer_clear_compare_events();
            conn_schedule_next_event();
        }
        break;

    case ST_CONN_NEXT_PACKET:
        if (has_end) {
            handle_data_packet(cc0, cc1, crc_ok, rssi);
        } else {
            ppi_disable_timer_channels();
            timer_clear_compare_events();
            conn_schedule_next_event();
        }
        break;

    case ST_154_RX:
        if (has_end) {
            uint8_t phr = proto_rx_buf[0];
            uint8_t psdu_len = (uint8_t)(phr & 0x7FU);
            uint8_t frame_len = (psdu_len >= 2U) ? (uint8_t)(psdu_len - 2U) : 0U;
            uint8_t rflags = crc_ok ? 0x01U : 0x00U;
            if (proto_154_pan_passes(&proto_rx_buf[1], frame_len)) {
                proto_enqueue_report(PROTO_154, rflags, rssi, cc1,
                                     &proto_rx_buf[1], frame_len);
            } else {
                stat_reports_filtered++;
            }
            if (proto_scan) {
                uint8_t ch = (radio_channel >= 26U) ? 11U : (uint8_t)(radio_channel + 1U);
                arm_154_listen(ch);
            } else {
                arm_154_listen(radio_channel);
            }
        } else {
            if (proto_scan) {
                uint8_t ch = (radio_channel >= 26U) ? 11U : (uint8_t)(radio_channel + 1U);
                arm_154_listen(ch);
            } else {
                arm_154_listen(radio_channel);
            }
        }
        break;

    case ST_ESB_RX:
        if (has_end) {
            uint8_t plen = proto_rx_buf[0];
            uint8_t hdr = proto_rx_buf[1];
            uint8_t rflags = crc_ok ? 0x01U : 0x00U;
            if (plen > ESB_MAX_PAYLOAD) {
                plen = ESB_MAX_PAYLOAD;
            }
            rflags |= (uint8_t)(((hdr >> 1) & 0x03U) << 2);
            if ((hdr & 0x01U) != 0U) {
                rflags |= (1U << 4);
            }
            proto_enqueue_report(PROTO_ESB, rflags, rssi, cc1,
                                 &proto_rx_buf[2], plen);
            if (proto_scan) {
                uint8_t ch = (radio_channel >= 100U) ? 0U : (uint8_t)(radio_channel + 1U);
                arm_esb_listen(ch);
            } else {
                arm_esb_listen(radio_channel);
            }
        } else {
            if (proto_scan) {
                uint8_t ch = (radio_channel >= 100U) ? 0U : (uint8_t)(radio_channel + 1U);
                arm_esb_listen(ch);
            } else {
                arm_esb_listen(radio_channel);
            }
        }
        break;

    case ST_IDLE:
    default:
        break;
    }
}

void RADIO_IRQHandler(void)
{
    uint32_t evmask = 0;
    int has_end;
    int crc_ok;
    uint8_t rssi;
    uint32_t cc0, cc1;

    if (RADIO_EVENTS_READY)    { evmask |= 0x01U; }
    if (RADIO_EVENTS_ADDRESS)  { evmask |= 0x02U; }
    if (RADIO_EVENTS_PAYLOAD)  { evmask |= 0x04U; }
    if (RADIO_EVENTS_END)      { evmask |= 0x08U; }
    if (RADIO_EVENTS_DISABLED) { evmask |= 0x10U; }
    if (RADIO_EVENTS_DEVMATCH) { evmask |= 0x20U; }
    if (RADIO_EVENTS_DEVMISS)  { evmask |= 0x40U; }
    if (RADIO_EVENTS_RSSIEND)  { evmask |= 0x80U; }

    has_end = (evmask & 0x08U) != 0;
    /* BLE and ESB report CRC validity via CRCSTATUS; 802.15.4 uses the CRCOK
       event (as in nrf_802154). Do not OR them together: CRCSTATUS is not
       updated in 802.15.4 mode, so a stale BLE value of 1 could mark a
       CRC-error 802.15.4 packet as valid. */
    {
        uint32_t mode = RADIO_MODE;
        if (mode == RADIO_MODE_154) {
            crc_ok = (RADIO_EVENTS_CRCOK != 0UL) ? 1 : 0;
        } else {
            crc_ok = (RADIO_CRCSTATUS == 1UL) ? 1 : 0;
        }
    }
    rssi = (uint8_t)RADIO_RSSISAMPLE;
    cc0 = TIMER0_CC(0);
    cc1 = TIMER0_CC(1);
    clear_radio_events();

    radio_irq_dispatch(evmask, has_end, crc_ok, rssi, cc0, cc1);
}

/* -------------------------------------------------------------------------- */
/* Watchdog and self-test                                                     */
/* -------------------------------------------------------------------------- */
#define WDT_TIMEOUT_CRV          0x0001FFFFUL /* 4 s at 32.768 kHz */
#define SELFTEST_BOOT_EXPECTED   0x2FU       /* bits 0,1,2,3,5 */
#define SELFTEST_ALL_BITS        0x3FU       /* bits 0..5 */

static uint32_t boot_reset_reason;
static uint8_t boot_selftest_mask;

static void reset_reason_capture(void)
{
    uint32_t v = POWER_RESETREAS;
    boot_reset_reason = v;
    POWER_RESETREAS = v; /* write-1-to-clear latched reset flags */
}

static void watchdog_init(void)
{
    /* CONFIG.SLEEP=0 (Pause) pauses the watchdog while the CPU sleeps in WFI,
       so an idle receiver does not reset itself, while a hung awake main loop
       does. (SLEEP=1 means Run — the old value let the device watchdog-reset
       whenever it entered WFI with no radio/UART interrupts.)
       Feeding uses reload task RR[0] with the required magic value. */
    WDT_INTENCLR = 0xFFFFFFFFUL;
    WDT_EVENTS_TIMEOUT = 0;
    WDT_CRV = WDT_TIMEOUT_CRV;
    WDT_CONFIG = 0UL;
    WDT_RREN = 1UL;
    WDT_TASKS_START = 1UL;
    WDT_RR(0) = WDT_RELOAD_MAGIC;
}

static inline void watchdog_feed(void)
{
    WDT_RR(0) = WDT_RELOAD_MAGIC;
}

static uint8_t selftest_live(void)
{
    uint8_t mask = 0;
    uint32_t t0 = timer_now();
    uint32_t guard = 0;

    while (guard++ < 256UL && timer_now() == t0) {
    }
    if (timer_now() != t0) {
        mask |= (1U << 0);
    }
    if (RADIO_CRCCNF == RADIO_CRCCNF_BLE && RADIO_CRCPOLY == RADIO_CRCPOLY_BLE) {
        mask |= (1U << 1);
    }
    if (PPI_CH_EEP(0) == PPI_EEP_RADIO_ADDRESS &&
        PPI_CH_TEP(0) == PPI_TEP_TIMER0_CAPTURE0 &&
        PPI_CH_EEP(1) == PPI_EEP_RADIO_END &&
        PPI_CH_TEP(1) == PPI_TEP_TIMER0_CAPTURE1 &&
        (PPI_CHEN & 0x03UL) == 0x03UL) {
        mask |= (1U << 2);
    }
    if (UARTE_ENABLE == UARTE_ENABLE_ON) {
        mask |= (1U << 3);
    }
    if ((WDT_RUNSTATUS & 1UL) != 0UL) {
        mask |= (1U << 4);
    }
    if (TIMER0_BITMODE == 3UL && TIMER0_PRESCALER == 4UL) {
        mask |= (1U << 5);
    }
    return mask;
}

static void selftest_boot(void)
{
    boot_selftest_mask = selftest_live();
    /* watchdog_feed ensures the first full timeout window starts now */
    watchdog_feed();
}

/* -------------------------------------------------------------------------- */
/* Host command handling                                                      */
/* -------------------------------------------------------------------------- */
/* Drop queued multi-protocol reports (protocol switch / new session). */
static void proto_queue_clear(void)
{
    proto_head = 0U;
    proto_tail = 0U;
    proto_last_end = 0U;
}

static void stop_radio_main(void)
{
    tx_after_rx_armed = 0U;
    conn_tx_pending = TX_MODE_NONE;
    ppi_disable_timer_channels();
    timer_clear_compare_events();
    radio_stop_hw();
    NVIC_ICPR0 = (1UL << 1);
    board_conn_indicator(0);
    radio_state = ST_IDLE;
}

/* Call with interrupts locked when starting/stopping a BLE capture session:
   discard queued capture reports and not-yet-transmitted UART TX bytes so the
   new session does not receive stale packets from the previous mode. At most
   one <=64 B DMA chunk already in flight can drain; SLIP framing resyncs on
   the next SLIP_START byte. */
static void drop_stale_ble_reports_locked(void)
{
    uint16_t rt = report_tail;
    uint16_t tt = tx_tail;
    report_head = rt;
    tx_head = tt;
}

static void start_scan_main(void)
{
    uint32_t primask = irq_lock();
    stop_radio_main();
    proto_queue_clear();
    drop_stale_ble_reports_locked();
    proto_mode = PROTO_BLE;
    board_conn_indicator(0);
    session_accepted = 0U;
    capture_limit_reached = 0U;
    capture_stop_pending = 0U;
    radio_configure_adv();
    adv_channel = adv_hop_seq[0];
    radio_set_channel(adv_channel);
    arm_adv_listen(ST_SCAN, LISTEN_TIMEOUT_US);
    irq_unlock(primask);
}

static void start_follow_main(void)
{
    uint32_t primask = irq_lock();
    stop_radio_main();
    proto_queue_clear();
    drop_stale_ble_reports_locked();
    proto_mode = PROTO_BLE;
    board_conn_indicator(0);
    session_accepted = 0U;
    capture_limit_reached = 0U;
    capture_stop_pending = 0U;
    radio_configure_adv();
    adv_channel = adv_hop_seq[0];
    radio_set_channel(adv_channel);
    arm_adv_listen(ST_FOLLOW_ADV, LISTEN_TIMEOUT_US);
    irq_unlock(primask);
}


/* -------------------------------------------------------------------------- */
/* Multi-protocol radio configuration helpers (CUSTOM-1.3)                    */
/* -------------------------------------------------------------------------- */
static void radio_154_set_channel(uint8_t ch)
{
    uint32_t freq;
    if (ch < 11U) {
        ch = 11U;
    } else if (ch > 26U) {
        ch = 26U;
    }
    freq = (uint32_t)(ch - 10U) * 5UL; /* 2405..2480 MHz -> offset 5..80 */
    RADIO_FREQUENCY = freq;
    radio_channel = ch;
}

static void radio_configure_154(uint8_t ch, uint8_t dbm_byte)
{
    RADIO_MODE = RADIO_MODE_154;           /* IEEE 802.15.4-2006 250 kbit/s */
    RADIO_PCNF0 = 0x06000008UL;            /* LFLEN=8, PLEN=32bitZero, CRCINC=Include */
    RADIO_PCNF1 = 127UL;                   /* MAXLEN=127, no whitening, BALEN=0 */
    RADIO_CRCCNF = 0x00000202UL;           /* LEN=2, SKIPADDR=IEEE802154 */
    RADIO_CRCPOLY = 0x00011021UL;          /* CRC-16 CCITT */
    RADIO_CRCINIT = 0UL;
    RADIO_SFD = 0xA7UL;
    RADIO_TXADDRESS = 0UL;
    RADIO_RXADDRESSES = 1UL;
    RADIO_DACNF = 0UL;
    RADIO_DATAWHITEIV = 0UL;
    /* Default to TX shortcuts; arm_154_listen switches to RX shortcuts. */
    RADIO_SHORTS = RADIO_SHORTS_154_TX;
    RADIO_MODECNF0 = 1UL;
    RADIO_TXPOWER = tx_power_reg(dbm_byte);
    radio_154_set_channel(ch);
    radio_current_phy = 1U;
    radio_mode_is_adv = 0U;
}

static uint32_t esb_bytewise_bit_swap(uint32_t v)
{
    v = ((v & 0x55555555UL) << 1) | ((v & 0xAAAAAAAAUL) >> 1);
    v = ((v & 0x33333333UL) << 2) | ((v & 0xCCCCCCCCUL) >> 2);
    v = ((v & 0x0F0F0F0FUL) << 4) | ((v & 0xF0F0F0F0UL) >> 4);
    return v;
}

static uint32_t esb_bswap32(uint32_t v)
{
    return ((v & 0x000000FFUL) << 24) | ((v & 0x0000FF00UL) << 8) |
           ((v & 0x00FF0000UL) >> 8) | ((v & 0xFF000000UL) >> 24);
}

/* ESB DPL framing per Nordic nrf_esb:
   PCNF0 LFLEN=6, S0LEN=0, S1LEN=3; PCNF1 big-endian, no whitening,
   BALEN=addr_len-1, STATLEN=0, MAXLEN=32; CRC16 CCITT init 0xFFFF.
   RAM buffer: [length][S1 = pid<<1 | ack_req][payload].
   addr[] is in on-air byte order (addr[0] = first byte transmitted). nrf_esb's
   base_addr_p0 is big-endian (its byte 0 is transmitted last within the base),
   so the base part addr[0..addr_len-2] is reversed before the nrf_esb
   bytewise_bit_swap/bswap conversion; the prefix (addr[addr_len-1]) is the
   last on-air byte and is used as-is by bytewise_bit_swap. */
static void radio_configure_esb(uint8_t addr_len, const uint8_t addr[5],
                                uint8_t ch, uint8_t dbm_byte)
{
    uint32_t base = 0UL;
    uint32_t prefix;
    uint8_t i;

    if (addr_len < 2U) {
        addr_len = 2U;
    } else if (addr_len > 5U) {
        addr_len = 5U;
    }
    if (ch > 100U) {
        ch = 100U;
    }
    for (i = 0; i < (uint8_t)(addr_len - 1U); i++) {
        base |= (uint32_t)addr[(uint8_t)(addr_len - 2U - i)] << (8U * i);
    }
    prefix = (uint32_t)addr[addr_len - 1U];

    RADIO_MODE = 0UL;                      /* Nrf_1Mbit */
    RADIO_PCNF0 = 0x00030006UL;            /* LFLEN=6, S0LEN=0, S1LEN=3 */
    RADIO_PCNF1 = 0x01000000UL |           /* ENDIAN=Big, WHITEEN=0 */
                  ((uint32_t)(addr_len - 1U) << 16) |
                  (uint32_t)ESB_MAX_PAYLOAD;
    RADIO_BASE0 = esb_bswap32(esb_bytewise_bit_swap(base));
    RADIO_BASE1 = 0UL;
    RADIO_PREFIX0 = esb_bytewise_bit_swap(prefix);
    RADIO_PREFIX1 = 0UL;
    RADIO_TXADDRESS = 0UL;
    RADIO_RXADDRESSES = 1UL;
    RADIO_CRCCNF = 0x00000002UL;           /* CRC16 includes address */
    RADIO_CRCPOLY = 0x00011021UL;
    RADIO_CRCINIT = 0x0000FFFFUL;
    RADIO_DACNF = 0UL;
    RADIO_DATAWHITEIV = 0UL;
    RADIO_SHORTS = RADIO_SHORTS_ESB_BASE;
    RADIO_MODECNF0 = 1UL;
    RADIO_TXPOWER = tx_power_reg(dbm_byte);
    RADIO_FREQUENCY = (uint32_t)ch;        /* 2400 + ch MHz (ch 0..100) */
    radio_channel = ch;
    radio_current_phy = 1U;
    radio_mode_is_adv = 0U;
}

static void arm_154_listen(uint8_t ch)
{
    radio_154_set_channel(ch);
    RADIO_SHORTS = RADIO_SHORTS_154_RX;
    RADIO_PACKETPTR = (uint32_t)proto_rx_buf;
    ppi_enable_timeout_only();
    timer_clear_compare_events();
    timer_set_cc(0, timer_now() + PROTO_DWELL_US);
    clear_radio_events();
    radio_state = ST_154_RX;
    RADIO_TASKS_RXEN = 1;
}

static void arm_esb_listen(uint8_t ch)
{
    if (ch > 100U) {
        ch = 100U;
    }
    RADIO_FREQUENCY = (uint32_t)ch;
    radio_channel = ch;
    RADIO_SHORTS = RADIO_SHORTS_ESB_BASE;
    RADIO_PACKETPTR = (uint32_t)proto_rx_buf;
    ppi_enable_timeout_only();
    timer_clear_compare_events();
    timer_set_cc(0, timer_now() + ESB_DWELL_US);
    clear_radio_events();
    radio_state = ST_ESB_RX;
    RADIO_TASKS_RXEN = 1;
}

static void proto_reset_session(void)
{
    session_accepted = 0U;
    capture_limit_reached = 0U;
    capture_stop_pending = 0U;
    proto_last_end = 0U;
}

static void proto_stop_for_tx(void)
{
    if (conn.active) {
        notify_disconnect(DISC_REASON_HOST);
    }
    conn.active = 0;
    target_known = 0;
    board_conn_indicator(0);
    stop_radio_main();
    proto_queue_clear();
}

/* Configure and optionally start multi-protocol capture.
   Returns 0 ok, 2 invalid parameter. */
static uint8_t proto_start_capture(uint8_t proto, uint8_t mode, uint8_t ch,
                                   uint8_t dbm_byte, uint8_t flags,
                                   uint16_t pan, uint8_t addr_len,
                                   const uint8_t addr[5])
{
    uint8_t dbm = dbm_byte;

    if (proto > PROTO_ESB || mode > PROTO_MODE_SCAN) {
        return 2U;
    }
    if (dbm_byte != 0x7FU) {
        int8_t req = (int8_t)dbm_byte;
        if (req < -40 || req > 8) {
            return 2U;
        }
        dbm = (uint8_t)tx_power_quantize(req);
    } else {
        dbm = (uint8_t)tx_default_power;
    }
    if (proto == PROTO_BLE && mode != PROTO_MODE_STOP) {
        return 2U;
    }
    if (proto == PROTO_154) {
        if ((flags & ~0x01U) != 0U) {
            return 2U;
        }
        if (mode == PROTO_MODE_FIXED && (ch < 11U || ch > 26U)) {
            return 2U;
        }
    }
    if (proto == PROTO_ESB) {
        if (flags != 0U) {
            return 2U;
        }
        if (mode == PROTO_MODE_FIXED && ch > 100U) {
            return 2U;
        }
        if (mode != PROTO_MODE_STOP && (addr_len < 2U || addr_len > 5U)) {
            return 2U;
        }
    }

    {
        uint32_t pm = irq_lock();
        if (conn.active) {
            notify_disconnect(DISC_REASON_HOST);
        }
        conn.active = 0;
        target_known = 0;
        board_conn_indicator(0);
        proto_mode = proto;
        if (dbm_byte != 0x7FU) {
            tx_default_power = (int8_t)dbm;
        }
        if (mode == PROTO_MODE_STOP || proto == PROTO_BLE) {
            stop_radio_main();
            proto_queue_clear();
            irq_unlock(pm);
            return 0U;
        }
        stop_radio_main();
        proto_reset_session();
        proto_queue_clear();
        if (proto == PROTO_154) {
            uint8_t start_ch = (mode == PROTO_MODE_FIXED) ? ch : 11U;
            proto_154_flags = flags;
            proto_154_pan_id = pan;
            proto_154_channel = start_ch;
            proto_scan = (mode == PROTO_MODE_SCAN) ? 1U : 0U;
            radio_configure_154(start_ch, dbm);
            arm_154_listen(start_ch);
        } else {
            uint8_t start_ch = (mode == PROTO_MODE_FIXED) ? ch : 0U;
            uint8_t i;
            proto_esb_addr_len = addr_len;
            for (i = 0; i < 5U; i++) {
                proto_esb_addr[i] = addr[i];
            }
            proto_esb_channel = start_ch;
            proto_scan = (mode == PROTO_MODE_SCAN) ? 1U : 0U;
            radio_configure_esb(addr_len, addr, start_ch, dbm);
            arm_esb_listen(start_ch);
        }
        irq_unlock(pm);
    }
    return 0U;
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void host_handle_frame(const uint8_t *f, uint16_t len)
{
    uint8_t proto;
    uint16_t plen;
    const uint8_t *p;
    uint8_t id;

    if (len < 6U) {
        return;
    }
    proto = f[2];
    if (proto < 2U) {
        plen = f[1];
    } else {
        plen = (uint16_t)(f[0] | ((uint16_t)f[1] << 8));
    }
    if (plen > (uint16_t)(len - 6U)) {
        return;
    }
    p = f + 6U;
    id = f[5];

    switch (id) {
    case ID_REQ_FOLLOW:
        if (plen < 8U) {
            break;
        }
        {
            uint8_t i;
            uint32_t primask = irq_lock();
            /* Emit the disconnect snapshot with the previous target still
               intact before replacing the follow target below. */
            if (conn.active) {
                notify_disconnect(DISC_REASON_HOST);
            }
            conn.active = 0;
            target_known = 0;
            for (i = 0; i < 6U; i++) {
                target_air[i] = p[5U - i]; /* host MAC order -> on-air order */
            }
            follow_addr_type = p[6];
            follow_only_adv = (uint8_t)(p[7] & 0x01U);
            target_chsel_adv = 0;
            target_adv_hdr = 0;
            target_known = 1;
            start_follow_main();
            irq_unlock(primask);
        }
        break;

    case ID_REQ_SCAN_CONT:
        {
            uint32_t primask = irq_lock();
            if (conn.active) {
                notify_disconnect(DISC_REASON_HOST);
            }
            target_known = 0;
            conn.active = 0;
            start_scan_main();
            irq_unlock(primask);
        }
        break;

    case ID_PING_REQ:
        {
            uint8_t resp[2];
            resp[0] = 0x5BU;
            resp[1] = 0x04U; /* 1115 = sniffer firmware revision 3.0 */
            send_device_frame(ID_PING_RESP, resp, 2U);
        }
        break;

    case ID_SWITCH_BAUD_REQ:
        if (plen >= 4U) {
            uint32_t rate = read_le32(p);
            uint8_t resp[4];
            if (rate == 1000000UL || rate == 460800UL) {
                resp[0] = (uint8_t)(rate & 0xFFU);
                resp[1] = (uint8_t)((rate >> 8) & 0xFFU);
                resp[2] = (uint8_t)((rate >> 16) & 0xFFU);
                resp[3] = (uint8_t)((rate >> 24) & 0xFFU);
                if (send_device_frame(ID_SWITCH_BAUD_RESP, resp, 4U)) {
                    pending_baud = rate;
                    pending_baud_active = 1;
                }
            } else {
                uint32_t cur = current_baud;
                resp[0] = (uint8_t)(cur & 0xFFU);
                resp[1] = (uint8_t)((cur >> 8) & 0xFFU);
                resp[2] = (uint8_t)((cur >> 16) & 0xFFU);
                resp[3] = (uint8_t)((cur >> 24) & 0xFFU);
                send_device_frame(ID_SWITCH_BAUD_RESP, resp, 4U);
            }
        }
        break;

    case ID_SET_ADV_HOP_SEQ:
        if (plen >= 4U) {
            uint8_t n = p[0];
            if (n >= 1U && n <= 3U) {
                uint8_t i;
                uint8_t ok = 1;
                for (i = 0; i < n; i++) {
                    uint8_t ch = p[1U + i];
                    if (ch < 37U || ch > 39U) {
                        ok = 0;
                    }
                }
                if (ok) {
                    uint32_t primask = irq_lock();
                    for (i = 0; i < 3U; i++) {
                        adv_hop_seq[i] = (i < n) ? p[1U + i] : 37U;
                    }
                    adv_hop_len = n;
                    irq_unlock(primask);
                }
            }
        }
        break;

    case ID_REQ_VERSION:
        {
            static const char ver[] = "CUSTOM-1.3";
            send_device_frame(ID_RESP_VERSION, (const uint8_t *)ver, (uint16_t)(sizeof(ver) - 1U));
        }
        break;

    case ID_REQ_TIMESTAMP:
        {
            uint32_t t = timer_now();
            uint8_t resp[4];
            resp[0] = (uint8_t)(t & 0xFFU);
            resp[1] = (uint8_t)((t >> 8) & 0xFFU);
            resp[2] = (uint8_t)((t >> 16) & 0xFFU);
            resp[3] = (uint8_t)((t >> 24) & 0xFFU);
            send_device_frame(ID_RESP_TIMESTAMP, resp, 4U);
        }
        break;

    case ID_GO_IDLE:
        {
            uint32_t primask = irq_lock();
            if (conn.active) {
                notify_disconnect(DISC_REASON_HOST);
            }
            target_known = 0;
            conn.active = 0;
            session_accepted = 0U;
            capture_limit_reached = 0U;
            capture_stop_pending = 0U;
            board_conn_indicator(0);
            stop_radio_main();
            proto_queue_clear();
            drop_stale_ble_reports_locked();
            irq_unlock(primask);
        }
        break;

    case ID_REQ_CAPABILITIES:
        {
            uint8_t r[28];
            memset(r, 0, sizeof(r));
            r[0] = 1U;                    /* extension version */
            r[1] = 2U;                    /* framing protocol version */
            r[2] = 255U;                  /* u8 max; firmware accepts frames up to 274 B total */
            r[3] = 255U;                  /* max BLE data payload */
            put_le32(r + 4, CAPABILITY_BITS);
            put_le32(r + 8, REPORT_QDEPTH);
            put_le32(r + 12, TX_RING_SIZE);
            put_le32(r + 16, EVENT_QDEPTH);
            put_le32(r + 20, EVENT_PAYLOAD_LEN);
            r[24] = 8U;                   /* supported adv type mask bits */
            r[25] = 1U;                   /* one address-filter entry */
            r[26] = 0x07U;                /* protocol mask: BLE, 802.15.4, ESB */
            r[27] = 2U;                   /* 1 = RX-only, 2 = RX+TX active */
            send_device_frame(ID_RESP_CAPABILITIES, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_REQ_STATUS:
        {
            uint8_t r[48];
            uint32_t flags = 0;
            uint8_t i;
            uint32_t pm = irq_lock();
            memset(r, 0, sizeof(r));
            r[0] = radio_state;
            if (conn.active) {
                r[1] = 3U; /* connection mode */
            } else if (radio_state == ST_154_RX) {
                r[1] = 4U; /* IEEE 802.15.4 capture */
            } else if (radio_state == ST_ESB_RX) {
                r[1] = 5U; /* ESB / proprietary capture */
            } else if (radio_state == ST_IDLE) {
                r[1] = 0U;
            } else {
                r[1] = target_known ? 2U : 1U; /* follow / scan */
            }
            r[2] = radio_channel;
            r[3] = radio_current_phy;
            if (target_known) {
                flags |= STATUS_F_TARGET_KNOWN;
            }
            if (conn.active) {
                flags |= STATUS_F_CONN_ACTIVE;
            }
            if (conn.encrypted) {
                flags |= STATUS_F_CONN_ENCRYPTED;
            }
            if (conn.csa2) {
                flags |= STATUS_F_CSA2;
            }
            if (capture_limit != 0U) {
                flags |= STATUS_F_LIMIT_ACTIVE;
            }
            if (capture_limit_reached) {
                flags |= STATUS_F_LIMIT_REACHED;
            }
            if (state_events_enabled) {
                flags |= STATUS_F_EVENTS_ENABLED;
            }
            if (current_baud == 460800UL) {
                flags |= STATUS_F_BAUD_460800;
            }
            if (filter_flags & 0x01U) {
                flags |= STATUS_F_FILTER_ADDR;
            }
            if (filter_flags & 0x02U) {
                flags |= STATUS_F_FILTER_TYPE;
            }
            if (filter_flags & 0x04U) {
                flags |= STATUS_F_FILTER_RSSI;
            }
            if ((WDT_RUNSTATUS & 1UL) != 0UL) {
                flags |= STATUS_F_WDT_RUNNING;
            }
            put_le32(r + 4, flags);
            if (target_known) {
                for (i = 0; i < 6U; i++) {
                    r[8U + i] = target_air[5U - i]; /* host display order */
                }
                r[14] = follow_addr_type;
            }
            r[15] = direction;
            put_le16(r + 16, conn.event_counter);
            r[18] = conn.hop;
            r[19] = conn.sca;
            memcpy(r + 20, conn.aa, 4U);
            memcpy(r + 24, conn.chm, 5U);
            r[29] = conn.phy_c2p;
            r[30] = conn.phy_p2c;
            r[31] = conn.terminate_pending;
            put_le32(r + 32, conn.serial);
            put_le32(r + 36, session_accepted);
            put_le32(r + 40, capture_limit);
            put_le32(r + 44, timer_now());
            irq_unlock(pm);
            send_device_frame(ID_RESP_STATUS, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_REQ_STATS:
        {
            uint8_t r[84];
            uint32_t pm = irq_lock();
            put_le32(r + 0,  stat_total_air);
            put_le32(r + 4,  stat_crc_ok);
            put_le32(r + 8,  stat_crc_bad);
            put_le32(r + 12, stat_reports_accepted);
            put_le32(r + 16, stat_reports_sent);
            put_le32(r + 20, stat_reports_filtered);
            put_le32(r + 24, stat_report_queue_drops);
            put_le32(r + 28, stat_cmd_queue_drops);
            put_le32(r + 32, stat_slip_rx_overflows);
            put_le32(r + 36, stat_uart_errors);
            put_le32(r + 40, stat_connections_started);
            put_le32(r + 44, stat_connections_ended);
            put_le32(r + 48, stat_connection_timeouts);
            put_le32(r + 52, stat_ll_terminate);
            put_le32(r + 56, stat_state_event_drops);
            put_le32(r + 60, stat_capture_limit_hits);
            put_le32(r + 64, stat_tx_sent);
            put_le32(r + 68, stat_tx_failed);
            put_le32(r + 72, stat_tx_aborted);
            put_le32(r + 76, stat_tx_after_rx);
            put_le32(r + 80, stat_tx_conn_injected);
            irq_unlock(pm);
            send_device_frame(ID_RESP_STATS, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_RESET_STATS:
        {
            uint8_t r[1];
            uint32_t pm = irq_lock();
            stat_total_air = 0U;
            stat_crc_ok = 0U;
            stat_crc_bad = 0U;
            stat_reports_accepted = 0U;
            stat_reports_sent = 0U;
            stat_reports_filtered = 0U;
            stat_report_queue_drops = 0U;
            stat_cmd_queue_drops = 0U;
            stat_slip_rx_overflows = 0U;
            stat_uart_errors = 0U;
            stat_connections_started = 0U;
            stat_connections_ended = 0U;
            stat_connection_timeouts = 0U;
            stat_ll_terminate = 0U;
            stat_state_event_drops = 0U;
            stat_capture_limit_hits = 0U;
            stat_tx_sent = 0U;
            stat_tx_failed = 0U;
            stat_tx_aborted = 0U;
            stat_tx_after_rx = 0U;
            stat_tx_conn_injected = 0U;
            irq_unlock(pm);
            r[0] = 0U;
            send_device_frame(ID_RESP_RESET_STATS, r, 1U);
        }
        break;

    case ID_SET_FILTER:
        {
            uint8_t r[12];
            uint8_t status = 0U;
            uint8_t flags = 0U;
            uint8_t atyp = 2U;
            uint16_t mask = 0U;
            int8_t min_dbm = 0;
            uint32_t pm;

            if (plen < 11U) {
                status = 1U;
            } else {
                flags = p[0];
                atyp = p[1];
                mask = (uint16_t)((uint16_t)p[8] | ((uint16_t)p[9] << 8));
                min_dbm = (int8_t)p[10];
                if ((flags & ~0x07U) != 0U || atyp > 2U ||
                    (mask & 0xFF00U) != 0U ||
                    ((flags & 0x02U) != 0U && mask == 0U) ||
                    min_dbm > 0 || min_dbm < -127 ||
                    ((flags & 0x04U) != 0U && min_dbm == 0)) {
                    status = 2U;
                }
            }
            if (status == 0U) {
                uint8_t i;
                pm = irq_lock();
                filter_flags = (uint8_t)(flags & 0x07U);
                filter_addr_type = atyp;
                for (i = 0; i < 6U; i++) {
                    filter_addr_air[i] = p[7U - i]; /* host order -> air */
                }
                filter_type_mask = mask;
                filter_rssi_min = min_dbm;
                irq_unlock(pm);
            }
            {
                uint8_t i;
                pm = irq_lock();
                r[0] = status;
                r[1] = filter_flags;
                r[2] = filter_addr_type;
                for (i = 0; i < 6U; i++) {
                    r[3U + i] = filter_addr_air[5U - i];
                }
                put_le16(r + 9, filter_type_mask);
                r[11] = (uint8_t)filter_rssi_min;
                irq_unlock(pm);
            }
            send_device_frame(ID_RESP_FILTER, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_SET_CAPTURE_CFG:
        {
            uint8_t r[6];
            uint8_t status = 0U;
            uint32_t pm;

            if (plen < 5U) {
                status = 1U;
            } else {
                uint32_t limit = read_le32(p);
                uint8_t cfgflags = p[4];
                if ((cfgflags & ~0x01U) != 0U) {
                    status = 2U;
                } else {
                    pm = irq_lock();
                    capture_limit = limit;
                    state_events_enabled = (uint8_t)(cfgflags & 0x01U);
                    session_accepted = 0U;
                    capture_limit_reached = 0U;
                    capture_stop_pending = 0U;
                    irq_unlock(pm);
                }
            }
            pm = irq_lock();
            r[0] = status;
            put_le32(r + 1, capture_limit);
            r[5] = state_events_enabled ? 1U : 0U;
            irq_unlock(pm);
            send_device_frame(ID_RESP_CAPTURE_CFG, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_REQ_SELFTEST:
        {
            uint8_t r[8];
            uint8_t live = selftest_live();
            r[0] = (((boot_selftest_mask & SELFTEST_BOOT_EXPECTED) ==
                     SELFTEST_BOOT_EXPECTED) &&
                    ((live & SELFTEST_ALL_BITS) == SELFTEST_ALL_BITS)) ? 1U : 0U;
            r[1] = boot_selftest_mask;
            r[2] = live;
            r[3] = 0U;
            put_le32(r + 4, boot_reset_reason);
            send_device_frame(ID_RESP_SELFTEST, r, (uint16_t)sizeof(r));
        }
        break;


    /* ---------------- Active TX extension (CUSTOM-1.2) ---------------- */
    case ID_REQ_TX_RAW:
        {
            uint8_t r[6];
            uint8_t status = TX_STATUS_BAD_PARAM;
            uint8_t flags = 0U, ch = 0U, phy = 1U, dbm = 0U, hdr = 0U, pl = 0U;
            uint32_t delay_us = 0UL;
            uint8_t aa[4] = {0, 0, 0, 0};
            uint32_t crcinit_reg = 0UL;
            uint8_t i;

            memset(r, 0, sizeof(r));
            if (plen >= 17U) {
                flags = p[0];
                ch = p[1];
                phy = p[2];
                dbm = p[3];
                delay_us = read_le32(p + 4U);
                for (i = 0; i < 4U; i++) {
                    aa[i] = p[8U + i];
                }
                crcinit_reg = (uint32_t)p[12] | ((uint32_t)p[13] << 8) |
                              ((uint32_t)p[14] << 16);
                hdr = p[15];
                pl = p[16];
                if (pl > 251U || (uint16_t)(17U + pl) > plen) {
                    status = TX_STATUS_BAD_PARAM;
                } else if ((flags & ~0x07U) != 0U || ch > 39U ||
                           ((flags & 0x01U) != 0U && phy != 1U && phy != 2U) ||
                           ((flags & 0x01U) == 0U && pl > 37U) ||
                           ((flags & 0x03U) == 0x03U) ||
                           ((flags & 0x06U) == 0x06U) ||
                           ((flags & 0x04U) != 0U && (flags & 0x01U) != 0U)) {
                    status = TX_STATUS_BAD_PARAM;
                } else {
                    if ((int8_t)dbm == 127) {
                        dbm = (uint8_t)tx_default_power;
                    }
                    if ((flags & 0x04U) != 0U) {
                        /* Arm a TIFS response after the next received packet
                           while scanning/following advertising channels. */
                        uint32_t pm = irq_lock();
                        if (radio_state_is_tx(radio_state) || conn.active ||
                            !radio_mode_is_adv ||
                            !(radio_state == ST_SCAN || radio_state == ST_SCAN_WAIT_REQ ||
                              radio_state == ST_SCAN_WAIT_RSP || radio_state == ST_FOLLOW_ADV ||
                              radio_state == ST_FOLLOW_WAIT_CONN ||
                              radio_state == ST_FOLLOW_WAIT_RSP)) {
                            status = TX_STATUS_BAD_STATE;
                        } else if (pl > 37U || !tx_build_pdu(hdr, p + 17U, pl)) {
                            status = TX_STATUS_BAD_PARAM;
                        } else {
                            RADIO_TXPOWER = tx_power_reg(dbm);
                            tx_after_rx_offset = tx_clamp_trigger(delay_us);
                            tx_after_rx_armed = 1U;
                            status = TX_STATUS_OK;
                        }
                        irq_unlock(pm);
                    } else if ((flags & 0x02U) != 0U) {
                        /* One-shot scheduled raw TX (radio left idle). */
                        if (delay_us < 20UL || delay_us > 3600000UL) {
                            status = TX_STATUS_BAD_PARAM;
                        } else {
                            uint32_t pm = irq_lock();
                            if (conn.active) {
                                status = TX_STATUS_BAD_STATE;
                            } else if (radio_state_is_tx(radio_state)) {
                                status = TX_STATUS_BUSY;
                            } else if (!tx_build_pdu(hdr, p + 17U, pl)) {
                                status = TX_STATUS_BAD_PARAM;
                            } else {
                                tx_after_rx_armed = 0U;
                                conn_tx_pending = TX_MODE_NONE;
                                radio_stop_hw();
                                ppi_disable_timer_channels();
                                timer_clear_compare_events();
                                if ((flags & 0x01U) != 0U) {
                                    tx_radio_prepare_custom(aa, crcinit_reg, phy, ch, dbm);
                                } else {
                                    tx_radio_prepare_adv(ch, dbm);
                                }
                                tx_done_reason = 0U;
                                tx_arm_trigger(timer0_now() + delay_us);
                                radio_state = ST_TX_SCHEDULED;
                                status = TX_STATUS_OK;
                            }
                            irq_unlock(pm);
                        }
                    } else {
                        /* Blocking one-shot immediate raw TX. */
                        uint32_t pm = irq_lock();
                        if (radio_state_is_tx(radio_state)) {
                            status = TX_STATUS_BUSY;
                        } else if (!tx_build_pdu(hdr, p + 17U, pl)) {
                            status = TX_STATUS_BAD_PARAM;
                        } else {
                            if (conn.active) {
                                notify_disconnect(DISC_REASON_HOST);
                                conn.active = 0;
                                target_known = 0;
                                board_conn_indicator(0);
                            }
                            tx_after_rx_armed = 0U;
                            conn_tx_pending = TX_MODE_NONE;
                            ppi_disable_timer_channels();
                            timer_clear_compare_events();
                            radio_stop_hw();
                            if ((flags & 0x01U) != 0U) {
                                tx_radio_prepare_custom(aa, crcinit_reg, phy, ch, dbm);
                            } else {
                                tx_radio_prepare_adv(ch, dbm);
                            }
                            status = tx_radio_send_blocking();
                            radio_state = ST_IDLE;
                        }
                        irq_unlock(pm);
                    }
                }
            }
            r[0] = status;
            r[1] = 0U;
            put_le32(r + 2, stat_tx_sent);
            send_device_frame(ID_RESP_TX_RAW, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_REQ_SET_TX_POWER:
        {
            uint8_t r[2];
            uint8_t status = TX_STATUS_OK;
            int8_t applied = tx_default_power;
            if (plen < 1U) {
                status = TX_STATUS_BAD_PARAM;
            } else {
                int8_t req = (int8_t)p[0];
                if (req < -40 || req > 8) {
                    status = TX_STATUS_BAD_PARAM;
                    applied = tx_default_power;
                } else {
                    applied = tx_power_quantize(req);
                    tx_default_power = applied;
                    if (!radio_state_is_tx(radio_state)) {
                        RADIO_TXPOWER = tx_power_reg((uint8_t)applied);
                    }
                }
            }
            r[0] = status;
            r[1] = (uint8_t)applied;
            send_device_frame(ID_RESP_SET_TX_POWER, r, 2U);
        }
        break;

    case ID_REQ_CONN_INJECT:
        {
            uint8_t r[5];
            uint8_t status = TX_STATUS_BAD_PARAM;
            memset(r, 0, sizeof(r));
            if (plen >= 7U) {
                uint8_t mode = p[0];
                uint32_t off = read_le32(p + 1U);
                uint8_t hdr = p[5];
                uint8_t pl = p[6];
                if (mode > 1U || pl > 251U || (uint16_t)(7U + pl) > plen) {
                    status = TX_STATUS_BAD_PARAM;
                } else {
                    uint32_t pm = irq_lock();
                    if (!conn.active || radio_state_is_tx(radio_state) ||
                        (radio_state != ST_CONN_EVENT_WAIT &&
                         radio_state != ST_CONN_NEXT_PACKET)) {
                        status = TX_STATUS_BAD_STATE;
                    } else if (conn_tx_pending != TX_MODE_NONE) {
                        status = TX_STATUS_BUSY;
                    } else if (!tx_build_pdu(hdr, p + 7U, pl)) {
                        status = TX_STATUS_BAD_PARAM;
                    } else {
                        conn_tx_offset = tx_clamp_trigger(off);
                        conn_tx_pending = (mode == 0U) ? TX_MODE_CONN_AFTER_RX
                                                       : TX_MODE_CONN_ANCHOR;
                        status = TX_STATUS_OK;
                    }
                    irq_unlock(pm);
                }
            }
            r[0] = status;
            put_le32(r + 1, stat_tx_conn_injected);
            send_device_frame(ID_RESP_CONN_INJECT, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_REQ_TX_ABORT:
        {
            uint8_t r[5];
            uint8_t status = TX_STATUS_NOTHING;
            uint32_t pm = irq_lock();
            if (radio_state_is_tx(radio_state)) {
                uint8_t was = radio_state;
                RADIO_TASKS_DISABLE = 1;
                radio_stop_hw();
                ppi_disable_timer_channels();
                timer_clear_compare_events();
                stat_tx_aborted++;
                if (was == ST_CONN_TX_AFTER_RX || was == ST_CONN_TX_ANCHOR) {
                    if (conn.active) {
                        radio_state = ST_IDLE;
                        conn_tx_complete_resume_rx(timer0_now() + 9UL);
                    } else {
                        radio_state = ST_IDLE;
                    }
                } else if (was == ST_TX_AFTER_RX_ADV && radio_mode_is_adv && !conn.active) {
                    radio_state = ST_IDLE;
                    adv_hop_and_listen(tx_resume_adv_state);
                } else {
                    radio_state = ST_IDLE;
                }
                status = TX_STATUS_OK;
            } else if (tx_after_rx_armed || conn_tx_pending != TX_MODE_NONE) {
                tx_after_rx_armed = 0U;
                conn_tx_pending = TX_MODE_NONE;
                status = TX_STATUS_OK;
            }
            irq_unlock(pm);
            r[0] = status;
            put_le32(r + 1, stat_tx_aborted);
            send_device_frame(ID_RESP_TX_ABORT, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_REQ_TX_STATUS:
        {
            uint8_t r[24];
            uint32_t pm = irq_lock();
            uint8_t stflags = 0U;
            uint8_t mode = 0U;
            memset(r, 0, sizeof(r));
            if (tx_after_rx_armed) {
                stflags |= 0x01U;
            }
            if (conn_tx_pending != TX_MODE_NONE) {
                stflags |= 0x02U;
            }
            if (radio_state_is_tx(radio_state)) {
                stflags |= 0x04U;
            }
            if (radio_state == ST_TX_SCHEDULED) {
                mode = 4U;
            } else if (radio_state == ST_TX_AFTER_RX_ADV) {
                mode = 1U;
            } else if (radio_state == ST_CONN_TX_AFTER_RX) {
                mode = 2U;
            } else if (radio_state == ST_CONN_TX_ANCHOR) {
                mode = 3U;
            } else if (conn_tx_pending == TX_MODE_CONN_ANCHOR) {
                mode = 3U;
            } else if (conn_tx_pending == TX_MODE_CONN_AFTER_RX) {
                mode = 2U;
            } else if (tx_after_rx_armed) {
                mode = 1U;
            }
            r[0] = stflags;
            r[1] = mode;
            r[2] = (uint8_t)tx_default_power;
            put_le32(r + 4, stat_tx_sent);
            put_le32(r + 8, stat_tx_failed);
            put_le32(r + 12, stat_tx_aborted);
            put_le32(r + 16, stat_tx_after_rx);
            put_le32(r + 20, stat_tx_conn_injected);
            irq_unlock(pm);
            send_device_frame(ID_RESP_TX_STATUS, r, (uint16_t)sizeof(r));
        }
        break;


    /* ---------------- Multi-protocol extension (CUSTOM-1.3) ---------------- */
    case ID_REQ_PROTO_CFG:
        {
            uint8_t r[16];
            uint8_t status = 0U;
            uint8_t proto = 0U, mode = 0U, ch = 0U, dbm_byte = 0x7FU;
            uint8_t flags = 0U, addr_len = 0U;
            uint16_t pan = 0U;
            uint8_t addr[5] = {0, 0, 0, 0, 0};

            if (plen < 15U) {
                status = 1U;
            } else {
                proto = p[0];
                mode = p[1];
                ch = p[2];
                dbm_byte = p[3];
                flags = p[4];
                pan = (uint16_t)(p[5] | ((uint16_t)p[6] << 8));
                addr_len = p[7];
                memcpy(addr, p + 8, 5U);
                if (p[13] != 0U || p[14] != 0U) {
                    status = 2U;
                } else {
                    status = proto_start_capture(proto, mode, ch, dbm_byte,
                                                 flags, pan, addr_len, addr);
                }
            }
            memset(r, 0, sizeof(r));
            {
                uint32_t pm = irq_lock();
                r[0] = status;
                r[1] = proto_mode;
                if (radio_state == ST_154_RX || radio_state == ST_ESB_RX) {
                    r[2] = proto_scan ? PROTO_MODE_SCAN : PROTO_MODE_FIXED;
                } else {
                    r[2] = PROTO_MODE_STOP;
                }
                r[3] = radio_channel;
                r[4] = (uint8_t)tx_default_power;
                if (proto_mode == PROTO_154) {
                    r[5] = proto_154_flags;
                    put_le16(r + 6, proto_154_pan_id);
                } else if (proto_mode == PROTO_ESB) {
                    uint8_t i;
                    r[8] = proto_esb_addr_len;
                    for (i = 0; i < 5U; i++) {
                        r[9U + i] = proto_esb_addr[i];
                    }
                }
                r[15] = radio_state;
                irq_unlock(pm);
            }
            send_device_frame(ID_RESP_PROTO_CFG, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_REQ_154_TX:
        {
            uint8_t r[5];
            uint8_t status = TX_STATUS_BAD_PARAM;
            memset(r, 0, sizeof(r));
            if (plen >= 9U) {
                uint8_t flags = p[0];
                uint8_t ch = p[1];
                uint8_t dbm_byte = p[3];
                uint32_t delay_us = read_le32(p + 4U);
                uint8_t mac_len = p[8];
                if ((flags & ~0x01U) != 0U || ch < 11U || ch > 26U ||
                    mac_len < 3U || mac_len > 125U ||
                    (uint16_t)(9U + mac_len) > plen ||
                    ((flags & 0x01U) != 0U && (delay_us < 20UL || delay_us > 3600000UL))) {
                    status = TX_STATUS_BAD_PARAM;
                } else {
                    uint8_t dbm;
                    uint8_t power_ok = 1U;
                    if (dbm_byte == 0x7FU) {
                        dbm = (uint8_t)tx_default_power;
                    } else if ((int8_t)dbm_byte < -40 || (int8_t)dbm_byte > 8) {
                        power_ok = 0U;
                        dbm = 0U;
                    } else {
                        dbm = (uint8_t)tx_power_quantize((int8_t)dbm_byte);
                    }
                    if (!power_ok) {
                        status = TX_STATUS_BAD_PARAM;
                    } else {
                        uint32_t pm = irq_lock();
                        if (radio_state_is_tx(radio_state)) {
                            status = TX_STATUS_BUSY;
                        } else {
                            proto_stop_for_tx();
                            radio_configure_154(ch, dbm);
                            tx_buf[0] = (uint8_t)(mac_len + 2U); /* PHR */
                            memcpy(&tx_buf[1], p + 9U, mac_len);
                            tx_buf[1U + mac_len] = 0U;
                            tx_buf[2U + mac_len] = 0U;
                            if ((flags & 0x01U) != 0U) {
                                tx_done_reason = 4U;
                                tx_arm_trigger(timer0_now() + delay_us);
                                radio_state = ST_TX_SCHEDULED;
                                status = TX_STATUS_OK;
                            } else {
                                RADIO_PACKETPTR = (uint32_t)&tx_buf[0];
                                status = tx_radio_send_blocking();
                                radio_state = ST_IDLE;
                            }
                        }
                        irq_unlock(pm);
                    }
                }
            }
            r[0] = status;
            put_le32(r + 1, stat_tx_sent);
            send_device_frame(ID_RESP_154_TX, r, (uint16_t)sizeof(r));
        }
        break;

    case ID_REQ_ESB_TX:
        {
            uint8_t r[5];
            uint8_t status = TX_STATUS_BAD_PARAM;
            memset(r, 0, sizeof(r));
            if (plen >= 16U) {
                uint8_t flags = p[0];
                uint8_t ch = p[1];
                uint8_t dbm_byte = p[3];
                uint32_t delay_us = read_le32(p + 4U);
                uint8_t addr_len = p[8];
                uint8_t pid = p[14];
                uint8_t path_len = p[15];
                if ((flags & ~0x03U) != 0U || ch > 100U ||
                    addr_len < 2U || addr_len > 5U || pid > 3U ||
                    path_len > ESB_MAX_PAYLOAD ||
                    (uint16_t)(16U + path_len) > plen ||
                    ((flags & 0x01U) != 0U && (delay_us < 20UL || delay_us > 3600000UL))) {
                    status = TX_STATUS_BAD_PARAM;
                } else {
                    uint8_t dbm;
                    uint8_t power_ok = 1U;
                    if (dbm_byte == 0x7FU) {
                        dbm = (uint8_t)tx_default_power;
                    } else if ((int8_t)dbm_byte < -40 || (int8_t)dbm_byte > 8) {
                        power_ok = 0U;
                        dbm = 0U;
                    } else {
                        dbm = (uint8_t)tx_power_quantize((int8_t)dbm_byte);
                    }
                    if (!power_ok) {
                        status = TX_STATUS_BAD_PARAM;
                    } else {
                        uint32_t pm = irq_lock();
                        if (radio_state_is_tx(radio_state)) {
                            status = TX_STATUS_BUSY;
                        } else {
                            proto_stop_for_tx();
                            radio_configure_esb(addr_len, p + 9U, ch, dbm);
                            tx_buf[0] = path_len;
                            tx_buf[1] = (uint8_t)(((pid & 0x03U) << 1) |
                                                  ((flags & 0x02U) ? 0x01U : 0x00U));
                            memcpy(&tx_buf[2], p + 16U, path_len);
                            if ((flags & 0x01U) != 0U) {
                                tx_done_reason = 5U;
                                tx_arm_trigger(timer0_now() + delay_us);
                                radio_state = ST_TX_SCHEDULED;
                                status = TX_STATUS_OK;
                            } else {
                                RADIO_PACKETPTR = (uint32_t)&tx_buf[0];
                                status = tx_radio_send_blocking();
                                radio_state = ST_IDLE;
                            }
                        }
                        irq_unlock(pm);
                    }
                }
            }
            r[0] = status;
            put_le32(r + 1, stat_tx_sent);
            send_device_frame(ID_RESP_ESB_TX, r, (uint16_t)sizeof(r));
        }
        break;

    default:
        break;
    }
}

static void process_one_cmd(void)
{
    uint16_t rd = cmd_rd;
    uint16_t idx;
    uint16_t len;
    uint8_t local[CMD_QMAX];
    uint16_t i;

    if (rd == cmd_wr) {
        return;
    }
    idx = (uint16_t)(rd & (CMD_QDEPTH - 1U));
    len = cmd_q_len[idx];
    if (len > CMD_QMAX) {
        len = CMD_QMAX;
    }
    for (i = 0; i < len; i++) {
        local[i] = cmd_q[idx][i];
    }
    cmd_rd = (uint16_t)(rd + 1U);
    host_handle_frame(local, len);
}

/* -------------------------------------------------------------------------- */
/* main                                                                       */
/* -------------------------------------------------------------------------- */
int main(void)
{
    uint32_t primask;

    primask = irq_lock();

    reset_reason_capture();
    board_pins_init();
    timer_init();
    ppi_init();
    radio_init();

    /* Enable RADIO (IRQ1) and UARTE0 (IRQ2). UART receive gets higher
       urgency so host commands are never lost while a radio packet is
       being processed; radio windows have wide (~100us) margins. */
    REG8(0xE000E401UL) = 0x80U; /* RADIO priority */
    REG8(0xE000E402UL) = 0x00U; /* UARTE0 priority */
    NVIC_ICPR0 = (1UL << 1);    /* UARTE0 clears its own pending bit in uart_apply() */
    NVIC_ISER0 = (1UL << 1) | (1UL << 2);

    /* Start the UART last so no byte can arrive while the radio/Ppi/timer
       setup is still in progress. */
    uart_apply(UARTE_BAUD_1M);
    current_baud = 1000000UL;
    uart_apply_pending_baud_now();

    /* Start in continuous advertising scan mode automatically. */
    target_known = 0;
    conn.active = 0;
    radio_configure_adv();
    adv_channel = adv_hop_seq[0];
    radio_set_channel(adv_channel);
    arm_adv_listen(ST_SCAN, LISTEN_TIMEOUT_US);

    watchdog_init();
    selftest_boot();

    irq_unlock(primask);

    for (;;) {
        watchdog_feed();
        uart_rx_drain();

        if (cmd_rd != cmd_wr) {
            process_one_cmd();
            continue;
        }

        if (pending_baud_active) {
            uart_apply_pending_baud_now();
            if (pending_baud_active) {
                uint32_t pm = irq_lock();
                if (pending_baud_active && !uart_tx_is_idle()) {
                    __asm volatile("nop");
                }
                irq_unlock(pm);
            }
            continue;
        }

        if (capture_stop_pending) {
            uint32_t pm = irq_lock();
            if (capture_stop_pending) {
                if (conn.active) {
                    notify_disconnect(DISC_REASON_LIMIT);
                }
                conn.active = 0;
                stop_radio_main();
                capture_stop_pending = 0U;
                stat_capture_limit_hits++;
                enqueue_state_event(EV_CAPTURE_LIMIT, 0U);
            }
            irq_unlock(pm);
            continue;
        }

        if (event_head != event_tail) {
            if (!send_one_event()) {
                uint32_t pm = irq_lock();
                if (event_head != event_tail && tx_active) {
                    __asm volatile("nop");
                }
                irq_unlock(pm);
            }
            continue;
        }

        if (proto_head != proto_tail) {
            if (!send_one_proto_report()) {
                uint32_t pm = irq_lock();
                if (proto_head != proto_tail && tx_active) {
                    __asm volatile("nop");
                }
                irq_unlock(pm);
            }
            continue;
        }

        if (report_head != report_tail) {
            if (!send_one_report()) {
                /* TX ring full: wait for ENDTX to free space. */
                uint32_t pm = irq_lock();
                if (report_head != report_tail && tx_active) {
                    __asm volatile("nop");
                }
                irq_unlock(pm);
            }
            continue;
        }

        /* Busy-poll until the next radio/UART event.  WFI is intentionally
         * not used: entering/exiting sleep adds latency between the bytes of
         * a back-to-back 1 Mbaud host command, which can make the 1-byte RX
         * landing buffers overwrite each other. */
        {
            uint32_t pm = irq_lock();
            if (cmd_rd == cmd_wr && rx_head == rx_tail && !pending_baud_active &&
                !capture_stop_pending && event_head == event_tail &&
                proto_head == proto_tail && report_head == report_tail) {
                __asm volatile("nop");
            }
            irq_unlock(pm);
        }
    }
}