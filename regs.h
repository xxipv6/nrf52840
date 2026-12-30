/*
 * E104-BT5040UA custom BLE sniffer firmware
 * Clean-room register definitions (directly from public nRF52840 product spec / bitfields header).
 *
 * Peripheral registers are exposed as macros using explicit byte offsets so the layout is
 * unambiguous and independent of any vendor SDK.
 */
#ifndef REGS_H
#define REGS_H

#include <stdint.h>

#define REG32(addr) (*(volatile uint32_t *)(addr))
#define REG8(addr)  (*(volatile uint8_t  *)(addr))

/* -------------------------------------------------------------------------- */
/* CLOCK (0x40000000)                                                         */
/* -------------------------------------------------------------------------- */
#define CLOCK_BASE                0x40000000UL
#define CLOCK_TASKS_HFCLKSTART    REG32(CLOCK_BASE + 0x000UL)
#define CLOCK_EVENTS_HFCLKSTARTED REG32(CLOCK_BASE + 0x100UL)
#define CLOCK_HFCLKSTAT           REG32(CLOCK_BASE + 0x40CUL)

/* -------------------------------------------------------------------------- */
/* POWER / WDT                                                                */
/* -------------------------------------------------------------------------- */
#define POWER_BASE                0x40000000UL
#define POWER_RESETREAS           REG32(POWER_BASE + 0x400UL)

#define WDT_BASE                  0x40010000UL
#define WDT_TASKS_START           REG32(WDT_BASE + 0x000UL)
#define WDT_EVENTS_TIMEOUT        REG32(WDT_BASE + 0x100UL)
#define WDT_INTENSET              REG32(WDT_BASE + 0x304UL)
#define WDT_INTENCLR              REG32(WDT_BASE + 0x308UL)
#define WDT_RUNSTATUS             REG32(WDT_BASE + 0x400UL)
#define WDT_REQSTATUS             REG32(WDT_BASE + 0x404UL)
#define WDT_CRV                   REG32(WDT_BASE + 0x504UL)
#define WDT_RREN                  REG32(WDT_BASE + 0x508UL)
#define WDT_CONFIG                REG32(WDT_BASE + 0x50CUL)
#define WDT_RR(n)                 REG32(WDT_BASE + 0x600UL + 4UL * (n))
#define WDT_RELOAD_MAGIC          0x6E524635UL

/* -------------------------------------------------------------------------- */
/* RADIO (0x40001000)                                                         */
/* -------------------------------------------------------------------------- */
#define RADIO_BASE                0x40001000UL
#define RADIO_TASKS_TXEN          REG32(RADIO_BASE + 0x000UL)
#define RADIO_TASKS_RXEN          REG32(RADIO_BASE + 0x004UL)
#define RADIO_TASKS_START         REG32(RADIO_BASE + 0x008UL)
#define RADIO_TASKS_STOP          REG32(RADIO_BASE + 0x00CUL)
#define RADIO_TASKS_DISABLE       REG32(RADIO_BASE + 0x010UL)
#define RADIO_TASKS_RSSISTART     REG32(RADIO_BASE + 0x014UL)
#define RADIO_TASKS_RSSISTOP      REG32(RADIO_BASE + 0x018UL)

#define RADIO_EVENTS_READY        REG32(RADIO_BASE + 0x100UL)
#define RADIO_EVENTS_ADDRESS      REG32(RADIO_BASE + 0x104UL)
#define RADIO_EVENTS_PAYLOAD      REG32(RADIO_BASE + 0x108UL)
#define RADIO_EVENTS_END          REG32(RADIO_BASE + 0x10CUL)
#define RADIO_EVENTS_DISABLED     REG32(RADIO_BASE + 0x110UL)
#define RADIO_EVENTS_DEVMATCH     REG32(RADIO_BASE + 0x114UL)
#define RADIO_EVENTS_DEVMISS      REG32(RADIO_BASE + 0x118UL)
#define RADIO_EVENTS_RSSIEND      REG32(RADIO_BASE + 0x11CUL)
#define RADIO_EVENTS_BCMATCH      REG32(RADIO_BASE + 0x128UL)
#define RADIO_EVENTS_CRCOK        REG32(RADIO_BASE + 0x130UL)
#define RADIO_EVENTS_CRCERROR     REG32(RADIO_BASE + 0x134UL)
#define RADIO_EVENTS_TXREADY      REG32(RADIO_BASE + 0x154UL)
#define RADIO_EVENTS_RXREADY      REG32(RADIO_BASE + 0x158UL)
#define RADIO_EVENTS_PHYEND       REG32(RADIO_BASE + 0x16CUL)

#define RADIO_SHORTS              REG32(RADIO_BASE + 0x200UL)
#define RADIO_INTENSET            REG32(RADIO_BASE + 0x304UL)
#define RADIO_INTENCLR            REG32(RADIO_BASE + 0x308UL)

#define RADIO_CRCSTATUS           REG32(RADIO_BASE + 0x400UL)
#define RADIO_RXMATCH             REG32(RADIO_BASE + 0x408UL)
#define RADIO_RXCRC               REG32(RADIO_BASE + 0x40CUL)
#define RADIO_SFD                 REG32(RADIO_BASE + 0x660UL)

#define RADIO_PACKETPTR           REG32(RADIO_BASE + 0x504UL)
#define RADIO_FREQUENCY           REG32(RADIO_BASE + 0x508UL)
#define RADIO_TXPOWER             REG32(RADIO_BASE + 0x50CUL)
#define RADIO_MODE                REG32(RADIO_BASE + 0x510UL)
#define RADIO_PCNF0               REG32(RADIO_BASE + 0x514UL)
#define RADIO_PCNF1               REG32(RADIO_BASE + 0x518UL)
#define RADIO_BASE0               REG32(RADIO_BASE + 0x51CUL)
#define RADIO_BASE1               REG32(RADIO_BASE + 0x520UL)
#define RADIO_PREFIX0             REG32(RADIO_BASE + 0x524UL)
#define RADIO_PREFIX1             REG32(RADIO_BASE + 0x528UL)
#define RADIO_TXADDRESS           REG32(RADIO_BASE + 0x52CUL)
#define RADIO_RXADDRESSES         REG32(RADIO_BASE + 0x530UL)
#define RADIO_CRCCNF              REG32(RADIO_BASE + 0x534UL)
#define RADIO_CRCPOLY             REG32(RADIO_BASE + 0x538UL)
#define RADIO_CRCINIT             REG32(RADIO_BASE + 0x53CUL)
#define RADIO_TIFS                REG32(RADIO_BASE + 0x544UL)
#define RADIO_RSSISAMPLE          REG32(RADIO_BASE + 0x548UL)
#define RADIO_STATE               REG32(RADIO_BASE + 0x550UL)
#define RADIO_DATAWHITEIV         REG32(RADIO_BASE + 0x554UL)
#define RADIO_DAB0                REG32(RADIO_BASE + 0x600UL)
#define RADIO_DAP0                REG32(RADIO_BASE + 0x620UL)
#define RADIO_DACNF               REG32(RADIO_BASE + 0x640UL)
#define RADIO_MODECNF0            REG32(RADIO_BASE + 0x650UL)
#define RADIO_POWER               REG32(RADIO_BASE + 0xFFCUL)
/* Undocumented nRF52840 radio configuration register used by working firmware. */
#define RADIO_UNDOC_774           REG32(RADIO_BASE + 0x774UL)

/* -------------------------------------------------------------------------- */
/* UARTE0 (0x40002000)                                                        */
/* -------------------------------------------------------------------------- */
#define UARTE_BASE                0x40002000UL
#define UARTE_TASKS_STARTRX       REG32(UARTE_BASE + 0x000UL)
#define UARTE_TASKS_STOPRX        REG32(UARTE_BASE + 0x004UL)
#define UARTE_TASKS_STARTTX       REG32(UARTE_BASE + 0x008UL)
#define UARTE_TASKS_STOPTX        REG32(UARTE_BASE + 0x00CUL)
#define UARTE_TASKS_FLUSHRX       REG32(UARTE_BASE + 0x02CUL)

#define UARTE_EVENTS_ENDRX        REG32(UARTE_BASE + 0x110UL)
#define UARTE_EVENTS_ENDTX        REG32(UARTE_BASE + 0x120UL)
#define UARTE_EVENTS_ERROR        REG32(UARTE_BASE + 0x124UL)
#define UARTE_EVENTS_RXTO         REG32(UARTE_BASE + 0x144UL)
#define UARTE_EVENTS_RXSTARTED    REG32(UARTE_BASE + 0x14CUL)
#define UARTE_EVENTS_TXSTARTED    REG32(UARTE_BASE + 0x150UL)
#define UARTE_EVENTS_TXSTOPPED    REG32(UARTE_BASE + 0x158UL)

#define UARTE_SHORTS              REG32(UARTE_BASE + 0x200UL)
#define UARTE_INTEN               REG32(UARTE_BASE + 0x300UL)
#define UARTE_INTENSET            REG32(UARTE_BASE + 0x304UL)
#define UARTE_INTENCLR            REG32(UARTE_BASE + 0x308UL)
#define UARTE_ERRORSRC            REG32(UARTE_BASE + 0x480UL)

#define UARTE_ENABLE              REG32(UARTE_BASE + 0x500UL)
#define UARTE_PSEL_RTS            REG32(UARTE_BASE + 0x508UL)
#define UARTE_PSEL_TXD            REG32(UARTE_BASE + 0x50CUL)
#define UARTE_PSEL_CTS            REG32(UARTE_BASE + 0x510UL)
#define UARTE_PSEL_RXD            REG32(UARTE_BASE + 0x514UL)
#define UARTE_BAUDRATE            REG32(UARTE_BASE + 0x524UL)
#define UARTE_RXD_PTR             REG32(UARTE_BASE + 0x534UL)
#define UARTE_RXD_MAXCNT          REG32(UARTE_BASE + 0x538UL)
#define UARTE_RXD_AMOUNT          REG32(UARTE_BASE + 0x53CUL)
#define UARTE_TXD_PTR             REG32(UARTE_BASE + 0x544UL)
#define UARTE_TXD_MAXCNT          REG32(UARTE_BASE + 0x548UL)
#define UARTE_TXD_AMOUNT          REG32(UARTE_BASE + 0x54CUL)
#define UARTE_CONFIG              REG32(UARTE_BASE + 0x56CUL)

/* -------------------------------------------------------------------------- */
/* TIMER0 (0x40008000)                                                        */
/* -------------------------------------------------------------------------- */
#define TIMER0_BASE               0x40008000UL
#define TIMER0_TASKS_START        REG32(TIMER0_BASE + 0x000UL)
#define TIMER0_TASKS_STOP         REG32(TIMER0_BASE + 0x004UL)
#define TIMER0_TASKS_COUNT        REG32(TIMER0_BASE + 0x008UL)
#define TIMER0_TASKS_CLEAR        REG32(TIMER0_BASE + 0x00CUL)
#define TIMER0_TASKS_SHUTDOWN     REG32(TIMER0_BASE + 0x010UL)
#define TIMER0_TASKS_CAPTURE(n)   REG32(TIMER0_BASE + 0x040UL + 4UL * (n))
#define TIMER0_EVENTS_COMPARE(n)  REG32(TIMER0_BASE + 0x140UL + 4UL * (n))
#define TIMER0_SHORTS             REG32(TIMER0_BASE + 0x200UL)
#define TIMER0_INTENSET           REG32(TIMER0_BASE + 0x304UL)
#define TIMER0_INTENCLR           REG32(TIMER0_BASE + 0x308UL)
#define TIMER0_MODE               REG32(TIMER0_BASE + 0x504UL)
#define TIMER0_BITMODE            REG32(TIMER0_BASE + 0x508UL)
#define TIMER0_PRESCALER          REG32(TIMER0_BASE + 0x510UL)
#define TIMER0_CC(n)              REG32(TIMER0_BASE + 0x540UL + 4UL * (n))

/* -------------------------------------------------------------------------- */
/* TIMER1 (0x40009000) - free-running 32-bit 1 MHz clock for timer_now()      */
/* -------------------------------------------------------------------------- */
#define TIMER1_BASE               0x40009000UL
#define TIMER1_TASKS_START        REG32(TIMER1_BASE + 0x000UL)
#define TIMER1_TASKS_STOP         REG32(TIMER1_BASE + 0x004UL)
#define TIMER1_TASKS_CLEAR        REG32(TIMER1_BASE + 0x00CUL)
#define TIMER1_TASKS_CAPTURE(n)   REG32(TIMER1_BASE + 0x040UL + 4UL * (n))
#define TIMER1_SHORTS             REG32(TIMER1_BASE + 0x200UL)
#define TIMER1_MODE               REG32(TIMER1_BASE + 0x504UL)
#define TIMER1_BITMODE            REG32(TIMER1_BASE + 0x508UL)
#define TIMER1_PRESCALER          REG32(TIMER1_BASE + 0x510UL)
#define TIMER1_CC(n)              REG32(TIMER1_BASE + 0x540UL + 4UL * (n))

/* -------------------------------------------------------------------------- */
/* PPI (0x4001F000)                                                           */
/* -------------------------------------------------------------------------- */
#define PPI_BASE                  0x4001F000UL
#define PPI_CHEN                  REG32(PPI_BASE + 0x500UL)
#define PPI_CHENSET               REG32(PPI_BASE + 0x504UL)
#define PPI_CHENCLR               REG32(PPI_BASE + 0x508UL)
#define PPI_CH_EEP(n)             REG32(PPI_BASE + 0x510UL + 8UL * (n))
#define PPI_CH_TEP(n)             REG32(PPI_BASE + 0x514UL + 8UL * (n))

/* PPI event/task endpoint addresses */
#define PPI_EEP_RADIO_ADDRESS     0x40001104UL
#define PPI_EEP_RADIO_END         0x4000110CUL
#define PPI_EEP_RADIO_DEVMISS     0x40001118UL
#define PPI_EEP_TIMER0_COMPARE0   0x40008140UL
#define PPI_EEP_TIMER0_COMPARE2   0x40008148UL
#define PPI_EEP_TIMER0_COMPARE3   0x4000814CUL
#define PPI_TEP_TIMER0_CAPTURE0   0x40008040UL
#define PPI_TEP_TIMER0_CAPTURE1   0x40008044UL
#define PPI_TEP_RADIO_RXEN        0x40001004UL
#define PPI_TEP_RADIO_TXEN        0x40001000UL
#define PPI_TEP_RADIO_DISABLE     0x40001010UL

/* -------------------------------------------------------------------------- */
/* GPIO (0x50000000)                                                          */
/* -------------------------------------------------------------------------- */
#define GPIO_BASE                 0x50000000UL
#define GPIO_OUTSET               REG32(GPIO_BASE + 0x508UL)
#define GPIO_OUTCLR               REG32(GPIO_BASE + 0x50CUL)
#define GPIO_DIRSET               REG32(GPIO_BASE + 0x518UL)
#define GPIO_DIRCLR               REG32(GPIO_BASE + 0x51CUL)
#define PIN_CNF(n)                REG32(GPIO_BASE + 0x700UL + 4UL * (n))

/* -------------------------------------------------------------------------- */
/* NVIC (0xE000E000)                                                          */
/* -------------------------------------------------------------------------- */
#define NVIC_ISER0                REG32(0xE000E100UL)
#define NVIC_ICER0                REG32(0xE000E180UL)
#define NVIC_ICPR0                REG32(0xE000E280UL)

/* -------------------------------------------------------------------------- */
/* Constants                                                                  */
/* -------------------------------------------------------------------------- */
#define UARTE_ENABLE_ON           8UL
#define UARTE_BAUD_460800         0x07400000UL
#define UARTE_BAUD_1M             0x10000000UL

/* RADIO shortcuts: READY_START | END_DISABLE | ADDRESS_RSSISTART */
#define RADIO_SHORTS_BASE         ((1UL << 0) | (1UL << 1) | (1UL << 4))
/* ESB (legacy 1Mbit) follows nrf_esb: READY_START | END_DISABLE |
   ADDRESS_RSSISTART | DISABLED_RSSISTOP */
#define RADIO_SHORTS_ESB_BASE     ((1UL << 0) | (1UL << 1) | (1UL << 4) | (1UL << 8))
/* IEEE 802.15.4 follows nrf_802154: RXREADY_START (bit19) for RX;
   TXREADY_START (bit18) + PHYEND_DISABLE (bit20) for TX. */
#define RADIO_SHORTS_154_RX       ((1UL << 19) | (1UL << 1) | (1UL << 4))
#define RADIO_SHORTS_154_TX       ((1UL << 18) | (1UL << 20))
#define RADIO_INT_DISABLED        (1UL << 4)
/* RADIO.MODE value for IEEE 802.15.4-2006 250 kbit/s (0xF; 0=Nrf_1Mbit,
   1=Nrf_2Mbit, 3=Ble_1Mbit, 4=Ble_2Mbit). */
#define RADIO_MODE_154            15UL

/* RADIO PCNF0 values */
#define RADIO_PCNF0_ADV           0x00020106UL /* LFLEN=6, S0LEN=1, S1LEN=2 */
#define RADIO_PCNF0_DATA_1M       0x00100108UL /* LFLEN=8, S0LEN=1, S1INCL=1 */
#define RADIO_PCNF0_DATA_2M       0x01100108UL /* 1M + PLEN=1 for 2M PHY */

/* RADIO PCNF1: MAXLEN | BALEN=3 | WHITEEN */
#define RADIO_PCNF1_BASE          0x02030000UL
#define RADIO_PCNF1_ADV           (RADIO_PCNF1_BASE | 37UL)
#define RADIO_PCNF1_DATA          (RADIO_PCNF1_BASE | 251UL)

/* RADIO CRC: 3-bit CRC, skip address; polynomial 0x65B */
#define RADIO_CRCCNF_BLE          0x00000103UL
#define RADIO_CRCPOLY_BLE         0x0000065BUL
#define RADIO_CRCINIT_ADV         0x00555555UL

/* Investigate load/store barrier helpers */
static inline uint32_t irq_lock(void)
{
    uint32_t primask;
    __asm volatile("mrs %0, primask" : "=r"(primask));
    __asm volatile("cpsid i" ::: "memory");
    return primask;
}

static inline void irq_unlock(uint32_t primask)
{
    __asm volatile("msr primask, %0" :: "r"(primask) : "memory");
}

#endif /* REGS_H */