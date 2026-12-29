/*
 * E104-BT5040UA custom sniffer firmware - startup and vector table.
 * Bare-metal Cortex-M4F (no SoftDevice, no bootloader, linked at 0x00000000).
 */
#include "regs.h"

extern uint32_t __data_load__;
extern uint32_t __data_start__;
extern uint32_t __data_end__;
extern uint32_t __bss_start__;
extern uint32_t __bss_end__;
extern uint32_t _estack;

extern int main(void);
void Reset_Handler(void);
void Default_Handler(void);
void RADIO_IRQHandler(void);
void UARTE0_IRQHandler(void);

void Default_Handler(void)
{
    for (;;) {
    }
}

/* nRF52840 has up to 48 peripheral IRQs; provide full 64-entry Cortex-M vector table. */
#define V_DEFAULT ((uint32_t)Default_Handler)

__attribute__((section(".isr_vector"), used))
const uint32_t g_vectors[64] = {
    (uint32_t)&_estack,          /*  0: initial MSP */
    (uint32_t)Reset_Handler,     /*  1: Reset */
    V_DEFAULT,                   /*  2: NMI */
    V_DEFAULT,                   /*  3: HardFault */
    V_DEFAULT,                   /*  4: MemManage */
    V_DEFAULT,                   /*  5: BusFault */
    V_DEFAULT,                   /*  6: UsageFault */
    V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, /*  7..10 reserved */
    V_DEFAULT,                   /* 11: SVC */
    V_DEFAULT,                   /* 12: DebugMon */
    V_DEFAULT,                   /* 13: reserved */
    V_DEFAULT,                   /* 14: PendSV */
    V_DEFAULT,                   /* 15: SysTick */
    V_DEFAULT,                   /* 16: IRQ0  POWER_CLOCK */
    (uint32_t)RADIO_IRQHandler,  /* 17: IRQ1  RADIO */
    (uint32_t)UARTE0_IRQHandler, /* 18: IRQ2  UARTE0 */
    V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, /* 19..24 */
    V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, /* 25..30 */
    V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, /* 31..36 */
    V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, /* 37..42 */
    V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT,             /* 43..47 */
    V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, /* 48..55 */
    V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT, V_DEFAULT  /* 56..63 */
};

static void clock_start_hfxo(void)
{
    uint32_t i;
    CLOCK_EVENTS_HFCLKSTARTED = 0;
    CLOCK_TASKS_HFCLKSTART = 1;
    for (i = 0; i < 200000UL; i++) {
        if (CLOCK_EVENTS_HFCLKSTARTED != 0) {
            break;
        }
    }
}

void Reset_Handler(void)
{
    uint32_t *src = &__data_load__;
    uint32_t *dst = &__data_start__;

    while (dst < &__data_end__) {
        *dst++ = *src++;
    }
    dst = &__bss_start__;
    while (dst < &__bss_end__) {
        *dst++ = 0;
    }

    clock_start_hfxo();
    (void)main();
    for (;;) {
    }
}