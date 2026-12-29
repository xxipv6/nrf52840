# E104-BT5040UA custom sniffer firmware build
# Toolchain prefix; defaults to whatever arm-none-eabi-* is on PATH
# (override: make TOOLCHAIN=/path/to/bin/arm-none-eabi-)
TOOLCHAIN ?= arm-none-eabi-
CC      := $(TOOLCHAIN)gcc
OBJCOPY := $(TOOLCHAIN)objcopy
SIZE    := $(TOOLCHAIN)size

CFLAGS := -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -O2 -g \
          -std=gnu11 -ffreestanding -fno-builtin -fno-stack-protector \
          -fno-exceptions -fno-unwind-tables -fno-asynchronous-unwind-tables \
          -ffunction-sections -fdata-sections -Wall -Wextra
LDFLAGS := -T linker.ld -nostdlib -nostartfiles \
           -Wl,--gc-sections -Wl,-Map=firmware.map -Wl,--print-memory-usage
LDLIBS := -lgcc

TARGET := firmware
OBJS := startup.o main.o

all: $(TARGET).hex $(TARGET).bin

%.o: %.c regs.h
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET).elf: $(OBJS) linker.ld
	$(CC) $(CFLAGS) $(LDFLAGS) $(OBJS) -o $@ $(LDLIBS)

$(TARGET).hex: $(TARGET).elf
	$(OBJCOPY) -O ihex $< $@

$(TARGET).bin: $(TARGET).elf
	$(OBJCOPY) -O binary $< $@

size: $(TARGET).elf
	$(SIZE) $<

clean:
	rm -f $(OBJS) $(TARGET).elf $(TARGET).hex $(TARGET).bin firmware.map

.PHONY: all size clean