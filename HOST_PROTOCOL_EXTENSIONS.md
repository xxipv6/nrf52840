# Custom firmware host protocol extensions (AI / automation)

Firmware `CUSTOM-1.3` keeps the Nordic SnifferAPI proto-2 framing/report
format byte-for-byte compatible for BLE IDs in `0x00..0x1F` and `0xFE`.
All custom controls use IDs `0x40..0x4E`, `0x50..0x5F`; multi-protocol reports
use `0x60` (IEEE 802.15.4) and `0x62` (ESB). Standard SnifferAPI hosts accept
unknown IDs as valid frames and ignore them. The firmware supports BLE
(advertising + connection following + active TX), IEEE 802.15.4 (Zigbee /
Thread PHY, RX + raw TX) and Nordic ESB/private 2.4G (RX + raw TX). It is
read/write and intended for authorized security testing and radio-regulatory
compliant use only.

Framing is unchanged: SLIP (`AB` start, `BC` end, `CD` escape: `AC`->AB,
`BD`->BC, `CE`->CD), 6-byte header
`[len_lo][len_hi][proto=2][counter_lo][counter_hi][id]` + payload.
All multibyte integers below are little-endian.

Host->device commands use SnifferAPI proto-1 framing (header
`[6][len_u8][proto=1][counter_lo][counter_hi][id]`) for payloads up to 255 B.
For longer command payloads (up to 268 B, e.g. `REQ_TX_RAW` with a full
251 B PDU), the firmware also accepts proto-2 host framing where `[0..1]`
is the u16 LE payload length and `[2]=2`; total command frame capacity is
274 B including the 6-byte header. Device->host responses always use proto-2.

## Commands (host -> device)

| ID | Name | Request payload | Response ID | Response payload |
|----|------|-----------------|-------------|------------------|
| `0x40` | REQ_CAPABILITIES | none | `0x41` | 28 B capability block |
| `0x42` | REQ_STATUS | none | `0x43` | 48 B status snapshot |
| `0x44` | REQ_STATS | none | `0x45` | 84 B counters snapshot |
| `0x46` | RESET_STATS | none | `0x47` | `status` (1 B, 0 = ok) |
| `0x48` | SET_FILTER | 11 B filter config | `0x49` | 12 B active config + status |
| `0x4A` | SET_CAPTURE_CFG | 5 B (`u32 limit`, `u8 flags`) | `0x4B` | 6 B active config + status |
| `0x4D` | REQ_SELFTEST | none | `0x4E` | 8 B health block |
| `0x50` | REQ_TX_RAW | 17 B header + PDU payload | `0x51` | 6 B TX status/count |
| `0x52` | REQ_SET_TX_POWER | 1 B int8 dBm | `0x53` | 2 B status + applied dBm |
| `0x54` | REQ_TX_ABORT | none | `0x55` | 5 B status + abort count |
| `0x56` | REQ_CONN_INJECT | 7 B header + PDU payload | `0x57` | 5 B status + count |
| `0x58` | REQ_TX_STATUS | none | `0x59` | 24 B TX engine status |
| `0x5A` | REQ_PROTO_CFG | 15 B protocol/capture config | `0x5B` | 16 B active config + status |
| `0x5C` | REQ_154_TX | 9 B header + MAC frame | `0x5D` | 5 B status + tx_sent |
| `0x5E` | REQ_ESB_TX | 16 B header + payload | `0x5F` | 5 B status + tx_sent |

Existing commands (`REQ_FOLLOW`, `REQ_SCAN_CONT`, `PING_REQ`,
`SWITCH_BAUD_RATE_REQ`, `REQ_VERSION` -> `"CUSTOM-1.3"`, `REQ_TIMESTAMP`,
`SET_ADV_CHANNEL_HOP_SEQ`, `GO_IDLE`) are unchanged.
`REQ_VERSION` string is now `CUSTOM-1.3`.
The crypto key-storage commands (`0x0C`, `0x18`, `0x19`, `0x1A`, `0x1F`) were
removed: this firmware never decrypts payloads, so storing keys had no effect.
Hosts sending them simply get no response (unknown ID).

## 0x41 RESP_CAPABILITIES (28 bytes)

```
[0]     extension_version = 1
[1]     framing_protocol = 2
[2]     max_command_frame_len = 255 (u8 saturated; firmware command buffer
        actually accepts frames up to 274 bytes including the 6-byte header)
[3]     max_ble_payload_len = 255
[4..7]  feature bitmap (u32)
[8..11] report_queue_depth = 64
[12..15] tx_ring_size = 32768
[16..19] event_queue_depth = 8
[20..23] event_payload_len = 32
[24]    supported_adv_type_mask_bits = 8
[25]    address_filter_entries = 1
[26]    protocol_mask: bit0 = BLE, bit1 = IEEE 802.15.4 (Zigbee/Thread PHY), bit2 = ESB/private 2.4G (CUSTOM-1.3: 0x07)
[27]    radio_mode: 1 = RX-only, 2 = RX+TX active (CUSTOM-1.2)
```

Feature bitmap bits:

| Bit | Meaning |
|-----|---------|
| 0 | status query (`0x42`) |
| 1 | stats query/reset (`0x44`/`0x46`) |
| 2 | address filter |
| 3 | advertising PDU type mask filter |
| 4 | RSSI threshold filter |
| 5 | capture packet limit + auto-stop |
| 6 | asynchronous state events (`0x4C`) |
| 7 | self-test (`0x4D`) |
| 8 | watchdog |
| 9 | LL encryption handshake detection via `conn_encrypted` status flag (payloads remain raw and are not reported as decrypted/MIC-verified) |
| 10 | 2M data PHY following |
| 11 | CSA#1/CSA#2 following |
| 12 | raw TX (`0x50`): immediate / scheduled / after-RX, arbitrary channel, PHY, AA/CRCInit and TX power |
| 13 | scheduled raw TX (`0x50` bit1, TIMER0 CC3 + PPI ch4 trigger) |
| 14 | connection packet injection (`0x56`: TIFS reply or event-anchor master slot) |
| 15 | IEEE 802.15.4 RX capture (`0x5A` proto=1, reports `0x60`) |
| 16 | IEEE 802.15.4 raw TX (`0x5C`) |
| 17 | ESB/private 2.4G RX capture (`0x5A` proto=2, reports `0x62`) |
| 18 | ESB/private 2.4G raw TX (`0x5E`) |
| 19 | unified protocol configuration command (`0x5A`) |

Bit 12 (host crypto key storage) was removed together with the key-storage
commands. There is no packet decryption (AES-CCM not implemented).

## 0x43 RESP_STATUS (48 bytes)

Snapshot is taken atomically with interrupts masked.

```
[0]     radio_state (same enum as firmware: 0=idle,1=scan,2=scan_wait_req,
        3=scan_wait_rsp,4=follow_adv,5=follow_wait_conn,6=follow_wait_rsp,
        7=conn_event_wait,8=conn_next_packet,9=tx_scheduled,
        10=tx_after_rx_adv,11=conn_tx_after_rx,12=conn_tx_anchor,
        13=ieee802154_rx,14=esb_rx)
[1]     mode: 0=idle, 1=scan, 2=follow advertising, 3=connection following,
        4=IEEE 802.15.4 capture, 5=ESB/private 2.4G capture
[2]     current radio channel (0..39; 37..39 in advertising modes)
[3]     current radio PHY (1=1M, 2=2M)
[4..7]  flags (u32):
          bit0  target_known (REQ_FOLLOW target configured)
          bit1  conn_active
          bit2  conn_encrypted (LL encryption detected; payload not decrypted)
          bit3  conn_csa2
          bit4  capture_limit_active (limit != 0)
          bit5  capture_limit_reached
          bit6  state_events_enabled
          bit7  baud_is_460800
          bit8  filter_addr_enabled
          bit9  filter_adv_type_enabled
          bit10 filter_rssi_enabled
          bit11 watchdog_running
[8..13] target MAC in host/display order (MSB first); zeros if unknown
[14]    follow_addr_type
[15]    direction (1 = next expected packet central->peripheral)
[16..17] conn.event_counter (u16)
[18]    conn.hop
[19]    conn.sca
[20..23] connection Access Address (raw on-air order as in reports)
[24..28] channel map (5 bytes, channel 0 bit = byte0 bit0)
[29]    conn.phy_c2p
[30]    conn.phy_p2c
[31]    conn.terminate_pending
[32..35] connection serial (incremented on every CONNECT_IND followed)
[36..39] session_accepted (reports accepted in the current capture session)
[40..43] capture_limit (configured u32; 0 = unlimited)
[44..47] TIMER0 tick snapshot in microseconds (1 MHz; wraps every ~71.6 min)
```

Connection fields `[16..31]` (and `conn_encrypted`/`csa2` flags) are zeroed
when no connection is active; `connection_serial` is cumulative and never
reset by disconnect. `target_mac`/`follow_addr_type` are zero when
`target_known == 0`.

## 0x45 RESP_STATS (84 bytes = 21 x u32)

Counters reset only on reboot or `0x46 RESET_STATS`.

| Offset | Counter | Meaning |
|--------|---------|---------|
| 0 | total_air | packets with RADIO END event handled (all states, CRC ok + bad) |
| 4 | crc_ok | of those, CRC valid |
| 8 | crc_bad | of those, CRC invalid |
| 12 | reports_accepted | reports enqueued toward the host (post-filter) |
| 16 | reports_sent | reports actually written to the UART SLIP TX ring |
| 20 | reports_filtered | dropped by configured RSSI/address/type filter |
| 24 | report_queue_drops | dropped because the 64-slot report queue was full |
| 28 | cmd_queue_drops | host frames dropped because the 8-slot command queue was full |
| 32 | slip_rx_overflows | malformed/oversized SLIP host frames |
| 36 | uart_errors | UARTE ERROR events |
| 40 | connections_started | CONNECT_IND followed |
| 44 | connections_ended | active connections ended (any reason) |
| 48 | connection_timeouts | ended by supervision/event timing timeout |
| 52 | ll_terminate | LL_TERMINATE_IND (opcode 0x02) observed |
| 56 | state_event_drops | state events dropped because the 8-slot event queue was full |
| 60 | capture_limit_hits | capture sessions auto-stopped by the packet limit |
| 64 | tx_sent | TX packets completed (END+DISABLED observed; raw, scheduled, after-RX, conn injected) |
| 68 | tx_failed | TX attempts that timed out or could not be armed |
| 72 | tx_aborted | in-flight TX aborted by REQ_TX_ABORT |
| 76 | tx_after_rx | advertising TIFS responses sent (after-RX mode) |
| 80 | tx_conn_injected | PDUs injected inside a followed connection |

Responses from CUSTOM-1.1 firmware were 64 bytes; hosts should accept any
length >= 64 and treat absent counters as zero.

`total_air` counts received events, not every packet on air (packets missed by
the RX window are not counted). In follow mode, advertisements that do not
match the target are counted in `total_air` but neither reported nor counted
as `reports_filtered`.

## 0x48 SET_FILTER (11 bytes) / 0x49 RESP_FILTER (12 bytes)

Request:

```
[0]     flags: bit0 enable address filter, bit1 enable adv type mask,
        bit2 enable RSSI filter; bits 3..7 must be 0
[1]     addr_type: 0/1, 2 = any (for the filtered AdvA)
[2..7]  address in host/display order (same byte order as REQ_FOLLOW p[0..5])
[8..9]  adv_type_mask u16 LE; only bits 0..7 may be set; bit N selects PDU
        header low nibble N (0=ADV_IND, 1=DIRECT, 2=NONCONN, 3=SCAN_REQ,
        4=SCAN_RSP, 5=CONNECT_IND, 6=SCAN_IND)
[10]    rssi_min_dbm signed int8: negative dBm threshold, e.g. -70 keeps
        packets whose report rawRSSI <= 70 (host RSSI >= -70 dBm);
        0 with bit2 off means disabled; enabled requires -127..-1.
```

Validation rejects bit2 enabled with threshold 0, mask high bits set, mask 0
with bit1 enabled, address type > 2, or reserved flag bits. Response:

```
[0]     status: 0 ok, 1 bad length, 2 invalid parameter
[1]     active flags (low 3 bits)
[2]     active addr_type
[3..8]  active address host/display order
[9..10] active adv_type_mask
[11]    active rssi_min_dbm (int8)
```

Response fields echo the **active** configuration after the command (unchanged
if the command failed). Filters only suppress reports; they never change scan
state transitions, follow matching, or connection tracking. Address/type
filters apply to advertising reports; the RSSI filter applies to both
advertising and data reports. Data reports have no advertising address, so
address/type filters are not applied to data packets (they are already bound
to the followed target).

## 0x4A SET_CAPTURE_CFG (5 bytes) / 0x4B RESP_CAPTURE_CFG (6 bytes)

Request: `[0..3] = u32 capture_limit` (0 = unlimited, otherwise stop after this
many accepted reports), `[4] = flags` (bit0 = enable async state events;
default 1; bits 1..7 must be 0).
Setting the config resets `session_accepted` and the reached/pending flags.
Starting a new scan/follow session (`REQ_SCAN_CONT` / `REQ_FOLLOW`) also resets
the per-session count. When the limit is reached the firmware stops the radio,
emits `EV_DISCONNECTED` reason 3 if a connection was active, then emits
`EV_CAPTURE_LIMIT`, and enters idle state (target MAC remains configured).
Response: `[0] status` (0/1/2 as above), `[1..4] active limit`,
`[5] active event-enable flag`.

## 0x4C EVENT_STATE (32 bytes, unsolicited)

Queued from the radio/command paths and sent in order with other frames (UART
back-pressure may delay delivery behind already-queued reports). Events are
suppressed when `state_events_enabled == 0`. Disabled/full queue drops are
counted in stats (`state_event_drops` only when enabled and full).

```
[0]     event code: 1=CONNECTED, 2=DISCONNECTED, 3=CAPTURE_LIMIT,
        4=TX_DONE
[1]     reason/mode: for DISCONNECTED: 0=host mode switch/stop/idle,
        1=LL_TERMINATE_IND, 2=supervision/event timeout, 3=capture limit;
        for TX_DONE: 0=raw scheduled, 1=adv after-RX, 2=conn after-RX,
        3=conn anchor; otherwise 0
[2]     radio_channel snapshot
[3]     radio_current_phy snapshot (1=1M, 2=2M)
[4..7]  connection serial
[8..11] cumulative reports_accepted snapshot
[12..15] current connection report_count (reports accepted for this connection)
[16..19] capture_limit snapshot
[20..23] TIMER0 tick snapshot (us)
[24..29] target MAC host/display order (zeros if unknown)
[30]    target addr_type
[31]    radio_state snapshot
```

`EV_CONNECTED` is emitted after CONNECT_IND is parsed and the first connection
event has been scheduled; `EV_DISCONNECTED` is emitted before the connection
context is cleared.


## 0x50 REQ_TX_RAW (17 B header + payload) / 0x51 RESP_TX_RAW (6 bytes)

Sends one raw BLE PDU. Three modes selected by `flags`:

```
[0]     flags: bit0 custom data-channel params (else advertising AA/CRCInit),
        bit1 scheduled one-shot TX after delay_us (radio left idle),
        bit2 arm TIFS response after the next received advertising packet
             (scan/adv-follow states only; requires radio_mode_is_adv and
             no active connection; ignored channel/phy/AA/CRCInit),
        bits 3..7 must be 0. bit1 and bit2 are mutually exclusive;
        bit2 cannot be combined with bit0.
[1]     channel 0..39 (adv modes use 37..39; data channels 0..39)
[2]     phy: 1 or 2 (only meaningful with bit0; advertising is fixed 1M)
[3]     tx_power_dbm int8 (-40..+8, quantized to hardware levels;
        0x7F = use default power set by 0x52)
[4..7]  delay_us u32 LE:
          bit1: TX delay from now in microseconds (20..3600000)
          bit2: trigger offset relative to TIMER0 CC1 capture in us
                (0 = default 95, which equals ~150 us TIFS including the
                40 us TX ramp; range clamped 85..2000)
[8..11] access address 4 bytes wire order (bit0 only)
[12..14] CRCInit 3 bytes wire order (bit0 only)
[15]    PDU header byte (S0, e.g. 0x00 ADV_IND, 0x03 SCAN_REQ, 0x04 SCAN_RSP,
        0x05 CONNECT_IND, 0x07 ADV_EXT_IND; data PDU LLID/NESN/SN/MD raw)
[16]    payload length (<= 37 without bit0; <= 251 with bit0)
          (17 + payload must fit the 274 B command frame; payloads >238
          require proto-2 host framing, since proto-1 payload is capped at
          255 B => max PDU payload 238)
[17..]  payload bytes
```

Behavior:

- Immediate (flags bit0/bit2 clear): stops current radio activity (ends an
  active followed connection with reason host), transmits once from the main
  loop, leaves radio idle (`ST_IDLE`). Re-issue `REQ_SCAN_CONT`/`REQ_FOLLOW`
  to resume capture.
- Scheduled (bit1): stops scan/follow advertising, configures the radio,
  arms TIMER0 CC3 compare -> PPI ch4 -> `RADIO_TASKS_TXEN` at
  `now + delay_us`, returns immediately. Completion emits `EV_TX_DONE`
  (reason 0) and leaves radio idle. Rejected with status 4 while a
  connection is being followed and status 1 if another TX is in flight.
- After-RX (bit2): arms a one-shot TIFS response while scanning or
  following advertising. When the next received packet ends, the firmware
  cancels the normal RX-window re-arm and triggers `TXEN` at
  `CC1 + offset`. In scan mode any CRC-valid packet triggers it; in follow
  mode the next valid packet matching the target triggers it (except a
  CONNECT_IND that starts connection following). After TX completes it
  resumes hopping/listening in the previous mode and emits `EV_TX_DONE`
  (reason 1). TIFS timing uses the firmware's calibrated constant, so the
  on-air delay is approximately 150 us for the default offset.

Response:

```
[0]     status: 0 ok, 1 busy, 2 bad parameter, 3 tx timeout, 4 bad state
[1]     reserved 0
[2..5]  cumulative tx_sent u32
```

## 0x52 REQ_SET_TX_POWER (1 byte) / 0x53 RESP_SET_TX_POWER (2 bytes)

Request `[0] = int8 dBm` in -40..+8 (outside range is rejected with status
2). Quantized to the nearest nRF52840-supported level (8,7,6,5,4,3,2,0,
-4,-8,-12,-16,-20,-40). Response `[0] status` (0 ok, 2 bad param),
`[1] applied dBm (int8)`. Also loads `RADIO.TXPOWER` immediately.

## 0x54 REQ_TX_ABORT / 0x55 RESP_TX_ABORT (5 bytes)

Cancels an armed after-RX/conn injection, or aborts an in-flight TX. If the
aborted TX was inside a followed connection, an RX window is re-armed
approximately from the current timer value so connection tracking resumes;
an aborted advertising after-RX TX resumes hopping. Response:
`[0] status` (0 ok, 5 nothing armed), `[1..4] tx_aborted u32`.

## 0x56 REQ_CONN_INJECT (7 B header + PDU) / 0x57 RESP_CONN_INJECT (5 bytes)

Queues one raw PDU to transmit inside the followed connection (requires an
active connection in `ST_CONN_EVENT_WAIT` or `ST_CONN_NEXT_PACKET`).

```
[0]     mode: 0 = transmit in the slave/reply slot at TIFS after the next
             received connection packet
             1 = transmit at the next connection event anchor (master slot)
[1..4]  offset_us u32 LE: trigger offset relative to the RX/TX END CC1
        capture (mode 0; 0 = default 95 ~= 150 us TIFS). Ignored for mode 1
        (anchor uses the connection event timing window directly).
[5]     PDU header byte (LLID/NESN/SN/MD raw; no NESN/SN rewriting)
[6]     payload length (0..251; 7 + payload must fit the 274 B frame;
          payloads >248 require proto-2 host framing)
[7..]   payload bytes
```

The full connection state machine (event counter, CSA channel, 1M/2M PHY per
direction, timing supervision, timeout handling) is kept running. The
firmware treats its TX packet as occupying that direction's slot, resumes
the opposite direction's RX window at TIFS after its own TX END (CC1 is
captured from TX END by PPI ch1), and records the injected PDU in stats
(`tx_conn_injected`) plus `EV_TX_DONE` reason 2/3. Mode 0 fires after the next
received connection packet; mode 1 fires at the next event anchor. The PDU is
transmitted verbatim (CRC/whitening computed by hardware with the
connection's AA/CRCInit); encryption is not applied, so injecting encrypted
LL payloads requires a host-computed ciphertext.

Response: `[0] status` (0 ok, 1 busy/pending already, 2 bad param,
4 bad state/not following a connection), `[1..4] tx_conn_injected u32`.

## 0x58 REQ_TX_STATUS / 0x59 RESP_TX_STATUS (24 bytes)

```
[0]     flags: bit0 adv after-RX armed, bit1 conn injection pending,
        bit2 TX in flight (radio in a TX state)
[1]     current mode: 0 none, 1 adv_after_rx, 2 conn_after_rx,
        3 conn_anchor, 4 raw_scheduled
[2]     default power dBm (int8)
[3]     reserved 0
[4..7]  tx_sent
[8..11] tx_failed
[12..15] tx_aborted
[16..19] tx_after_rx
[20..23] tx_conn_injected
```

## Active TX radio details

- PPI channel 4 is `TIMER0 COMPARE3 -> RADIO TASKS_TXEN` (previously unused
  compare3 -> DISABLE). PPI channels 2/3 are cleared whenever ch4 is enabled.
- RADIO SHORTS keep READY_START + END_DISABLE + ADDRESS_RSSISTART; a TXEN
  automatically starts the packet and disables after END. `RADIO.END` for a
  TX packet is not reported as a received packet and not counted in
  `total_air`/`crc_*`; PPI ch1 still captures its END timestamp into CC1.
- TX packet RAM layout is the same byte-aligned `[S0][LEN][S1=0][payload]`
  buffer used for RX parsing.
- TX power register values follow nRF52840 `TXPOWER` encoding (8..0 direct
  in dBm, negative levels two's complement; max +8 dBm). Antenna/front-end
  gain of the E104-BT5040UA module applies on top.
- No jamming, continuous carrier, connection hijacking state machine, or
  denial-of-service features are implemented.
- IEEE 802.15.4 and ESB modes are only active while selected via 0x5A; BLE
  scan/follow/connection state machines are untouched. TX commands stop any
  active capture first and leave the radio idle (re-issue 0x5A or
  REQ_SCAN_CONT/REQ_FOLLOW to resume).


## 0x5A REQ_PROTO_CFG (15 bytes) / 0x5B RESP_PROTO_CFG (16 bytes)

Unified protocol configuration so a host/AI can discover and switch capture
modes with one command. Request:

```
[0]     proto: 0 = BLE (mode must be 0; use REQ_SCAN_CONT/REQ_FOLLOW to run BLE),
               1 = IEEE 802.15.4 (Zigbee/Thread PHY),
               2 = ESB / Nordic private 2.4G
[1]     mode: 0 = stop capture (radio idle), 1 = fixed-channel RX,
              2 = auto channel scan RX
[2]     channel: 802.15.4 11..26; ESB 0..100 (= 2400+ch MHz); BLE ignored
[3]     tx_power_dbm int8: -40..+8 (quantized), 0x7F = keep current default
[4]     flags: 802.15.4: bit0 = enable PAN ID report filter;
               ESB: must be 0; BLE: must be 0
[5..6]  pan_id u16 LE (802.15.4 PAN filter value)
[7]     esb_addr_len 2..5 (required when proto=2 and mode!=0)
[8..12] esb_addr[5] in on-air order (first transmitted byte at [8])
[13..14] reserved, must be 0
```

Auto-scan (`mode=2`): 802.15.4 hops channels 11..26 with a 15 ms dwell per
channel (after each received frame it reports and hops immediately); ESB hops
channels 0..100 with a 10 ms dwell. Starting capture or stopping it/GO_IDLE
discards any pending new-protocol reports from the previous session, so events
from an old protocol cannot leak after a switch. Starting capture stops any
active BLE follow/connection (EV_DISCONNECTED reason 0) and resets the session
report counter / capture limit state. The default TX power from `[3]` is also
stored for later TX commands when provided (`!= 0x7F`).

Response:

```
[0]     status: 0 ok, 1 bad length, 2 invalid parameter
[1]     active proto (0/1/2)
[2]     active mode: 0 = stopped/idle, 1 = fixed RX, 2 = auto-scan RX
[3]     current radio channel
[4]     current default TX power dBm (int8)
[5]     active flags (802.15.4 PAN filter bit)
[6..7]  active pan_id (u16 LE)
[8]     active esb_addr_len
[9..13] active esb_addr[5]
[14]    reserved 0
[15]    radio_state snapshot (13 = ST_154_RX, 14 = ST_ESB_RX when capturing)
```

## 0x60 EVENT_154 (16 B header + MAC frame) — IEEE 802.15.4 report

Emitted for every received 802.15.4 frame (including CRC-failed frames; check
`flags bit0`). RADIO 802.15.4 mode: `MODE=15` (Ieee802154_250Kbit; not 7),
`PCNF0=0x06000008` (LFLEN=8,
PLEN=32bitZero, CRCINC=Include), `PCNF1=127`, `CRCCNF=0x202` (LEN=2,
SKIPADDR=IEEE802154), `CRCPOLY=0x11021`, `CRCINIT=0`, `SFD=0xA7` (register
offset 0x660), no whitening. RX SHORTS = `RXREADY_START | END_DISABLE |
ADDRESS_RSSISTART` (0x80012); TX SHORTS = `TXREADY_START | PHYEND_DISABLE`
(0x140000). CRC validity is taken from `EVENTS_CRCOK`. Frequency =
2405 + 5*(ch-11) MHz. RX RAM buffer starts with PHR; the report strips the
2-byte FCS and carries the MAC frame (FCF, sequence number, addressing fields,
payload) so the host/AI can parse Zigbee NWK/APS/ZCL or Thread 6LoWPAN/MLE
directly.

```
[0]     proto = 1
[1]     flags: bit0 = CRC ok
[2]     channel (11..26)
[3]     rssi_raw (magnitude; dBm = -value)
[4..7]  TIMER1 timestamp_us u32 LE at ISR
[8..11] delta from previous new-protocol frame's END capture (CC1 ticks)
[12..13] frame_len u16 LE (bytes following the 16-byte header; excludes FCS)
[14..15] reserved 0
[16..]  MAC frame bytes (without FCS)
```

If PAN filter is enabled, frames carrying a PAN ID that does not match are
suppressed and counted in `reports_filtered`. Reports go through a dedicated
16-slot queue; full queue drops count in `report_queue_drops`, accepted/sent
reports share `reports_accepted`/`reports_sent` and `session_accepted`, and
`capture_limit` / `EV_CAPTURE_LIMIT` apply identically to BLE capture.

## 0x62 EVENT_ESB (16 B header + payload) — ESB/private 2.4G report

ESB DPL framing per Nordic nrf_esb: `MODE=0` (Nrf_1Mbit), `PCNF0=0x00030006`
(LFLEN=6, S0LEN=0, S1LEN=3), `PCNF1=0x01000000 | ((addr_len-1)<<16) | 32`
(ENDIAN=Big, whitening off), `CRCCNF=2` (CRC16 over address), `CRCPOLY=0x11021`,
`CRCINIT=0xFFFF`, SHORTS = `READY_START | END_DISABLE | ADDRESS_RSSISTART |
DISABLED_RSSISTOP` (0x113). CRC validity is taken from `CRCSTATUS`.
RAM buffer layout `[length][S1 = (pid<<1)|ack_req][payload]`.
`esb_addr[]` in the host protocol is in on-air order (byte 0 first). The
firmware converts it like nrf_esb: base = reverse(addr[0..addr_len-2]) then
`BASE0 = bswap32(bytewise_bit_swap(base))`; prefix = addr[addr_len-1] then
`PREFIX0 = bytewise_bit_swap(prefix)`. Example: on-air `55 44 33 22 11` maps
to nrf_esb `base_addr_p0 = {22,33,44,55}` and `prefix = 0x11`.
Frequency = 2400 + channel MHz (channel 0..100).

```
[0]     proto = 2
[1]     flags: bit0 = CRC ok, bits2..3 = PID (0..3), bit4 = ack_req bit
[2]     channel (0..100)
[3]     rssi_raw (dBm = -value)
[4..7]  timestamp_us u32 LE
[8..11] delta from previous new-protocol frame END capture (CC1 ticks)
[12..13] payload_len u16 LE (<= 32)
[14..15] reserved 0
[16..]  payload bytes (RAM order, same bytes ESB app sends)
```

## 0x5C REQ_154_TX (9 B header + MAC frame) / 0x5D RESP_154_TX (5 bytes)

Transmit one raw IEEE 802.15.4 frame (stops any active capture; radio is left
idle after TX).

```
[0]     flags: bit0 = scheduled one-shot TX at delay_us; else immediate blocking
[1]     channel 11..26
[2]     reserved 0
[3]     tx_power_dbm int8 (-40..+8), 0x7F = default
[4..7]  delay_us u32 LE (>= 20 when scheduled; else ignored)
[8]     mac_len 0..125 (MAC frame bytes excluding FCS)
[9..]   MAC frame: FCF, sequence number, addressing, payload (no FCS)
```

The firmware writes PHR = MAC len + 2 (PSDU length including FCS), places the
MAC frame after the PHR and lets the RADIO generate and append the 2-byte FCS.
Scheduled mode uses TIMER0 CC3 + PPI ch4 -> `TASKS_TXEN` and emits
`EV_TX_DONE` reason 4 when complete. Response: `[0] status` (0 ok, 1 busy,
2 bad param, 3 timeout), `[1..4] tx_sent u32`.

## 0x5E REQ_ESB_TX (16 B header + payload) / 0x5F RESP_ESB_TX (5 bytes)

Transmit one ESB DPL packet (stops any active capture; radio left idle).

```
[0]     flags: bit0 = scheduled TX at delay_us, bit1 = ack_req (S1 bit0)
[1]     channel 0..100 (2400..2500 MHz)
[2]     reserved 0
[3]     tx_power_dbm int8 (-40..+8), 0x7F = default
[4..7]  delay_us u32 LE (>= 20 when scheduled)
[8]     esb_addr_len 2..5
[9..13] esb_addr[5] on-air order
[14]    pid 0..3 (becomes S1 bits1..2)
[15]    payload_len 0..32
[16..]  payload bytes
```

RAM buffer `[payload_len][(pid<<1)|ack_req][payload]`. Scheduled mode emits
`EV_TX_DONE` reason 5. Response format same as 0x5D.

## EV_TX_DONE reasons (event 0x4C, code 4)

0 = BLE raw scheduled, 1 = BLE adv after-RX, 2 = BLE conn after-RX,
3 = BLE conn anchor, 4 = IEEE 802.15.4 raw scheduled, 5 = ESB raw scheduled.

## 0x4D REQ_SELFTEST / 0x4E RESP_SELFTEST (8 bytes)

```
[0]     overall_ok: 1 if boot-required checks and all live checks pass
[1]     boot_selftest mask:
          bit0 timer advances
          bit1 RADIO CRCCNF/CRCPOLY readback correct
          bit2 PPI ch0/ch1 endpoints and CHEN[1:0] correct
          bit3 UARTE_ENABLE == 8
          bit4 watchdog RUNSTATUS (checked at boot too when available)
          bit5 TIMER0 BITMODE=3, PRESCALER=4
[2]     live_selftest mask (same bit meanings, evaluated now)
[3]     reserved 0
[4..7]  latched POWER.RESETREAS at boot (cleared after capture; e.g. bit1 =
        watchdog reset, bit0 pin reset, bit3 lockup)
```

## Safety / compatibility invariants

- Firmware is read/write: `RADIO_TASKS_TXEN` is started only by the explicit
  TX commands above (0x50/0x56) or PPI ch4 when one of those commands armed
  it. Active TX requires authorization and local radio-regulatory compliance.
- No crypto key storage commands and no decryption/key derivation are
  implemented in this version; nothing is hardcoded.
- Standard SnifferAPI hosts still parse ID `0x06` reports and legacy control
  responses; new IDs are accepted as valid unknown packets by `Packet.py`.
- Watchdog: 4 s timeout, pauses only while the CPU is in WFI sleep, fed from
  the main loop via the WDT RR[0] reload task. A hung awake main loop resets.

## Connection following timing & session reset notes

- Advertising response/CONNECT_IND listen window (`adv_schedule_window`): RX is
  opened via PPI at `CC1 + 95 us` and only times out via PPI disable at
  `CC1 + 800 us` (the earlier `CC1 + 196 us` cutoff fired before a full
  T_IFS-spaced `CONNECT_IND` could finish on air). Normal `END_DISABLE` still
  closes the radio immediately on packet END.
- Connection data windows: CC0 is now only a fallback timeout sized past a
  maximum-size PDU (`we + 2400 us` 1M / `we + 1300 us` 2M for event windows;
  `end_est + 2600 us` 1M / `end_est + 1400 us` 2M for intra-event reply slots).
  CC2 RX-enable offsets are unchanged. Absolute anchor timing is unchanged.
- Starting scan, starting follow, and `GO_IDLE` (`0xFE`) now drop queued capture
  reports and unqueued UART TX bytes so a new session does not receive stale
  reports from a previous capture mode.