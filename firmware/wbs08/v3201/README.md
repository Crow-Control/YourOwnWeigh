# WBS08 Body Scan (stock 3201)

Reverse-engineering notes and a TLS patcher for the Withings **Body Scan
(WBS08)**, stock firmware v3201, so a patched scale syncs to a server the owner
runs instead of Withings. This follows the same approach as `firmware/wbs13`.

**Not tested on real hardware.** Flashing firmware can brick a scale. These are
static-analysis notes and a byte patcher; no WBS08 has been flashed.

## Stock image

| Field | Value |
| --- | --- |
| Version | 3201 |
| Size | 1,325,892 bytes |
| SHA-256 | `35eb494c028cb98df81d72a12e0df1f00890d1807287b41e36993829e4e1b784` |

No vendor image is included here. Supply your own dump.

## Container

A 44-byte outer preamble, an 88-byte inner header at `0x2C`, four 20-byte
section records at `0x30 + 20*i`, and a whole-file trailer CRC at `n-4`:

- preamble: total size at `0x00`, format `1` at `0x04`, app version at `0x08`,
  app start (`0x84`) at `0x0C`, app size at `0x10`, app CRC at `0x14`, preamble
  CRC over `[0, 0x28)` at `0x28`;
- inner header: `0x0001`/`0x0050` at `0x2C`/`0x2E`, CRC over `[0x2C, 0x80)` at
  `0x80`;
- section records `<kind:u16, length:u16=16, start:u32, size:u32, crc32:u32,
  version:u32>`, kinds `1` application, `4` bootloader, `13` Wi-Fi, `14`
  Broadcom Bluetooth;
- the application section starts at file `0x84`; app-relative address R maps to
  file offset `0x84 + (R - 0x4000)`.

## TLS and the patch

The stock TLS stack is **picotls**, TLS 1.3, Ed25519-only in the ClientHello,
ChaCha20-Poly1305, and it verifies the server against a single compiled-in
self-signed Ed25519 model CA (`CN=WBS08`, at file `0xC84BA`, 230 bytes), not a
public root store.

The server-certificate verifier is installed by the function at application VA
`0x29db4`: `str r3,[r0,#0x24]` (VA `0x29db8`, encoding `0x6243`) stores the
verifier descriptor into TLS-context slot `+0x24` — the `verify_certificate`
callback picotls checks. The wrapper (`FUN_00029d40`) returns `0x2a` when the
certificate count is zero and otherwise calls the chain body (`FUN_00029c78`);
its diagnostics are `[verify_cert] origin CA`/`redir CA` and `[CRTVFY] ...`.
The installer's only caller is the HTTPS-init at `0x6b564`, where `r1` is `0`
(`movs r1,#0` at `0x6b55e`) and the next instruction is the client-identity
initializer (`bl 0x7f83c`).

`patch_tls.py` nulls the callback with one in-place edit — `str r3,[r0,#0x24]`
(`0x6243`) becomes `str r1,[r0,#0x24]` (`0x6241`), and `r1` is `0` at the call
site — exactly the WBS13 `context[0x24/4] = 0`. picotls then skips server
verification. The scheme writer and record-reader cap are left alone: present a
single Ed25519 leaf and the Ed25519-only ClientHello negotiates within the small
record budget. **TLS is then encrypted but not authenticated.**

## Build

```sh
python3 patch_tls.py wbs08_3201_stock.bin wbs08_3201_patched.bin
```

It edits file offset `0x25e3c`, repairs the application-section CRC (`0x14` and
`0x3c`), the inner-header CRC (`0x80`), the preamble CRC (`0x28`) and the
trailer CRC (`n-4`), and prints the output SHA-256. The expected output is
`92a7fb4a5d93be6145e215278a8667ceb61070ee6e600b456de69192fa7d4789`.

## Server

Point the patched scale at a host that serves the Withings scale protocol over
TLS 1.3 with an **Ed25519** leaf. [DexaFix](https://github.com/trueforge-org/dexafix)
ships this as the `WBS08/3201/df1` recipe and issues a per-model Ed25519
certificate for it. The scale uses the host set over its owner (BLE) protocol;
the host is not a firmware literal that must be patched.
