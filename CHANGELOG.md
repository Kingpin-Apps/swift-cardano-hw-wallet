## 0.5.1 (2026-12-30)

## 0.5.0 (2026-12-29)

### BREAKING CHANGE

- `HardwareWalletError` has a new case, `invalidWitness`: a `switch` over all its cases needs it.
- `TrezorTHP.packets(control:channel:payload:)` throws when the payload is too large.
- A sign request is refused when its UTxOs, certificates or withdrawals do not match the transaction, or when the device answers with another key or a signature that does not verify.

### Fix

- **tools**: run the Keystone oracle on Apple silicon and compile the USB probe
- **trezor**: wait for a Safe 7 that is busy with another channel
- **ble**: end every Bluetooth operation
- **ledger**: verify signatures and tell late USB replies apart
- **trezor**: check witnesses, and drop state after a failed exchange
- **keystone**: refuse hostile QR payloads and unsupported fields
- check signers, scope and fee in one place, and end USB waits

## 0.4.0 (2026-11-18)

### Feat

- **trezor**: THP code-entry pairing, credentials and sessions
- **ledger**: Sendable scan results for device pickers

## 0.3.2 (2026-11-18)

### Fix

- require swift-cardano-chain 0.17.1

## 0.3.1 (2026-11-08)

## 0.3.0 (2026-11-08)

### Feat

- **core**: add HardwareAddressVerifier for on-device address confirmation

### Fix

- **keystone**: screen QR fountain headers before they reach URKit
- **ledger**: throw on oversized APDUs and vendor a hardened BLE transport
- **trezor**: reject malformed device messages and allow pinning the THP device key
- **hid**: free the report buffer only after the reader stops and refuse to guess between devices

## 0.2.6 (2026-11-07)

## 0.2.5 (2026-11-07)

## 0.2.4 (2026-11-07)

## 0.2.3 (2026-11-07)

## 0.2.2 (2026-11-06)

## 0.2.1 (2026-10-30)

### Fix

- build against swift-cardano-core 0.10 and send devices only Word64 amounts

## 0.2.0 (2026-09-26)

### Fix

- **usb**: open the wire interface by usage page, not the FIDO one

## 0.1.0 (2026-07-12)

### Feat

- **hw**: THP v2 session — channel + handshake + encrypted ABP transport
- **hw**: Trezor THP (v2) crypto core — Noise XX + transport framing (FU-D)
- **hw**: staking + governance certificates (FU-A core)
- **hw**: Phase 4 — physical transports (BLE + macOS USB-HID)
- **hw**: Phase 3 — Trezor Cardano protobuf protocol + sign session
- **hw**: Phase 2 — Ledger v8 APDU protocol + sign session
- **hw**: Phase 1 — Ledger/Trezor transport seams + framing codecs
- **keystone**: KeystoneAccountImportSession (multi-part account-export decode)
- **keystone**: CardanoHWWalletKeystone — air-gapped QR codecs (iOS)
- **core**: CardanoHWKit — public HD derivation, keyless build, witness merge

### Fix

- **ledger**: rewrite SignTx to the real staged APDU protocol, verified vs Speculos
