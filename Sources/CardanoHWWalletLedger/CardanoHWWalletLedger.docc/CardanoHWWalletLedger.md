# ``CardanoHWWalletLedger``

Ledger support for `swift-cardano-hw-wallet` — the real `app-cardano` per-field staged APDU protocol
over BLE or macOS USB-HID.

## Overview

``LedgerSignSession`` is a ``CardanoHWKit/HardwareSigner``: it imports the account xpub
(`getExtendedPublicKey`) and drives the staged `CardanoSignTx` dialogue — INIT → each input → each
output (basic → asset groups/tokens → confirm) → fee → ttl → certificates → withdrawals → validity →
a tx-confirm that returns the body hash → one witness request per path. Ledger returns **signatures
only** (no public keys), so the session derives each witness key locally via
``CardanoHWKit/PublicHDDerivation``, compares the device tx hash with `body.hash()` and verifies every
signature.

The APDU stream is produced by ``LedgerCardanoSerializer`` and verified against the real Ledger
`app-cardano` (v7.3.1) in the Speculos emulator — see `Tools/emulator-ledger/`.

Choose a transport:

- ``BleLedgerTransport`` — a vendored, hardened copy of Ledger's `hw-transport-ios-ble` SDK (iOS + macOS).
- ``HidLedgerTransport`` — IOKit HID + `0x05`/channel framing (macOS).

```swift
let transport = BleLedgerTransport()
let account = try await LedgerSignSession(transport: transport, network: .mainnet)
    .importAccount(network: .mainnet, accountIndex: 0)
let derivation = try PublicHDDerivation(accountXPub: account.accountXPub, accountPath: account.accountPath, network: .mainnet)
let session = LedgerSignSession(transport: transport, network: .mainnet, derivation: derivation)
let witnessSetHex = try await session.sign(request)
```

## Topics

### Signing

- ``LedgerSignSession``
- ``LedgerAccountImport``
- ``LedgerAddressDerivation``
- ``LedgerNetwork``
- ``LedgerSigningOptions``

### Transports

- ``LedgerTransport``
- ``BleLedgerTransport``
- ``HidLedgerTransport``

### Wire protocol

- ``LedgerCardanoSerializer``
- ``LedgerAPDU``
- ``LedgerBIP32Path``
- ``LedgerError``
