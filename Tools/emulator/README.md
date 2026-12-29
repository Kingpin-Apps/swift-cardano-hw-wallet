# Trezor emulator harness

Runs the Trezor code against real firmware in the `trezor-user-env` container.

| Start the emulator | Run | What it covers |
|---|---|---|
| `node bootstrap.mjs` | `TREZOR_EMULATOR=1 swift test --filter TrezorEmulatorSignTests` | The Cardano dialogue on a Model T. The bridge does the framing. |
| `node bootstrap.mjs direct` | `TREZOR_EMULATOR=v1 swift test --filter TrezorEmulatorPacketTests` | The library's Codec v1 framing, on a Model T |
| `node bootstrap.mjs direct T3W1` | `TREZOR_EMULATOR=thp swift test --filter TrezorEmulatorPacketTests` | Encrypted THP: pairing, stored credentials and signing, on a Safe 7 |

`relay.py` passes the packets of the last two in and out of the container. `direct` wipes the emulator.
