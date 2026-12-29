# Checks on a real Ledger

The emulator tests cover the Cardano app. These cover what they can't: the USB layer, its time limits,
and a person at the buttons. Nothing is sent to a network, and the transactions spend inputs that do not
exist. A Ledger with a test seed works as well as your own.

## USB (Mac)

Connect the Ledger, unlock it, open the Cardano app and quit Ledger Live. Then run:

```sh
LEDGER_DEVICE=1 swift test --filter LedgerDeviceTests
```

Follow the lines that start with `>>>`. It takes about five minutes:

1. shows the app version, and an address to compare with the screen;
2. signs two transactions, with tokens and with staking;
3. asks you to reject one: the refusal has to be reported;
4. lets one time out, then checks that its late answer is not taken for the next one.

If signing fails in step 2 with an app error, note the version from step 1: the emulator runs 7.3.1.

## Bluetooth (Nano X, Stax, Flex)

Needs an app with a Bluetooth permission, so it can't run as a test. In the app, with the Cardano app open:

- [ ] Connect, import an account and sign a send.
- [ ] Cancel in the app while the Ledger waits for approval, then sign again.
- [ ] Turn the Ledger off while it waits. The app has to report an error within a few seconds.
- [ ] Turn it on and connect again without restarting the app.
- [ ] Turn Bluetooth off on the phone or Mac while connected, then on again, and connect.
- [ ] With another app open on the Ledger, let the app open Cardano, then sign.
