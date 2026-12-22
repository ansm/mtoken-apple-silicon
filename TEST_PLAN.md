# Acceptance checklist — test on an actual Apple Silicon Mac

Use a test document and the correct PIN, never reset a production token.

## Development DMG on macOS 27.0.1

- [x] Build locally and verify the ARM64 main executable and probe, universal
      PKCS#11 library and x86_64 frozen worker.
- [x] Mount the development DMG, install into Applications and launch the dashboard.
- [x] Download the official ZIP in the dashboard and import only the supported
      library. The service starts automatically after import.
- [x] Detect the connected CryptoIDA reader and read one public certificate with
      **Test token**, while Acrobat is closed. No PIN entry or signing.
- [x] Read one public certificate through the Intel slice of the universal module.
- [x] The device owner attached the installed module in Adobe Acrobat and
      signed a PDF using the CryptoIDA.

## Further beta testing

- [x] Verify the hardware-free tests and development installer build run in
      [GitHub Actions](https://github.com/ansm/mtoken-apple-silicon/actions/runs/51048517190).
- [ ] On a Mac without Rosetta, confirm the setup prompt appears and refresh
      detects successful installation.
- [ ] Confirm **Import driver** rejects a different driver version and a
      deliberately modified ZIP.
- [ ] Launch/quit/relaunch, and optionally log out/in with launch-at-login
      enabled. Ensure no duplicate service or stale active socket.
- [ ] With no token, reader shows disconnected; plug in the supported token,
      see connected. With Acrobat closed, test shows at least one public
      certificate without PIN.
- [ ] Install the module in Acrobat once using Copy module path. Confirm
      certificate enumeration. Sign a new test PDF with the correct PIN and
      check the Signatures panel, including integrity, trust and revocation.
- [ ] Quit and relaunch Acrobat; confirm previously attached module works
      without reattaching. Repeat after a Mac reboot and after reconnecting
      the token with Acrobat closed.
- [ ] Verify an incompatible token is not accepted. Test two readers and
      simultaneous clients without sending a PIN.
- [ ] Confirm Stop is unavailable while an active client is connected. Quit
      prompts for confirmation while a client is active.
- [ ] Check the app does not capture PINs, certificate contents or signed PDF
      data in UI logs and performs no unsolicited network access.
- [ ] Detach module, disable login item, uninstall; verify no service remains.

## Optional notarized build

- [ ] Sign and notarize the DMG. Confirm Gatekeeper accepts it on a clean Mac
      with default security settings.
- [ ] Install into Applications and repeat driver setup, certificate discovery
      and Acrobat signing with a test PDF.
