# Device inventory and PDF signing acceptance

- [x] Read the connected CryptoIDA’s metadata and public certificate with the native driver, without a PIN.
- [x] Verify a two-slot fixture preserves the certificates on their respective devices.
- [x] Resolve the selected public certificate and matching object ID through python-pkcs11 on the real token, without a PIN.
- [x] Create and validate incremental signatures in an existing field and in a user-placed rectangle with a disposable software signing identity.
- [ ] Verify simultaneous discovery and certificate selection with two physical devices.
- [ ] Sign a disposable test document with the physical mToken and the owner’s PIN.
- [ ] Confirm a signed PDF remains verifiable in an independent PDF viewer. Check issuer trust, revocation, and timestamp separately.
- [ ] Repeat setup and signing on a clean Mac. Verify a Developer ID build and its notarization before public release.
