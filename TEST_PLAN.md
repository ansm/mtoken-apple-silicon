# Device inventory and PDF signing acceptance

- [x] Read the connected CryptoIDA’s metadata and public certificate with the native driver, without a PIN.
- [x] Verify a two-slot fixture preserves the certificates on their respective devices.
- [x] Resolve the selected public certificate and matching object ID through python-pkcs11 on the real token, without a PIN.
- [x] Read multiple signature fields and their widget rectangles from a disposable PDF.
- [x] Verify session reuse and token serial isolation with a simulated login.
- [x] Simulate a PIN change, incorrect PINs, lockout, cancellation, and removal of the selected device.
- [x] Export a disposable DER certificate and verify macOS reads its public key.
- [ ] Verify a PIN change and the post-change login on a disposable physical token.
- [x] Verify in-place saving preserves permissions and refuses to replace a PDF changed since opening.
- [x] Inspect a new vector signature at 600% zoom and confirm the embedded font and badge render inside the field.
- [x] Verify a software-signed PDF, then confirm a change to the signed bytes fails its integrity check.
- [ ] Check full-screen and return-to-window behavior in the Sign PDF window on an Apple Silicon Mac.
- [x] Create and validate incremental signatures in an existing field and in a user-placed rectangle with a disposable software signing identity.
- [ ] Verify simultaneous discovery and certificate selection with two physical devices.
- [ ] Sign a disposable test document with the physical mToken and the owner’s PIN. Check both dropdown selection and page clicks, the preview after saving, and a second signature while the token session is unlocked.
- [ ] Confirm a signed PDF remains verifiable in an independent PDF viewer. Check issuer trust, revocation, and timestamp separately.
- [ ] Repeat setup and signing on a clean Mac. Verify the Developer ID signature and notarization before publishing a notarized build.
