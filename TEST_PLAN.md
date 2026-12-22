# Native-driver acceptance checklist

- [x] Verify the DMG contains only the ARM64 dashboard and read-only probe as executables.
- [x] Import the official ProDigiSign ZIP and verify its selected FIPS 140-2 library against the expected hash and Longmai signer.
- [x] Reject a modified ZIP while preserving the installed library.
- [x] Detect the connected CryptoIDA and read a public certificate through the native driver without a PIN.
- [ ] Attach the native module in Acrobat and confirm the public certificate appears.
- [ ] With the dashboard closed, sign a test PDF in Acrobat and inspect signature integrity, trust and revocation.
- [ ] Repeat setup on a clean Apple Silicon Mac, including the download button and Acrobat attachment.
- [ ] If producing a Developer ID build, verify notarization and run the same checks with default security settings.
