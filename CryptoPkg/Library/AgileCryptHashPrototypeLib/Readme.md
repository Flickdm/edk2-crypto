# AgileCryptLib hash prototype

This test-only instance implements the hash family for SHA-256, SHA-384,
SHA-512, and SM3 by adapting the existing OpenSSL-backed `BaseCryptLib`. It
does not implement the rest of `AgileCryptLib` or install a OneCrypto
protocol. No firmware consumer is switched to it.

In an EDK II build environment where this CryptoPkg takes precedence over
stock CryptoPkg, build the smoke test with:

```sh
build -p CryptoPkg/CryptoPkg.dsc \
  -m CryptoPkg/Test/UnitTest/Library/AgileCryptLib/AgileCryptHashSmokeTest.inf \
  -a X64 -b RELEASE -t GCC -D CRYPTO_SERVICES=TARGET_UNIT_TESTS
```

Run `AgileCryptHashSmokeTest.efi` in an X64 UEFI shell. On success it prints
`AgileCrypt hash smoke test passed` and returns `EFI_SUCCESS`.
