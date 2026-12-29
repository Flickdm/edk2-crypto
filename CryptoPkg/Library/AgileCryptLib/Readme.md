# AgileCryptLib OpenSSL source instance

This instance implements streaming and one-shot hashes, CMS and Authenticode
verification, and X.509 TBSCertificate digests.
It calls OpenSSL directly and does not depend on BaseCryptLib. The public
AgileCryptLib contract exposes no OpenSSL types and can be implemented by a
different provider. The library instance is available to host applications and
DXE drivers.

The other AgileCryptLib operations, including timestamp verification, are not
implemented. No firmware consumer or OneCrypto protocol is switched to this
instance.

SHA-1 is available for legacy signatures when the SHA-1 hash interfaces are
enabled. It is not recommended for new signatures.

`AgileCryptAuthenticodeVerify` checks the PE image digest and then calls
`AgileCryptCmsVerify`; Authenticode callers must use that wrapper rather than
calling CMS verification directly.

In an EDK II build environment where this CryptoPkg takes precedence over
stock CryptoPkg, build and run the host tests with:

```sh
build -p CryptoPkg/Test/CryptoPkgHostUnitTest.dsc \
  -m CryptoPkg/Test/UnitTest/Library/AgileCryptLib/TestAgileCryptLibHost.inf \
  -a X64 -b NOOPT -t GCC
Build/CryptoPkg/HostTest/NOOPT_GCC/X64/AgileCryptLibUnitTestHost
```

On success the runner reports the passing tests and exits with 0.
