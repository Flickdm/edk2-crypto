# AgileCryptLib OpenSSL source instance

This instance implements streaming and one-shot hashes, CMS and Authenticode
verification, provider capability queries, and X.509 TBSCertificate digests.
It calls OpenSSL directly and does not depend on BaseCryptLib. The public
AgileCryptLib contract exposes no OpenSSL types and can be implemented by a
different provider. The library instance is available to host applications and
DXE drivers.

The remaining entry points link but do not advertise support. Status-returning
calls for these operations return `EFI_UNSUPPORTED`; they do not perform
cryptography. This includes timestamp verification. No firmware consumer or
OneCrypto protocol is switched to this instance.

SHA-1 is available for legacy signatures when the SHA-1 hash interfaces are
enabled. It is not recommended for new signatures.

`AgileCryptGetProviderVersionString` identifies the provider for diagnostics.
`AgileCryptGetOperations` reports available operations.
`AgileCryptGetOperationCapabilities` enumerates operation-specific algorithm
OIDs, and `AgileCryptGetHashAlgorithms` enumerates hash GUIDs. These queries
describe provider support, not platform policy or combinations of algorithms.

`AgileCryptAuthenticodeVerify` checks the PE image digest and then calls
`AgileCryptCmsVerify`; Authenticode callers must use that wrapper rather than
calling CMS verification directly.

From a stock EDK II workspace with the [submodule on the package
path](../../../README.md#opt-in-from-stock-edk2), build and run the host tests with:

```sh
build -p OpensslPkg/Test/CryptoPkgHostUnitTest.dsc \
  -m OpensslPkg/Test/UnitTest/Library/AgileCryptLib/TestAgileCryptLibHost.inf \
  -a X64 -b NOOPT -t GCC
Build/CryptoPkg/HostTest/NOOPT_GCC/X64/AgileCryptLibUnitTestHost
```

The PR host-test matrix runs the same command with
`-D AGILE_TEST_DISABLE_SHA1=FALSE` and `TRUE`. The executable returns nonzero
on an assertion failure. The tests exercise RSA and ECDSA CMS, SHA-256/384/512
Authenticode, and acceptance or rejection of legacy SHA-1 for the build profile.
The ECDSA fixture is detached CMS over `Agile detached CMS` (no newline).
The SHA-384/512 fixtures sign a synthetic PE with the same RSA signer and root;
their expected PE digests were computed independently of AgileCryptLib.
