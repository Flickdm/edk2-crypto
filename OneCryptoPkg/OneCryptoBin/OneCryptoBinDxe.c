/** @file
  Publish the v2-only OpenSSL-backed table to the DXE loader.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/OneCryptoV2.h>

STATIC CONST ONE_CRYPTO_V2_PROTOCOL  mProvider = {
  ONE_CRYPTO_V2_REVISION,
  sizeof (ONE_CRYPTO_V2_PROTOCOL),
  AgileCryptGetProviderVersionString,
  AgileCryptGetOperations,
  AgileCryptGetOperationCapabilities,
  AgileCryptGetHashAlgorithms,
  AgileCryptHashGetDigestSize,
  AgileCryptHashNew,
  AgileCryptHashDuplicate,
  AgileCryptHashUpdate,
  AgileCryptHashFinal,
  AgileCryptHashFree,
  AgileCryptHashAll,
  AgileCryptHmacNew,
  AgileCryptHmacDuplicate,
  AgileCryptHmacUpdate,
  AgileCryptHmacFinal,
  AgileCryptHmacFree,
  AgileCryptHkdf,
  AgileCryptPbkdf2,
  AgileCryptGetRandomBytes,
  AgileCryptAeadEncrypt,
  AgileCryptAeadDecrypt,
  AgileCryptCmsVerify,
  AgileCryptCmsGetCertificateByTbsDigest,
  AgileCryptFreeCertificateCache,
  AgileCryptCmsEncrypt,
  AgileCryptCmsDecrypt,
  AgileCryptAuthenticodeGetHashAlgorithm,
  AgileCryptAuthenticodeVerify,
  AgileCryptAuthenticodeVerifyTimestamp,
  AgileCryptX509GetTbsDigest,
  AgileCryptX509GetCommonName,
  AgileCryptX509CheckPublicKey,
  AgileCryptFree,
  AgileCryptFreeCertificateChain
};

EFI_STATUS
EFIAPI
OneCryptoBinEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  return gBS->InstallProtocolInterface (
                &ImageHandle,
                &gOneCryptoV2PrivateProtocolGuid,
                EFI_NATIVE_INTERFACE,
                (VOID *)&mProvider
                );
}
