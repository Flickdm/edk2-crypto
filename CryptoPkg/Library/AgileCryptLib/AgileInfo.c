/** @file
  Provider information for the OpenSSL AgileCryptLib source instance.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseMemoryLib.h>

#include <openssl/opensslv.h>

EFI_STATUS
EFIAPI
AgileCryptGetProviderVersionString (
  OUT    CHAR8  *Buffer OPTIONAL,
  IN OUT UINTN  *BufferSize
  )
{
  STATIC CONST CHAR8  Version[] = OPENSSL_VERSION_TEXT;
  UINTN               Capacity;

  if (BufferSize == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Capacity    = (Buffer == NULL) ? 0 : *BufferSize;
  *BufferSize = sizeof (Version);
  if (Capacity < sizeof (Version)) {
    return EFI_BUFFER_TOO_SMALL;
  }

  CopyMem (Buffer, Version, sizeof (Version));
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AgileCryptGetOperations (
  OUT UINT64  *Operations
  )
{
  if (Operations == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  *Operations = AGILE_CRYPT_OP_HASH | AGILE_CRYPT_OP_CMS_VERIFY |
                AGILE_CRYPT_OP_AUTHENTICODE_GET_HASH | AGILE_CRYPT_OP_AUTHENTICODE_VERIFY |
                AGILE_CRYPT_OP_X509_GET_TBS_DIGEST;
  return EFI_SUCCESS;
}
