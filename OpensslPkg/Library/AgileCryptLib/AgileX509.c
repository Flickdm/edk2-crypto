/** @file
  X.509 operations for the OpenSSL AgileCryptLib source instance.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/MemoryAllocationLib.h>

#include <openssl/err.h>
#include <openssl/x509.h>
#include <limits.h>

#include "AgileVerifyInternal.h"

EFI_STATUS
EFIAPI
AgileCryptX509GetTbsDigest (
  IN     CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  IN     CONST EFI_GUID                 *HashAlgorithm,
  OUT    VOID                           *Digest,
  IN OUT UINTN                          *DigestSize
  )
{
  EFI_STATUS  Status;
  CONST UINT8 *Cursor;
  X509        *X509Cert;
  UINT8       *Tbs;
  UINT8       *TbsCursor;
  UINTN       RequiredSize;
  int         TbsSize;
  long        EncodedSize;

  if ((Certificate == NULL) || (Certificate->Data == NULL) ||
      (Certificate->Size == 0) || (Certificate->Size > LONG_MAX) ||
      (HashAlgorithm == NULL) || (DigestSize == NULL))
  {
    return EFI_INVALID_PARAMETER;
  }

  Status = AgileCryptHashGetDigestSize (HashAlgorithm, &RequiredSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if ((Digest == NULL) || (*DigestSize < RequiredSize)) {
    *DigestSize = RequiredSize;
    return EFI_BUFFER_TOO_SMALL;
  }

  Cursor = Certificate->Data;
  ERR_clear_error ();
  X509Cert = d2i_X509 (NULL, &Cursor, (long)Certificate->Size);
  if ((X509Cert == NULL) || (Cursor != Certificate->Data + Certificate->Size)) {
    X509_free (X509Cert);
    Status = AgileVerifyError (EFI_INVALID_PARAMETER);
    goto Done;
  }

  EncodedSize = i2d_re_X509_tbs (X509Cert, NULL);
  if ((EncodedSize <= 0) || (EncodedSize > INT_MAX)) {
    X509_free (X509Cert);
    Status = AgileVerifyError (EFI_DEVICE_ERROR);
    goto Done;
  }

  Tbs = AllocatePool ((UINTN)EncodedSize);
  if (Tbs == NULL) {
    X509_free (X509Cert);
    Status = EFI_OUT_OF_RESOURCES;
    goto Done;
  }

  TbsCursor = Tbs;
  TbsSize   = i2d_re_X509_tbs (X509Cert, &TbsCursor);
  X509_free (X509Cert);
  if ((TbsSize != EncodedSize) || (TbsCursor != Tbs + EncodedSize)) {
    FreePool (Tbs);
    Status = AgileVerifyError (EFI_DEVICE_ERROR);
    goto Done;
  }

  *DigestSize = RequiredSize;
  Status      = AgileCryptHashAll (HashAlgorithm, Tbs, (UINTN)TbsSize, Digest, DigestSize);
  FreePool (Tbs);

Done:
  ERR_clear_error ();
  return Status;
}
