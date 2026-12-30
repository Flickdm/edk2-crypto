/** @file
  Smoke test for the opt-in AgileCryptLib hash prototype.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Protocol/Hash.h>

STATIC CONST UINT8  mSha256Abc[] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
  0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

STATIC CONST UINT8  mSha384Abc[] = {
  0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
  0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
  0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7
};

STATIC
EFI_STATUS
CheckStreamingHash (
  VOID
  )
{
  EFI_STATUS                Status;
  AGILE_CRYPT_HASH_CONTEXT  *Context;
  AGILE_CRYPT_HASH_CONTEXT  *Copy;
  UINT8                     Digest[sizeof (mSha256Abc)];
  UINTN                     Size;

  Status = AgileCryptHashNew (&gEfiHashAlgorithmSha256Guid, &Context);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Copy   = NULL;
  Status = AgileCryptHashUpdate (Context, "a", 1);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = AgileCryptHashDuplicate (Context, &Copy);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  AgileCryptHashFree (Context);
  Context = NULL;
  Size    = 0;
  Status  = AgileCryptHashFinal (Copy, NULL, &Size);
  if ((Status != EFI_BUFFER_TOO_SMALL) || (Size != sizeof (Digest))) {
    Status = EFI_ABORTED;
    goto Done;
  }

  Status = AgileCryptHashUpdate (Copy, "bc", 2);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = AgileCryptHashFinal (Copy, Digest, &Size);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if ((Size != sizeof (Digest)) ||
      (CompareMem (Digest, mSha256Abc, Size) != 0) ||
      (AgileCryptHashUpdate (Copy, "d", 1) != EFI_INVALID_PARAMETER))
  {
    Status = EFI_ABORTED;
  }

Done:
  AgileCryptHashFree (Copy);
  AgileCryptHashFree (Context);
  return Status;
}

EFI_STATUS
EFIAPI
AgileCryptHashSmokeTest (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  CONST EFI_GUID  UnknownAlgorithm = { 0 };
  EFI_STATUS      Status;
  UINT8           Digest[sizeof (mSha384Abc)];
  UINTN           Size;

  Size   = sizeof (Digest);
  Status = AgileCryptHashAll (&UnknownAlgorithm, "abc", 3, Digest, &Size);
  if (Status != EFI_UNSUPPORTED) {
    SystemTable->ConOut->OutputString (SystemTable->ConOut, L"AgileCrypt hash: unknown GUID check failed\r\n");
    return EFI_ABORTED;
  }

  Status = AgileCryptHashAll (&gEfiHashAlgorithmSha384Guid, "abc", 3, Digest, &Size);
  if (EFI_ERROR (Status) || (Size != sizeof (Digest)) || (CompareMem (Digest, mSha384Abc, Size) != 0)) {
    SystemTable->ConOut->OutputString (SystemTable->ConOut, L"AgileCrypt hash: SHA-384 check failed\r\n");
    return EFI_ABORTED;
  }

  Status = CheckStreamingHash ();
  if (EFI_ERROR (Status)) {
    SystemTable->ConOut->OutputString (SystemTable->ConOut, L"AgileCrypt hash: SHA-256 streaming check failed\r\n");
    return Status;
  }

  SystemTable->ConOut->OutputString (SystemTable->ConOut, L"AgileCrypt hash smoke test passed\r\n");
  return EFI_SUCCESS;
}
