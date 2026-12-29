/** @file
  Host-based unit test runner and hash tests for AgileCryptLib.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Guid/AgileCryptAlgorithm.h>
#include <Library/DebugLib.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <Protocol/Hash.h>

int
RunAgileCryptVerifyTests (void);

STATIC CONST UINT8  mSha256Abc[] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
  0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

STATIC CONST UINT8  mSha384Abc[] = {
  0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
  0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
  0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7
};

STATIC CONST UINT8  mSha512Abc[] = {
  0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20, 0x41, 0x31,
  0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a,
  0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd,
  0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f
};

STATIC CONST UINT8  mSm3Abc[] = {
  0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9, 0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
  0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2, 0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0
};

STATIC
void
TestHashAllSha1 (
  void **State
  )
{
#ifndef DISABLE_SHA1_DEPRECATED_INTERFACES
  STATIC CONST UINT8  Expected[] = {
    0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
    0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
  };
#endif
  UINT8  Digest[sizeof (EFI_SHA1_HASH)];
  UINTN  Size;

  Size = sizeof (Digest);
#ifdef DISABLE_SHA1_DEPRECATED_INTERFACES
  assert_int_equal (AgileCryptHashAll (&gEfiHashAlgorithmSha1Guid, "abc", 3, Digest, &Size), EFI_UNSUPPORTED);
#else
  assert_int_equal (AgileCryptHashAll (&gEfiHashAlgorithmSha1Guid, "abc", 3, Digest, &Size), EFI_SUCCESS);
  assert_int_equal (Size, sizeof (Expected));
  assert_memory_equal (Digest, Expected, Size);
#endif
}

STATIC
void
TestHashAllRejectsUnknownAlgorithm (
  void **State
  )
{
  CONST EFI_GUID  UnknownAlgorithm = { 0 };
  UINT8           Digest[sizeof (mSha384Abc)];
  UINTN           Size;

  Size = sizeof (Digest);
  assert_int_equal (AgileCryptHashAll (&UnknownAlgorithm, "abc", 3, Digest, &Size), EFI_UNSUPPORTED);
}

STATIC
void
TestHashAllSha384 (
  void **State
  )
{
  UINT8  Digest[sizeof (mSha384Abc)];
  UINTN  Size;

  Size = sizeof (Digest);
  assert_int_equal (AgileCryptHashAll (&gEfiHashAlgorithmSha384Guid, "abc", 3, Digest, &Size), EFI_SUCCESS);
  assert_int_equal (Size, sizeof (mSha384Abc));
  assert_memory_equal (Digest, mSha384Abc, Size);
}

STATIC
void
TestStreamingSha256 (
  void **State
  )
{
  AGILE_CRYPT_HASH_CONTEXT  *Hash;
  AGILE_CRYPT_HASH_CONTEXT  *Copy;
  UINT8                     Digest[sizeof (mSha256Abc)];
  UINTN                     Size;

  assert_int_equal (AgileCryptHashNew (&gEfiHashAlgorithmSha256Guid, &Hash), EFI_SUCCESS);
  assert_int_equal (AgileCryptHashUpdate (Hash, "a", 1), EFI_SUCCESS);
  assert_int_equal (AgileCryptHashDuplicate (Hash, &Copy), EFI_SUCCESS);
  AgileCryptHashFree (Hash);

  Size = 0;
  assert_int_equal (AgileCryptHashFinal (Copy, NULL, &Size), EFI_BUFFER_TOO_SMALL);
  assert_int_equal (Size, sizeof (Digest));

  assert_int_equal (AgileCryptHashUpdate (Copy, "bc", 2), EFI_SUCCESS);
  assert_int_equal (AgileCryptHashFinal (Copy, Digest, &Size), EFI_SUCCESS);
  assert_int_equal (Size, sizeof (mSha256Abc));
  assert_memory_equal (Digest, mSha256Abc, Size);

  // A finalized context must reject further input.
  assert_int_equal (AgileCryptHashUpdate (Copy, "d", 1), EFI_INVALID_PARAMETER);
  AgileCryptHashFree (Copy);
}

STATIC
void
TestProviderInfo (
  void **State
  )
{
  CHAR8   *Version;
  UINTN   Size;
  UINTN   Required;

  assert_int_equal (AgileCryptGetProviderVersionString (NULL, &Required), EFI_BUFFER_TOO_SMALL);
  assert_true (Required > 1);
  Version = AllocatePool (Required);
  assert_non_null (Version);

  Version[0] = '!';
  Size       = Required - 1;
  assert_int_equal (AgileCryptGetProviderVersionString (Version, &Size), EFI_BUFFER_TOO_SMALL);
  assert_int_equal (Size, Required);
  assert_int_equal (Version[0], '!');
  assert_int_equal (AgileCryptGetProviderVersionString (Version, &Size), EFI_SUCCESS);
  assert_int_equal (Size, Required);
  assert_int_equal (Version[Size - 1], '\0');
  FreePool (Version);
}

STATIC
void
TestOpenSslProfile (
  void **State
  )
{
  UINT64  Operations;
  AGILE_CRYPT_HMAC_CONTEXT  *Hmac;
  VOID    *Content;
  UINTN   ContentSize;
  UINT8   Byte;
  AGILE_CRYPT_OP_CAPABILITY  *Capabilities;
  UINTN   CapabilityCount;
  UINTN   Index;
  BOOLEAN HasRsaSha256;
  BOOLEAN HasSha256;

  assert_int_equal (AgileCryptGetOperations (&Operations), EFI_SUCCESS);
  assert_true ((Operations & AGILE_CRYPT_OP_CMS_VERIFY) != 0);
  assert_true ((Operations & AGILE_CRYPT_OP_AUTHENTICODE_VERIFY) != 0);
  assert_true ((Operations & AGILE_CRYPT_OP_X509_GET_TBS_DIGEST) != 0);
  assert_true ((Operations & (AGILE_CRYPT_OP_CMS_ENCRYPT | AGILE_CRYPT_OP_AUTHENTICODE_VERIFY_TIMESTAMP)) == 0);
  assert_true ((Operations & (AGILE_CRYPT_OP_HMAC | AGILE_CRYPT_OP_RANDOM)) == 0);
  Hmac = (AGILE_CRYPT_HMAC_CONTEXT *)&Byte;
  assert_int_equal (AgileCryptHmacNew (&gEfiHashAlgorithmSha256Guid, "k", 1, &Hmac), EFI_UNSUPPORTED);
  assert_null (Hmac);
  AgileCryptHmacFree (Hmac);
  Content = &Byte;
  ContentSize = 1;
  assert_int_equal (AgileCryptCmsEncrypt (NULL, 0, NULL, "x", 1, &Content, &ContentSize), EFI_UNSUPPORTED);
  assert_null (Content);
  assert_int_equal (ContentSize, 0);
  Byte = 0x5a;
  assert_int_equal (AgileCryptGetRandomBytes (&Byte, sizeof (Byte)), EFI_UNSUPPORTED);
  assert_int_equal (Byte, 0x5a);

  Capabilities    = NULL;
  CapabilityCount = 0;
  assert_int_equal (
    AgileCryptGetOperationCapabilities (AGILE_CRYPT_OP_CMS_VERIFY, &Capabilities, &CapabilityCount),
    EFI_SUCCESS
    );
  HasRsaSha256 = FALSE;
  for (Index = 0; Index < CapabilityCount; Index++) {
    if ((Capabilities[Index].AlgorithmOidSize == sizeof ("1.2.840.113549.1.1.11")) &&
        (CompareMem (Capabilities[Index].AlgorithmOid, "1.2.840.113549.1.1.11", sizeof ("1.2.840.113549.1.1.11")) == 0))
    {
      HasRsaSha256 = TRUE;
    }
  }

  assert_true (HasRsaSha256);
  AgileCryptFree (Capabilities);
  Capabilities = NULL;
  assert_int_equal (
    AgileCryptGetOperationCapabilities (AGILE_CRYPT_OP_AUTHENTICODE_GET_HASH, &Capabilities, &CapabilityCount),
    EFI_SUCCESS
    );
  assert_true (CapabilityCount >= 3);
  HasSha256 = FALSE;
  for (Index = 0; Index < CapabilityCount; Index++) {
    if ((Capabilities[Index].AlgorithmOidSize == sizeof ("2.16.840.1.101.3.4.2.1")) &&
        (CompareMem (Capabilities[Index].AlgorithmOid, "2.16.840.1.101.3.4.2.1", sizeof ("2.16.840.1.101.3.4.2.1")) == 0))
    {
      HasSha256 = TRUE;
    }
  }

  assert_true (HasSha256);
  AgileCryptFree (Capabilities);
  Capabilities = NULL;
  assert_int_equal (
    AgileCryptGetOperationCapabilities (AGILE_CRYPT_OP_HASH, &Capabilities, &CapabilityCount),
    EFI_SUCCESS
    );
  assert_true (CapabilityCount != 0);
  AgileCryptFree (Capabilities);
  Capabilities = NULL;
  assert_int_equal (
    AgileCryptGetOperationCapabilities (AGILE_CRYPT_OP_X509_GET_TBS_DIGEST, &Capabilities, &CapabilityCount),
    EFI_SUCCESS
    );
  assert_true (CapabilityCount != 0);
  AgileCryptFree (Capabilities);
  Capabilities = NULL;
  assert_int_equal (
    AgileCryptGetOperationCapabilities (AGILE_CRYPT_OP_HMAC, &Capabilities, &CapabilityCount),
    EFI_UNSUPPORTED
    );
  assert_true (Capabilities == NULL);
}

STATIC
void
TestReportedHashAlgorithms (
  void **State
  )
{
  EFI_GUID  *Algorithms;
  UINT8     *Digest;
  UINTN     Count;
  UINTN     Index;
  UINTN     Size;

  assert_int_equal (AgileCryptGetHashAlgorithms (NULL, &Count), EFI_BUFFER_TOO_SMALL);
  assert_true ((Count > 0) && (Count <= MAX_UINTN / sizeof (*Algorithms)));
  Algorithms = AllocatePool (Count * sizeof (*Algorithms));
  assert_non_null (Algorithms);

  Size = Count - 1;
  assert_int_equal (AgileCryptGetHashAlgorithms (Algorithms, &Size), EFI_BUFFER_TOO_SMALL);
  assert_int_equal (Size, Count);
  assert_int_equal (AgileCryptGetHashAlgorithms (Algorithms, &Count), EFI_SUCCESS);
  assert_int_equal (Count, Size);

  for (Index = 0; Index < Count; Index++) {
    assert_int_equal (AgileCryptHashGetDigestSize (&Algorithms[Index], &Size), EFI_SUCCESS);
    assert_true (Size > 0);
    Digest = AllocatePool (Size);
    assert_non_null (Digest);
    assert_int_equal (AgileCryptHashAll (&Algorithms[Index], "abc", 3, Digest, &Size), EFI_SUCCESS);
    if (CompareGuid (&Algorithms[Index], &gEfiHashAlgorithmSha256Guid)) {
      assert_int_equal (Size, sizeof (mSha256Abc));
      assert_memory_equal (Digest, mSha256Abc, Size);
    } else if (CompareGuid (&Algorithms[Index], &gEfiHashAlgorithmSha512Guid)) {
      assert_int_equal (Size, sizeof (mSha512Abc));
      assert_memory_equal (Digest, mSha512Abc, Size);
    } else if (CompareGuid (&Algorithms[Index], &gAgileCryptHashAlgorithmSm3Guid)) {
      assert_int_equal (Size, sizeof (mSm3Abc));
      assert_memory_equal (Digest, mSm3Abc, Size);
    }

    FreePool (Digest);
  }

  FreePool (Algorithms);
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  const struct CMUnitTest Tests[] = {
    cmocka_unit_test (TestHashAllRejectsUnknownAlgorithm),
    cmocka_unit_test (TestHashAllSha384),
    cmocka_unit_test (TestStreamingSha256),
    cmocka_unit_test (TestProviderInfo),
    cmocka_unit_test (TestOpenSslProfile),
    cmocka_unit_test (TestReportedHashAlgorithms),
    cmocka_unit_test (TestHashAllSha1),
  };
  int Failures;

  Failures = cmocka_run_group_tests_name ("AgileCryptLib.Hash", Tests, NULL, NULL);
  Failures += RunAgileCryptVerifyTests ();
  return (Failures == 0) ? 0 : 1;
}
