/** @file
  Host-based unit test runner and hash tests for AgileCryptLib.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/UnitTestLib.h>
#include <Protocol/Hash.h>

#define UNIT_TEST_NAME     "AgileCryptLib host unit tests"
#define UNIT_TEST_VERSION  "0.1"

EFI_STATUS
AddAgileCryptVerifyTests (
  IN UNIT_TEST_FRAMEWORK_HANDLE  Framework
  );

STATIC CONST UINT8  mSha256Abc[] = {
  0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
  0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

STATIC CONST UINT8  mSha384Abc[] = {
  0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
  0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
  0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7
};

#ifndef DISABLE_SHA1_DEPRECATED_INTERFACES
STATIC
UNIT_TEST_STATUS
EFIAPI
TestHashAllSha1 (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  STATIC CONST UINT8  Expected[] = {
    0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
    0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
  };
  UINT8  Digest[sizeof (Expected)];
  UINTN  Size;

  Size = sizeof (Digest);
  UT_ASSERT_STATUS_EQUAL (AgileCryptHashAll (&gEfiHashAlgorithmSha1Guid, "abc", 3, Digest, &Size), EFI_SUCCESS);
  UT_ASSERT_EQUAL (Size, sizeof (Expected));
  UT_ASSERT_MEM_EQUAL (Digest, Expected, Size);
  return UNIT_TEST_PASSED;
}

#endif

UNIT_TEST_STATUS
EFIAPI
TestHashAllRejectsUnknownAlgorithm (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  CONST EFI_GUID  UnknownAlgorithm = { 0 };
  UINT8           Digest[sizeof (mSha384Abc)];
  UINTN           Size;

  Size = sizeof (Digest);
  UT_ASSERT_STATUS_EQUAL (AgileCryptHashAll (&UnknownAlgorithm, "abc", 3, Digest, &Size), EFI_UNSUPPORTED);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
TestHashAllSha384 (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  UINT8  Digest[sizeof (mSha384Abc)];
  UINTN  Size;

  Size = sizeof (Digest);
  UT_ASSERT_NOT_EFI_ERROR (AgileCryptHashAll (&gEfiHashAlgorithmSha384Guid, "abc", 3, Digest, &Size));
  UT_ASSERT_EQUAL (Size, sizeof (mSha384Abc));
  UT_ASSERT_MEM_EQUAL (Digest, mSha384Abc, Size);
  return UNIT_TEST_PASSED;
}

UNIT_TEST_STATUS
EFIAPI
TestStreamingSha256 (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  AGILE_CRYPT_HASH_CONTEXT  *Hash;
  AGILE_CRYPT_HASH_CONTEXT  *Copy;
  UINT8                     Digest[sizeof (mSha256Abc)];
  UINTN                     Size;

  UT_ASSERT_NOT_EFI_ERROR (AgileCryptHashNew (&gEfiHashAlgorithmSha256Guid, &Hash));
  UT_ASSERT_NOT_EFI_ERROR (AgileCryptHashUpdate (Hash, "a", 1));
  UT_ASSERT_NOT_EFI_ERROR (AgileCryptHashDuplicate (Hash, &Copy));
  AgileCryptHashFree (Hash);

  Size = 0;
  UT_ASSERT_STATUS_EQUAL (AgileCryptHashFinal (Copy, NULL, &Size), EFI_BUFFER_TOO_SMALL);
  UT_ASSERT_EQUAL (Size, sizeof (Digest));

  UT_ASSERT_NOT_EFI_ERROR (AgileCryptHashUpdate (Copy, "bc", 2));
  UT_ASSERT_NOT_EFI_ERROR (AgileCryptHashFinal (Copy, Digest, &Size));
  UT_ASSERT_EQUAL (Size, sizeof (mSha256Abc));
  UT_ASSERT_MEM_EQUAL (Digest, mSha256Abc, Size);

  // A finalized context must reject further input.
  UT_ASSERT_STATUS_EQUAL (AgileCryptHashUpdate (Copy, "d", 1), EFI_INVALID_PARAMETER);
  AgileCryptHashFree (Copy);
  return UNIT_TEST_PASSED;
}

int
main (
  int   argc,
  char  *argv[]
  )
{
  EFI_STATUS                  Status;
  UNIT_TEST_FRAMEWORK_HANDLE  Framework;
  UNIT_TEST_SUITE_HANDLE      HashSuite;

  Framework = NULL;
  Status    = InitUnitTestFramework (&Framework, UNIT_TEST_NAME, gEfiCallerBaseName, UNIT_TEST_VERSION);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = CreateUnitTestSuite (&HashSuite, Framework, "AgileCryptLib hash", "AgileCryptLib.Hash", NULL, NULL);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  AddTestCase (HashSuite, "HashAll rejects an unknown algorithm", "UnknownAlgorithm", TestHashAllRejectsUnknownAlgorithm, NULL, NULL, NULL);
  AddTestCase (HashSuite, "HashAll computes SHA-384", "Sha384", TestHashAllSha384, NULL, NULL, NULL);
  AddTestCase (HashSuite, "Streaming SHA-256 with duplicate", "Sha256Streaming", TestStreamingSha256, NULL, NULL, NULL);
 #ifndef DISABLE_SHA1_DEPRECATED_INTERFACES
  AddTestCase (HashSuite, "HashAll computes legacy SHA-1", "Sha1", TestHashAllSha1, NULL, NULL, NULL);
 #endif

  Status = AddAgileCryptVerifyTests (Framework);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Status = RunAllTestSuites (Framework);

Done:
  if (Framework != NULL) {
    FreeUnitTestFramework (Framework);
  }

  return EFI_ERROR (Status) ? 1 : 0;
}
