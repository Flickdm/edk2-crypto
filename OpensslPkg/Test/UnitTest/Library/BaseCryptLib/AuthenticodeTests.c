/** @file
  Sample Implementation for Microsoft Authenticode Verification.

Copyright (c) 2009 - 2011, Intel Corporation. All rights reserved.<BR>
SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include "TestBaseCryptLib.h"

#include "AuthenticodeTestSignatures.h"

//
// OID ASN.1 Value for Hash Algorithms
//
GLOBAL_REMOVE_IF_UNREFERENCED UINT8  HashOidValue[] = {
  0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05,       // OBJ_md5
  0x2B, 0x0E, 0x03, 0x02, 0x1A,                         // OBJ_sha1
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, // OBJ_sha224
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, // OBJ_sha256
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, // OBJ_sha384
  0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, // OBJ_sha512
};

UNIT_TEST_STATUS
EFIAPI
TestVerifyAuthenticodeVerify (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  BOOLEAN  Status;

  //
  // Sample Code: Demonstrate how to check the Hash algorithm in PE/COFF Authenticode.
  //    According to PKCS#7 Definition:
  //        SignedData ::= SEQUENCE {
  //            version Version,
  //            digestAlgorithms DigestAlgorithmIdentifiers,
  //            contentInfo ContentInfo,
  //            .... }
  //    The DigestAlgorithmIdentifiers can be used to determine the hash algorithm in PE/COFF hashing
  //    This field has the fixed offset (+32) in final Authenticode ASN.1 data.
  //
  if (CompareMem (AuthenticodeWithSha1 + 32, &HashOidValue[8], 5) == 0) {
    //
    // Verify Authenticode signature.
    // The PeHash value should be calculated following MSFT's Authenticode Specification.
    //
    Status = AuthenticodeVerify (
               AuthenticodeWithSha1,
               sizeof (AuthenticodeWithSha1),
               TestRootCert1,
               sizeof (TestRootCert1),
               PeSha1Hash,
               SHA1_DIGEST_SIZE
               );
    UT_ASSERT_TRUE (Status);
  }

  if (CompareMem (AuthenticodeWithSha256 + 32, &HashOidValue[22], 9) == 0) {
    Status = AuthenticodeVerify (
               AuthenticodeWithSha256,
               sizeof (AuthenticodeWithSha256),
               TestRootCert2,
               sizeof (TestRootCert2),
               PeSha256Hash,
               SHA256_DIGEST_SIZE
               );
    UT_ASSERT_TRUE (Status);
  }

  return UNIT_TEST_PASSED;
}

TEST_DESC  mAuthenticodeTest[] = {
  //
  // -----Description--------------------------------------Class----------------------Function-----------------Pre---Post--Context
  //
  { "TestVerifyAuthenticodeVerify()", "CryptoPkg.BaseCryptLib.Authenticode", TestVerifyAuthenticodeVerify, NULL, NULL, NULL },
};

UINTN  mAuthenticodeTestNum = ARRAY_SIZE (mAuthenticodeTest);
