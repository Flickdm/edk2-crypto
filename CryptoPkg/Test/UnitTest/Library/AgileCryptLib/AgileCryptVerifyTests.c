/** @file
  Host tests for AgileCryptLib signed-data verification.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UnitTestLib.h>
#include <Protocol/Hash.h>

#include <openssl/cms.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "../BaseCryptLib/AuthenticodeTestSignatures.h"
#include "../BaseCryptLib/Pkcs7EncryptTestCert.h"

STATIC
UNIT_TEST_STATUS
EFIAPI
TestLegacyRsaPkcs7 (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  STATIC UINT8                   Payload[] = "Legacy PKCS#7";
  AGILE_CRYPT_CERTIFICATE        Anchors[] = {
    { mPkcs7TestRecipient2Cert, sizeof (mPkcs7TestRecipient2Cert) },
    { mPkcs7TestRecipient1Cert, sizeof (mPkcs7TestRecipient1Cert) }
  };
  AGILE_CRYPT_VERIFY_OPTIONS     Options = { AGILE_CRYPT_VERIFY_OPTIONS_REVISION, Anchors, ARRAY_SIZE (Anchors) };
  UINT8                          *Cert;
  UINT8                          *Signature;
  UINTN                          SignatureSize;
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain;
  UINT8                          Tampered[sizeof (Payload)];

  UT_ASSERT_TRUE (X509ConstructCertificate (Anchors[1].Data, Anchors[1].Size, &Cert));
  UT_ASSERT_TRUE (Pkcs7Sign (
                    mPkcs7TestRecipient1KeyPem,
                    sizeof (mPkcs7TestRecipient1KeyPem),
                    (CONST UINT8 *)mPkcs7TestRecipient1KeyPass,
                    Payload,
                    sizeof (Payload),
                    Cert,
                    NULL,
                    &Signature,
                    &SignatureSize
                    ));
  X509Free (Cert);

  UT_ASSERT_STATUS_EQUAL (
    AgileCryptCmsVerify (Signature, SignatureSize, Payload, sizeof (Payload), &Options, NULL, NULL, &Chain),
    EFI_SUCCESS
    );
  UT_ASSERT_NOT_NULL (Chain);
  UT_ASSERT_EQUAL (Chain->CertificateCount, 1);
  UT_ASSERT_EQUAL (Chain->Certificates[0].Size, Anchors[1].Size);
  UT_ASSERT_MEM_EQUAL (Chain->Certificates[0].Data, Anchors[1].Data, Anchors[1].Size);
  AgileCryptFreeCertificateChain (Chain);

  CopyMem (Tampered, Payload, sizeof (Tampered));
  Tampered[0] ^= 1;
  UT_ASSERT_STATUS_EQUAL (
    AgileCryptCmsVerify (Signature, SignatureSize, Tampered, sizeof (Tampered), &Options, NULL, NULL, &Chain),
    EFI_SECURITY_VIOLATION
    );
  UT_ASSERT_TRUE (Chain == NULL);
  UT_ASSERT_STATUS_EQUAL (
    AgileCryptCmsVerify (Signature, SignatureSize, NULL, 0, &Options, NULL, NULL, NULL),
    EFI_INVALID_PARAMETER
    );

  Options.TrustAnchorCount = 1;
  UT_ASSERT_STATUS_EQUAL (
    AgileCryptCmsVerify (Signature, SignatureSize, Payload, sizeof (Payload), &Options, NULL, NULL, NULL),
    EFI_SECURITY_VIOLATION
    );
  FreePool (Signature);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
TestAttachedRsaCms (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  STATIC CONST CHAR8             Payload[] = "Attached RSA CMS";
  CONST UINT8                    *Cursor;
  X509                           *Cert;
  BIO                            *Pem;
  BIO                            *Data;
  EVP_PKEY                       *Key;
  CMS_ContentInfo                *Cms;
  AGILE_CRYPT_CERTIFICATE        Anchor = { mPkcs7TestRecipient1Cert, sizeof (mPkcs7TestRecipient1Cert) };
  AGILE_CRYPT_VERIFY_OPTIONS     Options = { AGILE_CRYPT_VERIFY_OPTIONS_REVISION, &Anchor, 1 };
  UINT8                          *Der;
  int                            DerSize;
  VOID                           *Content;
  UINTN                          ContentSize;
  CMS_SignerInfo                 *Signer;
  X509_ALGOR                     *Algorithm;
  ASN1_OBJECT                    *Unknown;
  UINT8                          *Unsupported;
  int                            UnsupportedSize;

  Cursor = Anchor.Data;
  Cert   = d2i_X509 (NULL, &Cursor, (long)Anchor.Size);
  UT_ASSERT_NOT_NULL (Cert);
  Pem = BIO_new_mem_buf (mPkcs7TestRecipient1KeyPem, sizeof (mPkcs7TestRecipient1KeyPem));
  UT_ASSERT_NOT_NULL (Pem);
  Key = PEM_read_bio_PrivateKey (Pem, NULL, NULL, (VOID *)mPkcs7TestRecipient1KeyPass);
  BIO_free (Pem);
  UT_ASSERT_NOT_NULL (Key);
  Data = BIO_new_mem_buf (Payload, sizeof (Payload));
  UT_ASSERT_NOT_NULL (Data);
  Cms = CMS_sign (Cert, Key, NULL, Data, CMS_BINARY);
  X509_free (Cert);
  EVP_PKEY_free (Key);
  BIO_free (Data);
  UT_ASSERT_NOT_NULL (Cms);

  Der     = NULL;
  DerSize = i2d_CMS_ContentInfo (Cms, &Der);
  UT_ASSERT_TRUE (DerSize > 0);

  UT_ASSERT_STATUS_EQUAL (
    AgileCryptCmsVerify (Der, (UINTN)DerSize, NULL, 0, &Options, &Content, &ContentSize, NULL),
    EFI_SUCCESS
    );
  UT_ASSERT_EQUAL (ContentSize, sizeof (Payload));
  UT_ASSERT_MEM_EQUAL (Content, Payload, ContentSize);
  AgileCryptFree (Content);

  UT_ASSERT_STATUS_EQUAL (
    AgileCryptCmsVerify (Der, (UINTN)DerSize, Payload, sizeof (Payload), &Options, &Content, &ContentSize, NULL),
    EFI_INVALID_PARAMETER
    );
  UT_ASSERT_TRUE (Content == NULL);
  UT_ASSERT_EQUAL (ContentSize, 0);
  OPENSSL_free (Der);

  UT_ASSERT_TRUE (CMS_set1_eContentType (Cms, OBJ_nid2obj (NID_pkcs7_digest)) == 1);
  Der     = NULL;
  DerSize = i2d_CMS_ContentInfo (Cms, &Der);
  UT_ASSERT_TRUE (DerSize > 0);
  UT_ASSERT_STATUS_EQUAL (
    AgileCryptCmsVerify (Der, (UINTN)DerSize, NULL, 0, &Options, &Content, &ContentSize, NULL),
    EFI_SECURITY_VIOLATION
    );
  UT_ASSERT_TRUE (Content == NULL);
  UT_ASSERT_EQUAL (ContentSize, 0);
  OPENSSL_free (Der);
  UT_ASSERT_TRUE (CMS_set1_eContentType (Cms, OBJ_nid2obj (NID_pkcs7_data)) == 1);

  Signer = sk_CMS_SignerInfo_value (CMS_get0_SignerInfos (Cms), 0);
  CMS_SignerInfo_get0_algs (Signer, NULL, NULL, NULL, &Algorithm);
  Unknown = OBJ_txt2obj ("1.2.3.4", 1);
  UT_ASSERT_NOT_NULL (Unknown);
  UT_ASSERT_TRUE (X509_ALGOR_set0 (Algorithm, Unknown, V_ASN1_UNDEF, NULL) == 1);
  Unsupported     = NULL;
  UnsupportedSize = i2d_CMS_ContentInfo (Cms, &Unsupported);
  UT_ASSERT_TRUE (UnsupportedSize > 0);
  CMS_ContentInfo_free (Cms);

  UT_ASSERT_STATUS_EQUAL (
    AgileCryptCmsVerify (Unsupported, (UINTN)UnsupportedSize, NULL, 0, &Options, &Content, &ContentSize, NULL),
    EFI_UNSUPPORTED
    );
  UT_ASSERT_TRUE (Content == NULL);
  UT_ASSERT_EQUAL (ContentSize, 0);
  OPENSSL_free (Unsupported);
  return UNIT_TEST_PASSED;
}

STATIC
UNIT_TEST_STATUS
EFIAPI
TestAuthenticode (
  IN UNIT_TEST_CONTEXT  Context
  )
{
  STATIC CONST struct {
    CONST UINT8                    *Data;
    UINTN                          DataSize;
    CONST UINT8                    *Digest;
    UINTN                          DigestSize;
    CONST EFI_GUID                 *Algorithm;
    CONST AGILE_CRYPT_CERTIFICATE  Anchor;
  } Cases[] = {
    { AuthenticodeWithSha1,   sizeof (AuthenticodeWithSha1),   PeSha1Hash,   sizeof (PeSha1Hash),   &gEfiHashAlgorithmSha1Guid,   { TestRootCert1, sizeof (TestRootCert1) } },
    // The SHA-256 signature and trust-anchor fixtures include a trailing newline.
    { AuthenticodeWithSha256, sizeof (AuthenticodeWithSha256) - 1, PeSha256Hash, sizeof (PeSha256Hash), &gEfiHashAlgorithmSha256Guid, { TestRootCert2, sizeof (TestRootCert2) - 1 } }
  };
  AGILE_CRYPT_VERIFY_OPTIONS     Options = { AGILE_CRYPT_VERIFY_OPTIONS_REVISION, NULL, 1 };
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain;
  CONST AGILE_CRYPT_CERTIFICATE  *Last;
  AGILE_CRYPT_CERTIFICATE        Resolved;
  AGILE_CRYPT_CERTIFICATE_CACHE  *Cache;
  EFI_GUID                       Algorithm;
  UINT8                          BadDigest[SHA256_DIGEST_SIZE];
  UINT8                          TbsDigest[SHA256_DIGEST_SIZE];
  UINTN                          TbsDigestSize;
  UINTN                          Index;

  for (Index = 0; Index < ARRAY_SIZE (Cases); Index++) {
    Options.TrustAnchors = &Cases[Index].Anchor;
    UT_ASSERT_STATUS_EQUAL (
      AgileCryptAuthenticodeGetHashAlgorithm (Cases[Index].Data, Cases[Index].DataSize, &Algorithm),
      EFI_SUCCESS
      );
    UT_ASSERT_TRUE (CompareGuid (&Algorithm, Cases[Index].Algorithm));
      Cache = NULL;
    UT_ASSERT_STATUS_EQUAL (
      AgileCryptAuthenticodeVerify (
        Cases[Index].Data,
        Cases[Index].DataSize,
        Cases[Index].Digest,
        Cases[Index].DigestSize,
        &Options,
        &Chain
        ),
      EFI_SUCCESS
      );
    UT_ASSERT_NOT_NULL (Chain);
    UT_ASSERT_TRUE (Chain->CertificateCount > 1);
      TbsDigestSize = sizeof (TbsDigest) - 1;
      UT_ASSERT_STATUS_EQUAL (
        AgileCryptX509GetTbsDigest (
          &Chain->Certificates[0],
          &gEfiHashAlgorithmSha256Guid,
          TbsDigest,
          &TbsDigestSize
          ),
        EFI_BUFFER_TOO_SMALL
        );
      UT_ASSERT_EQUAL (TbsDigestSize, sizeof (TbsDigest));
      TbsDigestSize = sizeof (TbsDigest);
      UT_ASSERT_STATUS_EQUAL (
        AgileCryptX509GetTbsDigest (
          &Chain->Certificates[0],
          &gEfiHashAlgorithmSha256Guid,
          TbsDigest,
          &TbsDigestSize
          ),
        EFI_SUCCESS
        );
      UT_ASSERT_EQUAL (TbsDigestSize, sizeof (TbsDigest));
      UT_ASSERT_STATUS_EQUAL (
        AgileCryptCmsGetCertificateByTbsDigest (
          &Cache,
          Cases[Index].Data,
          Cases[Index].DataSize,
          &gEfiHashAlgorithmSha256Guid,
          TbsDigest,
          TbsDigestSize,
          &Resolved
          ),
        EFI_SUCCESS
        );
      UT_ASSERT_EQUAL (Resolved.Size, Chain->Certificates[0].Size);
      UT_ASSERT_MEM_EQUAL (Resolved.Data, Chain->Certificates[0].Data, Resolved.Size);
      AgileCryptFree ((VOID *)Resolved.Data);

      UT_ASSERT_STATUS_EQUAL (
        AgileCryptCmsGetCertificateByTbsDigest (
          &Cache,
          Cases[Index].Data,
          Cases[Index].DataSize - 1,
          &gEfiHashAlgorithmSha256Guid,
          TbsDigest,
          TbsDigestSize,
          &Resolved
          ),
        EFI_INVALID_PARAMETER
        );
      UT_ASSERT_TRUE (Resolved.Data == NULL);

      TbsDigest[0] ^= 1;
      UT_ASSERT_STATUS_EQUAL (
        AgileCryptCmsGetCertificateByTbsDigest (
          &Cache,
          Cases[Index].Data,
          Cases[Index].DataSize,
          &gEfiHashAlgorithmSha256Guid,
          TbsDigest,
          TbsDigestSize,
          &Resolved
          ),
        EFI_NOT_FOUND
        );
      UT_ASSERT_TRUE (Resolved.Data == NULL);
      TbsDigest[0] ^= 1;
      AgileCryptFreeCertificateCache (Cache);
    Last = &Chain->Certificates[Chain->CertificateCount - 1];
    UT_ASSERT_EQUAL (Last->Size, Cases[Index].Anchor.Size);
    UT_ASSERT_MEM_EQUAL (Last->Data, Cases[Index].Anchor.Data, Last->Size);
    AgileCryptFreeCertificateChain (Chain);

    CopyMem (BadDigest, Cases[Index].Digest, Cases[Index].DigestSize);
    BadDigest[0] ^= 1;
    UT_ASSERT_STATUS_EQUAL (
      AgileCryptAuthenticodeVerify (Cases[Index].Data, Cases[Index].DataSize, BadDigest, Cases[Index].DigestSize, &Options, &Chain),
      EFI_SECURITY_VIOLATION
      );
    UT_ASSERT_TRUE (Chain == NULL);
    UT_ASSERT_STATUS_EQUAL (
      AgileCryptAuthenticodeGetHashAlgorithm (Cases[Index].Data, Cases[Index].DataSize - 8, &Algorithm),
      EFI_INVALID_PARAMETER
      );
  }

  return UNIT_TEST_PASSED;
}

EFI_STATUS
AddAgileCryptVerifyTests (
  IN UNIT_TEST_FRAMEWORK_HANDLE  Framework
  )
{
  EFI_STATUS              Status;
  UNIT_TEST_SUITE_HANDLE  Suite;

  Status = CreateUnitTestSuite (&Suite, Framework, "AgileCryptLib verification", "AgileCryptLib.Verify", NULL, NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = AddTestCase (Suite, "Verify legacy RSA PKCS#7", "LegacyRsa", TestLegacyRsaPkcs7, NULL, NULL, NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = AddTestCase (Suite, "Verify attached RSA CMS", "AttachedRsa", TestAttachedRsaCms, NULL, NULL, NULL);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return AddTestCase (Suite, "Verify SHA-1 and SHA-256 Authenticode", "Authenticode", TestAuthenticode, NULL, NULL, NULL);
}
