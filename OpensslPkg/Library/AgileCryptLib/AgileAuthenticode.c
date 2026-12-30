/** @file
  Agile Authenticode verification over OpenSSL.

  Copyright (c) 2011 - 2020, Intel Corporation. All rights reserved.<BR>
  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Protocol/Hash.h>

#include <openssl/err.h>
#include <openssl/pkcs7.h>
#include <openssl/x509.h>
#include <limits.h>

#include "AgileVerifyInternal.h"

STATIC CONST UINT8  mSpcIndirectDataOid[] = {
  0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04
};

STATIC CONST struct {
  int                Nid;
  UINTN              Size;
  CONST EFI_GUID     Guid;
} mImageHashes[] = {
#ifndef DISABLE_SHA1_DEPRECATED_INTERFACES
  { NID_sha1,   20, EFI_HASH_ALGORITHM_SHA1_GUID   },
#endif
  { NID_sha256, 32, EFI_HASH_ALGORITHM_SHA256_GUID },
  { NID_sha384, 48, EFI_HASH_ALGORITHM_SHA384_GUID },
  { NID_sha512, 64, EFI_HASH_ALGORITHM_SHA512_GUID }
};

STATIC
EFI_STATUS
ParseIndirectData (
  IN  CONST VOID   *AuthData,
  IN  UINTN        AuthDataSize,
  OUT PKCS7        **Pkcs7,
  OUT CONST UINT8  **Content,
  OUT UINTN        *ContentSize,
  OUT X509_SIG     **DigestInfo,
  OUT UINTN        *HashIndex
  )
{
  PKCS7              *Encap;
  CONST UINT8        *Cursor;
  CONST UINT8        *End;
  CONST ASN1_STRING  *Raw;
  CONST X509_ALGOR   *Algorithm;
  CONST ASN1_OBJECT  *Oid;
  int                Size;
  int                Tag;
  int                Class;
  long               Length;
  UINTN              Index;

  if ((AuthData == NULL) || (AuthDataSize == 0) || (AuthDataSize > INT_MAX)) {
    return EFI_INVALID_PARAMETER;
  }

  Cursor = AuthData;
  *Pkcs7 = d2i_PKCS7 (NULL, &Cursor, (long)AuthDataSize);
  if (*Pkcs7 == NULL) {
    return AgileVerifyError (EFI_INVALID_PARAMETER);
  }

  if (!PKCS7_type_is_signed (*Pkcs7) || ((*Pkcs7)->d.sign == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  // WIN_CERTIFICATE may include up to seven zero bytes of alignment padding.
  End = (CONST UINT8 *)AuthData + AuthDataSize;
  if ((Cursor != End) &&
      (((UINTN)(End - Cursor) > 7) || !IsZeroBuffer (Cursor, (UINTN)(End - Cursor))))
  {
    return EFI_INVALID_PARAMETER;
  }

  Encap = (*Pkcs7)->d.sign->contents;
  if ((Encap == NULL) || (OBJ_length (Encap->type) != sizeof (mSpcIndirectDataOid)) ||
      (CompareMem (OBJ_get0_data (Encap->type), mSpcIndirectDataOid, sizeof (mSpcIndirectDataOid)) != 0) ||
      (Encap->d.other == NULL) || (ASN1_TYPE_get (Encap->d.other) != V_ASN1_SEQUENCE))
  {
    return EFI_INVALID_PARAMETER;
  }

  Raw = Encap->d.other->value.sequence;
  if (Raw == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Size   = ASN1_STRING_length (Raw);
  Cursor = ASN1_STRING_get0_data (Raw);
  if ((Size <= 0) || (Cursor == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  End = Cursor + Size;
  if ((ASN1_get_object (&Cursor, &Length, &Tag, &Class, Size) != V_ASN1_CONSTRUCTED) ||
      (Tag != V_ASN1_SEQUENCE) || (Class != V_ASN1_UNIVERSAL) || (Cursor + Length != End))
  {
    return EFI_INVALID_PARAMETER;
  }

  // Authenticode signs the SEQUENCE value, not its tag and length.
  *Content     = Cursor;
  *ContentSize = (UINTN)Length;
  if ((ASN1_get_object (&Cursor, &Length, &Tag, &Class, Length) != V_ASN1_CONSTRUCTED) ||
      (Tag != V_ASN1_SEQUENCE) || (Class != V_ASN1_UNIVERSAL))
  {
    return EFI_INVALID_PARAMETER;
  }

  Cursor     += Length;
  *DigestInfo = d2i_X509_SIG (NULL, &Cursor, (long)(End - Cursor));
  if (*DigestInfo == NULL) {
    return AgileVerifyError (EFI_INVALID_PARAMETER);
  }

  if (Cursor != End) {
    return EFI_INVALID_PARAMETER;
  }

  X509_SIG_get0 (*DigestInfo, &Algorithm, NULL);
  X509_ALGOR_get0 (&Oid, NULL, NULL, Algorithm);
  for (Index = 0; Index < ARRAY_SIZE (mImageHashes); Index++) {
    if (OBJ_obj2nid (Oid) == mImageHashes[Index].Nid) {
      *HashIndex = Index;
      return EFI_SUCCESS;
    }
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptAuthenticodeGetHashAlgorithm (
  IN  CONST VOID  *AuthData,
  IN  UINTN       AuthDataSize,
  OUT EFI_GUID    *HashAlgorithm
  )
{
  EFI_STATUS   Status;
  PKCS7        *Pkcs7;
  X509_SIG     *DigestInfo;
  CONST UINT8  *Content;
  UINTN        ContentSize;
  UINTN        HashIndex;

  if (HashAlgorithm == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Pkcs7      = NULL;
  DigestInfo = NULL;
  ERR_clear_error ();
  Status = ParseIndirectData (AuthData, AuthDataSize, &Pkcs7, &Content, &ContentSize, &DigestInfo, &HashIndex);
  if (!EFI_ERROR (Status)) {
    CopyMem (HashAlgorithm, &mImageHashes[HashIndex].Guid, sizeof (*HashAlgorithm));
  }

  X509_SIG_free (DigestInfo);
  PKCS7_free (Pkcs7);
  ERR_clear_error ();
  return Status;
}

EFI_STATUS
EFIAPI
AgileCryptAuthenticodeVerify (
  IN  CONST VOID                        *AuthData,
  IN  UINTN                             AuthDataSize,
  IN  CONST VOID                        *ImageHash,
  IN  UINTN                             ImageHashSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS   *Options,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN      **SignerChain OPTIONAL
  )
{
  EFI_STATUS               Status;
  PKCS7                    *Pkcs7;
  X509_SIG                 *DigestInfo;
  CONST UINT8              *Content;
  UINTN                    ContentSize;
  UINTN                    HashIndex;
  CONST ASN1_OCTET_STRING  *Digest;
  ASN1_TYPE                *RawContent;
  UINT8                    *Detached;
  int                      DetachedSize;

  if (SignerChain != NULL) {
    *SignerChain = NULL;
  }

  if ((ImageHash == NULL) || (ImageHashSize == 0)) {
    return EFI_INVALID_PARAMETER;
  }

  Pkcs7      = NULL;
  DigestInfo = NULL;
  Detached   = NULL;
  ERR_clear_error ();
  Status = ParseIndirectData (AuthData, AuthDataSize, &Pkcs7, &Content, &ContentSize, &DigestInfo, &HashIndex);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  X509_SIG_get0 (DigestInfo, NULL, &Digest);
  if ((ImageHashSize != mImageHashes[HashIndex].Size) ||
      ((UINTN)ASN1_STRING_length (Digest) != ImageHashSize) ||
      (CompareMem (ASN1_STRING_get0_data (Digest), ImageHash, ImageHashSize) != 0))
  {
    Status = EFI_SECURITY_VIOLATION;
    goto Done;
  }

  // CMS expects an OCTET STRING; detach the PKCS#7 SEQUENCE without changing its signed bytes.
  RawContent                      = Pkcs7->d.sign->contents->d.other;
  Pkcs7->d.sign->contents->d.other = NULL;
  DetachedSize                    = i2d_PKCS7 (Pkcs7, &Detached);
  Pkcs7->d.sign->contents->d.other = RawContent;
  if (DetachedSize <= 0) {
    Status = AgileVerifyError (EFI_INVALID_PARAMETER);
    goto Done;
  }

  Status = AgileCryptCmsVerify (Detached, (UINTN)DetachedSize, Content, ContentSize, Options, NULL, NULL, SignerChain);

Done:
  OPENSSL_free (Detached);
  X509_SIG_free (DigestInfo);
  PKCS7_free (Pkcs7);
  ERR_clear_error ();
  return Status;
}
