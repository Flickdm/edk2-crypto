/** @file
  Unavailable operations in the OpenSSL source instance.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Library/AgileCryptLib.h>

EFI_STATUS
EFIAPI
AgileCryptHmacNew (
  IN  CONST EFI_GUID            *HashAlgorithm,
  IN  CONST VOID                *Key,
  IN  UINTN                     KeySize,
  OUT AGILE_CRYPT_HMAC_CONTEXT  **Context
  )
{
  if (Context != NULL) {
    *Context = NULL;
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptHmacDuplicate (
  IN  CONST AGILE_CRYPT_HMAC_CONTEXT  *Context,
  OUT AGILE_CRYPT_HMAC_CONTEXT        **NewContext
  )
{
  if (NewContext != NULL) {
    *NewContext = NULL;
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptHmacUpdate (
  IN OUT AGILE_CRYPT_HMAC_CONTEXT  *Context,
  IN     CONST VOID                *Data      OPTIONAL,
  IN     UINTN                     DataSize
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptHmacFinal (
  IN OUT AGILE_CRYPT_HMAC_CONTEXT  *Context,
  OUT    VOID                      *Mac      OPTIONAL,
  IN OUT UINTN                     *MacSize
  )
{
  if (MacSize != NULL) {
    *MacSize = 0;
  }

  return EFI_UNSUPPORTED;
}

VOID
EFIAPI
AgileCryptHmacFree (
  IN AGILE_CRYPT_HMAC_CONTEXT  *Context  OPTIONAL
  )
{
}

EFI_STATUS
EFIAPI
AgileCryptHkdf (
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Ikm,
  IN  UINTN           IkmSize,
  IN  CONST VOID      *Salt      OPTIONAL,
  IN  UINTN           SaltSize,
  IN  CONST VOID      *Info      OPTIONAL,
  IN  UINTN           InfoSize,
  OUT VOID            *Okm,
  IN  UINTN           OkmSize
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptPbkdf2 (
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Password,
  IN  UINTN           PasswordSize,
  IN  CONST VOID      *Salt,
  IN  UINTN           SaltSize,
  IN  UINTN           IterationCount,
  OUT VOID            *DerivedKey,
  IN  UINTN           DerivedKeySize
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptGetRandomBytes (
  OUT VOID   *Buffer,
  IN  UINTN  BufferSize
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptAeadEncrypt (
  IN  CONST EFI_GUID  *AeadAlgorithm,
  IN  CONST VOID      *Key,
  IN  UINTN           KeySize,
  IN  CONST VOID      *Nonce,
  IN  UINTN           NonceSize,
  IN  CONST VOID      *Aad            OPTIONAL,
  IN  UINTN           AadSize,
  IN  CONST VOID      *Plaintext      OPTIONAL,
  IN  UINTN           PlaintextSize,
  OUT VOID            *Ciphertext     OPTIONAL,
  OUT VOID            *Tag,
  IN  UINTN           TagSize
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptAeadDecrypt (
  IN  CONST EFI_GUID  *AeadAlgorithm,
  IN  CONST VOID      *Key,
  IN  UINTN           KeySize,
  IN  CONST VOID      *Nonce,
  IN  UINTN           NonceSize,
  IN  CONST VOID      *Aad             OPTIONAL,
  IN  UINTN           AadSize,
  IN  CONST VOID      *Ciphertext      OPTIONAL,
  IN  UINTN           CiphertextSize,
  IN  CONST VOID      *Tag,
  IN  UINTN           TagSize,
  OUT VOID            *Plaintext       OPTIONAL
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptCmsEncrypt (
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipients,
  IN  UINTN                          RecipientCount,
  IN  CONST EFI_GUID                 *ContentEncryption  OPTIONAL,
  IN  CONST VOID                     *Content,
  IN  UINTN                          ContentSize,
  OUT VOID                           **EnvelopedData,
  OUT UINTN                          *EnvelopedDataSize
  )
{
  if (EnvelopedData != NULL) {
    *EnvelopedData = NULL;
  }

  if (EnvelopedDataSize != NULL) {
    *EnvelopedDataSize = 0;
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptCmsDecrypt (
  IN  CONST VOID                     *EnvelopedData,
  IN  UINTN                          EnvelopedDataSize,
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipient,
  IN  CONST VOID                     *PrivateKey,
  IN  UINTN                          PrivateKeySize,
  OUT VOID                           **Content,
  OUT UINTN                          *ContentSize
  )
{
  if (Content != NULL) {
    *Content = NULL;
  }

  if (ContentSize != NULL) {
    *ContentSize = 0;
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptAuthenticodeVerifyTimestamp (
  IN  CONST VOID                        *AuthData,
  IN  UINTN                             AuthDataSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT EFI_TIME                          *SigningTime
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptX509GetCommonName (
  IN     CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  OUT    CHAR8                          *CommonName      OPTIONAL,
  IN OUT UINTN                          *CommonNameSize
  )
{
  if (CommonNameSize != NULL) {
    *CommonNameSize = 0;
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
AgileCryptX509CheckPublicKey (
  IN CONST AGILE_CRYPT_CERTIFICATE  *Certificate
  )
{
  return EFI_UNSUPPORTED;
}
