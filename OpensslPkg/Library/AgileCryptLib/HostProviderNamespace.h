/** @file
  Host tests link two images into one process. Rename only the provider symbols.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#define AgileCryptGetProviderVersionString  HostProviderGetProviderVersionString
#define AgileCryptGetOperations  HostProviderGetOperations
#define AgileCryptGetOperationCapabilities  HostProviderGetOperationCapabilities
#define AgileCryptGetHashAlgorithms  HostProviderGetHashAlgorithms
#define AgileCryptHashGetDigestSize  HostProviderHashGetDigestSize
#define AgileCryptHashNew  HostProviderHashNew
#define AgileCryptHashDuplicate  HostProviderHashDuplicate
#define AgileCryptHashUpdate  HostProviderHashUpdate
#define AgileCryptHashFinal  HostProviderHashFinal
#define AgileCryptHashFree  HostProviderHashFree
#define AgileCryptHashAll  HostProviderHashAll
#define AgileCryptHmacNew  HostProviderHmacNew
#define AgileCryptHmacDuplicate  HostProviderHmacDuplicate
#define AgileCryptHmacUpdate  HostProviderHmacUpdate
#define AgileCryptHmacFinal  HostProviderHmacFinal
#define AgileCryptHmacFree  HostProviderHmacFree
#define AgileCryptHkdf  HostProviderHkdf
#define AgileCryptPbkdf2  HostProviderPbkdf2
#define AgileCryptGetRandomBytes  HostProviderGetRandomBytes
#define AgileCryptAeadEncrypt  HostProviderAeadEncrypt
#define AgileCryptAeadDecrypt  HostProviderAeadDecrypt
#define AgileCryptCmsVerify  HostProviderCmsVerify
#define AgileCryptCmsGetCertificateByTbsDigest  HostProviderCmsGetCertificateByTbsDigest
#define AgileCryptFreeCertificateCache  HostProviderFreeCertificateCache
#define AgileCryptCmsEncrypt  HostProviderCmsEncrypt
#define AgileCryptCmsDecrypt  HostProviderCmsDecrypt
#define AgileCryptAuthenticodeGetHashAlgorithm  HostProviderAuthenticodeGetHashAlgorithm
#define AgileCryptAuthenticodeVerify  HostProviderAuthenticodeVerify
#define AgileCryptAuthenticodeVerifyTimestamp  HostProviderAuthenticodeVerifyTimestamp
#define AgileCryptX509GetTbsDigest  HostProviderX509GetTbsDigest
#define AgileCryptX509GetCommonName  HostProviderX509GetCommonName
#define AgileCryptX509CheckPublicKey  HostProviderX509CheckPublicKey
#define AgileCryptFree  HostProviderFree
#define AgileCryptFreeCertificateChain  HostProviderFreeCertificateChain
