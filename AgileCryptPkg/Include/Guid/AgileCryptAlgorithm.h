/** @file
  Algorithm identifiers used by AgileCryptLib that are not already defined by
  MdePkg.

  Hash algorithms that already have a GUID in MdePkg/Include/Protocol/Hash.h
  (for example gEfiHashAlgorithmSha256Guid) use that GUID.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#ifndef AGILE_CRYPT_ALGORITHM_H_
#define AGILE_CRYPT_ALGORITHM_H_

///
/// SM3 (GB/T 32905-2016) with a 256-bit digest.
///
#define AGILE_CRYPT_HASH_ALGORITHM_SM3_GUID \
  { 0x9809c408, 0x5d49, 0x40ae, { 0xa6, 0x3e, 0x81, 0x55, 0x15, 0xdb, 0xe4, 0x9d } }

///
/// AES-128 in Galois/Counter Mode (NIST SP 800-38D).
///
#define AGILE_CRYPT_AEAD_ALGORITHM_AES_128_GCM_GUID \
  { 0xb71d663f, 0xd897, 0x4ee1, { 0x8f, 0x9d, 0xe1, 0xbd, 0x69, 0x1a, 0x55, 0xbb } }

///
/// AES-256 in Galois/Counter Mode (NIST SP 800-38D).
///
#define AGILE_CRYPT_AEAD_ALGORITHM_AES_256_GCM_GUID \
  { 0x861a4ac6, 0x1a7a, 0x43e7, { 0x9f, 0x3b, 0xe7, 0x10, 0x00, 0x95, 0x39, 0x7b } }

extern EFI_GUID  gAgileCryptHashAlgorithmSm3Guid;
extern EFI_GUID  gAgileCryptAeadAlgorithmAes128GcmGuid;
extern EFI_GUID  gAgileCryptAeadAlgorithmAes256GcmGuid;

#endif
