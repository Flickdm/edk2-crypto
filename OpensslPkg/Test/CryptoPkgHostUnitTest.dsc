## @file
# CryptoPkg DSC file used to build host-based unit tests.
#
# Copyright (c) Microsoft Corporation.<BR>
# Copyright (c) 2022, Intel Corporation. All rights reserved.<BR>
# SPDX-License-Identifier: BSD-2-Clause-Patent
#
##

[Defines]
  PLATFORM_NAME           = CryptoPkgHostTest
  PLATFORM_GUID           = C7F97D6D-54AC-45A9-8197-CC99B20CC7EC
  PLATFORM_VERSION        = 0.1
  DSC_SPECIFICATION       = 0x00010005
  OUTPUT_DIRECTORY        = Build/CryptoPkg/HostTest
  SUPPORTED_ARCHITECTURES = IA32|X64|AARCH64
  BUILD_TARGETS           = NOOPT
  SKUID_IDENTIFIER        = DEFAULT

!ifndef CRYPTO_TEST_TYPE
  DEFINE CRYPTO_TEST_TYPE = OPENSSL
!endif

!if $(CRYPTO_TEST_TYPE) IN "OPENSSL MBEDTLS"
!else
  !error CRYPTO_TEST_TYPE must be set to one of OPENSSL MBEDTLS.
!endif

!include UnitTestFrameworkPkg/UnitTestFrameworkPkgHost.dsc.inc

!include CryptoPkg/CryptoPkgFeatureFlagPcds.dsc.inc

[LibraryClasses]
  BaseCryptLib|OpensslPkg/Library/BaseCryptLib/UnitTestHostBaseCryptLib.inf
  MmServicesTableLib|MdePkg/Library/MmServicesTableLib/MmServicesTableLib.inf
  SynchronizationLib|MdePkg/Library/BaseSynchronizationLib/BaseSynchronizationLib.inf
  TimerLib|UnitTestFrameworkPkg/Library/Posix/TimerLibPosix/TimerLibPosix.inf
  RngLib|MdeModulePkg/Library/BaseRngLibTimerLib/BaseRngLibTimerLib.inf

[Components]
  #
  # Build HOST_APPLICATION that tests the SampleUnitTest
  #
!if $(CRYPTO_TEST_TYPE) IN "OPENSSL"
  CryptoPkg/Test/UnitTest/Library/BaseCryptLib/TestBaseCryptLibHost.inf {
    <LibraryClasses>
      OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibFull.inf
  }
  CryptoPkg/Test/UnitTest/Library/BaseCryptLib/TestBaseCryptLibHost.inf {
    <Defines>
      FILE_GUID = 3604CCB8-138C-488F-8045-18704F73E734
    <LibraryClasses>
      OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibFullAccel.inf
  }
  CryptoPkg/Test/UnitTest/Library/AgileCryptLib/TestAgileCryptLibHost.inf {
    <LibraryClasses>
      AgileCryptLib|OpensslPkg/Library/AgileCryptLib/AgileCryptLib.inf
      OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibFull.inf
  }
  CryptoPkg/Test/UnitTest/Library/AgileCryptLib/OneCryptoV2Host.inf {
    <LibraryClasses>
      NULL|OpensslPkg/Library/AgileCryptLib/HostOneCryptoProvider.inf
      AgileCryptLib|CryptoPkg/Library/AgileCryptLibOnOneCrypto/AgileCryptLibOnOneCrypto.inf
      OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibFull.inf
  }
!endif

!if $(CRYPTO_TEST_TYPE) IN "MBEDTLS"
  CryptoPkg/Test/UnitTest/Library/BaseCryptLib/TestBaseCryptLibHostMbedTls.inf {
    <LibraryClasses>
      BaseCryptLib|MbedTlsPkg/Library/BaseCryptLib/UnitTestHostBaseCryptLib.inf
      OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibSm3.inf
      MbedTlsLib|MbedTlsPkg/Library/MbedTlsLib/MbedTlsLib.inf
  }
!endif

[BuildOptions]
!if $(AGILE_TEST_DISABLE_SHA1) == TRUE
  *_*_*_CC_FLAGS = -D DISABLE_SHA1_DEPRECATED_INTERFACES
!endif
  *_*_*_CC_FLAGS = -D DISABLE_NEW_DEPRECATED_INTERFACES
