## @file
#  Source-built, v2-only DXE provider and load-by-protocol loader.
#  Include inside the platform's [Components] section.
#  SPDX-License-Identifier: BSD-2-Clause-Patent
##

  OneCryptoPkg/OneCryptoBin/OneCryptoBinDxe.inf {
    <LibraryClasses>
      AgileCryptLib|OpensslPkg/Library/AgileCryptLib/AgileCryptLib.inf
      OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibFull.inf
      NULL|OpensslPkg/Library/BaseCryptLib/OpensslDxeCrt.inf
  }
  OneCryptoPkg/OneCryptoLoaders/OneCryptoLoaderDxe.inf
