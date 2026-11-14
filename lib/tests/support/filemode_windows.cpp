// (c)2026 Chris Ruvolo K2CR. All rights reserved.
// License: LGPLv3 only
// SPDX-License-Identifier: LGPL-3.0-only

// File mode and access policy for the tests.  Windows implementation.
//
// Windows access is governed by the DACL a file carries, not by POSIX mode
// bits, so the mode helpers keep the same signatures but report the "cannot
// inspect" values; the permission tests use Platform::file_is_private() for the
// privacy assertions on both platforms.  make_file_shared() exists so a test
// can make a file non-private and then check that the platform helper tightens
// it again, which is the Windows equivalent of chmod 0644.

#include "test_support.h"

#include <filesystem>

#include <windows.h>
#include <aclapi.h>

namespace dqvn_test
{
    bool
    has_posix_file_modes()
    {
        return false;
    }

    unsigned long
    file_mode_bits(const std::filesystem::path&)
    {
        return 07777;
    }

    bool
    set_file_mode(const std::filesystem::path&, unsigned long)
    {
        return false;
    }

    // Replace the file's DACL with one entry granting Everyone read and write,
    // and mark it protected so inherited entries are not added back.  This is
    // the Windows spelling of chmod 0644: the file is no longer owner-only.
    bool
    make_file_shared(const std::filesystem::path& path)
    {
        SID_IDENTIFIER_AUTHORITY world = SECURITY_WORLD_SID_AUTHORITY;
        PSID everyone = nullptr;
        if (!::AllocateAndInitializeSid(&world, 1, SECURITY_WORLD_RID,
                                        0, 0, 0, 0, 0, 0, 0, &everyone)) {
            return false;
        }

        EXPLICIT_ACCESS_A access{};
        access.grfAccessPermissions = GENERIC_READ | GENERIC_WRITE;
        access.grfAccessMode = SET_ACCESS;
        access.grfInheritance = NO_INHERITANCE;
        access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        access.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        access.Trustee.ptstrName = static_cast<LPSTR>(everyone);

        PACL acl = nullptr;
        bool ok = ::SetEntriesInAclA(1, &access, nullptr, &acl) == ERROR_SUCCESS;
        if (ok) {
            SECURITY_DESCRIPTOR descriptor{};
            ok = ::InitializeSecurityDescriptor(
                     &descriptor, SECURITY_DESCRIPTOR_REVISION) != 0;
            if (ok)
                ok = ::SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) != 0;
            if (ok) {
                ok = ::SetNamedSecurityInfoA(
                         const_cast<LPSTR>(path.string().c_str()), SE_FILE_OBJECT,
                         DACL_SECURITY_INFORMATION |
                             PROTECTED_DACL_SECURITY_INFORMATION,
                         nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
            }
        }
        if (acl != nullptr)
            ::LocalFree(acl);
        ::FreeSid(everyone);
        return ok;
    }

} // namespace dqvn_test