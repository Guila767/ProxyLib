#pragma once

#include <windows.h>

#include <plib/pe/types.hpp>

namespace plib::pe::import_utils
{
    /// @brief Hooks a function in the Import Address Table (IAT) of a PE module.
    /// @tparam T The type of the module base address.
    /// @param pModBase The base address of the module.
    /// @param lpszImportProcName The name of the imported function to hook.
    /// @param pfnNewProc The new function to replace the imported function.
    /// @param ppfnOldProc A pointer to store the old function pointer.
    /// @return True if the hook was successful, false otherwise.
    template<plib::pe::types::HandleLike T>
    bool PeHookIAT(
        T pModBase,
        LPCSTR lpszImportProcName,
        PVOID pfnNewProc,
        PVOID *ppfnOldProc)
    {
        BYTE *const base = reinterpret_cast<BYTE *>(pModBase);
        PIMAGE_DOS_HEADER dosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        {
            return false; // Not a valid DOS header
        }
        PIMAGE_NT_HEADERS ntHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE)
        {
            return false; // Not a valid NT header
        }

        IMAGE_DATA_DIRECTORY &importIdd = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (importIdd.VirtualAddress == 0 || importIdd.Size == 0)
        {
            return false; // No import directory
        }

        PIMAGE_IMPORT_DESCRIPTOR importDesc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(base + importIdd.VirtualAddress);

        for (; importDesc->Name != 0; ++importDesc)
        {
            PIMAGE_THUNK_DATA thunk = reinterpret_cast<PIMAGE_THUNK_DATA>(base + importDesc->FirstThunk);
            PIMAGE_THUNK_DATA origThunk = reinterpret_cast<PIMAGE_THUNK_DATA>(base + importDesc->OriginalFirstThunk);

            for (; thunk->u1.Function != 0; ++thunk, ++origThunk)
            {
                if (origThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)
                {
                    continue; // Skip ordinal imports
                }

                PIMAGE_IMPORT_BY_NAME importByName = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(base + origThunk->u1.AddressOfData);
                if (strcmp(reinterpret_cast<const char *>(importByName->Name), lpszImportProcName) == 0)
                {

                    PVOID *ppFuncEntry = reinterpret_cast<PVOID *>(&thunk->u1.Function);

                    DWORD oldProtect;
                    if (!VirtualProtect(ppFuncEntry, sizeof(PVOID), PAGE_EXECUTE_READWRITE, &oldProtect))
                    {
                        return false; // Failed to change memory protection
                    }

                    if (ppfnOldProc)
                    {
                        *ppfnOldProc = *ppFuncEntry; // Save the old function pointer
                    }
                    *ppFuncEntry = pfnNewProc; // Set the new function pointer

                    VirtualProtect(ppFuncEntry, sizeof(PVOID), oldProtect, &oldProtect); // Restore memory protection
                    return true;                                                         // Hook successful
                }
            }
        }
        return false; // Import not found
    }
}
