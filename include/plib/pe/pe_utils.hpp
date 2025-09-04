#pragma once

#include <optional>

#include <Windows.h>

#include <plib/pe/types.hpp>

namespace plib::pe::utils
{
    /// @brief Retrieves the NT headers from a given module base address.
    /// @tparam T The type of the module base address.
    /// @param baseRef The base address of the module.
    /// @return A pointer to the NT headers, or nullptr if *baseRef* points to an invalid image.
    template <class T>
        requires types::HandleLike<T> 
    inline const IMAGE_NT_HEADERS* GetNtHeaders(const T baseRef) noexcept
    {
        auto base = reinterpret_cast<const uint8_t*>(baseRef);
        auto dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(base);
        if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE)
            return nullptr;
        auto nt = reinterpret_cast<const IMAGE_NT_HEADERS *>(base + static_cast<std::uintptr_t>(dos->e_lfanew));
        if (!nt || nt->Signature != IMAGE_NT_SIGNATURE)
            return nullptr;
        return nt;
    }

    /// @brief Retrieves the NT headers from an optional module base address.
    /// @tparam T The type of the module base address.
    /// @param mod The optional module base address.
    /// @return A pointer to the NT headers, or nullptr if not found.
    template <types::HandleLike T>
    inline const IMAGE_NT_HEADERS *
    GetNtHeaders(std::optional<T> const &mod) noexcept
    {
        return mod ? GetNtHeaders(mod.value()) : nullptr;
    }

    /// @brief Retrieves the NT headers from a module base address.
    /// @tparam T The type of the module base address.
    /// @param hModule The module base address.
    /// @return A pointer to the NT headers, or nullptr if not found.
    template <class T>
        requires pe::types::HandleLike<T>
    inline const IMAGE_DATA_DIRECTORY* GetExportDirectoryImage(const T hModule)
    {
        if (!hModule) {
            return nullptr;
        }
        const auto ntHeaders = GetNtHeaders(hModule);
        if (!ntHeaders)
            return nullptr;
        if (!ntHeaders->OptionalHeader.NumberOfRvaAndSizes || 
            ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress == 0)
        {
            return nullptr;
        }
        const IMAGE_DATA_DIRECTORY* exportDataDir = &ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        return exportDataDir;
    }
}