#include <windows.h>
#include <cstdint>
#include <type_traits>
#include <optional>

#include <plib/pe/types.hpp>
#include <plib/pe/export_table.hpp>

template <class T>
static inline const void *to_address(T p)
{
    if constexpr (std::is_pointer_v<T>)
    {
        return reinterpret_cast<const void *>(p);
    }
    else
    {
        static_assert(std::is_integral_v<T>, "Use function pointer or pointer-sized integer.");
        return reinterpret_cast<const void *>(static_cast<std::uintptr_t>(p));
    }
}

namespace plib::pe::export_utils
{
    /// @brief Retrieves the module handle of a function.
    /// @tparam T The type of the function pointer.
    /// @param funcPtr The function pointer to retrieve the module handle for.
    /// @return The module handle if found, or std::nullopt if not found.
    /// @note This function uses GetModuleHandleExA with the GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS flag.
    template <pe::types::function_ptr T>
    inline std::optional<HMODULE> GetModuleOfFunction(T funcPtr) noexcept
    {
        const void *addr = to_address(funcPtr);
        if (!addr)
            return std::nullopt;

        HMODULE mod = nullptr;
        if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                reinterpret_cast<LPCSTR>(addr), &mod))
        {
            return std::nullopt;
        }
        return mod;
    }

    /// @brief Retrieves the RVA (Relative Virtual Address) of a function.
    /// @tparam T The type of the function pointer.
    /// @param funcPtr The function pointer to retrieve the RVA for.
    /// @return The RVA if found, or std::nullopt if not found.
    /// @note This function uses GetModuleHandleExA internally
    template <plib::pe::types::function_ptr T>
    inline std::optional<uint32_t> GetRvaOfFunction(T funcPtr) noexcept
    {
        const void *addr = to_address(funcPtr);
        if (!addr)
            return std::nullopt;
    
        auto mod = GetModuleOfFunction(funcPtr);
        if (!mod)
            return std::nullopt;

        auto nt = utils::GetNtHeaders(mod);
        if (!nt)
            return std::nullopt;
    
        auto base = reinterpret_cast<std::uintptr_t>(*mod);
        auto va = reinterpret_cast<std::uintptr_t>(addr);
        std::uintptr_t rva = va - base;
    
        // Sanity check: confirm that the RVA falls within the image
        const std::uintptr_t sizeOfImage = nt->OptionalHeader.SizeOfImage;
        if (rva >= sizeOfImage)
        {
            // May be a trampoline outside the image sections (e.g.: hook/jit).
            return std::nullopt;
        }
    
        return static_cast<std::uint32_t>(rva);
    }

    /// @brief Retrieves the ordinal of a function.
    /// @tparam T The type of the function pointer.
    /// @param funcPtr The function pointer to retrieve the ordinal for.
    /// @return The ordinal if found, or std::nullopt if not found.
    /// @note This function uses GetModuleHandleExA internally.
    template<pe::types::function_ptr T>
    std::optional<uint32_t> GetOrdinalOfFunction(T funcPtr) noexcept
    {
        using namespace export_table;
        const void* addr = to_address(funcPtr);
        if (!addr)
            return std::nullopt;

        auto mod = GetModuleOfFunction(funcPtr);
        if (!mod)
            return std::nullopt;

        const auto nt = pe::utils::GetNtHeaders(mod);
        if (!nt)
            return std::nullopt;

        auto base = reinterpret_cast<std::uintptr_t>(*mod);
        auto va = reinterpret_cast<std::uintptr_t>(addr);
        std::uintptr_t rva = va - base;

        // Sanity check: confirm that the RVA falls within the image
        const std::uintptr_t sizeOfImage = nt->OptionalHeader.SizeOfImage;
        if (rva >= sizeOfImage)
        {
            // May be a trampoline outside the image sections (e.g.: hook/jit).
            return std::nullopt;
        }

        auto exportDir = ExportDirectory::FromBase(*mod);

        for (const auto& entry : exportDir)
        {
            if (entry.rva == rva)
            {
                return entry.ordinal;
            }
        }
        return std::nullopt;
    }

    /// @brief Retrieves a module export entry by name.
    /// @tparam T The type of the module base address.
    /// @tparam Predicate The type of the predicate used for matching.
    /// @param base The base address of the module.
    /// @param name The name of the exported function.
    /// @return The export entry if found, or std::nullopt if not found.
    template<typename Predicate, typename T>
        requires types::HandleLike<T>
    PLIB_FORCEINLINE std::optional<pe::export_table::FunctionTableEntry> GetModuleExportEntryByName(T base, const std::string_view& name) noexcept
    {
        using namespace pe::export_table;
        return GetModuleExportEntry(base, ProcAddressNamePredicate<std::string_view> {name});
    }

    /// @brief Retrieves a module export entry by name.
    /// @tparam T The type of the module base address.
    /// @param base The base address of the module.
    /// @param name The name of the exported function.
    /// @return The export entry if found, or std::nullopt if not found.
    template<typename T>
        requires types::HandleLike<T>
    PLIB_FORCEINLINE std::optional<pe::export_table::FunctionTableEntry> GetModuleExportEntryByName(T base, const char* name) noexcept
    {
        using namespace pe::export_table;
        return GetModuleExportEntry(base, ProcAddressNamePredicate<std::string_view> {name});
    }

    /// @brief Retrieves a module export entry by name.
    /// @tparam T The type of the module base address.
    /// @param base The base address of the module.
    /// @param name The name of the exported function.
    /// @return The export entry if found, or std::nullopt if not found.
    template<typename T>
        requires types::HandleLike<T>
    PLIB_FORCEINLINE std::optional<pe::export_table::FunctionTableEntry> GetModuleExportEntryByName(T base, const wchar_t* name) noexcept
    {
        using namespace pe::export_table;
        // Convert wide string to narrow string
        CHAR buffer[MAX_PATH] = {0};
        const size_t length = std::wcstombs(buffer, name, sizeof(buffer) - 1);
        if (length == static_cast<size_t>(-1)) {
            return std::nullopt; // Conversion failed
        }
        buffer[length] = '\0'; // Ensure null termination
        return GetModuleExportEntry(base, ProcAddressNamePredicate<std::string_view> {buffer});
    }
}
