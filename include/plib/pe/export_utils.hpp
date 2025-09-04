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

    // Obtém RVA a partir de um VA (endereço de função, thunk, etc.)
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
}
