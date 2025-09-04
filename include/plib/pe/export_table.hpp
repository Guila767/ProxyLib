#pragma once
#include <string_view>
#include <memory>
#include <algorithm>
#include <ranges>
#include <stdexcept>
#include <optional>

#include <Windows.h>

#include <plib/plib_export.hpp>
#include <plib/pe/types.hpp>
#include <plib/pe/pe_utils.hpp>

namespace plib::pe::export_table
{
    class ExportDirectory;

    struct FunctionTableEntry
    {
        const intptr_t va;
        const DWORD ordinal;
        const DWORD rva;
        const std::string_view name;
        const bool isForwarded;

        template <typename T>
        PLIB_FORCEINLINE T get() const
        {
            if (isForwarded)
            {
                #if defined(_DEBUG)
                throw std::runtime_error("Cannot get address of a forwarded export");
                #endif
            }
            return reinterpret_cast<T>(va);
        }

        PLIB_FORCEINLINE constexpr operator bool() const noexcept
        {
            return rva != 0 && !name.empty();
        }
        
        constexpr FunctionTableEntry(intptr_t va, WORD ord, DWORD rva, std::string_view name, bool isForwarded) noexcept
            : va(va), ordinal(ord), rva(rva), name(name), isForwarded(isForwarded) {}

        constexpr FunctionTableEntry()
            : va(0), ordinal(0), rva(0), name(""), isForwarded(false) {}

        constexpr ~FunctionTableEntry() = default;
    };

    class ExportDirectoryFunctionTableIterator
    {
    private:
        const ExportDirectory* exportDir_;
        DWORD ordinalIndex_;
        friend class ExportDirectory;

        constexpr ExportDirectoryFunctionTableIterator(const ExportDirectory& exportDir) noexcept
            : exportDir_(&exportDir), ordinalIndex_(0) {}

        constexpr ExportDirectoryFunctionTableIterator(const ExportDirectory& exportDir, DWORD currentIndex) noexcept
            : exportDir_(&exportDir), ordinalIndex_(currentIndex) {}

    public:
        [[nodiscard]] 
        PLIB_FORCEINLINE bool IsValid() const noexcept;
        PLIB_FORCEINLINE void Reset() noexcept { ordinalIndex_ = 0; }
        [[nodiscard]] 
        PLIB_FORCEINLINE bool HasNext() const noexcept;
        PLIB_FORCEINLINE void Next() noexcept;
        PLIB_FORCEINLINE void operator++() { Next(); }
        [[nodiscard]] 
        PLIB_FORCEINLINE bool operator!=(const ExportDirectoryFunctionTableIterator& other) const noexcept;
        [[nodiscard]] 
        PLIB_FORCEINLINE FunctionTableEntry operator*() const;
        [[nodiscard]] 
        PLIB_FORCEINLINE FunctionTableEntry operator->() const;
    };
    
    class ExportDirectory
    {
    private:
        const BYTE* _base;
        const IMAGE_EXPORT_DIRECTORY* _ied;
        const size_t _ied_size;
        friend class ExportDirectoryFunctionTableIterator;

        ExportDirectory(const BYTE* base, const IMAGE_EXPORT_DIRECTORY* exportDir, size_t ied_size)
            : _base(base), _ied(exportDir), _ied_size(ied_size) {}
    public:
        ~ExportDirectory() = default;

        template<class T>
            requires types::HandleLike<T>
        PLIB_FORCEINLINE static ExportDirectory FromBase(T base)
        {
            auto exportDataDir = utils::GetExportDirectoryImage(base);
            if (!exportDataDir || exportDataDir->VirtualAddress == 0 || exportDataDir->Size == 0) {
                return ExportDirectory(nullptr, nullptr, 0);
            }
            const BYTE* pimg_base = reinterpret_cast<const BYTE*>(base);
            const IMAGE_EXPORT_DIRECTORY* exportDir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(pimg_base + exportDataDir->VirtualAddress);
            return ExportDirectory(pimg_base, exportDir, exportDataDir->Size);
        }

        [[nodiscard]] 
        PLIB_FORCEINLINE bool IsValid() const noexcept;

        [[nodiscard]] 
        PLIB_FORCEINLINE DWORD GetNumberOfFunctions() const noexcept;
        [[nodiscard]] 
        PLIB_FORCEINLINE DWORD GetNumberOfNames() const noexcept;
        [[nodiscard]] 
        PLIB_FORCEINLINE DWORD GetBase() const noexcept;

        [[nodiscard]] 
        PLIB_FORCEINLINE const DWORD GetRVA(WORD ordinal) const noexcept;
        [[nodiscard]] 
        PLIB_FORCEINLINE const WORD GetNameOrdinal(DWORD index) const noexcept;
        [[nodiscard]]
        PLIB_FORCEINLINE const char* GetName(DWORD index) const noexcept;
        [[nodiscard]] 
        PLIB_FORCEINLINE const void* GetAddressVA(DWORD rva) const noexcept;
        [[nodiscard]] 
        PLIB_FORCEINLINE const void* GetAddressVA(const FunctionTableEntry& funcEntry) const noexcept
        {
            return GetAddressVA(funcEntry.rva);
        }
        [[nodiscard]] 
        PLIB_FORCEINLINE const bool IsForwarded(const void* address) const noexcept;
        [[nodiscard]] 
        PLIB_FORCEINLINE ExportDirectoryFunctionTableIterator begin() const noexcept;
        [[nodiscard]] 
        PLIB_FORCEINLINE ExportDirectoryFunctionTableIterator end() const noexcept;
    };

    template<class T, class U>
    concept _one_way_comparable = requires(const T& t, const U& u) {
        { t == u } -> std::convertible_to<bool>;
    };    

    template <typename _NameT, typename = void>
    struct ProcAddressNamePredicate;

    template <typename _NameT>
    struct ProcAddressNamePredicate<
        _NameT, 
        std::enable_if_t<
            !std::ranges::range<_NameT> 
            && _one_way_comparable<_NameT, const char* const>
        >
    >
    {
        const _NameT name;
        constexpr ProcAddressNamePredicate(const _NameT& n) : name(n) {}

        PLIB_FORCEINLINE bool operator()(const FunctionTableEntry& entry) const
        {
            if constexpr (std::is_same_v<_NameT, const char*>)
            {
                return std::strcmp(entry.name, name) == 0;
            }
            else 
            {
                return name == entry.name;
            }
        }
    };

    template<typename _NameT>
    struct ProcAddressNamePredicate<
        _NameT,
        std::enable_if_t<
            std::is_same_v<std::ranges::range_value_t<_NameT>, char>
        >
    >
    {
        const _NameT name;
        constexpr ProcAddressNamePredicate(const _NameT& n) : name(n) {}

        bool operator()(const FunctionTableEntry& entry) const
        {
            return std::ranges::equal(entry.name, name);
        }
    };

    template <typename _PredicateT, class _BaseT>
        requires types::HandleLike<_BaseT> && std::is_invocable_r_v<bool, _PredicateT, const FunctionTableEntry&>
    PLIB_FORCEINLINE std::optional<FunctionTableEntry> GetModuleExportEntry(_BaseT base, _PredicateT&& predicate) noexcept
    {
        const auto exportDir = ExportDirectory::FromBase(base);
        if (!exportDir.IsValid()) {
            return std::nullopt; // Invalid export directory
        }
        auto it = std::find_if(exportDir.begin(), exportDir.end(), std::forward<_PredicateT>(predicate));
        if (it != exportDir.end()) {
            return *it;
        }
        return std::nullopt;
    }

    template<typename T>
        requires types::HandleLike<T>
    PLIB_FORCEINLINE std::optional<FunctionTableEntry> GetModuleExportEntryByName(T base, const std::string_view& name) noexcept
    {
        return GetModuleExportEntry(base, ProcAddressNamePredicate<std::string_view> {name});
    }

    template<typename T>
        requires types::HandleLike<T>
    PLIB_FORCEINLINE std::optional<FunctionTableEntry> GetModuleExportEntryByName(T base, const char* name) noexcept
    {
        return GetModuleExportEntry(base, ProcAddressNamePredicate<std::string_view> {name});
    }

    template<typename T>
        requires types::HandleLike<T>
    PLIB_FORCEINLINE std::optional<FunctionTableEntry> GetModuleExportEntryByName(T base, const wchar_t* name) noexcept
    {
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

namespace plib::pe::export_table
{
    PLIB_FORCEINLINE bool ExportDirectory::IsValid() const noexcept
    {
        return _ied_size > 0 && _ied != nullptr
            && _base != nullptr
            && utils::GetNtHeaders(_base);
    }

    PLIB_FORCEINLINE DWORD ExportDirectory::GetNumberOfFunctions() const noexcept
    {
        return (_ied != nullptr) ? _ied->NumberOfFunctions : 0;
    }

    PLIB_FORCEINLINE DWORD ExportDirectory::GetNumberOfNames() const noexcept
    {
        return (_ied != nullptr) ? _ied->NumberOfNames : 0;
    }

    PLIB_FORCEINLINE DWORD ExportDirectory::GetBase() const noexcept
    {
        return (_ied != nullptr) ? _ied->Base : 0;
    }

    PLIB_FORCEINLINE const DWORD ExportDirectory::GetRVA(WORD ordinal) const noexcept
    {
        if (_ied == nullptr) {
            return 0;
        }
        if (ordinal >= _ied->Base + _ied->NumberOfFunctions) {
            return 0;
        }
        const DWORD* functionTable = reinterpret_cast<const DWORD*>(_base + _ied->AddressOfFunctions);
        return functionTable[ordinal];
    }


    PLIB_FORCEINLINE const WORD ExportDirectory::GetNameOrdinal(DWORD index) const noexcept
    {
        if (_ied == nullptr || index >= GetNumberOfNames()) {
            return static_cast<WORD>(-1);
        }
        const WORD* ordinalTable = reinterpret_cast<const WORD*>(_base + _ied->AddressOfNameOrdinals);
        return ordinalTable[index];
    }

    PLIB_FORCEINLINE const char* ExportDirectory::GetName(DWORD index) const noexcept
    {
        if (_ied == nullptr || index >= GetNumberOfNames()) {
            return nullptr;
        }
        const DWORD* nameTable = reinterpret_cast<const DWORD*>(_base + _ied->AddressOfNames);
        const char* name = reinterpret_cast<const char*>(_base + nameTable[index]);
        return name;
    }

    PLIB_FORCEINLINE const void* ExportDirectory::GetAddressVA(DWORD rva) const noexcept
    {
        if (rva == 0) {
            return nullptr;
        }
        return reinterpret_cast<const void*>(_base + rva);
    }

    PLIB_FORCEINLINE const bool ExportDirectory::IsForwarded(const void* address) const noexcept
    {
        if (_ied == nullptr || address == nullptr) {
            return false;
        }
        return (address > _ied && address < (_ied + _ied_size));
    }

    PLIB_FORCEINLINE ExportDirectoryFunctionTableIterator ExportDirectory::begin() const noexcept
    {
        return ExportDirectoryFunctionTableIterator(*this);
    }

    PLIB_FORCEINLINE ExportDirectoryFunctionTableIterator ExportDirectory::end() const noexcept
    {
        return ExportDirectoryFunctionTableIterator(*this, GetNumberOfNames());
    }

    PLIB_FORCEINLINE bool ExportDirectoryFunctionTableIterator::IsValid() const noexcept
    {
        return exportDir_->IsValid();
    }

    PLIB_FORCEINLINE bool ExportDirectoryFunctionTableIterator::HasNext() const noexcept
    {
        return IsValid() && ordinalIndex_ < exportDir_->_ied->NumberOfNames;
    }

    PLIB_FORCEINLINE void ExportDirectoryFunctionTableIterator::Next() noexcept
    {
        if (HasNext()) {
            ++ordinalIndex_;
        }
    }

    PLIB_FORCEINLINE bool ExportDirectoryFunctionTableIterator::operator!=(const ExportDirectoryFunctionTableIterator& other) const noexcept
    {
        return ordinalIndex_ != other.ordinalIndex_;
    }

    PLIB_FORCEINLINE FunctionTableEntry ExportDirectoryFunctionTableIterator::operator*() const
    {
        if (!IsValid() || !HasNext()) {
            throw std::out_of_range("Iterator is not valid or has no next element.");
        }

        const WORD ordinal = exportDir_->GetNameOrdinal(ordinalIndex_);
        const DWORD rva = exportDir_->GetRVA(ordinal);
        const std::string_view name(exportDir_->GetName(ordinalIndex_));
        if (rva == 0) {
            return {};
        }
        const void* va = exportDir_->GetAddressVA(rva);
        const bool isForwarded = exportDir_->IsForwarded(va);
        return FunctionTableEntry(reinterpret_cast<intptr_t>(va), ordinal, rva, name, isForwarded);
    }

    [[nodiscard]] 
    PLIB_FORCEINLINE FunctionTableEntry ExportDirectoryFunctionTableIterator::operator->() const
    {
        return this->operator*();
    }
}