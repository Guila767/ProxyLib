#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include <plib/proxy_lib.hpp>
#include <plib/pe/export_utils.hpp>
#include <plib/pe/export_table.hpp>

#include <algorithm>

TEST_CASE("Export utility functions")
{
    SUBCASE("GetRvaOfFunction for VirtualAlloc")
    {
        using namespace plib;
        
        auto rva = pe::export_utils::GetRvaOfFunction(VirtualAlloc);

        REQUIRE(rva.has_value());
        uint32_t rva_value = rva.value();

        auto hMod = GetModuleHandleA("kernel32.dll");
        auto pfFn = GetProcAddress(hMod, "VirtualAlloc");
        auto expRva = (BYTE*)pfFn - (BYTE*)hMod;

        // Validate the RVA (this value depends on the actual PE structure)
        CHECK(rva_value == expRva); // Example expected RVA
    }

    SUBCASE("GetOrdinalOfFunction for VirtualAlloc")
    {
        using namespace plib;
        using namespace pe::export_table;

        auto ordinal = pe::export_utils::GetOrdinalOfFunction(VirtualAlloc);

        REQUIRE(ordinal.has_value());
        uint32_t ordinal_value = ordinal.value();

        auto hMod = GetModuleHandleA("kernel32.dll");
        auto pfFn = GetProcAddress(hMod, "VirtualAlloc");

        auto exportDir = ExportDirectory::FromBase(hMod);

        auto entry = std::find_if(exportDir.begin(), exportDir.end(),
            [ordinal_value](auto e) { return e.ordinal == ordinal_value; });

        REQUIRE(entry != exportDir.end());
        REQUIRE((*entry).va == reinterpret_cast<uintptr_t>(pfFn));

        auto expOrdinal = (*entry).ordinal;
        CHECK(ordinal_value == expOrdinal); // Example expected ordinal
    }
}
