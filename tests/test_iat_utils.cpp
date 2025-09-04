#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include <plib/proxy_lib.hpp>
#include <plib/pe/import_utils.hpp>

static PVOID g_pOldFunc = nullptr;

VOID
WINAPI
OutputDebugStringAHook(
    _In_opt_ LPCSTR lpOutputString
);


TEST_CASE("Test IAT utilities")
{
    using namespace plib::pe::import_utils;

    HMODULE h = GetModuleHandleA(nullptr);

    REQUIRE(h != nullptr);

    // Test hooking the GetFileVersionInfoA function
    PVOID pOldFunc = nullptr;
    BOOL hookResult = PeHookIAT(
        h,
        "OutputDebugStringA",
        OutputDebugStringAHook,
        &pOldFunc
    );
    g_pOldFunc = pOldFunc;

    REQUIRE(hookResult);

    int val = 0xDEADBEEF;
#pragma warning(push)
#pragma warning(disable: 4312)
    OutputDebugStringA(reinterpret_cast<LPCSTR>(&val));
#pragma warning(pop)
    CHECK(val == 0xACDC);
}

VOID
WINAPI
OutputDebugStringAHook(
    _In_opt_ LPCSTR lpOutputString
)
{
    if (lpOutputString == nullptr)
    {
        return;
    }

    int *pInt = reinterpret_cast<int*>(const_cast<LPSTR>(lpOutputString));
    if (*pInt == 0xDEADBEEF)
    {
        *pInt = 0xACDC;
        return;
    }

    // Call the original function
    using OriginalOutputDebugStringA = VOID(WINAPI*)(LPCSTR);
    OriginalOutputDebugStringA pOriginal = reinterpret_cast<OriginalOutputDebugStringA>(g_pOldFunc);
    pOriginal(lpOutputString);
}