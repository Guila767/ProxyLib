#include <Windows.h>

#include <plib/proxy_lib.hpp>
#include <plib/rl/rl_loader.h>
#include <plib/rl/rl_tls.h>
#include <plib/pe/pe_utils.hpp>
#include <plib/pe/export_table.hpp>

#include "plib_log.hpp"
#include "reflect_section.h"
#include "thunk_interface.h"

// --------- proxy lib target state ----------
static RL_IMAGE  s_img;
static INIT_ONCE s_once = INIT_ONCE_STATIC_INIT;

static SRWLOCK            s_cb_lock = SRWLOCK_INIT;
static RL_IMAGE_CALLBACK  s_callback = nullptr;
static void*              s_user_data = nullptr;

static std::unordered_map<RL_IMAGE_CALLBACK, std::vector<void*>> s_stale_cookies;

static BOOL   s_chain_load_dll    = FALSE;     // (não usado aqui)
static volatile LONG s_chain_load_ready = 0;   // (não usado aqui)

volatile LONG g_reflect_ready = 0;
// -------------------------------------------------------

static void MaybeInvokeLoadCallback()
{
    RL_IMAGE_CALLBACK cb = nullptr;
    void* ud = nullptr;

    AcquireSRWLockShared(&s_cb_lock);
    cb = s_callback;
    ud = s_user_data;
    ReleaseSRWLockShared(&s_cb_lock);

    if (g_reflect_ready && cb) {
        __try {
            cb(&s_img, ud);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            LOGE("Exception occurred in proxy callback");
        }
    }
}

static BOOL CALLBACK InitializeReflectiveLoader(PINIT_ONCE, PVOID, PVOID*)
{
    LOGI("InitializeReflectiveLoader()");
    RlZero(&s_img);

    NTSTATUS st = RlInitImageFromKnownDll(PROXY_DLL_TARGET, &s_img);
    if (!NT_SUCCESS(st)) { LOGE("RlLoadKnownDllW failed 0x%08X", st); return FALSE; }

#if _DEBUG
    memset(g_reflect_blob, 0xCC, g_reflect_blob_size);
#endif

    st = RlMapImageAt(&s_img, &g_reflect_blob[0], g_reflect_blob_size);
    if (!NT_SUCCESS(st)) { LOGE("RlMapImageAt failed 0x%08X", st); goto cleanup; }

    st = RlLoadLibrary(&s_img, g_reflect_blob, nullptr);
    if (!NT_SUCCESS(st)) { LOGE("RlLoadLibrary failed 0x%08X", st); goto cleanup; }

cleanup:
    RlFreeLoadedImage(&s_img); // free src_image (LoadLibrary or file buffer)

    if (SUCCEEDED(st))
    {
        InterlockedExchange(&g_reflect_ready, 1);
        LOGI("InitializeReflectiveLoader() OK");
        return TRUE;
    }
    return FALSE;
}

static void EnsureInitializedOnce()
{
#ifdef PROXY_INIT_LAZY
    InitOnceExecuteOnce(&s_once, InitOnceCb, nullptr, nullptr);
#else
    static bool once = [](){
        InitOnceExecuteOnce(&s_once, InitializeReflectiveLoader, nullptr, nullptr);
        return true;
    }();
    (void)once;
#endif
    MaybeInvokeLoadCallback();
}

#ifdef PROXY_LOG_TO_CONSOLE
static void InitConsole()
{
    if (AllocConsole())
    {
        FILE* fp=nullptr;
        freopen_s(&fp, "CONOUT$", "w", stdout);
        freopen_s(&fp, "CONOUT$", "w", stderr);
        freopen_s(&fp, "CONIN$",  "r", stdin);
    }
    LOGI("Console initialized");
}
#else
#define InitConsole() ((void)0)
#endif

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID)
{
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        proxy_log_init();
        InitConsole();

#ifndef PROXY_INIT_LAZY
        initialize_thunks();
#endif
        LOGI("PROCESS_ATTACH");
        break;

    case DLL_THREAD_ATTACH:
        if (g_reflect_ready) { (void)RlTlsInvokeCallbacks(&s_img, DLL_THREAD_ATTACH); LOGT("THREAD_ATTACH"); }
        break;

    case DLL_THREAD_DETACH:
        if (g_reflect_ready) { (void)RlTlsInvokeCallbacks(&s_img, DLL_THREAD_DETACH); LOGT("THREAD_DETACH"); }
        break;

    case DLL_PROCESS_DETACH:
        LOGI("PROCESS_DETACH");
        if (g_reflect_ready) {
            (void)RlCallDllMain(&s_img, DLL_PROCESS_DETACH);
            (void)RlUnregisterUnwindInfo(&s_img);
            (void)RlTlsProcessDetach(&s_img);
            InterlockedExchange(&g_reflect_ready, 0);
        }
        AcquireSRWLockExclusive(&s_cb_lock);
        s_callback = nullptr;
        s_user_data = nullptr;
        ReleaseSRWLockExclusive(&s_cb_lock);
        break;
    }
    return TRUE;
}

/* ========= API  ========= */

_Check_return_ _Ret_maybenull_
PLIB_EXPORT RL_IMAGE_CALLBACK
RegisterProxyCallback(
    _In_opt_ RL_IMAGE_CALLBACK callback,
    _In_opt_ void*             user_data
)
{
    RL_IMAGE_CALLBACK old = nullptr;

    AcquireSRWLockExclusive(&s_cb_lock);
    
    old = s_callback;

    if (s_callback) 
    {
        s_stale_cookies[s_callback].push_back(s_user_data);
    }

    s_user_data = (callback != nullptr) ? user_data : nullptr;
    s_callback = callback;

    ReleaseSRWLockExclusive(&s_cb_lock);

    MaybeInvokeLoadCallback();

    return old;
}

PLIB_EXPORT BOOL
UnregisterProxyCallback(
    _In_opt_ RL_IMAGE_CALLBACK            callback,
    _Outptr_opt_result_maybenull_ void**  user_data
)
{
    if (user_data) *user_data = nullptr;

    AcquireSRWLockExclusive(&s_cb_lock);

    // caso genérico: cb == nullptr ou cb == atual -> desmonta o atual
    if (callback == nullptr || callback == s_callback) {
        if (s_callback) {
            if (user_data) *user_data = s_user_data;
            s_callback = nullptr;
            s_user_data = nullptr;
            ReleaseSRWLockExclusive(&s_cb_lock);
            return TRUE;
        } else {
            ReleaseSRWLockExclusive(&s_cb_lock);
            SetLastError(ERROR_NOT_FOUND);
            return FALSE;
        }
    }

    auto it = s_stale_cookies.find(callback);
    if (it != s_stale_cookies.end() && !it->second.empty()) {
        void* ud = it->second.back();    // LIFO
        it->second.pop_back();
        if (it->second.empty()) s_stale_cookies.erase(it);
        if (user_data) *user_data = ud;
        ReleaseSRWLockExclusive(&s_cb_lock);
        return TRUE;
    }

    ReleaseSRWLockExclusive(&s_cb_lock);
    SetLastError(ERROR_NOT_FOUND);
    return FALSE;
}

_Check_return_ _Ret_maybenull_
PLIB_EXPORT FARPROC
SetProxyThunkOverride(
    _In_opt_ FARPROC       new_func,
    _In_     unsigned int  ordinal
)
{
    using namespace plib::pe;
    const auto exportDir = export_table::ExportDirectory::FromBase(s_img.base);
    const DWORD base = exportDir.GetBase();
    int table_index = exportDir.IsValid() && ordinal >= base
        ? static_cast<int>(ordinal - base)
        : -1;
    if (table_index < 0 || table_index >= g_thunk_table_size)
    {
        SetLastError(ERROR_INVALID_ORDINAL);
        return nullptr;
    }
    FARPROC old = reinterpret_cast<FARPROC>(g_thunk_table[table_index]);
    g_thunk_table[table_index] = new_func;
    return old;
}

_Check_return_ _Ret_maybenull_
PLIB_EXPORT FARPROC
GetProxyThunkOverride(
    _In_ unsigned int ordinal
)
{
    using namespace plib::pe;
    const auto exportDir = export_table::ExportDirectory::FromBase(s_img.base);
    const DWORD base = exportDir.GetBase();
    int table_index = exportDir.IsValid() && ordinal >= base
        ? static_cast<int>(ordinal - base)
        : -1;
    if (table_index < 0 || table_index >= g_thunk_table_size)
    {
        SetLastError(ERROR_INVALID_ORDINAL);
        return nullptr;
    }
    return reinterpret_cast<FARPROC>(g_thunk_table[table_index]);
}

_Check_return_
PLIB_EXPORT SIZE_T
GetThunkOrdinalNameA(
    _In_  unsigned int  ordinal,
    _Out_writes_to_opt_(cchName, return) char*    pszName,
    _In_  SIZE_T        cchName
)
{
    using namespace plib::pe;
    const auto exportDir = export_table::ExportDirectory::FromBase(s_img.base);
    const auto name = exportDir.GetOrdinalName(ordinal);
    if (!name)
    {
        SetLastError(ERROR_NOT_FOUND);
        return 0;
    }
    const SIZE_T len = strlen(*name) + 1;
    if (pszName == nullptr || cchName == 0)
    {
        return len;
    }
    if (cchName < len)
    {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return len;
    }
    strcpy_s(pszName, cchName, *name);
    return len;
}


_Check_return_
PLIB_EXPORT SIZE_T
GetThunkOrdinalNameW(
    _In_  unsigned int  ordinal,
    _Out_writes_to_opt_(cchName, return) wchar_t* pszName,
    _In_  SIZE_T        cchName
)
{
    using namespace plib::pe;
    const auto exportDir = export_table::ExportDirectory::FromBase(s_img.base);
    const auto name = exportDir.GetOrdinalName(ordinal);
    if (!name)
    {
        SetLastError(ERROR_NOT_FOUND);
        return 0;
    }
    const SIZE_T len = MultiByteToWideChar(CP_ACP, 0, *name, -1, nullptr, 0);
    if (pszName == nullptr || cchName == 0)
    {
        return len;
    }
    if (cchName < len)
    {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return len;
    }
    MultiByteToWideChar(CP_ACP, 0, *name, -1, pszName, static_cast<int>(cchName));
    return len;

}

_Check_return_ _Ret_range_(0, SIZE_MAX)
PLIB_EXPORT SIZE_T
GetThunkTableSize(void)
{
    return g_thunk_table_size;
}

_Success_(return != SIZE_MAX) _Check_return_
PLIB_EXPORT WORD
GetThunkTableOrdinal(
    _In_ SIZE_T index
)
{
    if (index >= g_thunk_table_size)
    {
        SetLastError(ERROR_INVALID_INDEX);
        return SIZE_MAX;
    }
    using namespace plib::pe;
    const auto exportDir = export_table::ExportDirectory::FromBase(s_img.base);
    if (!exportDir.IsValid()) 
    {
        SetLastError(ERROR_INVALID_INDEX);
        return SIZE_MAX;
    }
    return static_cast<WORD>(exportDir.GetBase() + index);
}

/* ========= External impls ========= */

void __initialize_thunks()
{
    EnsureInitializedOnce();
}