#pragma once
#ifndef _PLIB_PROXY_LIB_HPP_
#define _PLIB_PROXY_LIB_HPP_

#include <plib/plib_export.h>
#include <plib/rl/rl_loader.h>

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

typedef void (*RL_IMAGE_CALLBACK)(
    _In_     const struct RL_IMAGE* image,
    _In_opt_ void*                  user_data
);

/// @brief Registers the callback invoked when a new RL_IMAGE becomes available.
/// @param callback The function to call. Use nullptr to unregister.
/// @param user_data Opaque pointer passed to the callback (may be nullptr).
/// @return The previously registered callback (or nullptr if none).
_Check_return_ _Ret_maybenull_
PLIB_EXPORT RL_IMAGE_CALLBACK
RegisterProxyCallback(
    _In_opt_ RL_IMAGE_CALLBACK callback,
    _In_opt_ void*             user_data
);

/// @brief Unregisters a previously registered proxy callback.
/// @param callback The function to unregister.
/// @param user_data Opaque pointer passed to the callback (may be nullptr).
/// @return TRUE if the callback was unregistered, FALSE otherwise.
PLIB_EXPORT BOOL
UnregisterProxyCallback(
    _In_opt_ RL_IMAGE_CALLBACK            callback,
    _Outptr_opt_result_maybenull_ void**  user_data
);

/// @brief Sets a new function to be called when the specified thunk ordinal is invoked.
/// @param new_func New target (FARPROC). Use nullptr to clear.
/// @param ordinal  Export ordinal (not index). Valid if Base <= ordinal < Base+N.
/// @return The previous function set for this ordinal, or nullptr if none/invalid.
/// @note On failure (e.g., invalid ordinal), GetLastError() is set (ERROR_INVALID_ORDINAL).
_Check_return_ _Ret_maybenull_
PLIB_EXPORT FARPROC
SetProxyThunkOverride(
    _In_opt_ FARPROC       new_func,
    _In_     unsigned int  ordinal
);

/// Gets the current override for a thunk ordinal, or nullptr if none/invalid.
/// On invalid ordinal, GetLastError() is set (ERROR_INVALID_ORDINAL).
_Check_return_ _Ret_maybenull_
PLIB_EXPORT FARPROC
GetProxyThunkOverride(
    _In_ unsigned int ordinal
);

/// Gets the exported name for the specified thunk ordinal (if any).
/// If pszName == nullptr or cchName == 0, returns the required length (including NUL).
/// On success, returns number of chars written (including NUL).
/// On insufficient buffer, returns required length and sets ERROR_INSUFFICIENT_BUFFER.
/// If the ordinal has no name (export by ordinal only), returns 0 and sets ERROR_PROC_NOT_FOUND.
/// If the ordinal is invalid, returns 0 and sets ERROR_INVALID_ORDINAL.
_Check_return_
PLIB_EXPORT SIZE_T
GetThunkOrdinalNameA(
    _In_  unsigned int  ordinal,
    _Out_writes_to_opt_(cchName, return) char*    pszName,
    _In_  SIZE_T        cchName
);

_Check_return_
PLIB_EXPORT SIZE_T
GetThunkOrdinalNameW(
    _In_  unsigned int  ordinal,
    _Out_writes_to_opt_(cchName, return) wchar_t* pszName,
    _In_  SIZE_T        cchName
);

/// Total number of slots in the thunk table (EAT size / NumberOfFunctions).
_Check_return_ _Ret_range_(0, SIZE_MAX)
PLIB_EXPORT SIZE_T
GetThunkTableSize(void);

/// Returns the export ordinal corresponding to a 0-based table index.
/// On invalid index, returns SIZE_MAX and sets ERROR_INVALID_INDEX.
_Success_(return != SIZE_MAX) _Check_return_
PLIB_EXPORT WORD
GetThunkTableOrdinal(
    _In_ SIZE_T index
);

#ifdef __cplusplus
}

#include <functional>
#include <atomic>
#include <memory>

/// @brief Registers a C++ callable (lambda, function object, etc.) as a proxy callback.
/// @note This is intended for internal use; Don't refer to this namespace directly.
namespace proxycb_detail 
{
    struct IHandler {
        virtual void call(const RL_IMAGE&) noexcept = 0;
        virtual ~IHandler() = default;
    };

    template<class F>
    struct Handler final : IHandler {
        F fn;

        // Aceita l-value ou r-value; copia ou move conforme o argumento.
        template<class G>
        explicit Handler(G&& g) : fn(std::forward<G>(g)) {}

        void call(const RL_IMAGE& img) noexcept override {
            try { fn(img); } catch (...) {}
        }
    };

    inline std::atomic<std::shared_ptr<IHandler>> g_handler{};

    inline void Trampoline(_In_ const RL_IMAGE* img, _In_opt_ void* /*user_data*/) noexcept {
        auto sp = g_handler.load(std::memory_order_acquire);
        if (sp) sp->call(*img);
    }

    template<class F>
    inline std::shared_ptr<IHandler> make_handler(F&& f) {
        using T = std::decay_t<F>;
        if constexpr (!std::is_copy_constructible_v<T>) {
            static_assert(std::is_rvalue_reference_v<F&&>,
            "Move-only callable must be passed as an rvalue: use std::move(lambda)");
        }
        using M = Handler<T>;
        return std::make_shared<M>(std::forward<F>(f));
    }
}

/// @brief Registers a C++ callable (lambda, function object, etc.) as a proxy callback.
/// @tparam F The type of the callable to register.
/// @param f The callable to register.
template<class F>
inline void RegisterProxyCallbackCpp(F&& f) {
    using namespace proxycb_detail;
    auto sp = make_handler(std::forward<F>(f));
    g_handler.store(std::move(sp), std::memory_order_release);
    RegisterProxyCallback(&Trampoline, nullptr);
}

/// @brief Unregisters the currently registered proxy callback.
/// @param uninstall_trampoline If true, uninstalls the trampoline function (defaults to true).
inline void UnregisterProxyCallbackCpp(bool uninstall_trampoline = true) {
    using namespace proxycb_detail;
    g_handler.store(nullptr, std::memory_order_release);
    if (uninstall_trampoline) {
        RegisterProxyCallback(nullptr, nullptr);
    }
};

struct ScopedProxyCallback {
    template<class F>
    explicit ScopedProxyCallback(F&& f) { RegisterProxyCallbackCpp(std::forward<F>(f)); }
    ~ScopedProxyCallback() { UnregisterProxyCallbackCpp(true); }
    ScopedProxyCallback(const ScopedProxyCallback&) = delete;
    ScopedProxyCallback& operator=(const ScopedProxyCallback&) = delete;
    ScopedProxyCallback(ScopedProxyCallback&&) = delete;
    ScopedProxyCallback& operator=(ScopedProxyCallback&&) = delete;
};

#endif // __cplusplus

#endif // _PLIB_PROXY_LIB_HPP_
