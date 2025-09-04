#pragma once

#include <plib/plib_export.hpp>
#include <plib/rl/rl_loader.h>

#ifndef REFLECT_SIZE
#define REFLECT_SIZE 0x20000
#endif

#ifdef __cplusplus
constexpr size_t g_reflect_blob_size = REFLECT_SIZE;
extern "C" unsigned char g_reflect_blob[];
extern "C" volatile LONG g_reflect_ready;
#else
const size_t g_reflect_blob_size = REFLECT_SIZE;
extern unsigned char g_reflect_blob[];
extern volatile LONG g_reflect_ready;
#endif // __cplusplus

#ifndef PROXY_DLL_TARGET
#define PROXY_DLL_TARGET "version.dll"
#endif

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/// @brief Registers a callback function to be called when a new RL_IMAGE is available.
/// @param callback The callback function to register. If nullptr, unregisters any existing callback.
/// @note It is possible to register only one callback per process.
DLL_EXPORT void RegisterProxyCallback(void(*callback)(const RL_IMAGE&));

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

    inline void Trampoline(const RL_IMAGE& img) noexcept {
        auto sp = g_handler.load(std::memory_order_acquire);
        if (sp) sp->call(img);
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
    RegisterProxyCallback(&Trampoline);
}

/// @brief Unregisters the currently registered proxy callback.
/// @param uninstall_trampoline If true, uninstalls the trampoline function (defaults to true).
inline void UnregisterProxyCallbackCpp(bool uninstall_trampoline = true) {
    using namespace proxycb_detail;
    g_handler.store(nullptr, std::memory_order_release);
    if (uninstall_trampoline) {
        RegisterProxyCallback(nullptr);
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
