#pragma once

#include <rl/rl_loader.h>

#ifndef REFLECT_SIZE
#define REFLECT_SIZE 0x20000
#endif

#if defined(PROXYLIB_EXPORTS)   // definido ao construir a DLL
    #define DLL_EXPORT __declspec(dllexport)
  #else                           // ao consumir a DLL
    #define DLL_EXPORT __declspec(dllimport)
#endif

#ifdef __cplusplus
constexpr size_t g_reflect_blob_size = REFLECT_SIZE;
extern "C" unsigned char g_reflect_blob[];
extern "C" volatile LONG g_reflect_ready;
#else
const size_t g_reflect_blob_size = REFLECT_SIZE;
extern unsigned char g_reflect_blob[];
extern volatile LONG g_reflect_ready;
#endif

#ifndef PROXY_DLL_TARGET
#define PROXY_DLL_TARGET "version.dll"
#endif

#ifdef __cplusplus
extern "C" {
#endif

DLL_EXPORT void RegisterProxyCallback(void(*callback)(const RL_IMAGE&));

#ifdef __cplusplus
}
#endif
