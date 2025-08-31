#pragma once

#ifndef REFLECT_SIZE
#define REFLECT_SIZE 0x20000
#endif

#ifdef _VERSION_BUILD
#define DLL_EXPORT __declspec(dllexport)
#else
#define DLL_EXPORT __declspec(dllimport)
#endif

#define __NOP __asm nop

#ifdef __cplusplus
constexpr size_t g_reflect_blob_size = REFLECT_SIZE;
extern "C" unsigned char g_reflect_blob[];
#else
const size_t g_reflect_blob_size = REFLECT_SIZE;
extern unsigned char g_reflect_blob[];
#endif

#ifndef PROXY_DLL_TARGET
#define PROXY_DLL_TARGET "version.dll"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __EXPORT_DUMMY
DLL_EXPORT void DummyExport();
#endif

#ifdef __cplusplus
}
#endif
