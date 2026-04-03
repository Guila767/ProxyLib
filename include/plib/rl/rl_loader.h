#pragma once
#ifndef RL_LOADER_H
#define RL_LOADER_H

#include <windows.h>
#include <winnt.h>
#include <sal.h>

#include "rl_status.h"

#if !defined(__cplusplus)
typedef enum { false = 0, true = 1 } bool;
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RL_TLS_STATE {
    BOOL        has_tls;          // does TLS directory exist?
    DWORD       tls_index;        // TLS_OUT_OF_INDEXES until allocated
    SIZE_T      template_size;    // (End - Start) + SizeOfZeroFill
    SIZE_T      align;            // optional alignment hint
    PVOID       raw_start_va;     // VA (relocated) StartAddressOfRawData
    PVOID       raw_end_va;       // VA EndAddressOfRawData
    SIZE_T      zero_fill;        // SizeOfZeroFill
    PVOID*      p_index_va;       // VA where to write the index (AddressOfIndex)
    PVOID*      callbacks_va;     // VA of NULL-terminated array of callbacks
} RL_TLS_STATE;

typedef struct RL_UNWIND_STATE {
#ifdef _WIN64
    PRUNTIME_FUNCTION table;
#else
    PVOID             table;
#endif
    DWORD             count;
    BOOL              registered;
} RL_UNWIND_STATE;

typedef struct RL_IMG_INFO {
    SIZE_T             size;            // Image size
    SIZE_T             reserved_size;   // Total reserved size for the image
    void*              _reserved;
} RL_IMG_INFO;

typedef struct RL_IMAGE {
    struct {
        RL_IMG_INFO        info;
        bool               is_image;
        union {
            BYTE*          raw;         // raw file bytes
            HMODULE        image;       // deprecated path: image mapped by LoadLibrary
        } base;
        PIMAGE_DOS_HEADER  dos;
        PIMAGE_NT_HEADERS  nt;
    } src_image;
    RL_IMG_INFO        info;
    BYTE*              base;           // destination base in memory (.reflect)
    PIMAGE_DOS_HEADER  dos;
    PIMAGE_NT_HEADERS  nt;
    ULONG_PTR          delta;          // relocation delta
    RL_TLS_STATE       tls;
    RL_UNWIND_STATE    unwind;
    BOOL               dllmain_called;
} RL_IMAGE;


typedef struct RL_OPTIONS {
    BOOL protect_final;        // apply final page protections by section characteristics
    BOOL eager_delay_imports;  // resolve delay-load at map time
    BOOL register_unwind;      // x64: register function table for SEH/unwind
} RL_OPTIONS;

typedef BOOL (WINAPI *RL_DLLMAIN)(HINSTANCE, DWORD, LPVOID);

/// @brief Load a PE image from a file
/// @param path The path to the PE file
/// @param img_out The output RL_IMAGE structure
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlInitImageFromFileA(LPCSTR path, RL_IMAGE* img_out);

/// @brief Load a known DLL into the RL_IMAGE structure
/// @param dllName The name of the DLL to load
/// @param img_out The output RL_IMAGE structure
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlInitImageFromKnownDll(LPCSTR dllName, RL_IMAGE* img_out);

/// @brief Map a loaded image to a specific memory location
/// @param img The RL_IMAGE structure containing the image to map
/// @param target_base The base address to map the image to
/// @param target_size The size of the target memory region
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlMapImageAt(RL_IMAGE* img, void* target_base, size_t target_size);

/// @brief Apply relocations to the mapped image
/// @param img The RL_IMAGE structure containing the image to relocate
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlApplyRelocations(RL_IMAGE* img);

NTSTATUS RlProcessLoadConfig(RL_IMAGE* img);

/// @brief Build the import table for the loaded image
/// @param img The RL_IMAGE structure containing the image
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlBuildImportTable(RL_IMAGE* img);

/// @brief Build the delay import table for the loaded image
/// @param img The RL_IMAGE structure containing the image
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlBuildDelayImportTable(RL_IMAGE* img); // optional

/// @brief Initialize TLS and callbacks for the loaded image
/// @param img The RL_IMAGE structure containing the image
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlInitTlsAndCallbacks(RL_IMAGE* img);

/// @brief Apply final protections to the loaded image
/// @param img The RL_IMAGE structure containing the image
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlApplyFinalProtections(RL_IMAGE* img);

/// @brief Register unwind information for the loaded image
/// @param img The RL_IMAGE structure containing the image
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlRegisterUnwindInfo(RL_IMAGE* img);

/// @brief Unregister unwind information for the loaded image
/// @param img The RL_IMAGE structure containing the image
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlUnregisterUnwindInfo(RL_IMAGE* img);

/// @brief Call the DLL main function for the loaded image
/// @param img The RL_IMAGE structure containing the image
/// @param reason The reason for the call (e.g., DLL_PROCESS_ATTACH)
/// @return NTSTATUS code indicating success or failure
NTSTATUS RlCallDllMain(RL_IMAGE* img, DWORD reason);

/// @brief Frees src_image (allocated by RlLoadImageFromFileA or RlLoadKnownDll)
/// @param img The RL_IMAGE structure containing the image
void RlFreeLoadedImage(RL_IMAGE* img);

/// @brief Zero out the contents of a loaded image
/// @param img The RL_IMAGE structure containing the image
void RlZero(RL_IMAGE* img);

/// @brief Loads a PE image into the target memory
/// @param img The RL_IMAGE structure containing the image
/// @param options Optional loading options
NTSTATUS RlLoadLibrary(_In_ RL_IMAGE* img, _In_opt_ void* target_base, _In_opt_ const RL_OPTIONS* options);

/// @brief Unloads a previously loaded library
/// @param img The RL_IMAGE structure containing the image
NTSTATUS RlUnloadLibrary(__in RL_IMAGE* img);

#ifdef __cplusplus
} // extern "C"
#endif
#endif