#pragma once
#include <windows.h>
#include <winnt.h>
#include "rl_status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RL_IMAGE {
    union {
        BYTE*            buffer;     // raw file bytes (optional if caller provides already-parsed headers)
        HMODULE          image;      // if loaded via LoadLibrary, you can provide the HMODULE here
    } src_image;
    bool               src_is_image;
    SIZE_T             src_size;
    BYTE*              base;           // destination base in memory (e.g., your .reflect)
    SIZE_T             reserve_size;   // reserved size for the image (headers + sections)
    PIMAGE_DOS_HEADER  dos;
    PIMAGE_NT_HEADERS  nt;
    ULONG_PTR          delta;          // relocation delta = (ULONG_PTR)base - nt->OptionalHeader.ImageBase
    struct RL_TLS_STATE* tls;
} RL_IMAGE;

typedef struct RL_OPTIONS {
    BOOL protect_final;        // apply final page protections by section characteristics
    BOOL eager_delay_imports;  // resolve delay-load at map time
    BOOL register_unwind;      // x64: register function table for SEH/unwind
} RL_OPTIONS;

// ---- Phase 0: load the PE file into memory (optional helper) ----
NTSTATUS RlLoadImageFromFileA(LPCSTR path, RL_IMAGE* img_out);

NTSTATUS RlLoadKnownDll(LPCSTR dllName, RL_IMAGE* img_out);

// ---- Phase 1: map/copy headers + sections to a provided base ----
NTSTATUS RlMapImageAt(RL_IMAGE* img, void* target_base, size_t target_size);

// ---- Phase 2: relocations (BASERELOC) ----
NTSTATUS RlApplyRelocations(RL_IMAGE* img);

// ---- Phase 3: imports (IAT) ----
NTSTATUS RlBuildImportTable(RL_IMAGE* img);
NTSTATUS RlBuildDelayImportTable(RL_IMAGE* img); // optional

// ---- Phase 4: TLS ----
NTSTATUS RlInitTlsAndCallbacks(RL_IMAGE* img);

// ---- Phase 5: page protections & (x64) unwind ----
NTSTATUS RlApplyFinalProtections(RL_IMAGE* img);
NTSTATUS RlRegisterUnwindInfo(RL_IMAGE* img);
NTSTATUS RlUnregisterUnwindInfo(RL_IMAGE* img);

// ---- Phase 6: entrypoint ----
typedef BOOL (WINAPI *RL_DLLMAIN)(HINSTANCE, DWORD, LPVOID);
NTSTATUS RlCallDllMain(RL_IMAGE* img, DWORD reason);

// ---- Clean up helpers ----
void RlFreeLoadedImage(RL_IMAGE* img);   // frees src_bytes (if allocated by RlLoadImageFromFileA)
void RlZero(RL_IMAGE* img);

#ifdef __cplusplus
} // extern "C"
#endif
