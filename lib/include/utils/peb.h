#ifndef PLIB_UTILS_PEB_H
#define PLIB_UTILS_PEB_H
#include <plib/plib_export.h>

#include "wininternals.h"

PLIB_FORCEINLINE PPEB GetCurrentPeb();

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_AMD64) || defined(_M_IX86))
#  include <intrin.h>
#  define __USE_READSEQWORD 1
#elif defined (__has_builtin) && __has_builtin(__readgsqword)
#  define __USE_READSEQWORD 1
#endif

#ifdef __USE_READSEQWORD
    #ifdef _M_X64
    PLIB_FORCEINLINE PPEB GetCurrentPeb() {
        return reinterpret_cast<PPEB>(__readgsqword(0x60));
    }
    #else
    PLIB_FORCEINLINE PPEB GetCurrentPeb() {
        return reinterpret_cast<PPEB>(__readfsdword(0x30));
    }
    #endif
#else // __USE_READSEQWORD
    #ifdef _M_X64
        PLIB_FORCEINLINE PPEB GetCurrentPeb() {
            PPEB peb;
            __asm__ __volatile__("mov %%gs:0x60, %0" : "=r"(peb));
            return peb;
        }
    #else
        PLIB_FORCEINLINE PPEB GetCurrentPeb() {
            PPEB peb;
            __asm__ __volatile__("mov %%fs:0x30, %0" : "=r"(peb));
            return peb;
        }
    #endif
#endif
#endif // PLIB_UTILS_PEB_H