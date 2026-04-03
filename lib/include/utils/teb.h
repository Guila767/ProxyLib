#pragma once
#include "wininternals.h"

#ifdef _MSC_VER
#include <intrin.h>
#endif

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_AMD64) || defined(_M_IX86))
#  define __USE_READSEQWORD 1
#elif defined (__has_builtin) && __has_builtin(__readgsqword)
#  define __USE_READSEQWORD 1
#endif

#ifdef __USE_READSEQWORD

#ifdef _M_X64
PLIB_FORCEINLINE PTEB GetCurrentTeb() {
    return reinterpret_cast<PTEB>(__readgsqword(0x30));
}
PLIB_FORCEINLINE PNT_TIB GetCurrentTib() {
    return &(GetCurrentTeb()->NtTib);
}
#else
PLIB_FORCEINLINE PTEB GetCurrentTeb() {
    return reinterpret_cast<PTEB>(__readfsdword(0x18));
}
PLIB_FORCEINLINE PNT_TIB GetCurrentTib() {
    return &(GetCurrentTeb()->NtTib);
}
#endif

#else // __USE_READSEQWORD

#ifdef _M_X64
PLIB_FORCEINLINE PTEB GetCurrentTeb() {
    PTEB teb;
    __asm__ __volatile__("mov %%gs:0x30, %0" : "=r"(teb));
    return teb;
}
PLIB_FORCEINLINE PNT_TIB GetCurrentTib() {
    return &(GetCurrentTeb()->NtTib);
}
#else
PLIB_FORCEINLINE PTEB GetCurrentTeb() {
    PTEB teb;
    __asm__ __volatile__("mov %%fs:0x18, %0" : "=r"(teb));
    return teb;
}
PLIB_FORCEINLINE PNT_TIB GetCurrentTib() {
    return &(GetCurrentTeb()->NtTib);
}
#endif

#endif // __USE_READSEQWORD