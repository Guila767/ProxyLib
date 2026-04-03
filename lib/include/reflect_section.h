#ifndef _REFLECT_SECTION_H_
#define _REFLECT_SECTION_H_

#include <plib/plib_export.h>

#include <Windows.h>

#ifndef REFLECT_SIZE
    #define REFLECT_SIZE 0x20000
#endif

#ifdef __cplusplus

constexpr           size_t  g_reflect_blob_size = REFLECT_SIZE;
extern "C" unsigned char    g_reflect_blob[];
extern "C" volatile LONG    g_reflect_ready;

#else

const           size_t  g_reflect_blob_size = REFLECT_SIZE;
extern unsigned char    g_reflect_blob[];
extern volatile LONG    g_reflect_ready;

#endif // __cplusplus

#endif // _REFLECT_SECTION_H_