#pragma once
#ifndef _PLIB_EXPORT_H_
#define _PLIB_EXPORT_H_

#ifndef PROXY_DLL_TARGET
  #define PROXY_DLL_TARGET "version.dll"
#endif // PROXY_DLL_TARGET

#if defined(_MSC_VER) || defined(__CYWIN__)
  #define PLIB_FORCEINLINE __forceinline
  #if defined(PROXYLIB_EXPORTS)
      #define PLIB_EXPORT __declspec(dllexport)
    #else
      #define PLIB_EXPORT __declspec(dllimport)
  #endif // defined(PROXYLIB_EXPORTS)
#else
  #define PLIB_FORCEINLINE __attribute__((always_inline))
  #if __GNUC__ >= 4
    #define PLIB_EXPORT __attribute__((visibility("default")))
  #else
    #define PLIB_EXPORT
  #endif // __GNUC__ >= 4
#endif // defined(_MSC_VER) || defined(__CYWIN__)
#endif // _PLIB_EXPORT_H_

#if defined(_MSC_VER)
  #include <sal.h>
#else
  #ifndef _In_
    #define _In_
    #define _In_opt_
    #define _Out_
    #define _Out_opt_
    #define _Out_writes_to_opt_(size, count)
    #define _Check_return_
    #define _Ret_maybenull_
    #define _Success_(expr)
    #define _Outptr_opt_result_maybenull_
    #define _Ret_range_(a,b)
  #endif
#endif