#pragma once

#if defined(_MSC_VER) || defined(__CYWIN__)

  #define PLIB_FORCEINLINE __forceinline

  #if defined(PROXYLIB_EXPORTS)
      #define DLL_EXPORT __declspec(dllexport)
    #else
      #define DLL_EXPORT __declspec(dllimport)
  #endif // defined(PROXYLIB_EXPORTS)

#else

  #define PLIB_FORCEINLINE __attribute__((always_inline))

  #if __GNUC__ >= 4
    #define DLL_EXPORT __attribute__((visibility("default")))
  #else
    #define DLL_EXPORT
  #endif // __GNUC__ >= 4

#endif // defined(_MSC_VER) || defined(__CYWIN__)