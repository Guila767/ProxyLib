#ifndef _THUNK_INTERFACE_H_
#define _THUNK_INTERFACE_H_

#include <Windows.h>

#ifndef PROXY_THUNK_SIZE
    #define PROXY_THUNK_SIZE 1
#endif

#ifdef __cplusplus
extern "C"  void**  g_thunk_table;
constexpr size_t g_thunk_table_size = PROXY_THUNK_SIZE;
extern "C"
{
    void __initialize_thunks();
}

extern "C" void initialize_thunks();
#else 

extern void**  g_thunk_table;
const  size_t  g_thunk_table_size = PROXY_THUNK_SIZE;
extern void    __initialize_thunks();

void           initialize_thunks();
#endif // __cplusplus

#endif // _THUNK_INTERFACE_H_