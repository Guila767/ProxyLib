#ifndef REFLECT_SIZE
#define REFLECT_SIZE 0x20000
#endif

#if defined(_MSC_VER)
#pragma section(".reflect")
__declspec(allocate(".reflect"))
__declspec(align(4096))
unsigned char g_reflect_blob[REFLECT_SIZE] = {0};

#else
__attribute__((section(".reflect")))
__attribute__((aligned(4096)))
__attribute__((used))
unsigned char g_reflect_blob[REFLECT_SIZE] = {0};
#endif
