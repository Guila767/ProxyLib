#pragma message("**reflect_blob.c**")

#ifndef REFLECT_SIZE
#define REFLECT_SIZE 0x20000
#endif

#pragma section(".reflect")

#ifdef __cplusplus
extern "C" {
#endif

__declspec(allocate(".reflect"))
__declspec(align(4096))
unsigned char g_reflect_blob[REFLECT_SIZE] = {0}; 

#ifdef __cplusplus
}
#endif
