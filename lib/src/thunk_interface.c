#include "thunk_interface.h"

// --------- global state of the thunk table ----------
static void*   s_thunk_table;

void**         g_thunk_table = &s_thunk_table;
// ---------------------------------------------------


void* s_thunk_table_storage[PROXY_THUNK_SIZE] = {0};

static void zero_memory(void* ptr, SIZE_T size)
{
    volatile char* p = (volatile char*)ptr;
    while (size--) *p++ = 0;
}

static void init_thunk_table()
{
    s_thunk_table = &s_thunk_table_storage[0];
    zero_memory(s_thunk_table, sizeof(s_thunk_table_storage));
}

void initialize_thunks()
{
    __initialize_thunks();
    init_thunk_table();
}