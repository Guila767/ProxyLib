#include <Windows.h>

#ifndef __EXPORT_DUMMY
#define __EXPORT_DUMMY
#endif
#include <proxy_lib.hpp>

int main() {
    DummyExport();
    while (true)
    {
        Sleep(1000);
    }
    return 0;
}