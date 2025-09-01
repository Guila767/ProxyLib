#include <Windows.h>

#include <iostream>
#include <algorithm>

#ifndef __EXPORT_DUMMY
#define __EXPORT_DUMMY
#endif
#include <proxy_lib.hpp>
#include <rl/rl_tls.h>

static RL_IMAGE const*     g_img = nullptr;

static void proxy_load_cb(const RL_IMAGE& img) {
    // Handle the loaded image
    InterlockedExchangePointer((void**)&g_img, (void*)(&img));
}

int main() {
    RegisterProxyCallback(proxy_load_cb);
    while (!g_img)
    {
        Sleep(1000);
    }

    const auto opt_header = g_img->nt->OptionalHeader;
    const auto tls = g_img->tls;

    std::cout << "\n" << "=======| Proxy DLL loaded |=======" << "\n";
    std::cout << "Image Base: " << std::hex << (void*)g_img->base << "\n";
    std::cout << "Image Delta: " << std::hex << g_img->delta << "\n";
    std::cout << "Image Size: " << std::hex << opt_header.SizeOfImage << "\n";
    std::cout << "Image Entry Point: " << std::hex << opt_header.AddressOfEntryPoint << "\n";
    std::cout << "Image DLL Characteristics: " << std::hex << opt_header.DllCharacteristics << "\n";
    std::cout << "Image TLS Present: " << std::boolalpha << (tls && tls->has_tls) << "\n";
    if (tls && tls->has_tls)
    {
        std::cout << "Image TLS Callbacks: " << std::hex << tls->callbacks_va << "\n";
        std::cout << "Image TLS: " << std::hex << tls->tls_index << "\n";
        std::cout << "Image TLS Raw Data Start: " << std::hex << tls->raw_start_va << "\n";
        std::cout << "Image TLS Raw Data End: " << std::hex << tls->raw_end_va << "\n";
        std::cout << "Image TLS Raw Size: " << std::hex << std::distance((BYTE*)tls->raw_end_va, (BYTE*)tls->raw_start_va) << "\n";
    }
    std::cout << std::endl;

    // wait for user input before closing
    std::cout << "Press Enter to exit..." << std::endl;
    std::cin.get();

    return 0;
}