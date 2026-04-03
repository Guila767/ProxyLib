#include <Windows.h>

#include <iostream>
#include <algorithm>

#include <plib/proxy_lib.hpp>
#include <plib/rl/rl_loader.h>
#include <plib/rl/rl_tls.h>
#include <plib/pe/export_table.hpp>

static RL_IMAGE const*     g_img = nullptr;

static void proxy_load_cb(const RL_IMAGE* img, void* /*user_data*/) 
{
    // Handle the loaded image
    InterlockedExchangePointer((void**)&g_img, (void*)img);
}

void parse_export_table();

int main()
{
    RegisterProxyCallback(proxy_load_cb, nullptr);
    while (!g_img)
    {
        Sleep(1000);
    }

    const auto& opt_header = g_img->nt->OptionalHeader;
    const auto& tls = g_img->tls;

    std::cout << "\n" << "=======| Proxy DLL loaded |=======" << "\n";
    std::cout << "Image Base: " << std::hex << (void*)g_img->base << "\n";
    std::cout << "Image Delta: " << std::hex << g_img->delta << "\n";
    std::cout << "Image Size: " << std::hex << opt_header.SizeOfImage << "\n";
    std::cout << "Image Entry Point: " << std::hex << opt_header.AddressOfEntryPoint << "\n";
    std::cout << "Image DLL Characteristics: " << std::hex << opt_header.DllCharacteristics << "\n";
    std::cout << "Image TLS Present: " << std::boolalpha << (tls.has_tls) << "\n";
    if (tls.has_tls)
    {
        std::cout << "Image TLS Callbacks: " << std::hex << tls.callbacks_va << "\n";
        std::cout << "Image TLS: " << std::hex << tls.tls_index << "\n";
        std::cout << "Image TLS Raw Data Start: " << std::hex << tls.raw_start_va << "\n";
        std::cout << "Image TLS Raw Data End: " << std::hex << tls.raw_end_va << "\n";
        std::cout << "Image TLS Raw Size: " << std::hex << std::distance((BYTE*)tls.raw_end_va, (BYTE*)tls.raw_start_va) 
            << std::endl;
    }
    parse_export_table();

    // wait for user input before closing
    std::cout << "Press Enter to exit..." << std::endl;
    std::cin.get();

    return 0;
}

static void parse_export_table()
{
    if (!g_img || !g_img->nt) return;

    const auto& export_dir = plib::pe::export_table::ExportDirectory::FromBase(g_img->base);
    std::cout << "Export Image Directory: " << std::hex << export_dir.GetBase() << "\n";
    for (const auto& entry : export_dir)
    {
        std::cout << "\tEntry [" << std::hex << entry.ordinal << "]: " << entry.name << "\n";
        std::cout << "\t\tRVA: " << std::hex << entry.rva << "\n";
        std::cout << "\t\tVA: " << std::hex << entry.va << "\n";
        std::cout << "\t\tForwarded: " << std::boolalpha << entry.isForwarded << std::endl;
    }
}