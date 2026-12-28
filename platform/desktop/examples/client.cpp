#include "xray_ffi.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>

struct Client {
    // The ABI clears the previous error in this slot on each call.
    XrayError *error = nullptr;
    XrayCoreHandle *core = xray_core_new(&error);

    Client() = default;
    Client(const Client &) = delete;
    Client &operator=(const Client &) = delete;
    ~Client() {
        xray_core_free(core); // Also stops a running core on an early exit.
        xray_error_free(error);
    }

    [[noreturn]] void fail() const {
        // Diagnostics may quote private fields from the supplied config.
        throw std::runtime_error("Xray status " + std::to_string(xray_error_code(error)));
    }

    void check(XrayStatus status) const {
        if (status != XRAY_STATUS_OK) fail();
    }

    std::string accounting() {
        std::string json;
        size_t written = 0;
        check(xray_core_outbound_accounting_snapshot_json(core, nullptr, 0, &written, &error));
        for (;;) {
            json.resize(written + 1); // The length excludes the trailing NUL.
            auto status = xray_core_outbound_accounting_snapshot_json(
                core, json.data(), json.size(), &written, &error);
            if (status == XRAY_STATUS_BUFFER_TOO_SMALL) continue; // Counters grew.
            check(status);
            json.resize(written);
            return json;
        }
    }
};

#ifdef _MSC_VER
int wmain(int argc, wchar_t **argv) try {
#else
int main(int argc, char **argv) try {
#endif
    if (argc != 2) throw std::runtime_error("Usage: client CONFIG.json");
    if (xray_ffi_version_major() != 1 || xray_ffi_version_minor() < 21)
        throw std::runtime_error("Requires Xray ABI 1.21 or a newer 1.x");

    std::ifstream input(std::filesystem::path(argv[1]), std::ios::binary);
    if (!input) throw std::runtime_error("Cannot open configuration");
    const std::string config{std::istreambuf_iterator<char>(input), {}};
    if (input.bad() || config.find('\0') != std::string::npos)
        throw std::runtime_error("Cannot read configuration as a C string");

    Client client;
    if (!client.core) client.fail();
    client.check(xray_core_load_config_json(client.core, config.c_str(), &client.error));
    client.check(xray_core_start(client.core, &client.error));
    std::cout << client.accounting() << std::endl;
    client.check(xray_core_stop(client.core, &client.error));
    return std::cout ? 0 : 1;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
