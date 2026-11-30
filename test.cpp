#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <span>
#include <vector>

void print_bytes(std::span<const std::byte> bytes) {
    // Save stream flags so std::hex doesn't affect future prints
    std::ios_base::fmtflags old_flags(std::cout.flags());

    std::cout << std::hex << std::uppercase << std::setfill('0');
    for (std::byte b : bytes) {
        std::cout << std::setw(2) << std::to_integer<unsigned int>(b) << ' ';
    }
    std::cout << '\n';

    std::cout.flags(old_flags); // Restore original formatting
}

int main() {
    std::vector<uint16_t> words = {0x1234, 0x05AB};
    print_bytes(std::as_bytes(std::span{words}));
    // Output (Little-Endian): 34 12 AB 05
}
