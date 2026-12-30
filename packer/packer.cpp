#include <elf.h>
#include <fstream>
#include <iostream>
#include <vector>
#include <cstdint>
#include <cstring>

int main(int argc, char* argv[]) {
    
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << "<filename>";
        return 1;
    }

    std::ifstream getInput(argv[1], std::ios::binary | std::ios::ate);

    if (!getInput) {
        std::cerr << "File cannot be read: ";
        return 1;
    }

    auto size = getInput.tellg();
    std::vector<uint8_t> buf(size);

    getInput.seekg(0, std::ios::beg);
    getInput.read(reinterpret_cast<char*>(buf.data()), size);

    // check if buffer will be invalid
    if (buf.size() < sizeof(Elf64_Ehdr)) {
        std::cerr << "File too small to be ELF";
        return 1;
    }

    // read the bytes as ELF64 header form
    const Elf64_Ehdr* ehdr = reinterpret_cast<Elf64_Ehdr*>(buf.data());

    // check if valid ELF
    if (ehdr->e_ident[EI_MAG0] != ELFMAG0 || ehdr->e_ident[EI_MAG1] != ELFMAG1 || ehdr->e_ident[EI_MAG2] != ELFMAG2 || ehdr->e_ident[EI_MAG3] != ELFMAG3) {
        std::cerr << "Not a valid ELF \n";
        return 1;
    }

    // check if the file is of 64 ELF format
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        std::cerr << "Only 64 bit ELF supported \n";
        return 1;
    }

    // check if the ELF file is of executable type
    if (ehdr->e_type != ET_EXEC) {
        std::cerr << "Only ET_EXEC file is supported \n";
        return 1;
    }

    uint64_t orig_entry = ehdr->e_entry;
    
    // get the start of section header
    const Elf64_Shdr* shdr = reinterpret_cast<Elf64_Shdr*>(ehdr->e_shoff + buf.data()); 
    
    // get index of list of all section names
    const char* shstrtab = reinterpret_cast<const char*>(shdr[ehdr->e_shstrndx].sh_offset + buf.data());

    // initialise address, offset and size of .text section
    uint64_t text_address = 0, text_offset = 0, text_size = 0;
    bool text_found = false;
    for (size_t i = 0; i < ehdr->e_shnum; ++i) {
        // store the name of current section
        const char* name = shstrtab + shdr[i].sh_name;

        // check if name of current section is .text
        if (std::strcmp(name, ".text") == 0) {
            text_address = shdr[i].sh_addr;
            text_offset = shdr[i].sh_offset;
            text_size = shdr[i].sh_size;
            text_found = true;
            break;
        }
    }

    if (!text_found) {
        std::cerr << ".text section not found";
        return 1;
    }

    // std::cout << std::hex << "Address: " << text_address << "\n" << "Offset: " << text_offset << "\n" << "Size: " << text_size << "\n";
    
    if (text_offset + text_size >= buf.size()) {
        std::cerr << "ELF provided is corrupted \n";
        return 1;
    }
    

    return 0;
}

