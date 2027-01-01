#include <elf.h>
#include <fstream>
#include <iostream>
#include <vector>
#include <cstdint>
#include <cstring>
#include <algorithm>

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
    
    // check if the buffer can fit the .text section
    if (text_offset + text_size >= buf.size()) {
        std::cerr << "ELF provided is corrupted \n";
        return 1;
    }

    // encrypt the buffer 
    for (size_t i = 0; i < text_size; ++i) {
        buf[text_offset + i] ^= 0x42;
    }
    
    // get the start of the program header
    const Elf64_Phdr* phdr = reinterpret_cast<Elf64_Phdr*>(buf.data() + ehdr->e_phoff);

    // get maximum byte of load segment
    uint64_t max_end_of_load_section = 0;
    // get index of the note segment
    int note_idx = -1;
    for (size_t i = 0; i < ehdr->e_phnum; ++i) {
        if (phdr[i].p_type == PT_LOAD) {
            // put the maximum index by checking the current index with address + mem
            max_end_of_load_section = std::max(max_end_of_load_section, phdr[i].p_vaddr + phdr[i].p_memsz);
        }

        // check if the current section is note store it's index
        if (phdr[i].p_type == PT_NOTE) {
            note_idx = static_cast<int>(i);
        }

    }

    return 0;
}

