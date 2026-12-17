#pragma once
#include <cstddef>

// Decompile one exported x86-64 PE function into C pseudocode.
// Returns the byte length written (excluding the NUL) or -1 on error.
int subnano_cpp_decompile(const char* path, const char* function, char* out, std::size_t cap);

#include <string>
bool subnano_cpp_list_named_exports(const char*, std::string&);
