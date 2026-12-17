#pragma once
#include "snapshot_binding.hpp"
#include <cstddef>
#include <string>

// Internal gate, deliberately not an exposed command.
std::string pe_verified_export(snapshot::VerifiedBytes&& verified, uint64_t offset, size_t limit);
