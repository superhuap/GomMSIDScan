#pragma once

// Standalone GOM / MSID scanner.
//
// This project intentionally does not include or link the er2 library.  The
// structures and scan strategy are reimplemented here from the public
// reverse-engineering notes: only the algorithms/offsets are borrowed.

#include <Windows.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace er2scan
{

class MemoryReader
{
public:
    explicit MemoryReader(HANDLE process);

    bool Read(std::uintptr_t address, void* buffer, std::size_t size) const;

    template <typename T>
    bool ReadValue(std::uintptr_t address, T& out) const
    {
        return Read(address, &out, sizeof(T));
    }

    bool ReadPtr(std::uintptr_t address, std::uintptr_t& out) const
    {
        return ReadValue(address, out);
    }

private:
    HANDLE process_ = nullptr;
};

struct ModuleInfo
{
    std::uintptr_t base = 0;
    std::uint32_t size = 0;
};

struct SectionInfo
{
    std::string name;
    std::uint32_t rva = 0;
    std::uint32_t size = 0;
};

struct ScanReport
{
    DWORD pid = 0;
    bool il2cpp = false;
    ModuleInfo unityPlayer;

    bool gomOk = false;
    std::uintptr_t gomSlotVa = 0;
    std::uint64_t gomRva = 0;
    std::uintptr_t gomManager = 0;
    std::uintptr_t gomBuckets = 0;
    std::int32_t gomBucketCount = 0;
    std::uintptr_t gomLocalList = 0;
    int gomScore = 0;
    std::size_t gomListSteps = 0;
    int gomValidBuckets = 0;
    std::uint64_t gomMs = 0;
    std::string gomMethod;

    bool msidOk = false;
    std::uintptr_t msidSlotVa = 0;
    std::uint64_t msidRva = 0;
    std::uintptr_t msidSet = 0;
    std::uintptr_t msidEntriesBase = 0;
    std::uint32_t msidCapacity = 0;
    std::uint32_t msidCount = 0;
    std::uint32_t msidBestObjCount = 0;
    std::uint64_t msidMs = 0;

    std::string error;
};

// Scans the current process, prints the discovered structures to stdout, and
// returns true if the report was produced (even if one of the scans failed).
bool ScanAndPrint(HANDLE process);

} // namespace er2scan
