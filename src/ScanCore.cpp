#include "ScanCore.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <unordered_set>

namespace er2scan
{
namespace
{

using U64 = unsigned long long;

constexpr std::uint32_t kGomBucketStride = 0x18;
constexpr std::uint32_t kGomManagerBucketsPtr = 0x00;
constexpr std::uint32_t kGomManagerBucketCount = 0x08;
constexpr std::uint32_t kGomManagerLocalList = 0x28;

constexpr std::uint32_t kGomBucketHashMask = 0x00;
constexpr std::uint32_t kGomBucketInfo = 0x04;
constexpr std::uint32_t kGomBucketKey = 0x08;
constexpr std::uint32_t kGomBucketListHead = 0x10;

constexpr std::uint32_t kGomNodePrev = 0x00;
constexpr std::uint32_t kGomNodeNext = 0x08;
constexpr std::uint32_t kGomNodeNativeObject = 0x10;

constexpr std::uint32_t kGameObjectManaged = 0x28;
constexpr std::uint32_t kGameObjectComponentPool = 0x30;
constexpr std::uint32_t kGameObjectComponentCount = 0x40;
constexpr std::uint32_t kGameObjectTag = 0x54;
constexpr std::uint32_t kGameObjectName = 0x60;
constexpr std::uint32_t kScriptableObjectName = 0x38;

constexpr std::uint32_t kMsIdSetEntriesBase = 0x00;
constexpr std::uint32_t kMsIdSetCapacity = 0x08;
constexpr std::uint32_t kMsIdSetCount = 0x0C;
constexpr std::uint32_t kMsIdEntryHashMask = 0x00;
constexpr std::uint32_t kMsIdEntryKey = 0x08;
constexpr std::uint32_t kMsIdEntryObject = 0x10;
constexpr std::uint32_t kMsIdEntryStride = 0x18;

inline U64 Hex(std::uintptr_t value)
{
    return static_cast<U64>(value);
}

inline U64 Hex64(std::uint64_t value)
{
    return static_cast<U64>(value);
}

std::uint64_t NowMs()
{
    using clock = std::chrono::steady_clock;
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            clock::now().time_since_epoch()).count());
}

bool IsCanonicalUserPtr(std::uintptr_t value)
{
    return value >= 0x10000u && value < 0x0000800000000000ull;
}

bool IsReadableByte(const MemoryReader& mem, std::uintptr_t address)
{
    std::uint8_t byte = 0;
    return mem.Read(address, &byte, 1);
}

std::string ToLower(const std::string& text)
{
    std::string out = text;
    for (char& c : out)
    {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

// Borrowed from the public GOM notes: Unity's bucket hash mask for a tag/key.
std::uint32_t HashMaskFromTag(std::int32_t tag)
{
    std::uint32_t hash1 =
        static_cast<std::uint32_t>(4097u * static_cast<std::uint32_t>(tag) + 2127912214u);
    hash1 = hash1 ^ (hash1 >> 19) ^ 0xC761C23Cu;

    const std::uint32_t a = 33u * hash1 + 374761393u;
    const std::uint32_t b = 33u * hash1 - 369570787u;
    const std::uint32_t c = (a << 9) ^ b;
    const std::uint32_t d = 9u * c - 42973499u;

    return (d ^ (d >> 16) ^ 0xB55A4F09u) & 0xFFFFFFFCu;
}

bool ReadCString(const MemoryReader& mem, std::uintptr_t address, std::string& out, std::size_t maxLength = 128)
{
    out.clear();
    if (!IsCanonicalUserPtr(address) || maxLength == 0)
    {
        return false;
    }

    char buffer[64] = {};
    while (out.size() < maxLength)
    {
        const std::size_t want = (std::min)(sizeof(buffer), maxLength - out.size());
        if (!mem.Read(address + out.size(), buffer, want))
        {
            return false;
        }

        for (std::size_t i = 0; i < want; ++i)
        {
            if (buffer[i] == '\0')
            {
                out.append(buffer, i);
                return true;
            }
        }
        out.append(buffer, want);
    }

    return true;
}

bool GetLocalModuleInfo(const wchar_t* moduleName, ModuleInfo& out)
{
    out = ModuleInfo{};

    HMODULE module = GetModuleHandleW(moduleName);
    if (!module)
    {
        return false;
    }

    out.base = reinterpret_cast<std::uintptr_t>(module);

    MemoryReader mem(GetCurrentProcess());
    IMAGE_DOS_HEADER dos{};
    if (!mem.Read(out.base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        return false;
    }
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000)
    {
        return false;
    }

    IMAGE_NT_HEADERS64 nt{};
    if (!mem.Read(out.base + static_cast<std::uintptr_t>(dos.e_lfanew), &nt, sizeof(nt)))
    {
        return false;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        return false;
    }

    out.size = nt.OptionalHeader.SizeOfImage;
    return out.size != 0;
}

bool ReadModuleSections(
    const MemoryReader& mem,
    std::uintptr_t moduleBase,
    std::uint32_t& sizeOfImage,
    std::vector<SectionInfo>& out)
{
    out.clear();
    sizeOfImage = 0;

    IMAGE_DOS_HEADER dos{};
    if (!mem.Read(moduleBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        return false;
    }
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000)
    {
        return false;
    }

    IMAGE_NT_HEADERS64 nt{};
    if (!mem.Read(moduleBase + static_cast<std::uintptr_t>(dos.e_lfanew), &nt, sizeof(nt)))
    {
        return false;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        return false;
    }

    const std::uint16_t sectionCount = nt.FileHeader.NumberOfSections;
    if (sectionCount == 0 || sectionCount > 96)
    {
        return false;
    }

    sizeOfImage = nt.OptionalHeader.SizeOfImage;
    if (sizeOfImage == 0)
    {
        return false;
    }

    const std::uintptr_t sectionBase =
        moduleBase +
        static_cast<std::uintptr_t>(dos.e_lfanew) +
        sizeof(DWORD) +
        sizeof(IMAGE_FILE_HEADER) +
        nt.FileHeader.SizeOfOptionalHeader;

    out.reserve(sectionCount);
    for (std::uint16_t i = 0; i < sectionCount; ++i)
    {
        IMAGE_SECTION_HEADER header{};
        if (!mem.Read(sectionBase + static_cast<std::uintptr_t>(i) * sizeof(header), &header, sizeof(header)))
        {
            return false;
        }

        char name[9] = {};
        std::memcpy(name, header.Name, 8);

        SectionInfo section;
        section.name = name;
        section.rva = header.VirtualAddress;
        section.size = header.Misc.VirtualSize;
        out.push_back(section);
    }

    return true;
}

bool ValidateCircularList(const MemoryReader& mem, std::uintptr_t head, std::size_t& outSteps)
{
    outSteps = 0;
    if (!IsCanonicalUserPtr(head))
    {
        return false;
    }

    std::uintptr_t headPrev = 0;
    std::uintptr_t headNext = 0;
    if (!mem.ReadPtr(head + kGomNodePrev, headPrev) ||
        !mem.ReadPtr(head + kGomNodeNext, headNext))
    {
        return false;
    }
    if (!IsCanonicalUserPtr(headPrev) || !IsCanonicalUserPtr(headNext))
    {
        return false;
    }

    std::uintptr_t nextPrev = 0;
    if (!mem.ReadPtr(headNext + kGomNodePrev, nextPrev) || nextPrev != head)
    {
        return false;
    }
    std::uintptr_t prevNext = 0;
    if (!mem.ReadPtr(headPrev + kGomNodeNext, prevNext) || prevNext != head)
    {
        return false;
    }

    // The real list can contain tens of thousands of GameObjects.  Walking it
    // completely for every candidate would make the blind scan unusably slow,
    // so validate a bounded prefix instead: if the links stay consistent for
    // this many nodes the structure is almost certainly genuine.
    constexpr std::size_t kMaxSteps = 512;
    std::uintptr_t cur = headNext;
    for (std::size_t steps = 0; steps < kMaxSteps; ++steps)
    {
        if (cur == head)
        {
            outSteps = steps;
            return steps > 0;
        }
        if (!IsCanonicalUserPtr(cur))
        {
            return false;
        }

        std::uintptr_t curPrev = 0;
        std::uintptr_t curNext = 0;
        if (!mem.ReadPtr(cur + kGomNodePrev, curPrev) ||
            !mem.ReadPtr(cur + kGomNodeNext, curNext))
        {
            return false;
        }
        if (!IsCanonicalUserPtr(curPrev) || !IsCanonicalUserPtr(curNext))
        {
            return false;
        }

        std::uintptr_t curNextPrev = 0;
        if (!mem.ReadPtr(curNext + kGomNodePrev, curNextPrev) || curNextPrev != cur)
        {
            return false;
        }
        std::uintptr_t curPrevNext = 0;
        if (!mem.ReadPtr(curPrev + kGomNodeNext, curPrevNext) || curPrevNext != cur)
        {
            return false;
        }

        cur = curNext;
    }

    // Consistent for the whole probe window but did not wrap yet.
    outSteps = kMaxSteps;
    return true;
}

struct ManagerCheck
{
    bool ok = false;
    int score = 0;
    std::size_t listSteps = 0;
    int validBuckets = 0;
};

ManagerCheck CheckManager(const MemoryReader& mem, std::uintptr_t manager)
{
    ManagerCheck result;
    if (!IsCanonicalUserPtr(manager))
    {
        return result;
    }

    // Cheap checks first: a random heap value is very unlikely to expose a
    // plausible bucket table, so only survivors pay for the list walk below.
    std::uintptr_t buckets = 0;
    if (!mem.ReadPtr(manager + kGomManagerBucketsPtr, buckets) ||
        !IsCanonicalUserPtr(buckets))
    {
        return result;
    }

    std::int32_t bucketCount = 0;
    if (!mem.ReadValue(manager + kGomManagerBucketCount, bucketCount) ||
        bucketCount <= 0 ||
        bucketCount > 0x100000)
    {
        return result;
    }

    const int scanCount = (std::min)(static_cast<int>(bucketCount), 256);
    int validBuckets = 0;

    for (int i = 0; i < scanCount; ++i)
    {
        const std::uintptr_t bucket =
            buckets + static_cast<std::uintptr_t>(i) * kGomBucketStride;

        std::uint32_t mask = 0;
        std::uint32_t key = 0;
        if (!mem.ReadValue(bucket + kGomBucketHashMask, mask) ||
            !mem.ReadValue(bucket + kGomBucketKey, key))
        {
            continue;
        }
        if (mask != HashMaskFromTag(static_cast<std::int32_t>(key)))
        {
            continue;
        }

        std::uintptr_t listHead = 0;
        if (!mem.ReadPtr(bucket + kGomBucketListHead, listHead) ||
            !IsCanonicalUserPtr(listHead))
        {
            continue;
        }

        std::uintptr_t nativeObject = 0;
        if (!mem.ReadPtr(listHead + kGomNodeNativeObject, nativeObject) ||
            !IsCanonicalUserPtr(nativeObject))
        {
            continue;
        }

        ++validBuckets;
    }

    if (validBuckets <= 0)
    {
        return result;
    }

    std::uintptr_t localList = 0;
    if (!mem.ReadPtr(manager + kGomManagerLocalList, localList) ||
        !IsCanonicalUserPtr(localList))
    {
        return result;
    }

    std::size_t listSteps = 0;
    if (!ValidateCircularList(mem, localList, listSteps) || listSteps == 0)
    {
        return result;
    }

    result.ok = true;
    result.listSteps = listSteps;
    result.validBuckets = validBuckets;
    result.score =
        20 +
        80 +
        static_cast<int>((std::min)(listSteps, static_cast<std::size_t>(64))) +
        (std::min)(validBuckets, 64) +
        20;
    return result;
}

std::uintptr_t ScanGomSlot(
    const MemoryReader& mem,
    const ModuleInfo& module,
    const std::vector<SectionInfo>& sections,
    ManagerCheck& bestCheck,
    std::string& method)
{
    std::uintptr_t bestSlot = 0;
    int bestScore = 0;
    const int maxScore = 20 + 80 + 64 + 64 + 20;

    std::vector<std::uint8_t> sectionData;

    for (const SectionInfo& section : sections)
    {
        const std::string lowerName = ToLower(section.name);
        if (lowerName != ".data" && lowerName != ".rdata")
        {
            continue;
        }
        if (section.rva >= module.size)
        {
            continue;
        }

        const std::uint32_t maxSize = module.size - section.rva;
        const std::uint32_t sectionSize =
            (section.size == 0 || section.size > maxSize) ? maxSize : section.size;
        if (sectionSize < sizeof(std::uintptr_t))
        {
            continue;
        }

        const std::uintptr_t sectionVa = module.base + section.rva;
        sectionData.resize(sectionSize);
        if (!mem.Read(sectionVa, sectionData.data(), sectionData.size()))
        {
            continue;
        }

        const bool isRdata = (lowerName == ".rdata");
        const std::size_t limit = sectionData.size() - sizeof(std::uintptr_t);

        for (std::size_t offset = 0; offset <= limit; offset += sizeof(std::uintptr_t))
        {
            std::uintptr_t candidate = 0;
            std::memcpy(&candidate, sectionData.data() + offset, sizeof(candidate));

            if (!IsCanonicalUserPtr(candidate))
            {
                continue;
            }
            if (isRdata &&
                candidate >= module.base &&
                candidate < module.base + module.size)
            {
                continue;
            }

            const ManagerCheck check = CheckManager(mem, candidate);
            if (!check.ok)
            {
                continue;
            }

            if (check.score > bestScore)
            {
                bestScore = check.score;
                bestSlot = sectionVa + static_cast<std::uintptr_t>(offset);
                bestCheck = check;

                if (bestScore >= maxScore)
                {
                    method = "section_heuristic";
                    return bestSlot;
                }
            }
        }
    }

    if (bestSlot)
    {
        method = "section_heuristic";
    }
    return bestSlot;
}

bool ValidateUnityObject(const MemoryReader& mem, std::uintptr_t object)
{
    if (!IsCanonicalUserPtr(object))
    {
        return false;
    }

    std::uintptr_t managed = 0;
    if (!mem.ReadPtr(object + kGameObjectManaged, managed))
    {
        // Some native objects do not expose a readable managed pointer; keep
        // them so we do not reject an otherwise valid entry.
        return true;
    }
    if (managed == 0 || !IsCanonicalUserPtr(managed))
    {
        return false;
    }

    std::uintptr_t native = 0;
    if (!mem.ReadPtr(managed + 0x10, native))
    {
        return false;
    }
    return native == object;
}

std::uint32_t CountValidMsIdObjects(
    const MemoryReader& mem,
    std::uintptr_t entriesBase,
    std::uint32_t capacity,
    std::uint32_t expectedCount)
{
    if (!IsCanonicalUserPtr(entriesBase))
    {
        return 0;
    }
    if (expectedCount == 0 || expectedCount > 5000000)
    {
        return 0;
    }
    if (capacity == 0 || capacity > 20000000)
    {
        return 0;
    }

    constexpr std::uint32_t kBatchSize = 10000;
    std::vector<std::uint8_t> batch(
        static_cast<std::size_t>(kBatchSize) * kMsIdEntryStride);

    std::uint32_t validCount = 0;

    for (std::uint32_t start = 0; start < capacity; start += kBatchSize)
    {
        const std::uint32_t end = (std::min)(start + kBatchSize, capacity);
        const std::uint32_t count = end - start;
        const std::size_t bytes = static_cast<std::size_t>(count) * kMsIdEntryStride;
        const std::uintptr_t address =
            entriesBase + static_cast<std::uintptr_t>(start) * kMsIdEntryStride;

        if (!mem.Read(address, batch.data(), bytes))
        {
            continue;
        }

        for (std::uint32_t i = 0; i < count; ++i)
        {
            const std::size_t offset = static_cast<std::size_t>(i) * kMsIdEntryStride;

            std::uint32_t hashMask = 0;
            std::memcpy(&hashMask, batch.data() + offset + kMsIdEntryHashMask, sizeof(hashMask));
            if (hashMask == 0xFFFFFFFFu || hashMask == 0xFFFFFFFEu)
            {
                continue;
            }

            std::uintptr_t object = 0;
            std::memcpy(&object, batch.data() + offset + kMsIdEntryObject, sizeof(object));
            if (ValidateUnityObject(mem, object))
            {
                ++validCount;
            }
        }

        if (validCount >= expectedCount)
        {
            break;
        }
    }

    return validCount;
}

bool ScanMsidSlot(
    const MemoryReader& mem,
    const ModuleInfo& module,
    const std::vector<SectionInfo>& sections,
    std::uintptr_t gomSlotVa,
    std::uintptr_t& outSlot,
    std::uint32_t& outBestCount)
{
    outSlot = 0;
    outBestCount = 0;

    constexpr std::uintptr_t kMaxDistanceFromGom = 8000;
    std::uintptr_t searchStart = 0;
    std::uintptr_t searchEnd = 0;
    if (gomSlotVa)
    {
        searchStart = (gomSlotVa > kMaxDistanceFromGom) ? (gomSlotVa - kMaxDistanceFromGom) : 0;
        searchEnd = gomSlotVa + kMaxDistanceFromGom;
    }

    std::uintptr_t bestAddress = 0;
    std::uint32_t bestObjectCount = 0;

    std::vector<std::uint8_t> sectionData;

    for (const SectionInfo& section : sections)
    {
        const std::string lowerName = ToLower(section.name);
        if (lowerName != ".data" && lowerName != ".rdata")
        {
            continue;
        }
        if (section.rva >= module.size)
        {
            continue;
        }

        const std::uint32_t maxSize = module.size - section.rva;
        const std::uint32_t sectionSize =
            (section.size == 0 || section.size > maxSize) ? maxSize : section.size;
        if (sectionSize < sizeof(std::uintptr_t))
        {
            continue;
        }

        const std::uintptr_t sectionVa = module.base + section.rva;
        const std::uintptr_t sectionEnd = sectionVa + sectionSize;

        if (gomSlotVa && (sectionEnd < searchStart || sectionVa > searchEnd))
        {
            continue;
        }

        sectionData.resize(sectionSize);
        if (!mem.Read(sectionVa, sectionData.data(), sectionData.size()))
        {
            continue;
        }

        const std::size_t limit = sectionData.size() - sizeof(std::uintptr_t);

        for (std::size_t offset = 0; offset <= limit; offset += sizeof(std::uintptr_t))
        {
            const std::uintptr_t address = sectionVa + static_cast<std::uintptr_t>(offset);
            if (gomSlotVa && (address < searchStart || address > searchEnd))
            {
                continue;
            }

            std::uintptr_t pointer = 0;
            std::memcpy(&pointer, sectionData.data() + offset, sizeof(pointer));
            if (!IsCanonicalUserPtr(pointer))
            {
                continue;
            }

            std::uint8_t baseData[0x10] = {};
            if (!mem.Read(pointer, baseData, sizeof(baseData)))
            {
                continue;
            }

            std::uintptr_t entriesBase = 0;
            std::uint32_t capacity = 0;
            std::uint32_t count = 0;
            std::memcpy(&entriesBase, baseData + kMsIdSetEntriesBase, sizeof(entriesBase));
            std::memcpy(&capacity, baseData + kMsIdSetCapacity, sizeof(capacity));
            std::memcpy(&count, baseData + kMsIdSetCount, sizeof(count));

            if (!IsCanonicalUserPtr(entriesBase) || !IsReadableByte(mem, entriesBase))
            {
                continue;
            }
            if (count == 0 || count > 5000000)
            {
                continue;
            }
            if (capacity == 0 || capacity > 20000000)
            {
                continue;
            }

            const std::uint32_t objectCount =
                CountValidMsIdObjects(mem, entriesBase, capacity, count);
            if (objectCount == 0)
            {
                continue;
            }

            if (objectCount > bestObjectCount)
            {
                bestObjectCount = objectCount;
                bestAddress = address;
            }
        }
    }

    if (!bestAddress)
    {
        return false;
    }

    outSlot = bestAddress;
    outBestCount = bestObjectCount;
    return true;
}

void CollectListObjects(
    const MemoryReader& mem,
    std::uintptr_t listHead,
    std::unordered_set<std::uintptr_t>& visited,
    std::vector<std::uintptr_t>& out,
    std::size_t maxTotal)
{
    if (!IsCanonicalUserPtr(listHead) || out.size() >= maxTotal)
    {
        return;
    }

    std::uintptr_t node = listHead;
    constexpr std::size_t kMaxNodesPerList = 200000;

    for (std::size_t i = 0; i < kMaxNodesPerList && out.size() < maxTotal; ++i)
    {
        if (visited.find(node) != visited.end())
        {
            break;
        }
        visited.insert(node);

        std::uintptr_t nativeObject = 0;
        if (!mem.ReadPtr(node + kGomNodeNativeObject, nativeObject))
        {
            break;
        }
        if (IsCanonicalUserPtr(nativeObject))
        {
            out.push_back(nativeObject);
        }

        std::uintptr_t next = 0;
        if (!mem.ReadPtr(node + kGomNodeNext, next))
        {
            break;
        }
        if (next == listHead || !IsCanonicalUserPtr(next))
        {
            break;
        }
        node = next;
    }
}

std::vector<std::uintptr_t> EnumerateGameObjects(
    const MemoryReader& mem,
    const ScanReport& report)
{
    std::unordered_set<std::uintptr_t> visited;
    std::vector<std::uintptr_t> result;

    constexpr std::size_t kMaxTotal = 100000;

    if (report.gomBuckets && report.gomBucketCount > 0)
    {
        const int scanCount = (std::min)(static_cast<int>(report.gomBucketCount), 100000);
        for (int i = 0; i < scanCount && result.size() < kMaxTotal; ++i)
        {
            const std::uintptr_t bucket =
                report.gomBuckets + static_cast<std::uintptr_t>(i) * kGomBucketStride;

            std::uint32_t mask = 0;
            std::uint32_t key = 0;
            if (!mem.ReadValue(bucket + kGomBucketHashMask, mask) ||
                !mem.ReadValue(bucket + kGomBucketKey, key))
            {
                continue;
            }
            if (mask != HashMaskFromTag(static_cast<std::int32_t>(key)))
            {
                continue;
            }

            std::uintptr_t listHead = 0;
            if (!mem.ReadPtr(bucket + kGomBucketListHead, listHead))
            {
                continue;
            }

            CollectListObjects(mem, listHead, visited, result, kMaxTotal);
        }
    }

    if (report.gomLocalList)
    {
        CollectListObjects(mem, report.gomLocalList, visited, result, kMaxTotal);
    }

    return result;
}

void PrintContext(const ScanReport& report)
{
    std::printf("\n[CONTEXT]\n");
    std::printf("  pid           : %u\n", static_cast<unsigned int>(report.pid));
    std::printf("  runtime       : %s\n", report.il2cpp ? "IL2CPP" : "Mono");
    std::printf("  UnityPlayer   : 0x%llX (size=0x%X)\n",
        Hex(report.unityPlayer.base),
        static_cast<unsigned int>(report.unityPlayer.size));
    if (!report.error.empty())
    {
        std::printf("  note          : %s\n", report.error.c_str());
    }
}

void PrintGom(const MemoryReader& mem, const ScanReport& report)
{
    std::printf("\n[GOM]\n");
    if (!report.gomOk)
    {
        std::printf("  status        : FAILED\n");
        return;
    }

    std::printf("  status        : OK (%llu ms, method=%s)\n",
        Hex64(report.gomMs),
        report.gomMethod.c_str());
    std::printf("  slot_va       : 0x%llX\n", Hex(report.gomSlotVa));
    std::printf("  slot_rva      : 0x%llX\n", Hex64(report.gomRva));
    std::printf("  manager       : 0x%llX\n", Hex(report.gomManager));
    std::printf("  candidate     : score=%d list_steps=%zu valid_buckets=%d\n",
        report.gomScore,
        report.gomListSteps,
        report.gomValidBuckets);
    std::printf("  buckets_ptr   : 0x%llX\n", Hex(report.gomBuckets));
    std::printf("  bucket_count  : %d\n", static_cast<int>(report.gomBucketCount));
    std::printf("  local_list    : 0x%llX\n", Hex(report.gomLocalList));

    if (report.gomBuckets && report.gomBucketCount > 0)
    {
        const int sampleCount = (std::min)(static_cast<int>(report.gomBucketCount), 8);
        std::printf("  bucket sample :\n");

        for (int i = 0; i < sampleCount; ++i)
        {
            const std::uintptr_t bucket =
                report.gomBuckets + static_cast<std::uintptr_t>(i) * kGomBucketStride;

            std::uint32_t mask = 0;
            std::uint32_t info = 0;
            std::uint32_t key = 0;
            std::uintptr_t listHead = 0;

            mem.ReadValue(bucket + kGomBucketHashMask, mask);
            mem.ReadValue(bucket + kGomBucketInfo, info);
            mem.ReadValue(bucket + kGomBucketKey, key);
            mem.ReadPtr(bucket + kGomBucketListHead, listHead);

            std::printf(
                "    [%02d] bucket=0x%llX mask=0x%08X info=0x%08X key=0x%08X head=0x%llX\n",
                i,
                Hex(bucket),
                static_cast<unsigned int>(mask),
                static_cast<unsigned int>(info),
                static_cast<unsigned int>(key),
                Hex(listHead));
        }
    }

    const std::vector<std::uintptr_t> objects = EnumerateGameObjects(mem, report);
    std::printf("  game_objects  : %zu\n", objects.size());

    const std::size_t sampleCount = (std::min)(objects.size(), static_cast<std::size_t>(10));
    for (std::size_t i = 0; i < sampleCount; ++i)
    {
        const std::uintptr_t object = objects[i];

        std::uintptr_t managed = 0;
        std::uintptr_t componentPool = 0;
        std::int32_t componentCount = 0;
        std::uint32_t tagRaw = 0;
        std::uintptr_t namePointer = 0;

        mem.ReadPtr(object + kGameObjectManaged, managed);
        mem.ReadPtr(object + kGameObjectComponentPool, componentPool);
        mem.ReadValue(object + kGameObjectComponentCount, componentCount);
        mem.ReadValue(object + kGameObjectTag, tagRaw);
        mem.ReadPtr(object + kGameObjectName, namePointer);

        std::string name;
        const bool hasName = ReadCString(mem, namePointer, name);

        std::printf(
            "    [%02zu] obj=0x%llX managed=0x%llX tag=%u pool=0x%llX comps=%d name=\"%s\"\n",
            i,
            Hex(object),
            Hex(managed),
            static_cast<unsigned int>(tagRaw & 0xFFFFu),
            Hex(componentPool),
            static_cast<int>(componentCount),
            hasName ? name.c_str() : "<unreadable>");
    }
}

void PrintMsid(const MemoryReader& mem, const ScanReport& report)
{
    std::printf("\n[MSID]\n");
    if (!report.msidOk)
    {
        std::printf("  status        : FAILED\n");
        return;
    }

    std::printf("  status        : OK (%llu ms)\n", Hex64(report.msidMs));
    std::printf("  slot_va       : 0x%llX\n", Hex(report.msidSlotVa));
    std::printf("  slot_rva      : 0x%llX\n", Hex64(report.msidRva));
    std::printf("  scan_best_obj : %u\n", static_cast<unsigned int>(report.msidBestObjCount));
    std::printf("  set_ptr       : 0x%llX\n", Hex(report.msidSet));
    std::printf("  entries_base  : 0x%llX\n", Hex(report.msidEntriesBase));
    std::printf("  capacity      : %u\n", static_cast<unsigned int>(report.msidCapacity));
    std::printf("  count         : %u\n", static_cast<unsigned int>(report.msidCount));

    if (!report.msidEntriesBase || report.msidCapacity == 0)
    {
        return;
    }

    const std::uint32_t maxSample = 8;
    std::uint32_t printed = 0;
    std::printf("  entry sample  :\n");

    for (std::uint32_t i = 0; i < report.msidCapacity && printed < maxSample; ++i)
    {
        const std::uintptr_t entryAddress =
            report.msidEntriesBase +
            static_cast<std::uintptr_t>(i) * kMsIdEntryStride;

        std::uint32_t hashMask = 0;
        std::uint32_t key = 0;
        std::uintptr_t object = 0;

        if (!mem.ReadValue(entryAddress + kMsIdEntryHashMask, hashMask) ||
            !mem.ReadValue(entryAddress + kMsIdEntryKey, key) ||
            !mem.ReadPtr(entryAddress + kMsIdEntryObject, object))
        {
            continue;
        }
        if (hashMask == 0xFFFFFFFFu || hashMask == 0xFFFFFFFEu || key == 0)
        {
            continue;
        }

        std::uintptr_t managed = 0;
        std::uintptr_t namePointer = 0;
        mem.ReadPtr(object + kGameObjectManaged, managed);
        mem.ReadPtr(object + kGameObjectName, namePointer);

        std::string name;
        if (!ReadCString(mem, namePointer, name) || name.empty())
        {
            std::uintptr_t scriptableNamePointer = 0;
            mem.ReadPtr(object + kScriptableObjectName, scriptableNamePointer);
            ReadCString(mem, scriptableNamePointer, name);
        }

        std::printf(
            "    [%u] hash=0x%08X id=%u object=0x%llX managed=0x%llX name=\"%s\"\n",
            static_cast<unsigned int>(i),
            static_cast<unsigned int>(hashMask),
            static_cast<unsigned int>(key),
            Hex(object),
            Hex(managed),
            name.empty() ? "<unreadable>" : name.c_str());

        ++printed;
    }

    if (printed == 0)
    {
        std::printf("    <no live entry found in sample>\n");
    }
}

void PrintReport(const MemoryReader& mem, const ScanReport& report)
{
    PrintContext(report);
    PrintGom(mem, report);
    PrintMsid(mem, report);
}

} // namespace

MemoryReader::MemoryReader(HANDLE process)
    : process_(process)
{
}

bool MemoryReader::Read(std::uintptr_t address, void* buffer, std::size_t size) const
{
    if (!process_ || address == 0 || buffer == nullptr || size == 0)
    {
        return false;
    }

    SIZE_T bytesRead = 0;
    return ReadProcessMemory(
               process_,
               reinterpret_cast<LPCVOID>(address),
               buffer,
               size,
               &bytesRead) != 0 &&
           bytesRead == size;
}

bool ScanAndPrint(HANDLE process)
{
    MemoryReader mem(process);

    ScanReport report;
    report.pid = GetCurrentProcessId();

    // A generic injector may load this DLL before Unity has finished starting.
    // Wait for UnityPlayer.dll, then give the engine a moment to create the
    // managers.  The GOM scan below retries a few times on top of this.
    bool announced = false;
    for (int i = 0; i < 60 && GetModuleHandleW(L"UnityPlayer.dll") == nullptr; ++i)
    {
        if (!announced)
        {
            std::printf("\n[er2scan] waiting for UnityPlayer.dll to load...\n");
            std::fflush(stdout);
            announced = true;
        }
        Sleep(1000);
    }

    if (!GetLocalModuleInfo(L"UnityPlayer.dll", report.unityPlayer))
    {
        std::printf("\n[er2scan] UnityPlayer.dll was not found in this process.\n");
        return false;
    }

    std::uint32_t sizeOfImage = 0;
    std::vector<SectionInfo> sections;
    if (!ReadModuleSections(mem, report.unityPlayer.base, sizeOfImage, sections))
    {
        std::printf("\n[er2scan] failed to read UnityPlayer.dll PE sections.\n");
        return false;
    }
    report.unityPlayer.size = sizeOfImage;

    Sleep(2000);

    std::uintptr_t gomSlot = 0;
    ManagerCheck bestCheck;
    std::string method;
    std::uint64_t gomElapsed = 0;

    for (int attempt = 0; attempt < 5 && gomSlot == 0; ++attempt)
    {
        if (attempt > 0)
        {
            std::printf("[er2scan] GOM not ready yet; retrying...\n");
            std::fflush(stdout);
            Sleep(2000);
        }

        const std::uint64_t begin = NowMs();
        gomSlot = ScanGomSlot(mem, report.unityPlayer, sections, bestCheck, method);
        gomElapsed += NowMs() - begin;
    }
    report.gomMs = gomElapsed;

    // The IL2CPP runtime may only have been mapped after injection.
    report.il2cpp = GetModuleHandleW(L"GameAssembly.dll") != nullptr;

    if (gomSlot)
    {
        report.gomOk = true;
        report.gomSlotVa = gomSlot;
        report.gomRva = static_cast<std::uint64_t>(gomSlot - report.unityPlayer.base);
        report.gomMethod = method;
        report.gomScore = bestCheck.score;
        report.gomListSteps = bestCheck.listSteps;
        report.gomValidBuckets = bestCheck.validBuckets;

        mem.ReadPtr(report.gomSlotVa, report.gomManager);
        if (report.gomManager)
        {
            mem.ReadPtr(report.gomManager + kGomManagerBucketsPtr, report.gomBuckets);
            mem.ReadValue(report.gomManager + kGomManagerBucketCount, report.gomBucketCount);
            mem.ReadPtr(report.gomManager + kGomManagerLocalList, report.gomLocalList);
        }
    }
    else
    {
        report.error = "GOM scan failed";
    }

    if (report.gomOk)
    {
        const std::uint64_t msidBegin = NowMs();
        std::uintptr_t msidSlot = 0;
        std::uint32_t bestObjectCount = 0;

        bool found = ScanMsidSlot(
            mem,
            report.unityPlayer,
            sections,
            report.gomSlotVa,
            msidSlot,
            bestObjectCount);

        // Fall back to a full-section scan if the slot is not near the GOM
        // slot (some Unity builds lay the globals out differently).
        if (!found)
        {
            found = ScanMsidSlot(
                mem,
                report.unityPlayer,
                sections,
                0,
                msidSlot,
                bestObjectCount);
        }

        if (found)
        {
            report.msidOk = true;
            report.msidSlotVa = msidSlot;
            report.msidRva = static_cast<std::uint64_t>(msidSlot - report.unityPlayer.base);
            report.msidBestObjCount = bestObjectCount;

            mem.ReadPtr(report.msidSlotVa, report.msidSet);
            if (report.msidSet)
            {
                mem.ReadPtr(report.msidSet + kMsIdSetEntriesBase, report.msidEntriesBase);
                mem.ReadValue(report.msidSet + kMsIdSetCapacity, report.msidCapacity);
                mem.ReadValue(report.msidSet + kMsIdSetCount, report.msidCount);
            }
        }
        else
        {
            report.error = "MSID scan failed (GOM is still valid)";
        }

        report.msidMs = NowMs() - msidBegin;
    }

    PrintReport(mem, report);
    return true;
}

} // namespace er2scan
