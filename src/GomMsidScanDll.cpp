// Standalone GOM / MSID scan DLL
//
// This project does not include or link the er2 library.  The scan algorithms
// and structure offsets are reimplemented from the public reverse-engineering
// notes in src/ScanCore.cpp.
//
// The DLL is designed for any third-party injector (the user supplies it).
//
// Lifecycle:
//   1. The injector loads this DLL into the Unity process with LoadLibraryW.
//   2. DllMain starts a worker thread and returns immediately.
//   3. The worker obtains a console, runs the GOM and MSID scans, and prints
//      the discovered structures.
//   4. The worker detaches the game process from the console (FreeConsole),
//      then unloads this DLL with FreeLibraryAndExitThread.
//
// Console survival:
//   A console created by AllocConsole is destroyed as soon as its owning
//   process calls FreeConsole.  Before detaching, the worker therefore starts
//   a tiny keeper process (cmd.exe /c pause) that inherits the console.  The
//   keeper keeps the window alive after the game detaches, and closing the
//   window only terminates the keeper - never the game.
//
// If the game already had a console (for example it was started from a
// terminal), no keeper is needed: the game simply detaches from that console
// and closing it does not affect the game.

#include "ScanCore.h"

#include <cstdio>

namespace
{

void SetupConsole(bool& allocatedConsole)
{
    allocatedConsole = false;

    if (GetConsoleWindow() == nullptr)
    {
        if (AllocConsole())
        {
            allocatedConsole = true;
        }
    }

    std::freopen("CONOUT$", "w", stdout);
    std::freopen("CONOUT$", "w", stderr);
    std::freopen("CONIN$", "r", stdin);

    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
}

void SpawnConsoleKeeper()
{
    // The keeper inherits the current console, so the console window survives
    // after the game process calls FreeConsole().
    wchar_t commandLine[] = L"cmd.exe /c pause";
    STARTUPINFOW startupInfo{};
    startupInfo.cb = sizeof(startupInfo);
    PROCESS_INFORMATION processInfo{};

    if (CreateProcessW(
            nullptr,
            commandLine,
            nullptr,
            nullptr,
            FALSE,
            0,
            nullptr,
            nullptr,
            &startupInfo,
            &processInfo))
    {
        CloseHandle(processInfo.hThread);
        CloseHandle(processInfo.hProcess);
    }
}

BOOL WINAPI ConsoleCtrlHandler(DWORD ctrlType)
{
    switch (ctrlType)
    {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        return TRUE;
    default:
        return FALSE;
    }
}

void RunWorker()
{
    bool allocatedConsole = false;
    SetupConsole(allocatedConsole);
    SetConsoleTitleW(L"er2 GOM/MSID scan");

    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    std::printf("============================================================\n");
    std::printf(" standalone GOM / MSID scan DLL\n");
    std::printf("============================================================\n");
    std::printf("  target_pid    : %u\n", static_cast<unsigned int>(GetCurrentProcessId()));
    std::printf("  scanning...   (the blind GOM scan can take several seconds)\n");
    std::fflush(stdout);

    try
    {
        er2scan::ScanAndPrint(GetCurrentProcess());
    }
    catch (...)
    {
        std::printf("\n[er2scan] unexpected exception during scan\n");
    }

    std::printf("\n[er2scan] scan output complete; detaching DLL from the game process...\n");
    std::fflush(nullptr);

    // The game must not stay attached to this console.  Otherwise closing the
    // console window would send CTRL_CLOSE_EVENT to the game as well.
    if (allocatedConsole)
    {
        SpawnConsoleKeeper();
    }

    FreeConsole();
    SetConsoleCtrlHandler(ConsoleCtrlHandler, FALSE);
}

DWORD WINAPI WorkerThread(LPVOID parameter)
{
    HMODULE self = static_cast<HMODULE>(parameter);
    RunWorker();
    FreeLibraryAndExitThread(self, 0);
    return 0;
}

} // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(instance);
        HANDLE thread = CreateThread(nullptr, 0, WorkerThread, instance, 0, nullptr);
        if (thread)
        {
            CloseHandle(thread);
        }
    }
    return TRUE;
}
