#include "wch_platform.h"

#include <signal.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

bool wch_platform_install_signal_handlers(wch_signal_handler_t handler)
{
    if (signal(SIGINT, handler) == SIG_ERR)
        return false;
#ifdef SIGTERM
    if (signal(SIGTERM, handler) == SIG_ERR)
        return false;
#endif
    return true;
}

void wch_platform_wall_clock(uint32_t *seconds, uint32_t *microseconds)
{
#ifdef _WIN32
    FILETIME file_time;
    ULARGE_INTEGER ticks;
    uint64_t unix_ticks;

    GetSystemTimeAsFileTime(&file_time);
    ticks.LowPart = file_time.dwLowDateTime;
    ticks.HighPart = file_time.dwHighDateTime;

    /* FILETIME is 100 ns since 1601-01-01; Unix time starts 1970-01-01. */
    unix_ticks = ticks.QuadPart - UINT64_C(116444736000000000);
    *seconds = (uint32_t)(unix_ticks / UINT64_C(10000000));
    *microseconds = (uint32_t)((unix_ticks % UINT64_C(10000000)) / 10);
#else
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC) {
        *seconds = (uint32_t)time(NULL);
        *microseconds = 0;
        return;
    }
    *seconds = (uint32_t)now.tv_sec;
    *microseconds = (uint32_t)(now.tv_nsec / 1000);
#endif
}

const char *wch_platform_access_hint(void)
{
#if defined(_WIN32)
    return "Install a WinUSB driver for each analyzer MCU with Zadig.";
#elif defined(__APPLE__)
    return "Close vendor software that may already have claimed the analyzer.";
#else
    return "Check the USB connection and install the supplied udev rule.";
#endif
}
