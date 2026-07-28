#ifndef WCH_PLATFORM_H
#define WCH_PLATFORM_H

#include <stdbool.h>
#include <stdint.h>

typedef void (*wch_signal_handler_t)(int signal_number);

bool wch_platform_install_signal_handlers(wch_signal_handler_t handler);
void wch_platform_wall_clock(uint32_t *seconds, uint32_t *microseconds);
const char *wch_platform_access_hint(void);

#endif
