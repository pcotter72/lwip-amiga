/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * The firewall's settings: from ENV:netstack.prefs to netstack_fw.h. All of
 * it runs on the stack task and takes the core lock itself.
 *
 *   FIREWALL       = yes | no              block incoming connections; no
 *   FIREWALL_LOCAL = yes | no              but not from the local network; yes
 *   FIREWALL_TCP   = 21, 80, 5900-5910     ports that stay open. Repeatable,
 *   FIREWALL_UDP   = 5353                  FW_PORTS_MAX entries each
 *
 * No file or no key is the default. A bad FIREWALL value is "no", a bad entry
 * of a port list is left out; both with a warning in the log. A file that is
 * there but cannot be read changes nothing.
 */

#ifndef SB_FIREWALL_H
#define SB_FIREWALL_H

#include <exec/types.h>

/* The stack starts: forget the counters, read the settings. */
void sb_fw_start(void);

/* Read the settings and put them in force. NETCTL_OK, or NETCTL_ERR_FILE with
 * the AmigaDOS error in *err and the rules as they were. */
LONG sb_fw_load(LONG *err);

/* 0 = off, 1 = on, and how much was blocked since the stack started */
void sb_fw_status(LONG *on, ULONG *blocked);

/* Once a second: at most one log line a minute about what was blocked. */
void sb_fw_second(void);

#endif /* SB_FIREWALL_H */
