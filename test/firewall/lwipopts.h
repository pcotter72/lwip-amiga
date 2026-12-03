/* SPDX-License-Identifier: BSD-3-Clause */
/* Host test config for the firewall: lwIP as the Amiga port configures it where
 * the firewall depends on it (loopback interface, reassembly, TIME-WAIT reopen,
 * SO_REUSE copies, the hook file), no Ethernet, time under the test's control. */
#ifndef FW_LWIPOPTS_H
#define FW_LWIPOPTS_H

#define NO_SYS                          1
#define LWIP_TIMERS                     0
#define LWIP_NETCONN                    0
#define LWIP_SOCKET                     0
#define SYS_LIGHTWEIGHT_PROT            0

#define LWIP_ARP                        0
#define LWIP_ETHERNET                   0
#define LWIP_ICMP                       1
#define LWIP_RAW                        1
#define LWIP_UDP                        1
#define LWIP_DHCP                       0
/* as LWIP_DHCP does in the port: packets from 0.0.0.0 are not dropped by ip4_input */
#define LWIP_IP_ACCEPT_UDP_PORT(port)   ((port) == PP_NTOHS(68))
#define LWIP_AUTOIP                     0
#define LWIP_IGMP                       0
#define LWIP_DNS                        0
#define LWIP_IPV6                       0
#define LWIP_NETIF_LOOPBACK             1
#define LWIP_HAVE_LOOPIF                1

#define MEM_LIBC_MALLOC                 1
#define MEMP_MEM_MALLOC                 1 /* every pbuf is seen by ASAN */
#define MEM_STATS                       0
#define MEM_ALIGNMENT                   4

#define TCP_MSS                         1460
#define LWIP_WND_SCALE                  1
#define TCP_RCV_SCALE                   5
#define TCP_WND                         (1024 * 1024)
#define TCP_SND_BUF                     (1024 * 1024)
#define TCP_SND_QUEUELEN                ((4 * TCP_SND_BUF) / TCP_MSS)
#define TCP_SNDLOWAT                    (8 * TCP_MSS)
#define MEMP_NUM_TCP_SEG                TCP_SND_QUEUELEN
#define TCP_LISTEN_BACKLOG              1
#define SO_REUSE                        1
#define SO_REUSE_RXTOALL                1
#define LWIP_TCP_TW_REOPEN              1
#define LWIP_DISABLE_TCP_SANITY_CHECKS  1
#define LWIP_CHECKSUM_CTRL_PER_NETIF    1

#define LWIP_STATS                      1
#define LWIP_STATS_DISPLAY              0

/* the port's own hook file, the firewall's entry for TCP */
#define LWIP_HOOK_FILENAME              "netstack_lwiphooks.h"

#endif
