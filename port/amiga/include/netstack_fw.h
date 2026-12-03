/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * netstack_fw — "block incoming connections": the rules and the memory of
 * what we sent. No settings file and no OS call in here, so that the host
 * test (test/firewall) runs the very same code behind lwIP's own input path.
 *
 * Two places ask:
 *   TCP  LWIP_HOOK_TCP_INPACKET_PCB (netstack_lwiphooks.h), when a segment has
 *        found its LISTENING pcb. lwIP has checked length and checksum and has
 *        put fragments together by then. A connection that exists is never
 *        looked at, and a SYN that reopens a TIME-WAIT connection
 *        (LWIP_TCP_TW_REOPEN) comes past the listener like any other.
 *   UDP  the receive callback of program sockets (sb_socket.c). The stack's
 *        own users of UDP (DHCP, DNS, reverse DNS, mDNS) have callbacks of
 *        their own and never get here.
 *
 * Everything, the settings included, is read and written under the core lock.
 */

#ifndef LWIPAMIGA_NETSTACK_FW_H
#define LWIPAMIGA_NETSTACK_FW_H

#include <fw_ports.h> /* FW_PORTS_MAX */

#include "lwip/arch.h"
#include "lwip/ip_addr.h"

struct udp_pcb;

struct NsFwRange
{
    u16_t from;
    u16_t to; /* included */
};

/* The settings, as one block that is replaced as a whole */
struct NsFwRules
{
    u8_t on;    /* block incoming connections */
    u8_t local; /* but let the local network in */
    u8_t ntcp;
    u8_t nudp;
    struct NsFwRange tcp[FW_PORTS_MAX];
    struct NsFwRange udp[FW_PORTS_MAX];
};

/* One address a program sent UDP to, or a broadcast/multicast it sent
 * (remote 0, rport 0): what comes back within NS_FW_REPLY_MS passes. */
struct NsFwPeer
{
    u32_t remote; /* network byte order */
    u32_t stamp;  /* sys_now() of the last packet we sent there */
    u16_t rport;
    u16_t lport;  /* 0 = the slot is free */
};

#define NS_FW_REPLY_MS 300000UL
#define NS_FW_SETS_LOG2 6
#define NS_FW_SETS     (1 << NS_FW_SETS_LOG2)
#define NS_FW_WAYS     4

struct NsFw
{
    struct NsFwRules rules;
    u32_t blocked;    /* since the stack started */
    u32_t lastAddr;   /* the last one blocked: sender, our port, protocol */
    u16_t lastPort;
    u8_t  lastProto;  /* IP_PROTO_TCP / IP_PROTO_UDP */
    u8_t  looped;     /* netstack_unlock() is handing in our own packets */
    struct NsFwPeer peers[NS_FW_SETS][NS_FW_WAYS];
};

extern struct NsFw ns_fw;

/* The whole cost while the firewall is off */
#define NS_FW_ON() (ns_fw.rules.on != 0)

/* Forget the counters and the peers (the stack starts). The rules stay. */
void ns_fw_reset(void);

/* Put new rules in force. Switching it on starts with an empty memory. */
void ns_fw_set(const struct NsFwRules *rules);

/* A segment with these TCP flags for our listening port @lport (host order):
 * non-zero = drop it. Only for calls from within lwIP's input path. */
int ns_fw_tcp_blocked(u8_t flags, u16_t lport);

/* A datagram from @addr/@port for a program's socket: non-zero = drop it.
 * Only for calls from within lwIP's input path. */
int ns_fw_udp_blocked(const struct udp_pcb *pcb, const ip_addr_t *addr, u16_t port);

/* A program has sent a datagram from @lport to @addr/@port. */
void ns_fw_udp_sent(u16_t lport, const ip_addr_t *addr, u16_t port);

/* Free the slots whose time is over; about once a minute, so that a stamp
 * never gets as old as the clock's wrap (49 days). */
void ns_fw_expire(void);

#endif /* LWIPAMIGA_NETSTACK_FW_H */
