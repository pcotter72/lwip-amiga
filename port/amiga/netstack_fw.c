/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * netstack_fw — see netstack_fw.h.
 */

#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/prot/ip.h"
#include "lwip/prot/tcp.h"
#include "lwip/sys.h"
#include "lwip/udp.h"

#include <string.h>

#include "netstack_fw.h"

struct NsFw ns_fw;

void ns_fw_reset(void)
{
    memset(ns_fw.peers, 0, sizeof(ns_fw.peers));
    ns_fw.blocked = 0;
    ns_fw.lastAddr = 0;
    ns_fw.lastPort = 0;
    ns_fw.lastProto = 0;
}

void ns_fw_set(const struct NsFwRules *rules)
{
    if (!ns_fw.rules.on)
        memset(ns_fw.peers, 0, sizeof(ns_fw.peers));
    ns_fw.rules = *rules;
}

/* In the network of the interface the packet came in on. Read from the
 * interface each time: a DHCP lease can change it. Without an address or a
 * mask nothing is local. */
static int ns_fw_in_subnet(u32_t src, const struct netif *inp)
{
    u32_t addr = ip4_addr_get_u32(netif_ip4_addr(inp));
    u32_t mask = ip4_addr_get_u32(netif_ip4_netmask(inp));
    return addr != 0 && mask != 0 && ((src ^ addr) & mask) == 0;
}

/* The rules TCP and UDP share. Our own packets are known by the place they are
 * handed in, not by their addresses: lwIP queues a packet to one of our own
 * addresses on the interface that has the address (ip4_output_if), and a
 * sender on the wire can claim any source. */
static int ns_fw_allowed(u32_t src, u16_t lport, const struct NsFwRange *r, u32_t n)
{
    const struct netif *inp = ip_current_input_netif();
    if (ns_fw.looped)
        return 1;
    if (ns_fw.rules.local && ns_fw_in_subnet(src, inp))
        return 1;
    for (; n != 0; n--, r++)
    {
        if (lport >= r->from && lport <= r->to)
            return 1;
    }
    return 0;
}

static int ns_fw_block(u8_t proto, u32_t src, u16_t lport)
{
    ns_fw.blocked++;
    ns_fw.lastAddr = src;
    ns_fw.lastPort = lport;
    ns_fw.lastProto = proto;
    return 1;
}

int ns_fw_tcp_blocked(u8_t flags, u16_t lport)
{
    if ((flags & (TCP_SYN | TCP_ACK | TCP_RST)) != TCP_SYN)
        return 0; /* opens nothing; the listener treats it as ever */

    u32_t src = ip4_addr_get_u32(ip4_current_src_addr());
    if (ns_fw_allowed(src, lport, ns_fw.rules.tcp, ns_fw.rules.ntcp))
        return 0;
    return ns_fw_block(IP_PROTO_TCP, src, lport);
}

static struct NsFwPeer *ns_fw_set_of(u16_t lport, u32_t remote, u16_t rport)
{
    /* multiply and take the top bits: folding the halves together puts
     * addresses with a pattern (a.b.a.b, whole subnets) all in one set */
    u32_t h = (remote ^ ((u32_t)rport << 16) ^ lport) * 0x9E3779B1UL;
    return ns_fw.peers[h >> (32 - NS_FW_SETS_LOG2)];
}

static int ns_fw_is_peer(u16_t lport, u32_t remote, u16_t rport, u32_t now)
{
    const struct NsFwPeer *e = ns_fw_set_of(lport, remote, rport);
    for (u32_t i = 0; i < NS_FW_WAYS; i++, e++)
    {
        if (e->lport == lport && e->remote == remote && e->rport == rport)
            return (u32_t)(now - e->stamp) < NS_FW_REPLY_MS;
    }
    return 0;
}

int ns_fw_udp_blocked(const struct udp_pcb *pcb, const ip_addr_t *addr, u16_t port)
{
    u32_t src = ip4_addr_get_u32(ip_2_ip4(addr));

    /* Connected: its peer passes. lwIP brings nobody else here, except with
     * the copies of a broadcast (SO_REUSE_RXTOALL): those go by the rules. */
    if ((pcb->flags & UDP_FLAGS_CONNECTED) != 0 && pcb->remote_port == port &&
        ip_addr_eq(&pcb->remote_ip, addr))
        return 0;

    if (ns_fw_allowed(src, pcb->local_port, ns_fw.rules.udp, ns_fw.rules.nudp))
        return 0;

    u32_t now = sys_now();
    if (src != 0 && ns_fw_is_peer(pcb->local_port, src, port, now)) /* 0 marks a group, below */
        return 0;
    /* asked by broadcast or multicast: the answers come from addresses of
     * their own, but only from this network */
    if (ns_fw_in_subnet(src, ip_current_input_netif()) &&
        ns_fw_is_peer(pcb->local_port, 0, 0, now))
        return 0;

    return ns_fw_block(IP_PROTO_UDP, src, pcb->local_port);
}

static int ns_fw_is_group(const ip4_addr_t *a)
{
    if (ip4_addr_ismulticast(a))
        return 1;
    struct netif *nif;
    NETIF_FOREACH(nif)
    {
        if (ip4_addr_isbroadcast(a, nif))
            return 1;
    }
    return 0;
}

void ns_fw_udp_sent(u16_t lport, const ip_addr_t *addr, u16_t port)
{
    u32_t remote = ip4_addr_get_u32(ip_2_ip4(addr));
    if (ns_fw_is_group(ip_2_ip4(addr)))
    {
        remote = 0;
        port = 0;
    }

    u32_t now = sys_now();
    struct NsFwPeer *e = ns_fw_set_of(lport, remote, port);
    struct NsFwPeer *take = e;
    for (u32_t i = 0; i < NS_FW_WAYS; i++, e++)
    {
        if (e->lport == lport && e->remote == remote && e->rport == port)
        {
            e->stamp = now;
            return;
        }
        if (take->lport == 0)
            continue; /* a free slot is found; go on looking for ourselves */
        if (e->lport == 0 || (u32_t)(now - e->stamp) > (u32_t)(now - take->stamp))
            take = e;
    }
    take->remote = remote;
    take->rport = port;
    take->lport = lport;
    take->stamp = now;
}

void ns_fw_expire(void)
{
    u32_t now = sys_now();
    for (u32_t s = 0; s < NS_FW_SETS; s++)
    {
        for (u32_t i = 0; i < NS_FW_WAYS; i++)
        {
            struct NsFwPeer *e = &ns_fw.peers[s][i];
            if (e->lport != 0 && (u32_t)(now - e->stamp) >= NS_FW_REPLY_MS)
                e->lport = 0;
        }
    }
}
