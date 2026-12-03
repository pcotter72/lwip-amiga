/* SPDX-License-Identifier: BSD-3-Clause */
/* The firewall (port/amiga/netstack_fw.c, include/fw_ports.h) behind lwIP's own
 * input path: packets go in through ip_input(), TCP is decided by the port's hook
 * file, UDP by a receive callback that asks as sb_udp_recv_cb does. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lwip/inet_chksum.h"
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4_frag.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/prot/icmp.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/tcp.h"
#include "lwip/prot/udp.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"

#include "netstack_fw.h"

void fuzz_fail_hook(const char *e, const char *f, int l) { fprintf(stderr, "%s %s:%d\n", e, f, l); exit(2); }
void fuzz_platform_assert(const char *m, const char *f, int l) { fprintf(stderr, "ASSERT %s %s:%d\n", m, f, l); exit(2); }
void tcp_timer_needed(void) {}

static u32_t now = 0xFFFFFF00UL; /* wraps early in the run */
u32_t sys_now(void) { return now; }

/* as netstack_unlock() hands in our own packets */
static void poll_own(void)
{
  ns_fw.looped = 1;
  netif_poll_all();
  ns_fw.looped = 0;
}

static int checks, failed;
static void check(const char *what, int ok)
{
  checks++;
  if (!ok) { failed++; printf("FAILED  %s\n", what); }
}

#define ME    0xC0A8011BUL /* 192.168.1.27/24 */
#define LAN   0xC0A8013CUL /* 192.168.1.60 */
#define WAN   0x08080808UL /* 8.8.8.8 */
#define WAN2  0x08080809UL
#define LOOP  0x7F000001UL

static struct netif nif;
static struct { int n, rst, synack, unreach, echo; u32_t seq; } tx;

static err_t out(struct netif *n, struct pbuf *p, const ip4_addr_t *dst)
{
  u8_t b[60];
  const struct ip_hdr *ip = (const struct ip_hdr *)b;
  (void)n; (void)dst;
  memset(b, 0, sizeof(b));
  pbuf_copy_partial(p, b, sizeof(b), 0);
  tx.n++;
  if (IPH_PROTO(ip) == IP_PROTO_TCP) {
    const struct tcp_hdr *t = (const struct tcp_hdr *)(b + IP_HLEN);
    tx.seq = lwip_ntohl(t->seqno);
    if (TCPH_FLAGS(t) & TCP_RST) tx.rst++;
    if ((TCPH_FLAGS(t) & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)) tx.synack++;
  } else if (IPH_PROTO(ip) == IP_PROTO_ICMP) {
    if (b[IP_HLEN] == ICMP_DUR) tx.unreach++;
    if (b[IP_HLEN] == ICMP_ER) tx.echo++;
  }
  return ERR_OK;
}
static err_t nif_init(struct netif *n)
{
  n->output = out;
  n->mtu = 1500;
  n->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP | NETIF_FLAG_BROADCAST;
  return ERR_OK;
}

/* one IP packet, as one or as two fragments (the first with @cut bytes) */
static void ip_in(u8_t proto, u32_t src, u32_t dst, const u8_t *l4, u16_t len, u16_t cut)
{
  static u16_t id;
  u16_t off = 0;
  id++;
  memset(&tx, 0, sizeof(tx));
  do {
    u16_t n = (u16_t)(cut && off == 0 ? cut : len - off);
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)(IP_HLEN + n), PBUF_RAM);
    struct ip_hdr *ip = (struct ip_hdr *)p->payload;
    memset(ip, 0, IP_HLEN);
    IPH_VHL_SET(ip, 4, 5);
    IPH_LEN_SET(ip, lwip_htons((u16_t)(IP_HLEN + n)));
    IPH_ID_SET(ip, lwip_htons(id));
    IPH_OFFSET_SET(ip, lwip_htons((u16_t)((off / 8) | (off + n < len ? IP_MF : 0))));
    IPH_TTL_SET(ip, 64);
    IPH_PROTO_SET(ip, proto);
    ip->src.addr = lwip_htonl(src);
    ip->dest.addr = lwip_htonl(dst);
    IPH_CHKSUM_SET(ip, inet_chksum(ip, IP_HLEN));
    memcpy((u8_t *)p->payload + IP_HLEN, l4 + off, n);
    if (ip_input(p, &nif) != ERR_OK) pbuf_free(p);
    off = (u16_t)(off + n);
  } while (off < len);
}
static u16_t pseudo(u8_t proto, u32_t src, u32_t dst, const u8_t *d, u16_t len)
{
  ip_addr_t s, t;
  ip_addr_set_ip4_u32(&s, lwip_htonl(src));
  ip_addr_set_ip4_u32(&t, lwip_htonl(dst));
  struct pbuf *c = pbuf_alloc(PBUF_RAW, len, PBUF_RAM);
  pbuf_take(c, d, len);
  u16_t r = ip_chksum_pseudo(c, proto, len, &s, &t);
  pbuf_free(c);
  return r;
}
static void tcp_seg_in(u32_t src, u16_t sport, u16_t dport, u32_t seq, u32_t ack, u8_t flags, u16_t cut)
{
  u8_t b[TCP_HLEN];
  struct tcp_hdr *t = (struct tcp_hdr *)b;
  memset(b, 0, sizeof(b));
  t->src = lwip_htons(sport);
  t->dest = lwip_htons(dport);
  t->seqno = lwip_htonl(seq);
  t->ackno = lwip_htonl(ack);
  TCPH_HDRLEN_FLAGS_SET(t, 5, flags);
  t->wnd = lwip_htons(8192);
  t->chksum = pseudo(IP_PROTO_TCP, src, ME, b, sizeof(b));
  ip_in(IP_PROTO_TCP, src, ME, b, sizeof(b), cut);
}

static struct tcp_pcb *accepted;
static int accepts, got;
static err_t on_recv(void *a, struct tcp_pcb *pcb, struct pbuf *p, err_t e)
{
  (void)a; (void)e;
  if (p) { got += p->tot_len; tcp_recved(pcb, p->tot_len); pbuf_free(p); }
  return ERR_OK;
}
static err_t on_accept(void *a, struct tcp_pcb *pcb, err_t e)
{
  (void)a; (void)e;
  accepted = pcb;
  accepts++;
  tcp_recv(pcb, on_recv);
  return ERR_OK;
}
static struct tcp_pcb *listen_on(u16_t port)
{
  struct tcp_pcb *l = tcp_new();
  tcp_bind(l, IP_ANY_TYPE, port);
  l = tcp_listen(l);
  tcp_accept(l, on_accept);
  return l;
}

/* the result of a SYN: 'o' opened (SYN+ACK), 'r' refused (RST), 's' silence */
static u16_t sport = 40000;
static int syn_cut(u32_t src, u16_t dport, u16_t cut)
{
  tcp_seg_in(src, ++sport, dport, 1000, 0, TCP_SYN, cut);
  int r = tx.synack ? 'o' : tx.rst ? 'r' : tx.n ? '?' : 's';
  if (r == 'o') tcp_seg_in(src, sport, dport, 1001, tx.seq + 1, TCP_RST | TCP_ACK, 0); /* away with it */
  return r;
}
static int syn(u32_t src, u16_t dport) { return syn_cut(src, dport, 0); }

/* UDP: the callback asks as sb_udp_recv_cb does */
static int udp_got;
static void on_udp(void *a, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port)
{
  (void)a;
  if (NS_FW_ON() && ns_fw_udp_blocked(pcb, addr, port)) { pbuf_free(p); return; }
  udp_got++;
  pbuf_free(p);
}
static struct udp_pcb *udp_on(u16_t port)
{
  struct udp_pcb *u = udp_new();
  ip_set_option(u, SOF_REUSEADDR | SOF_BROADCAST);
  udp_bind(u, IP_ADDR_ANY, port);
  udp_recv(u, on_udp, NULL);
  return u;
}
static int udp_in(u32_t src, u16_t from, u32_t dst, u16_t to, u16_t cut)
{
  u8_t b[UDP_HLEN + 32];
  struct udp_hdr *u = (struct udp_hdr *)b;
  memset(b, 7, sizeof(b));
  u->src = lwip_htons(from);
  u->dest = lwip_htons(to);
  u->len = lwip_htons(sizeof(b));
  u->chksum = 0;
  u->chksum = pseudo(IP_PROTO_UDP, src, dst, b, sizeof(b));
  udp_got = 0;
  ip_in(IP_PROTO_UDP, src, dst, b, sizeof(b), cut);
  return udp_got;
}
static int udp(u32_t src, u16_t from, u16_t to) { return udp_in(src, from, ME, to, 0); }
/* sendto(): as in sb_dgram_send */
static err_t send_to(struct udp_pcb *u, u32_t dst, u16_t port)
{
  ip_addr_t a;
  ip_addr_set_ip4_u32(&a, lwip_htonl(dst));
  struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, 8, PBUF_RAM);
  memset(p->payload, 1, 8);
  err_t r = udp_sendto(u, p, &a, port);
  pbuf_free(p);
  if (r == ERR_OK && NS_FW_ON()) ns_fw_udp_sent(u->local_port, &a, port);
  return r;
}

static int ports(const char *s, struct NsFwRange *r, int *bad)
{
  const char *e; int len, res, n = 0;
  unsigned short a, b;
  *bad = 0;
  while ((res = fw_ports_next(&s, &a, &b, &e, &len)) != 0) {
    if (res < 0) { (*bad)++; continue; }
    if (n < FW_PORTS_MAX) { r[n].from = a; r[n].to = b; }
    n++;
  }
  return n;
}
static void rules(int on, int local, const char *tcp, const char *udpl)
{
  struct NsFwRules r;
  int bad;
  memset(&r, 0, sizeof(r));
  r.on = (u8_t)on;
  r.local = (u8_t)local;
  r.ntcp = (u8_t)ports(tcp, r.tcp, &bad);
  r.nudp = (u8_t)ports(udpl, r.udp, &bad);
  ns_fw_set(&r);
}

static void test_ports(void)
{
  struct NsFwRange r[FW_PORTS_MAX];
  int bad;
  check("list: 21, 80, 5900-5910", ports("21, 80, 5900-5910", r, &bad) == 3 && !bad && r[0].from == 21 && r[0].to == 21 &&
        r[2].from == 5900 && r[2].to == 5910);
  check("list: blanks around everything", ports(" 21 ,\t5900 - 5910 , 7 ", r, &bad) == 3 && !bad && r[1].to == 5910 && r[2].from == 7);
  check("list: empty, only commas", ports("", r, &bad) == 0 && !bad && ports(" , ,,", r, &bad) == 0 && !bad);
  check("list: 1 and 65535", ports("1,65535,1-65535", r, &bad) == 3 && !bad);
  static const char *const wrong[] = { "0", "65536", "70000", "4294967297", "99999999999999999999", "0-5", "80-70", "1-65536", "-5", "5-", "-",
                                       "21 80", "ftp", "21x", "x21", "21-22-23", "0x50", "+80", "21;80", "80 ; web" };
  for (unsigned i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++)
    if (ports(wrong[i], r, &bad) != 0 || bad != 1) { printf("  entry '%s'\n", wrong[i]); check("list: a wrong entry is refused", 0); }
    else checks++;
  check("list: the good ones beside a wrong one", ports("21,99999,80", r, &bad) == 2 && bad == 1 && r[1].from == 80);
}

static void test_tcp(void)
{
  struct tcp_pcb *l = listen_on(23);
  check("tcp off: a stranger is let in", syn(WAN, 23) == 'o');
  check("tcp off: no listener: refused", syn(WAN, 99) == 'r');

  rules(1, 0, "", "");
  u32_t n = ns_fw.blocked;
  check("tcp on: a stranger gets no answer", syn(WAN, 23) == 's');
  check("tcp on: counted once, with port and address", ns_fw.blocked == n + 1 && ns_fw.lastPort == 23 &&
        ns_fw.lastAddr == lwip_htonl(WAN) && ns_fw.lastProto == IP_PROTO_TCP);
  check("tcp on: no listener: refused as before", syn(WAN, 99) == 'r' && ns_fw.blocked == n + 1);
  check("tcp on, local off: the LAN gets no answer", syn(LAN, 23) == 's');
  check("tcp on: a SYN in two fragments (8 bytes first)", syn_cut(WAN, 23, 8) == 's');
  tcp_seg_in(WAN, 41000, 23, 5, 5, TCP_ACK, 0);
  check("tcp on: an ACK to the listener is answered (RST)", tx.rst == 1);
  tcp_seg_in(ME, 41001, 23, 5, 0, TCP_SYN, 0);
  check("tcp on: our own address as the sender on the wire: blocked", ns_fw.lastAddr == lwip_htonl(ME));
  n = ns_fw.blocked;
  tcp_seg_in(WAN, 41002, 23, 5, 0, TCP_SYN | TCP_RST, 0);
  check("tcp on: SYN with RST: nothing, and not counted", tx.n == 0 && ns_fw.blocked == n);

  rules(1, 1, "", "");
  check("tcp on, local on: the LAN is let in", syn(LAN, 23) == 'o');
  check("tcp on, local on: a stranger is not", syn(WAN, 23) == 's');
  check("tcp: 192.168.2.x is not local", syn(0xC0A8023CUL, 23) == 's');

  rules(1, 0, "21, 23, 80", "");
  check("tcp on: an allowed port", syn(WAN, 23) == 'o');
  rules(1, 0, "20-30", "");
  check("tcp on: in an allowed range", syn(WAN, 23) == 'o');
  rules(1, 0, "23-23", "");
  check("tcp on: range of one", syn(WAN, 23) == 'o');
  rules(1, 0, "21-22, 24-30", "23");
  check("tcp on: beside the ranges, UDP list does not count", syn(WAN, 23) == 's');

  /* the interface has no address yet / a mask of 0: nobody is local */
  ip4_addr_t a, m, g;
  rules(1, 1, "", "");
  ip4_addr_set_u32(&a, lwip_htonl(ME)); ip4_addr_set_u32(&m, 0); ip4_addr_set_u32(&g, 0);
  netif_set_addr(&nif, &a, &m, &g);
  check("tcp, local on, mask 0.0.0.0: the world is not local", syn(WAN, 23) == 's');
  ip4_addr_set_u32(&m, lwip_htonl(0xFFFF0000UL));
  netif_set_addr(&nif, &a, &m, &g);
  check("tcp: a new mask counts at once", syn(0xC0A8023CUL, 23) == 'o');
  ip4_addr_set_u32(&m, lwip_htonl(0xFFFFFF00UL));
  netif_set_addr(&nif, &a, &m, &g);

  /* a connection that exists lives on when the firewall goes on */
  rules(0, 1, "", "");
  accepts = 0;
  tcp_seg_in(WAN, 42000, 23, 1000, 0, TCP_SYN, 0);
  u32_t iss = tx.seq;
  rules(1, 0, "", "");
  tcp_seg_in(WAN, 42000, 23, 1001, iss + 1, TCP_ACK, 0);
  check("tcp: half open when switched on: completes", accepts == 1);
  tcp_seg_in(WAN, 42000, 23, 1001, iss + 1, TCP_ACK | TCP_FIN, 0);
  check("tcp: and is still served", accepted->state == CLOSE_WAIT);
  tcp_abort(accepted);

  /* our own connection out */
  struct tcp_pcb *c = tcp_new();
  ip_addr_t r;
  ip_addr_set_ip4_u32(&r, lwip_htonl(WAN));
  memset(&tx, 0, sizeof(tx));
  tcp_connect(c, &r, 80, NULL);
  tcp_seg_in(WAN, 80, c->local_port, 7000, tx.seq + 1, TCP_SYN | TCP_ACK, 0);
  check("tcp on: a connection of our own opens", c->state == ESTABLISHED);
  tcp_abort(c);

  /* TIME-WAIT: we close first, the peer comes back from the same port */
  for (int on = 0; on <= 1; on++) {
    u16_t p = (u16_t)(43000 + on);
    rules(0, 0, "", "");
    tcp_seg_in(WAN, p, 23, 1000, 0, TCP_SYN, 0);
    iss = tx.seq;
    tcp_seg_in(WAN, p, 23, 1001, iss + 1, TCP_ACK, 0);
    tcp_close(accepted);
    tcp_seg_in(WAN, p, 23, 1001, iss + 2, TCP_ACK, 0);
    tcp_seg_in(WAN, p, 23, 1001, iss + 2, TCP_ACK | TCP_FIN, 0);
    int tw = 0;
    for (struct tcp_pcb *t = tcp_tw_pcbs; t; t = t->next) tw += t->remote_port == p;
    check("tcp: the connection is in TIME-WAIT", tw == 1);
    rules(on, 0, "", "");
    tcp_seg_in(WAN, p, 23, 90000, 0, TCP_SYN, 0);
    check(on ? "tcp on: the SYN that reopens TIME-WAIT is filtered" : "tcp off: the SYN that reopens TIME-WAIT opens",
          on ? tx.n == 0 : tx.synack == 1);
    if (!on) tcp_seg_in(WAN, p, 23, 90001, tx.seq + 1, TCP_RST | TCP_ACK, 0);
  }
  tcp_close(l);
}

static void test_loop(void)
{
  ip_addr_t a;
  struct tcp_pcb *l = listen_on(2300);
  rules(1, 0, "", "");
  static const u32_t to[] = { LOOP, ME };
  for (int i = 0; i < 2; i++) {
    accepts = 0;
    struct tcp_pcb *c = tcp_new();
    ip_addr_set_ip4_u32(&a, lwip_htonl(to[i]));
    tcp_connect(c, &a, 2300, NULL);
    poll_own();
    poll_own();
    check(i ? "own address: connects with the firewall on" : "127.0.0.1: connects with the firewall on", c->state == ESTABLISHED && accepts == 1);
    tcp_abort(c);
    poll_own();
  }
  /* bound to 127.0.0.1, to our own address */
  accepts = 0;
  struct tcp_pcb *q = tcp_new();
  ip_addr_set_ip4_u32(&a, lwip_htonl(LOOP));
  tcp_bind(q, &a, 0);
  ip_addr_set_ip4_u32(&a, lwip_htonl(ME));
  tcp_connect(q, &a, 2300, NULL);
  for (int i = 0; i < 4; i++) poll_own();
  check("our own address from 127.0.0.1: connects", accepts == 1);
  tcp_abort(q);
  poll_own();
  /* bound to our own address, to 127.0.0.1: the only case in which the source
   * is not the address of the interface it comes in on */
  accepts = 0;
  struct tcp_pcb *b = tcp_new();
  ip_addr_set_ip4_u32(&a, lwip_htonl(ME));
  tcp_bind(b, &a, 0);
  ip_addr_set_ip4_u32(&a, lwip_htonl(LOOP));
  tcp_connect(b, &a, 2300, NULL);
  for (int i = 0; i < 4; i++) poll_own();
  check("127.0.0.1 from our own address: connects", accepts == 1);
  tcp_abort(b);
  poll_own();
  tcp_close(l);
  struct udp_pcb *u = udp_on(2301), *v = udp_on(0);
  for (int i = 0; i < 2; i++) {
    udp_got = 0;
    send_to(v, to[i], 2301);
    poll_own();
    check(i ? "own address: UDP passes" : "127.0.0.1: UDP passes", udp_got == 1);
  }
  udp_remove(u);
  udp_remove(v);
}

static void test_udp(void)
{
  struct udp_pcb *u = udp_on(5000);
  rules(0, 0, "", "");
  check("udp off: a stranger passes", udp(WAN, 53, 5000) == 1);
  check("udp off: no socket: port unreachable", udp(WAN, 53, 5001) == 0 && tx.unreach == 1);
  rules(1, 0, "", "");
  u32_t n = ns_fw.blocked;
  check("udp on: a stranger is blocked, no answer", udp(WAN, 53, 5000) == 0 && tx.n == 0);
  check("udp on: our own address or 127.0.0.1 as the sender on the wire: blocked", udp(ME, 53, 5000) == 0 && udp(LOOP, 53, 5000) == 0);
  n = ns_fw.blocked;
  udp(WAN, 53, 5000);
  check("udp on: counted", ns_fw.blocked == n + 1 && ns_fw.lastProto == IP_PROTO_UDP && ns_fw.lastPort == 5000);
  check("udp on: in two fragments: blocked", udp_in(WAN, 53, ME, 5000, 16) == 0);
  check("udp on: no socket: port unreachable as before", udp(WAN, 53, 5001) == 0 && tx.unreach == 1);
  check("udp on, local off: the LAN is blocked", udp(LAN, 53, 5000) == 0);
  rules(1, 1, "", "");
  check("udp on, local on: the LAN passes, a stranger not", udp(LAN, 53, 5000) == 1 && udp(WAN, 53, 5000) == 0);
  rules(1, 0, "5000", "");
  check("udp on: the TCP list does not count", udp(WAN, 53, 5000) == 0);
  rules(1, 0, "", "4000-6000");
  check("udp on: an allowed port", udp(WAN, 53, 5000) == 1);
  check("udp on: an allowed port, in two fragments", udp_in(WAN, 53, ME, 5000, 16) == 1);

  /* replies */
  rules(1, 0, "", "");
  send_to(u, WAN, 53);
  check("reply: from where we sent", udp(WAN, 53, 5000) == 1);
  /* many of each: a single wrong one mostly falls in another set anyway */
  int pass = 0;
  for (u16_t i = 1; i <= 2000; i++) pass += i != 53 && udp(WAN, i, 5000);
  check("reply: no other port of the same host", pass == 0);
  for (u32_t i = 1; i <= 2000; i++) pass += udp(WAN + i, 53, 5000);
  check("reply: no other host", pass == 0);
  for (u16_t i = 1; i <= 2000; i++) {
    struct udp_pcb *w = udp_on((u16_t)(5000 + i));
    pass += udp(WAN, 53, (u16_t)(5000 + i));
    udp_remove(w);
  }
  check("reply: to no other port of ours", pass == 0);
  now += NS_FW_REPLY_MS - 1;
  check("reply: 1 ms before its time is over", udp(WAN, 53, 5000) == 1);
  now += 1;
  check("reply: time over (what came in did not extend it)", udp(WAN, 53, 5000) == 0);
  send_to(u, WAN, 53);
  now += NS_FW_REPLY_MS - 10;
  send_to(u, WAN, 53);
  now += NS_FW_REPLY_MS - 10;
  check("reply: sending again extends it", udp(WAN, 53, 5000) == 1);
  ns_fw_expire();
  check("expire: keeps what is valid", udp(WAN, 53, 5000) == 1);
  now += 10;
  ns_fw_expire();
  int used = 0;
  for (int s = 0; s < NS_FW_SETS; s++) for (int i = 0; i < NS_FW_WAYS; i++) used += ns_fw.peers[s][i].lport != 0;
  check("expire: frees the rest", used == 0);

  /* an unbound socket gets its port in udp_sendto */
  struct udp_pcb *e = udp_new();
  udp_recv(e, on_udp, NULL);
  send_to(e, WAN, 123);
  check("reply: to a socket that was never bound", e->local_port != 0 && udp(WAN, 123, e->local_port) == 1);
  udp_remove(e);

  /* connected */
  struct udp_pcb *c = udp_new();
  ip_addr_t a;
  ip_addr_set_ip4_u32(&a, lwip_htonl(WAN));
  udp_recv(c, on_udp, NULL);
  udp_connect(c, &a, 123);
  now += 10 * NS_FW_REPLY_MS;
  check("connected: its peer passes, at any time", udp(WAN, 123, c->local_port) == 1);
  check("connected: nobody else", udp(WAN2, 123, c->local_port) == 0 && udp(WAN, 124, c->local_port) == 0);
  udp_remove(c);

  /* broadcast and multicast */
  static const u32_t group[] = { 0xFFFFFFFFUL, 0xC0A801FFUL, 0xEFFFFFFAUL };
  for (int i = 0; i < 3; i++) {
    rules(0, 0, "", "");
    rules(1, 0, "", "");
    check("group: before", udp(LAN, 1900, 5000) == 0);
    send_to(u, group[i], 1900);
    check("group: an answer from the LAN, from any port", udp(LAN, 1900, 5000) == 1 && udp(LAN, 33000, 5000) == 1);
    check("group: not from outside", udp(WAN, 1900, 5000) == 0);
    check("group: not from 0.0.0.0 port 0", udp(0, 0, 5000) == 0);
    now += NS_FW_REPLY_MS;
    check("group: time over", udp(LAN, 1900, 5000) == 0);
  }

  /* a broadcast reaches a connected socket as a copy: by the rules */
  struct udp_pcb *d = udp_new();
  ip_set_option(d, SOF_REUSEADDR | SOF_BROADCAST);
  udp_bind(d, IP_ADDR_ANY, 5000);
  udp_recv(d, on_udp, NULL);
  udp_connect(d, &a, 123);
  check("broadcast, local off: neither socket", udp_in(LAN, 9, 0xC0A801FFUL, 5000, 0) == 0);
  rules(1, 1, "", "");
  check("broadcast, local on: passes", udp_in(LAN, 9, 0xC0A801FFUL, 5000, 0) >= 1);
  udp_remove(d);

  /* the memory is full: the newest always answers */
  rules(0, 0, "", "");
  rules(1, 0, "", "");
  int lost = 0, kept = 0;
  for (u32_t i = 0; i < 2000; i++) {
    now++;
    send_to(u, 0x0A000000UL + i * 259, (u16_t)(27000 + i % 7));
    lost += udp(0x0A000000UL + i * 259, (u16_t)(27000 + i % 7), 5000) != 1;
  }
  check("full: the last one sent to always answers", lost == 0);
  for (u32_t i = 0; i < 2000; i++) kept += udp(0x0A000000UL + i * 259, (u16_t)(27000 + i % 7), 5000);
  check("full: as many as there are slots, not more", kept > 200 && kept <= NS_FW_SETS * NS_FW_WAYS);
  printf("        (2000 hosts asked, %d of them can still answer)\n", kept);
  static const u32_t step[] = { 1, 256, 257, 65536, 65537, 16843009 };
  for (int k = 0; k < 6; k++) { /* 100 hosts at once, addresses with a pattern */
    rules(0, 0, "", "");
    rules(1, 0, "", "");
    lost = 0;
    for (u32_t i = 1; i <= 100; i++) send_to(u, 0x50000000UL + i * step[k], 27960);
    for (u32_t i = 1; i <= 100; i++) lost += udp(0x50000000UL + i * step[k], 27960, 5000) != 1;
    printf("        (100 hosts asked at once, %lu apart: %d answers lost)\n", (unsigned long)step[k], lost);
    check("100 hosts at once: at most 10 answers lost", lost <= 10);
  }

  /* off and on again: the memory starts empty; on to on keeps it */
  send_to(u, WAN, 53);
  rules(1, 0, "1", "1");
  check("new rules while on: replies go on", udp(WAN, 53, 5000) == 1);
  rules(0, 0, "", "");
  rules(1, 0, "", "");
  check("off and on: forgotten", udp(WAN, 53, 5000) == 0);
  udp_remove(u);
}

static void test_ping(void)
{
  u8_t b[16];
  memset(b, 0, sizeof(b));
  b[0] = ICMP_ECHO;
  struct icmp_echo_hdr *h = (struct icmp_echo_hdr *)b;
  h->chksum = inet_chksum(b, sizeof(b));
  rules(1, 0, "", "");
  ip_in(IP_PROTO_ICMP, WAN, ME, b, sizeof(b), 0);
  check("ping on: answered", tx.echo == 1);
}

int main(void)
{
  setvbuf(stdout, NULL, _IONBF, 0);
  lwip_init();
  ip4_addr_t a, m, g;
  ip4_addr_set_u32(&a, lwip_htonl(ME));
  ip4_addr_set_u32(&m, lwip_htonl(0xFFFFFF00UL));
  ip4_addr_set_u32(&g, lwip_htonl(0xC0A80101UL));
  netif_add(&nif, &a, &m, &g, NULL, nif_init, ip_input);
  netif_set_default(&nif);
  ns_fw_reset();
  test_ports();
  test_tcp();
  test_loop();
  test_udp();
  test_ping();
  printf("%d checks, %d failed\n", checks, failed);
  return failed != 0;
}
