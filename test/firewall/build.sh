#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
# Build and run the firewall test (host gcc, ASAN + UBSAN) against ../../lwip,
# then against deliberately broken copies of the code: each must FAIL.
set -e
HERE=$(dirname "$(readlink -f "$0")")
TOP=$(readlink -f "$HERE/../..")
LWIP=$TOP/lwip
OUT=${OUT:-$(mktemp -d)}
C=$LWIP/src/core
SRCS="$C/init.c $C/def.c $C/mem.c $C/memp.c $C/netif.c $C/pbuf.c $C/stats.c $C/inet_chksum.c $C/ip.c
 $C/raw.c $C/udp.c $C/tcp.c $C/tcp_in.c $C/tcp_out.c
 $C/ipv4/ip4.c $C/ipv4/ip4_addr.c $C/ipv4/ip4_frag.c $C/ipv4/icmp.c"
build() { # out, dir with the (broken) copies
  gcc -O1 -g -fsanitize=address,undefined -fno-sanitize=alignment -fno-omit-frame-pointer \
    -Wall -Wextra -Wno-unused-parameter -I"$2" -I"$HERE" -I"$TOP/test/fuzz/shim" \
    -I"$LWIP/src/include" $SRCS "$2/netstack_fw.c" "$HERE/fw_test.c" -o "$1"
}
copy() { mkdir -p "$1"; cp "$TOP/port/amiga/netstack_fw.c" "$TOP/port/amiga/include/netstack_fw.h" \
  "$TOP/port/amiga/include/netstack_lwiphooks.h" "$TOP/include/fw_ports.h" "$1/"; }

copy "$OUT/good"
build "$OUT/fw_test" "$OUT/good"
"$OUT/fw_test"

n=0
mutant() { # what, file, sed expression
  n=$((n + 1)); d=$OUT/m$n
  copy "$d"
  sed -i "$3" "$d/$2"
  if cmp -s "$d/$2" "$OUT/good/$2"; then echo "MUTANT NOT MADE: $1"; exit 1; fi
  build "$d/t" "$d" 2>"$d/log" || { echo "MUTANT DOES NOT BUILD: $1"; cat "$d/log"; exit 1; }
  if "$d/t" >"$d/out" 2>&1; then echo "NOT CAUGHT: $1"; exit 1; fi
  echo "caught: $1 ($(grep -c FAILED "$d/out") checks)"
}
mutant "TCP hook never asks"                netstack_lwiphooks.h 's/(pcb)->state == LISTEN/0/'
mutant "TCP hook asks with any segment"     netstack_fw.c 's/(flags & (TCP_SYN | TCP_ACK | TCP_RST)) != TCP_SYN/0/'
mutant "local network with mask 0"          netstack_fw.c 's/ && mask != 0//'
mutant "local network always allowed"       netstack_fw.c 's/ns_fw.rules.local && ns_fw_in_subnet/ns_fw_in_subnet/'
mutant "our own packets not let in"         netstack_fw.c 's/if (ns_fw.looped)/if (0)/'
mutant "own packets known by their source"  netstack_fw.c 's/if (ns_fw.looped)/if (src == ip4_addr_get_u32(netif_ip4_addr(inp)))/'
mutant "end of a range excluded"            netstack_fw.c 's/lport <= r->to/lport < r->to/'
mutant "UDP reply: remote port ignored"     netstack_fw.c 's/ && e->rport == rport)/)/'
mutant "UDP reply: remote host ignored"     netstack_fw.c 's/ && e->remote == remote//'
mutant "UDP reply: our port ignored"        netstack_fw.c 's/e->lport == lport && e->remote/e->lport \&\& e->remote/'
mutant "UDP reply never ends"               netstack_fw.c 's/return (u32_t)(now - e->stamp) < NS_FW_REPLY_MS/return 1/'
mutant "UDP reply: time compared signed"    netstack_fw.c 's/return (u32_t)(now - e->stamp) < NS_FW_REPLY_MS/return now < e->stamp + NS_FW_REPLY_MS/'
mutant "0.0.0.0 port 0 taken for a group"   netstack_fw.c 's/if (src != 0 && ns_fw_is_peer/if (ns_fw_is_peer/'
mutant "group answers from everywhere"      netstack_fw.c 's/if (ns_fw_in_subnet(src, ip_current_input_netif()) &&/if (/'
mutant "connected: peer not compared"       netstack_fw.c 's/pcb->remote_port == port &&/1 \&\&/;s/ip_addr_eq(&pcb->remote_ip, addr))/1)/'
mutant "memory kept over off and on"        netstack_fw.c 's/if (!ns_fw.rules.on)/if (0)/'
mutant "a port above 65535 wraps"           fw_ports.h 's/v = 65536UL/v \&= 65535UL/'
mutant "a hash that folds the halves"       netstack_fw.c 's/u32_t h = \(.*\) \* 0x9E3779B1UL;/u32_t h = \1; h ^= h >> 16; h ^= h >> 8; h <<= 26;/'
mutant "reversed range accepted"            fw_ports.h 's/ && a <= b//'
echo "$n broken copies, all caught"
