#ifndef AOK_LWIPOPTS_H
#define AOK_LWIPOPTS_H

// lwIP as fs/net_stack.c uses it: its raw calls alone, under one lock of ours,
// with memory from malloc and the clock run by our own thread.

#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_TIMERS 1
#define LWIP_TIMERS_CUSTOM 1
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_STATS 0

#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_ALIGNMENT 8
#define PBUF_POOL_BUFSIZE 2048

#define LWIP_IPV4 1
#define LWIP_IPV6 1
#define LWIP_ARP 1
#define LWIP_ETHERNET 1
#define LWIP_ICMP 1
#define LWIP_ICMP6 1
#define LWIP_RAW 1
#define LWIP_UDP 1
#define LWIP_TCP 1
#define LWIP_DNS 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_ACD 0
#define LWIP_IGMP 0
#define LWIP_IPV6_MLD 0
#define LWIP_IPV6_DHCP6 0
// Addresses and routes are fs/net_vif.c's, and so are the ways to the next hop.
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_IPV6_NUM_ADDRESSES 16
#define IP_FORWARD 0
#define LWIP_IPV6_FORWARD 0

#define IP_REASSEMBLY 1
#define IP_FRAG 1
#define IP_REASS_MAX_PBUFS 256
#define LWIP_IPV6_REASS 1
#define LWIP_IPV6_FRAG 1
#define IPV6_FRAG_COPYHEADER 1      // two 64-bit pointers do not fit in a fragment header
#define ARP_TABLE_SIZE 64
#define ARP_QUEUEING 1
#define ETHARP_SUPPORT_STATIC_ENTRIES 1
#define ETHARP_TABLE_MATCH_NETIF 1

// A tun's packets may be as large as IP allows, and pasta's are.
#define TCP_MSS 65480
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 4
#define TCP_WND (768 * 1024)
#define TCP_SND_BUF (768 * 1024)
#define TCP_SND_QUEUELEN 1024
// (The checks this turns off are for the low-water marks of lwIP's own sockets,
// which are not built.)
#define LWIP_DISABLE_TCP_SANITY_CHECKS 1
#define TCP_OVERSIZE 1460
#define TCP_QUEUE_OOSEQ 1
#define TCP_MSL 30000UL
#define LWIP_TCP_TIMESTAMPS 0
#define LWIP_TCP_SACK_OUT 1
#define TCP_LISTEN_BACKLOG 0
#define SO_REUSE 1
#define LWIP_TCP_KEEPALIVE 1
#define MEMP_NUM_TCP_SEG 1024

#define LWIP_CHKSUM_ALGORITHM 3
#define LWIP_HAVE_LOOPIF 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_NETIF_HWADDRHINT 0
#define LWIP_NETIF_TX_SINGLE_PBUF 0
#define LWIP_CHECKSUM_ON_COPY 0

// An answer with no connection of its own to go by (a reset, an ICMP error)
// leaves by the interface its question came in at. And whoever hands etharp a
// destination has looked up the next hop already.
struct netif;
struct netif *net_stack_answer_netif(void);
#define LWIP_HOOK_IP4_ROUTE_SRC(src, dest) net_stack_answer_netif()
#define LWIP_HOOK_IP6_ROUTE(src, dest) net_stack_answer_netif()
#define LWIP_HOOK_ETHARP_GET_GW(netif, dest) (dest)
// A machine with no address yet sends from 0.0.0.0, and an interface with none hears
// it: which packets those are is for fs/net_stack.c to say (source_valid, link_for).
#define LWIP_IP_ACCEPT_UDP_PORT(port) 1
#define LWIP_HOOK_TCP_ISN(local_ip, local_port, remote_ip, remote_port) net_stack_random()

#endif
