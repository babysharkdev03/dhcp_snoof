#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <time.h>

#define DHCP_MAGIC_COOKIE 0x63825363

/* Ethernet header */
struct eth_hdr { uint8_t dst[6]; uint8_t src[6]; uint16_t ethertype; } __attribute__((packed));

/* BOOTP/DHCP fixed header (236 bytes) */
struct bootp_hdr {
    uint8_t op, htype, hlen, hops;
    uint32_t xid;
    uint16_t secs, flags;
    uint32_t ciaddr, yiaddr, siaddr, giaddr;
    uint8_t chaddr[16];
    uint8_t sname[64];
    uint8_t file[128];
    /* then: 4B magic cookie + options */
} __attribute__((packed));

static const char* dhcp_type_to_str(int t){
    switch(t){
        case 1: return "Discover";
        case 2: return "Offer";
        case 3: return "Request";
        case 4: return "Decline";
        case 5: return "ACK";
        case 6: return "NAK";
        case 7: return "Release";
        case 8: return "Inform";
        default: return "Other";
    }
}

static void mac_to_str(const uint8_t *m, char *out){
    sprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]);
}

struct dhcp_fields {
    int msg_type;                 // option 53
    char hostname[256];           // option 12
    char routers[512];            // option 3 (comma-separated)
    char dns[512];                // option 6 (comma-separated)
    uint32_t lease_time;          // option 51
};

static void parse_dhcp_options(const uint8_t *opt, int len, struct dhcp_fields *out, char *opts_s, size_t opts_s_sz){
    size_t cursor = 0;
    memset(out, 0, sizeof(*out));
    out->msg_type = -1;

    for(int i=0; i < len;){
        uint8_t code = opt[i++];
        if(code == 0xff) { // end
            break;
        } else if(code == 0x00) { // pad
            continue;
        }
        if(i >= len) break;
        uint8_t olen = opt[i++];
        if(i + olen > len) break; // malformed

        // append summary "code(len)" to opts_s
        int w = snprintf(opts_s + cursor, (cursor < opts_s_sz)? opts_s_sz - cursor : 0, "%s%u(%u)", (cursor?",":""), code, olen);
        if(cursor < opts_s_sz) cursor += (size_t) (w>0? w:0);

        switch(code){
            case 53: // DHCP Message Type
                if(olen==1) out->msg_type = opt[i];
                break;
            case 12: // Hostname (string)
            {
                size_t cpy = (olen < sizeof(out->hostname)-1)? olen : sizeof(out->hostname)-1;
                memcpy(out->hostname, opt+i, cpy); out->hostname[cpy]='\0';
                break;
            }
            case 3: // Routers (list of IPv4)
            {
                out->routers[0]='\0';
                for(int off=0; off+3 < olen; off+=4){
                    struct in_addr a; memcpy(&a, opt+i+off, 4);
                    char buf[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &a, buf, sizeof(buf));
                    if(strlen(out->routers)) strncat(out->routers, ",", sizeof(out->routers)-1);
                    strncat(out->routers, buf, sizeof(out->routers)-1);
                }
                break;
            }
            case 6: // DNS (list of IPv4)
            {
                out->dns[0]='\0';
                for(int off=0; off+3 < olen; off+=4){
                    struct in_addr a; memcpy(&a, opt+i+off, 4);
                    char buf[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &a, buf, sizeof(buf));
                    if(strlen(out->dns)) strncat(out->dns, ",", sizeof(out->dns)-1);
                    strncat(out->dns, buf, sizeof(out->dns)-1);
                }
                break;
            }
            case 51: // Lease time (u32)
                if(olen==4){ uint32_t v; memcpy(&v, opt+i, 4); out->lease_time = ntohl(v);} break;
            default: break; // keep summarized only
        }
        i += olen;
    }
}

struct cap_ctx { const char *iface; pcap_t *pcap; };

static void handle_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes){
    struct cap_ctx *ctx = (struct cap_ctx*)user;
    const char *iface = ctx->iface;

    if(h->caplen < sizeof(struct eth_hdr)) return;
    const struct eth_hdr *eth = (const struct eth_hdr*)bytes;
    uint16_t et = ntohs(eth->ethertype);
    if(et != 0x0800) return; // IPv4 only

    const uint8_t *p = bytes + sizeof(struct eth_hdr);
    if(p + sizeof(struct ip) > bytes + h->caplen) return;
    const struct ip *ip = (const struct ip*)p;
    int ihl = ip->ip_hl * 4;
    if(ihl < 20) return;
    if(p + ihl + sizeof(struct udphdr) > bytes + h->caplen) return;

    if(ip->ip_p != IPPROTO_UDP) return;

    const struct udphdr *udp = (const struct udphdr*)(p + ihl);
    uint16_t sport = ntohs(udp->uh_sport);
    uint16_t dport = ntohs(udp->uh_dport);
    if(!((sport==67 || sport==68) && (dport==67 || dport==68))) return; // not DHCP

    const uint8_t *pl = (const uint8_t*)udp + sizeof(struct udphdr);
    if(pl + sizeof(struct bootp_hdr) + 4 > bytes + h->caplen) return;

    const struct bootp_hdr *b = (const struct bootp_hdr*)pl;

    // sanity: magic cookie
    const uint8_t *cookie = pl + sizeof(struct bootp_hdr);
    uint32_t magic; memcpy(&magic, cookie, 4); magic = ntohl(magic);
    if(magic != DHCP_MAGIC_COOKIE) return;

    const uint8_t *opts = cookie + 4;
    int opt_len = (int)((bytes + h->caplen) - opts);

    // extract fields
    char smac[18], dmac[18]; mac_to_str(eth->src, smac); mac_to_str(eth->dst, dmac);
    char sip[INET_ADDRSTRLEN], dip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->ip_src, sip, sizeof(sip));
    inet_ntop(AF_INET, &ip->ip_dst, dip, sizeof(dip));

    char chaddr[18]; mac_to_str(b->chaddr, chaddr);

    struct in_addr ci={b->ciaddr}, yi={b->yiaddr}, si={b->siaddr}, gi={b->giaddr};
    char ci_s[INET_ADDRSTRLEN], yi_s[INET_ADDRSTRLEN], si_s[INET_ADDRSTRLEN], gi_s[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ci, ci_s, sizeof(ci_s));
    inet_ntop(AF_INET, &yi, yi_s, sizeof(yi_s));
    inet_ntop(AF_INET, &si, si_s, sizeof(si_s));
    inet_ntop(AF_INET, &gi, gi_s, sizeof(gi_s));

    struct dhcp_fields f; char opts_summary[1024];
    parse_dhcp_options(opts, opt_len, &f, opts_summary, sizeof(opts_summary));

    // timestamp
    char tbuf[64];
    time_t tt = time(NULL); struct tm tm; localtime_r(&tt, &tm);
    strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &tm);

    // JSON line log (safe strings)
    printf("{\"ts\":\"%s\",\"iface\":\"%s\",\"eth_src\":\"%s\",\"eth_dst\":\"%s\",\"ip_src\":\"%s\",\"ip_dst\":\"%s\",\"udp_sport\":%u,\"udp_dport\":%u,\"dhcp\":{\"type\":\"%s\",\"xid\":\"0x%08x\",\"ciaddr\":\"%s\",\"yiaddr\":\"%s\",\"siaddr\":\"%s\",\"giaddr\":\"%s\",\"chaddr\":\"%s\",\"hostname\":\"%s\",\"routers\":\"%s\",\"dns\":\"%s\",\"lease\":%u,\"options\":\"%s\"}}\n",
        tbuf, iface, smac, dmac, sip, dip, sport, dport,
        dhcp_type_to_str(f.msg_type), ntohl(b->xid), ci_s, yi_s, si_s, gi_s, chaddr,
        f.hostname[0]?f.hostname:"", f.routers, f.dns, f.lease_time, opts_summary);
    fflush(stdout);
}

static int run_on_iface(const char *dev){
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *h = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if(!h){ fprintf(stderr, "pcap_open_live(%s): %s\n", dev, errbuf); return 1; }

    struct bpf_program fp; const char *filter = "udp and (port 67 or port 68)";
    if(pcap_compile(h, &fp, filter, 0, PCAP_NETMASK_UNKNOWN) == -1){
        fprintf(stderr, "pcap_compile(%s): %s\n", dev, pcap_geterr(h)); pcap_close(h); return 1;
    }
    if(pcap_setfilter(h, &fp) == -1){
        fprintf(stderr, "pcap_setfilter(%s): %s\n", dev, pcap_geterr(h)); pcap_freecode(&fp); pcap_close(h); return 1;
    }
    pcap_freecode(&fp);

    struct cap_ctx ctx = { .iface = dev, .pcap = h };
    printf("[dhcp-snoop] capturing on %s (filter: %s)\n", dev, filter);
    fflush(stdout);
    int r = pcap_loop(h, 0, handle_packet, (u_char*)&ctx);
    if(r == -1) fprintf(stderr, "pcap_loop error: %s\n", pcap_geterr(h));
    pcap_close(h);
    return (r==-1)?1:0;
}

static void usage(const char *argv0){
    fprintf(stderr, "Usage: %s -i <iface> [-f <logfile>]\n", argv0);
}

int main(int argc, char **argv){
    const char *iface = "br-lan"; // default on OpenWrt; change to eth2 for your BBB
    const char *logfile = NULL;

    int opt; while((opt = getopt(argc, argv, "i:f:h")) != -1){
        if(opt=='i') iface = optarg; else if(opt=='f') logfile = optarg; else { usage(argv[0]); return 1; }
    }

    if(logfile){
        FILE *fp = freopen(logfile, "a", stdout);
        if(!fp){ perror("freopen"); return 1; }
        setvbuf(stdout, NULL, _IOLBF, 0); // line-buffered
    }

    return run_on_iface(iface);
}
