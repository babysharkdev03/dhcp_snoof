#include <pcap.h>
#include <iostream>
#include <string>
#include <vector>
#include <memory>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <fstream>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <time.h>

#define DHCP_MAGIC_COOKIE 0x63825363

// Forward declarations
class NetworkHeaders;
class DHCPParser;
class PacketCapture;
class Logger;

/* Packed structs for network headers */
struct __attribute__((packed)) EthernetHeader {
    uint8_t dst[6];
    uint8_t src[6]; 
    uint16_t ethertype;
};

struct __attribute__((packed)) BootpHeader {
    uint8_t op, htype, hlen, hops;
    uint32_t xid;
    uint16_t secs, flags;
    uint32_t ciaddr, yiaddr, siaddr, giaddr;
    uint8_t chaddr[16];
    uint8_t sname[64];
    uint8_t file[128];
};

// DHCP packet data structure
class DHCPPacket {
public:
    // Ethernet layer
    std::string eth_src, eth_dst;
    
    // IP layer  
    std::string ip_src, ip_dst;
    
    // UDP layer
    uint16_t udp_sport, udp_dport;
    
    // DHCP layer
    std::string dhcp_type;
    uint32_t xid;
    std::string ciaddr, yiaddr, siaddr, giaddr;
    std::string chaddr;
    std::string hostname;
    std::string routers;
    std::string dns_servers;
    uint32_t lease_time;
    std::string options_summary;
    
    // Metadata
    std::string timestamp;
    std::string interface;
    
    DHCPPacket() : udp_sport(0), udp_dport(0), xid(0), lease_time(0) {}
    
    std::string toJSON() const {
        std::ostringstream json;
        json << "{"
             << "\"ts\":\"" << timestamp << "\","
             << "\"iface\":\"" << interface << "\","
             << "\"eth_src\":\"" << eth_src << "\","
             << "\"eth_dst\":\"" << eth_dst << "\","
             << "\"ip_src\":\"" << ip_src << "\","
             << "\"ip_dst\":\"" << ip_dst << "\","
             << "\"udp_sport\":" << udp_sport << ","
             << "\"udp_dport\":" << udp_dport << ","
             << "\"dhcp\":{"
             << "\"type\":\"" << dhcp_type << "\","
             << "\"xid\":\"0x" << std::hex << xid << std::dec << "\","
             << "\"ciaddr\":\"" << ciaddr << "\","
             << "\"yiaddr\":\"" << yiaddr << "\","
             << "\"siaddr\":\"" << siaddr << "\","
             << "\"giaddr\":\"" << giaddr << "\","
             << "\"chaddr\":\"" << chaddr << "\","
             << "\"hostname\":\"" << hostname << "\","
             << "\"routers\":\"" << routers << "\","
             << "\"dns\":\"" << dns_servers << "\","
             << "\"lease\":" << lease_time << ","
             << "\"options\":\"" << options_summary << "\""
             << "}}";
        return json.str();
    }
};

// Utility class for network operations
class NetworkUtils {
public:
    static std::string macToString(const uint8_t* mac) {
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (int i = 0; i < 6; ++i) {
            if (i > 0) oss << ":";
            oss << std::setw(2) << static_cast<unsigned>(mac[i]);
        }
        return oss.str();
    }
    
    static std::string ipToString(uint32_t ip) {
        struct in_addr addr;
        addr.s_addr = ip;
        char buf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &addr, buf, sizeof(buf));
        return std::string(buf);
    }
    
    static std::string getCurrentTimestamp() {
        time_t tt = time(nullptr);
        struct tm tm;
        localtime_r(&tt, &tm);
        char buf[64];
        strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
        return std::string(buf);
    }
};

// DHCP options parser
class DHCPOptionsParser {
private:
    struct DHCPFields {
        int msg_type = -1;
        std::string hostname;
        std::vector<std::string> routers;
        std::vector<std::string> dns_servers;
        uint32_t lease_time = 0;
    };
    
public:
    static std::string dhcpTypeToString(int type) {
        switch(type) {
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
    
    static DHCPFields parseOptions(const uint8_t* options, int length, std::string& summary) {
        DHCPFields fields;
        std::ostringstream summaryStream;
        bool first = true;
        
        for (int i = 0; i < length; ) {
            uint8_t code = options[i++];
            
            if (code == 0xff) break; // End option
            if (code == 0x00) continue; // Pad option
            if (i >= length) break;
            
            uint8_t optLen = options[i++];
            if (i + optLen > length) break;
            
            // Add to summary
            if (!first) summaryStream << ",";
            summaryStream << static_cast<unsigned>(code) << "(" << static_cast<unsigned>(optLen) << ")";
            first = false;
            
            switch (code) {
                case 53: // DHCP Message Type
                    if (optLen == 1) {
                        fields.msg_type = options[i];
                    }
                    break;
                    
                case 12: // Hostname
                {
                    size_t copyLen = std::min(static_cast<size_t>(optLen), static_cast<size_t>(255));
                    fields.hostname = std::string(reinterpret_cast<const char*>(&options[i]), copyLen);
                    break;
                }
                
                case 3: // Routers
                    for (int off = 0; off + 3 < optLen; off += 4) {
                        struct in_addr addr;
                        memcpy(&addr, &options[i + off], 4);
                        char buf[INET_ADDRSTRLEN];
                        inet_ntop(AF_INET, &addr, buf, sizeof(buf));
                        fields.routers.push_back(std::string(buf));
                    }
                    break;
                    
                case 6: // DNS Servers
                    for (int off = 0; off + 3 < optLen; off += 4) {
                        struct in_addr addr;
                        memcpy(&addr, &options[i + off], 4);
                        char buf[INET_ADDRSTRLEN];
                        inet_ntop(AF_INET, &addr, buf, sizeof(buf));
                        fields.dns_servers.push_back(std::string(buf));
                    }
                    break;
                    
                case 51: // Lease Time
                    if (optLen == 4) {
                        uint32_t lease;
                        memcpy(&lease, &options[i], 4);
                        fields.lease_time = ntohl(lease);
                    }
                    break;
            }
            
            i += optLen;
        }
        
        summary = summaryStream.str();
        return fields;
    }
    
    static std::string joinStrings(const std::vector<std::string>& strings, const std::string& delimiter) {
        std::ostringstream oss;
        for (size_t i = 0; i < strings.size(); ++i) {
            if (i > 0) oss << delimiter;
            oss << strings[i];
        }
        return oss.str();
    }
};

// Logger class for output management
class Logger {
private:
    std::unique_ptr<std::ofstream> logFile;
    bool useFile;
    
public:
    Logger() : useFile(false) {}
    
    bool setLogFile(const std::string& filename) {
        logFile = std::make_unique<std::ofstream>(filename, std::ios::app);
        if (logFile->is_open()) {
            useFile = true;
            return true;
        }
        return false;
    }
    
    void log(const std::string& message) {
        if (useFile && logFile) {
            *logFile << message << std::endl;
            logFile->flush();
        } else {
            std::cout << message << std::endl;
            std::cout.flush();
        }
    }
    
    void logInfo(const std::string& message) {
        std::cerr << "[dhcp-snoop] " << message << std::endl;
    }
};

// Main packet capture and processing class
class DHCPAnalyzer {
private:
    std::string interface;
    std::unique_ptr<Logger> logger;
    pcap_t* pcapHandle;
    
    static void packetHandler(u_char* userData, const struct pcap_pkthdr* header, const u_char* packet) {
        DHCPAnalyzer* analyzer = reinterpret_cast<DHCPAnalyzer*>(userData);
        analyzer->processPacket(header, packet);
    }
    
    void processPacket(const struct pcap_pkthdr* header, const u_char* rawPacket) {
        // Check minimum packet size
        if (header->caplen < sizeof(EthernetHeader)) return;
        
        const EthernetHeader* eth = reinterpret_cast<const EthernetHeader*>(rawPacket);
        uint16_t etherType = ntohs(eth->ethertype);
        
        // Only process IPv4 packets
        if (etherType != 0x0800) return;
        
        const uint8_t* ipStart = rawPacket + sizeof(EthernetHeader);
        if (ipStart + sizeof(struct ip) > rawPacket + header->caplen) return;
        
        const struct ip* ipHeader = reinterpret_cast<const struct ip*>(ipStart);
        int ipHeaderLen = ipHeader->ip_hl * 4;
        
        if (ipHeaderLen < 20) return;
        if (ipStart + ipHeaderLen + sizeof(struct udphdr) > rawPacket + header->caplen) return;
        
        // Only process UDP packets
        if (ipHeader->ip_p != IPPROTO_UDP) return;
        
        const struct udphdr* udpHeader = reinterpret_cast<const struct udphdr*>(ipStart + ipHeaderLen);
        uint16_t srcPort = ntohs(udpHeader->uh_sport);
        uint16_t dstPort = ntohs(udpHeader->uh_dport);
        
        // Check if it's DHCP traffic (ports 67/68)
        if (!((srcPort == 67 || srcPort == 68) && (dstPort == 67 || dstPort == 68))) return;
        
        const uint8_t* dhcpStart = reinterpret_cast<const uint8_t*>(udpHeader) + sizeof(struct udphdr);
        if (dhcpStart + sizeof(BootpHeader) + 4 > rawPacket + header->caplen) return;
        
        const BootpHeader* bootpHeader = reinterpret_cast<const BootpHeader*>(dhcpStart);
        
        // Verify DHCP magic cookie
        const uint8_t* magicCookie = dhcpStart + sizeof(BootpHeader);
        uint32_t magic;
        memcpy(&magic, magicCookie, 4);
        magic = ntohl(magic);
        
        if (magic != DHCP_MAGIC_COOKIE) return;
        
        // Parse DHCP packet
        DHCPPacket dhcpPacket;
        populateDHCPPacket(dhcpPacket, eth, ipHeader, udpHeader, bootpHeader, magicCookie + 4, 
                          static_cast<int>((rawPacket + header->caplen) - (magicCookie + 4)));
        
        // Log the packet
        logger->log(dhcpPacket.toJSON());
    }
    
    void populateDHCPPacket(DHCPPacket& packet, const EthernetHeader* eth, const struct ip* ip, 
                           const struct udphdr* udp, const BootpHeader* bootp, 
                           const uint8_t* options, int optionsLen) {
        // Ethernet layer
        packet.eth_src = NetworkUtils::macToString(eth->src);
        packet.eth_dst = NetworkUtils::macToString(eth->dst);
        
        // IP layer
        packet.ip_src = NetworkUtils::ipToString(ip->ip_src.s_addr);
        packet.ip_dst = NetworkUtils::ipToString(ip->ip_dst.s_addr);
        
        // UDP layer
        packet.udp_sport = ntohs(udp->uh_sport);
        packet.udp_dport = ntohs(udp->uh_dport);
        
        // DHCP layer
        packet.xid = ntohl(bootp->xid);
        packet.ciaddr = NetworkUtils::ipToString(bootp->ciaddr);
        packet.yiaddr = NetworkUtils::ipToString(bootp->yiaddr);
        packet.siaddr = NetworkUtils::ipToString(bootp->siaddr);
        packet.giaddr = NetworkUtils::ipToString(bootp->giaddr);
        packet.chaddr = NetworkUtils::macToString(bootp->chaddr);
        
        // Parse DHCP options
        auto fields = DHCPOptionsParser::parseOptions(options, optionsLen, packet.options_summary);
        packet.dhcp_type = DHCPOptionsParser::dhcpTypeToString(fields.msg_type);
        packet.hostname = fields.hostname;
        packet.routers = DHCPOptionsParser::joinStrings(fields.routers, ",");
        packet.dns_servers = DHCPOptionsParser::joinStrings(fields.dns_servers, ",");
        packet.lease_time = fields.lease_time;
        
        // Metadata
        packet.timestamp = NetworkUtils::getCurrentTimestamp();
        packet.interface = interface;
    }
    
public:
    DHCPAnalyzer(const std::string& iface) : interface(iface), pcapHandle(nullptr) {
        logger = std::make_unique<Logger>();
    }
    
    ~DHCPAnalyzer() {
        if (pcapHandle) {
            pcap_close(pcapHandle);
        }
    }
    
    bool setLogFile(const std::string& filename) {
        return logger->setLogFile(filename);
    }
    
    bool initialize() {
        char errorBuffer[PCAP_ERRBUF_SIZE];
        
        pcapHandle = pcap_open_live(interface.c_str(), BUFSIZ, 1, 1000, errorBuffer);
        if (!pcapHandle) {
            std::cerr << "pcap_open_live(" << interface << "): " << errorBuffer << std::endl;
            return false;
        }
        
        struct bpf_program filter;
        const char* filterExpression = "udp and (port 67 or port 68)";
        
        if (pcap_compile(pcapHandle, &filter, filterExpression, 0, PCAP_NETMASK_UNKNOWN) == -1) {
            std::cerr << "pcap_compile(" << interface << "): " << pcap_geterr(pcapHandle) << std::endl;
            return false;
        }
        
        if (pcap_setfilter(pcapHandle, &filter) == -1) {
            std::cerr << "pcap_setfilter(" << interface << "): " << pcap_geterr(pcapHandle) << std::endl;
            pcap_freecode(&filter);
            return false;
        }
        
        pcap_freecode(&filter);
        
        logger->logInfo("capturing on " + interface + " (filter: " + filterExpression + ")");
        return true;
    }
    
    int run() {
        if (!pcapHandle) {
            std::cerr << "Analyzer not initialized!" << std::endl;
            return 1;
        }
        
        int result = pcap_loop(pcapHandle, 0, packetHandler, reinterpret_cast<u_char*>(this));
        
        if (result == -1) {
            std::cerr << "pcap_loop error: " << pcap_geterr(pcapHandle) << std::endl;
            return 1;
        }
        
        return 0;
    }
};

// Application class
class DHCPSnifferApp {
private:
    std::string interface;
    std::string logFile;
    
    void printUsage(const char* programName) {
        std::cerr << "Usage: " << programName << " -i <interface> [-f <logfile>]" << std::endl;
    }
    
public:
    DHCPSnifferApp() : interface("eth0") {} // Default to eth0 for BBB
    
    bool parseArguments(int argc, char** argv) {
        int opt;
        while ((opt = getopt(argc, argv, "i:f:h")) != -1) {
            switch (opt) {
                case 'i':
                    interface = optarg;
                    break;
                case 'f':
                    logFile = optarg;
                    break;
                case 'h':
                default:
                    printUsage(argv[0]);
                    return false;
            }
        }
        return true;
    }
    
    int run() {
        auto analyzer = std::make_unique<DHCPAnalyzer>(interface);
        
        if (!logFile.empty()) {
            if (!analyzer->setLogFile(logFile)) {
                std::cerr << "Failed to open log file: " << logFile << std::endl;
                return 1;
            }
        }
        
        if (!analyzer->initialize()) {
            return 1;
        }
        
        return analyzer->run();
    }
};

int main(int argc, char** argv) {
    DHCPSnifferApp app;
    
    if (!app.parseArguments(argc, argv)) {
        return 1;
    }
    
    return app.run();
}