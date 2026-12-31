#include "osf_udp_endpoint.hpp"

#include <cassert>
#include <cstdio>
#include <vector>

static std::vector<uint8_t> build_xor_stun_v6(
    const uint8_t tx[12],
    const in6_addr& addr,
    uint16_t port
) {
    std::vector<uint8_t> pkt(20 + 4 + 20, 0);
    pkt[0] = 0x01;
    pkt[1] = 0x01;
    pkt[2] = 0x00;
    pkt[3] = 24;
    pkt[4] = 0x21;
    pkt[5] = 0x12;
    pkt[6] = 0xA4;
    pkt[7] = 0x42;
    std::memcpy(&pkt[8], tx, 12);

    pkt[20] = 0x00;
    pkt[21] = 0x20; // XOR-MAPPED-ADDRESS
    pkt[22] = 0x00;
    pkt[23] = 20;
    pkt[24] = 0x00;
    pkt[25] = 0x02; // IPv6
    uint16_t xport = static_cast<uint16_t>(port ^ 0x2112);
    pkt[26] = static_cast<uint8_t>(xport >> 8);
    pkt[27] = static_cast<uint8_t>(xport & 0xFF);
    const uint8_t* raw = reinterpret_cast<const uint8_t*>(&addr);
    const uint8_t cookie[4] = {0x21, 0x12, 0xA4, 0x42};
    for (int i = 0; i < 4; ++i) pkt[28 + i] = raw[i] ^ cookie[i];
    for (int i = 0; i < 12; ++i) pkt[32 + i] = raw[4 + i] ^ tx[i];
    return pkt;
}

static std::vector<uint8_t> build_xor_stun_v4(
    const uint8_t tx[12],
    uint8_t a, uint8_t b, uint8_t c, uint8_t d,
    uint16_t port
) {
    std::vector<uint8_t> pkt(20 + 4 + 8, 0);
    pkt[0] = 0x01;
    pkt[1] = 0x01;
    pkt[2] = 0x00;
    pkt[3] = 12;
    pkt[4] = 0x21;
    pkt[5] = 0x12;
    pkt[6] = 0xA4;
    pkt[7] = 0x42;
    std::memcpy(&pkt[8], tx, 12);

    pkt[20] = 0x00;
    pkt[21] = 0x20;
    pkt[22] = 0x00;
    pkt[23] = 8;
    pkt[24] = 0x00;
    pkt[25] = 0x01; // IPv4
    uint16_t xport = static_cast<uint16_t>(port ^ 0x2112);
    pkt[26] = static_cast<uint8_t>(xport >> 8);
    pkt[27] = static_cast<uint8_t>(xport & 0xFF);
    pkt[28] = a ^ 0x21;
    pkt[29] = b ^ 0x12;
    pkt[30] = c ^ 0xA4;
    pkt[31] = d ^ 0x42;
    return pkt;
}

int main() {
    osf::UdpEndpoint ep{};

    // IPv4 parse / format / validate
    assert(osf::parse_ip_port("198.51.100.42:54321", ep));
    assert(ep.is_v4() && !ep.is_v6() && ep.port() == 54321);
    assert(ep.format() == "198.51.100.42:54321");
    assert(osf::is_valid_peer_candidate_ep(ep));

    assert(osf::parse_ip_port("127.0.0.1:5000", ep));
    assert(!osf::is_valid_peer_candidate_ep(ep));
    assert(!osf::parse_ip_port("198.51.100.42:0", ep));
    assert(!osf::parse_ip_port("198.51.100.42:70000", ep));
    assert(!osf::parse_ip_port("198.51.100.42:12ab", ep));

    // IPv6 parse / format / validate
    assert(osf::parse_ip_port("[2606:4700::1234]:54321", ep));
    assert(ep.is_v6() && !ep.is_v4() && ep.port() == 54321);
    assert(ep.format() == "[2606:4700::1234]:54321");
    assert(osf::is_valid_peer_candidate_ep(ep));
    assert(osf::is_global_unicast_ipv6_addr(ep.as_v6()->sin6_addr));

    assert(osf::parse_ip_port("[fd12:3456::1]:40000", ep));
    assert(osf::is_valid_peer_candidate_ep(ep));
    assert(!osf::is_global_unicast_ipv6_addr(ep.as_v6()->sin6_addr));

    for (const char* bad : {
             "[::]:5000",
             "[::1]:5000",
             "[fe80::1]:5000",
             "[ff02::1]:5000",
             "[::ffff:127.0.0.1]:5000",
             "[::ffff:192.0.2.1]:5000",
             "[::192.0.2.1]:5000",
             "[64:ff9b::a9fe:a9fe]:5000",
             "[64:ff9b:1::7f00:1]:5000",
             "[2002:7f00:1::1]:5000",
             "[2001:0000:4136:e378:8000:63bf:3fff:fdd2]:5000",
             "[2001:db8::1]:5000",
             "[2001:2::1]:5000",
             "[100::1]:5000",
         }) {
        assert(osf::parse_ip_port(bad, ep));
        assert(!osf::is_valid_peer_candidate_ep(ep));
    }

    // STUN XOR-MAPPED-ADDRESS IPv4 & IPv6
    const uint8_t tx[12] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0};
    auto s4 = build_xor_stun_v4(tx, 203, 0, 113, 9, 41234);
    assert(osf::parse_stun_mapped_addr(s4.data(), s4.size(), tx, ep));
    assert(ep.format() == "203.0.113.9:41234");

    in6_addr expected6{};
    assert(inet_pton(AF_INET6, "2606:4700::1234", &expected6) == 1);
    auto s6 = build_xor_stun_v6(tx, expected6, 54321);
    assert(osf::parse_stun_mapped_addr(s6.data(), s6.size(), tx, ep));
    assert(ep.format() == "[2606:4700::1234]:54321");

    // Wrong tx_id must fail
    uint8_t bad_tx[12] = {0};
    assert(!osf::parse_stun_mapped_addr(s6.data(), s6.size(), bad_tx, ep));

    std::printf("ALL IPV6 ENDPOINT TESTS PASSED\n");
    return 0;
}
