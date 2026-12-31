#include "osf_crypto_primitives.hpp"

#include <mbedtls/entropy.h>
#include <psa/crypto.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

static void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        std::exit(1);
    }
}

static bool test_cross_language_vectors() {
    using namespace osf_crypto;

    // 1. Argon2id (m=19456, t=2, p=1, v=0x13) exact match with Rust osf_core::mqtt_crypto
    std::array<uint8_t, 32> room_key{};
    require(derive_room_key_argon2id_cpp("A3F91C", "testpass", room_key),
            "argon2id derivation succeeds");
    const std::string rk_hex = hex_enc(room_key.data(), 32);
    const std::string expected_rk =
        "6890df85198851c1f7694a680b5bc2ec9c380943aa8abee1d7984c1d9531caf0";
    if (rk_hex != expected_rk) {
        std::cerr << "Argon2id mismatch:\n  got:      " << rk_hex
                  << "\n  expected: " << expected_rk << "\n";
        return false;
    }
    std::cout << "[ok] Argon2id cross-language vector matches Rust\n";

    // 2. Relay v3 packet with 8-byte LE counter=1 exact match with Rust
    std::array<uint8_t, 16> token{};
    token.fill(0x42);
    const uint8_t payload[] = {'h', 'e', 'l', 'l', 'o'};
    std::vector<uint8_t> pkt;
    require(!encode_relay_v3_packet_cpp("A3F91C", "deadbeef", token, 0, payload, 5, pkt),
            "counter=0 must be rejected");
    require(encode_relay_v3_packet_cpp("A3F91C", "deadbeef", token, 1, payload, 5, pkt),
            "counter=1 relay v3 packet encodes");
    const std::string v3_hex = hex_enc(pkt.data(), pkt.size());
    const std::string expected_v3 =
        "0306413346393143646561646265656601000000000000003bd9b3b8d02940b2f2ad589d4eb9f30668656c6c6f";
    if (v3_hex != expected_v3) {
        std::cerr << "Relay v3 mismatch:\n  got:      " << v3_hex
                  << "\n  expected: " << expected_v3 << "\n";
        return false;
    }
    std::cout << "[ok] Relay v3 counter+HMAC cross-language vector matches Rust\n";

    // 3. Ed25519 public key, signed MQTT hello, and signed MQTT bye exact match with Rust
    uint8_t seed[32];
    std::memset(seed, 0x11, 32);
    uint8_t nonce[16];
    std::memset(nonce, 0x22, 16);
    uint8_t pk[32] = {};
    require(ed25519_public_from_seed(seed, pk), "ed25519 pubkey from seed");
    const std::string expected_pk =
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
    if (hex_enc(pk, 32) != expected_pk) {
        std::cerr << "Ed25519 PK mismatch:\n  got:      " << hex_enc(pk, 32)
                  << "\n  expected: " << expected_pk << "\n";
        return false;
    }

    uint8_t hsig[64] = {};
    require(sign_bridge_hello_cpp("A3F91C", "deadbeef", seed, pk, nonce, hsig), "sign hello");
    const std::string expected_hsig =
        "b1ff6d85d814490fe42f864f95426c08415022b3b6c6d446546e5810ffadd5a49215f0ed79140da731a4b740caad11b9aa48402cfb577eefd8e07c975eaa4503";
    if (hex_enc(hsig, 64) != expected_hsig) {
        std::cerr << "Hello sig mismatch:\n  got:      " << hex_enc(hsig, 64)
                  << "\n  expected: " << expected_hsig << "\n";
        return false;
    }
    require(verify_bridge_hello_cpp("a3f91c", "deadbeef", pk, nonce, hsig), "verify hello");
    require(!verify_bridge_hello_cpp("a3f91c", "badpeer1", pk, nonce, hsig), "reject wrong peer");

    uint8_t bsig[64] = {};
    require(sign_mqtt_bye_cpp("A3F91C", "deadbeef", seed, pk, nonce, bsig), "sign bye");
    const std::string expected_bsig =
        "4e2860c3961c190e1cfeba21fd2c007c97b2fa1e88ef3c96dcef2767085310958986e4a0540e8d0f929cc42ca95a52f4d5a363270dbd2a5d4b62b44a820de808";
    if (hex_enc(bsig, 64) != expected_bsig) {
        std::cerr << "Bye sig mismatch:\n  got:      " << hex_enc(bsig, 64)
                  << "\n  expected: " << expected_bsig << "\n";
        return false;
    }
    require(verify_mqtt_bye_cpp("A3F91C", "deadbeef", pk, nonce, bsig), "verify bye");
    require(!verify_mqtt_bye_cpp("A3F91C", "deadbeef", pk, nonce, hsig), "reject cross-domain sig");

    // v3 signed presence metadata transcript exact match with Rust osf_core::mqtt_crypto
    BridgePresenceFields fields;
    fields.msg_type = "hello";
    fields.steam_id = 76561198000000001ULL;
    fields.app_id = 480;
    fields.direct = 1;
    fields.ts_unix = 1700000000ULL;
    fields.name = "Alice";
    fields.status = "In-Game";
    fields.connect = "+connect 1";
    fields.ids = {76561198000000001ULL, 76561198000000002ULL};
    uint8_t v3sig[64] = {};
    require(sign_bridge_presence_v3_cpp("A3F91C", "deadbeef", seed, pk, nonce, fields, v3sig),
            "sign presence v3");
    const std::string expected_v3sig =
        "dbe94685cc58cc525e631bec3af670322d8e008200e79707258c87200b48dc8b5c6848f67a98c629d884653e3e4e7e4c853848122e80ff5098472089f215bc03";
    if (hex_enc(v3sig, 64) != expected_v3sig) {
        std::cerr << "Presence v3 sig mismatch:\n  got:      " << hex_enc(v3sig, 64)
                  << "\n  expected: " << expected_v3sig << "\n";
        return false;
    }
    require(verify_bridge_presence_v3_cpp("a3f91c", "deadbeef", pk, nonce, fields, v3sig),
            "verify presence v3");
    BridgePresenceFields bad_fields = fields;
    bad_fields.steam_id = 76561198000000099ULL;
    require(!verify_bridge_presence_v3_cpp("A3F91C", "deadbeef", pk, nonce, bad_fields, v3sig),
            "reject tampered steam_id");
    bad_fields = fields;
    bad_fields.name = "Mallory";
    require(!verify_bridge_presence_v3_cpp("A3F91C", "deadbeef", pk, nonce, bad_fields, v3sig),
            "reject tampered name");
    bad_fields = fields;
    bad_fields.status = "Spoofed";
    require(!verify_bridge_presence_v3_cpp("A3F91C", "deadbeef", pk, nonce, bad_fields, v3sig),
            "reject tampered status");
    bad_fields = fields;
    bad_fields.connect = "+connect 2";
    require(!verify_bridge_presence_v3_cpp("A3F91C", "deadbeef", pk, nonce, bad_fields, v3sig),
            "reject tampered connect");
    bad_fields = fields;
    bad_fields.ts_unix = 1700000001ULL;
    require(!verify_bridge_presence_v3_cpp("A3F91C", "deadbeef", pk, nonce, bad_fields, v3sig),
            "reject tampered ts_unix");
    bad_fields = fields;
    bad_fields.ids = {76561198000000001ULL};
    require(!verify_bridge_presence_v3_cpp("A3F91C", "deadbeef", pk, nonce, bad_fields, v3sig),
            "reject tampered ids");

    // Relay owner auth v2 exact match with Rust osf_relay::room
    uint8_t auth_sig[64] = {};
    require(sign_relay_owner_auth_cpp("join_or_create_room", "A3F91C", "deadbeef",
                                      nonce, seed, pk, {}, auth_sig),
            "sign relay owner auth v2");
    const std::string expected_auth_v2 =
        "14e76c4d4ecca5d49958fd1a2bf5aae2eb1fe10c0efc1d5baed5a019cfa1d356d13e8b2c4a9853a3941c08189631783b4fadffa4fea568bc16fbad711005c703";
    if (hex_enc(auth_sig, 64) != expected_auth_v2) {
        std::cerr << "Relay owner auth v2 mismatch:\n  got:      " << hex_enc(auth_sig, 64)
                  << "\n  expected: " << expected_auth_v2 << "\n";
        return false;
    }
    uint8_t auth_sig_diff_action[64] = {};
    require(sign_relay_owner_auth_cpp("claim_room_ownership", "A3F91C", "deadbeef",
                                      nonce, seed, pk, {}, auth_sig_diff_action) &&
            !ct_eq(auth_sig, auth_sig_diff_action, 64),
            "relay owner auth v2 binds action");
    uint8_t auth_sig_diff_co[64] = {};
    require(sign_relay_owner_auth_cpp("join_or_create_room", "A3F91C", "deadbeef",
                                      nonce, seed, pk, {"deadbeef"}, auth_sig_diff_co) &&
            !ct_eq(auth_sig, auth_sig_diff_co, 64),
            "relay owner auth v2 binds co_hosts");
    std::cout << "[ok] Ed25519 pubkey, hello sig, bye sig, presence v3, and relay auth v2 match Rust\n";

    // 4. Reject non-canonical S >= L and small-order public key
    uint8_t bad_sig[64];
    std::memcpy(bad_sig, hsig, 64);
    bad_sig[63] = 0x20; // >= L
    require(!verify_bridge_hello_cpp("A3F91C", "deadbeef", pk, nonce, bad_sig),
            "reject non-canonical S");
    uint8_t small_order_pk[32] = {1}; // identity point (0, 1)
    require(!ed25519_verify_strict(small_order_pk, payload, 5, hsig),
            "reject small-order public key");
    uint8_t zero_pk[32] = {};
    require(!ed25519_verify_strict(zero_pk, payload, 5, hsig),
            "reject zero public key");
    std::cout << "[ok] Strict Ed25519 rejects non-canonical S and small-order keys\n";

    return true;
}

static void test_rfc8032_ed25519_vector() {
    using namespace osf_crypto;
    // RFC 8032 Section 7.1 TEST 1 (empty message)
    uint8_t seed[32], expected_pk[32], expected_sig[64], pk[32], sig[64];
    require(parse_hex_fixed("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32), "seed");
    require(parse_hex_fixed("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", expected_pk, 32), "pk");
    require(parse_hex_fixed(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        expected_sig, 64), "sig");
    require(ed25519_public_from_seed(seed, pk) && std::memcmp(pk, expected_pk, 32) == 0, "RFC8032 pk");
    require(ed25519_sign(seed, pk, nullptr, 0, sig), "RFC8032 sign ok");
    if (std::memcmp(sig, expected_sig, 64) != 0) {
        std::cerr << "RFC8032 sig mismatch:\n  got:      " << hex_enc(sig, 64)
                  << "\n  expected: " << hex_enc(expected_sig, 64) << "\n";
        std::exit(1);
    }
    require(ed25519_verify_strict(pk, nullptr, 0, sig), "RFC8032 verify");
    std::cout << "[ok] RFC 8032 Ed25519 Test 1 passed\n";
}

static void test_three_step_handshake_and_osfpv2() {
    using namespace osf_crypto;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    const uint8_t pers[] = "bridge-crypto-test";
    require(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, pers, sizeof(pers) - 1) == 0, "drbg");

    uint8_t seed_a[32], pk_a[32], seed_b[32], pk_b[32];
    std::memset(seed_a, 0xA1, 32);
    std::memset(seed_b, 0xB2, 32);
    require(ed25519_public_from_seed(seed_a, pk_a), "pk_a");
    require(ed25519_public_from_seed(seed_b, pk_b), "pk_b");

    const std::string room = "ABCDEFGHJKLMNPQR";
    const std::string pid_a = "aaaa1111";
    const std::string pid_b = "bbbb2222";
    uint8_t hello_nonce_b[16];
    std::memset(hello_nonce_b, 0x33, 16);
    uint8_t init_nonce[16];
    std::memset(init_nonce, 0x44, 16);
    std::array<uint8_t, 32> room_key{};
    room_key.fill(0x55);

    // Step 1: A -> B init
    std::array<uint8_t, 32> sk_ia{}, pk_ia{};
    require(generate_x25519_keypair(drbg, sk_ia, pk_ia), "x25519 A");
    uint8_t d_init[32], sig_init[64];
    require(hs_init_digest(room, pid_a, pid_b, pk_a, pk_ia.data(), init_nonce, hello_nonce_b, d_init), "d_init");
    require(ed25519_sign(seed_a, pk_a, d_init, 32, sig_init), "sig_init");

    // MITM tampers init_eph_pk -> must fail verification
    std::array<uint8_t, 32> tampered_pk_ia = pk_ia;
    tampered_pk_ia[0] ^= 0x01;
    uint8_t d_init_bad[32];
    require(hs_init_digest(room, pid_a, pid_b, pk_a, tampered_pk_ia.data(), init_nonce, hello_nonce_b, d_init_bad), "d_init_bad");
    require(!ed25519_verify_strict(pk_a, d_init_bad, 32, sig_init), "MITM init tamper rejected");

    // Step 2: B verifies init, generates resp X25519, signs th, seals B's candidates
    require(ed25519_verify_strict(pk_a, d_init, 32, sig_init), "B verifies init");
    std::array<uint8_t, 32> sk_rb{}, pk_rb{};
    require(generate_x25519_keypair(drbg, sk_rb, pk_rb), "x25519 B");
    uint8_t th_b[32], shared_b[32];
    require(hs_transcript_hash(room, pid_a, pid_b, pk_a, pk_b, pk_ia.data(), pk_rb.data(), init_nonce, hello_nonce_b, th_b), "th_b");
    require(compute_x25519_shared(drbg, sk_rb, pk_ia, shared_b), "shared_b");
    BridgeHsSecrets sec_b;
    require(derive_hs_secrets(th_b, shared_b, true, room_key, sec_b), "sec_b");
    uint8_t d_resp[32], sig_resp[64];
    require(hs_resp_digest(th_b, d_resp) && ed25519_sign(seed_b, pk_b, d_resp, 32, sig_resp), "sig_resp");
    const std::string cands_b = "{\"candidates\":[\"198.51.100.20:40002\"]}";
    const uint8_t zero_nonce[12] = {};
    std::vector<uint8_t> sealed_b;
    require(chachapoly_seal_raw(sec_b.seal_resp_key.data(), zero_nonce, th_b, 32,
                                reinterpret_cast<const uint8_t*>(cands_b.data()), cands_b.size(),
                                sealed_b), "seal_b");

    // Wrong room_key must fail AEAD open of sealed candidates
    std::array<uint8_t, 32> wrong_key = room_key;
    wrong_key[0] ^= 0xFF;
    BridgeHsSecrets sec_wrong;
    require(derive_hs_secrets(th_b, shared_b, true, wrong_key, sec_wrong), "sec_wrong");
    std::vector<uint8_t> open_bad;
    require(!chachapoly_open_raw(sec_wrong.seal_resp_key.data(), zero_nonce, th_b, 32,
                                 sealed_b.data(), sealed_b.size(), open_bad), "wrong key rejected");

    // Step 3: A verifies resp, decrypts B's candidates, seals A's candidates
    uint8_t th_a[32], shared_a[32], d_resp_a[32];
    require(hs_transcript_hash(room, pid_a, pid_b, pk_a, pk_b, pk_ia.data(), pk_rb.data(), init_nonce, hello_nonce_b, th_a), "th_a");
    require(std::memcmp(th_a, th_b, 32) == 0, "transcript hash matches");
    require(hs_resp_digest(th_a, d_resp_a) && ed25519_verify_strict(pk_b, d_resp_a, 32, sig_resp), "A verifies resp");
    require(compute_x25519_shared(drbg, sk_ia, pk_rb, shared_a), "shared_a");
    BridgeHsSecrets sec_a;
    require(derive_hs_secrets(th_a, shared_a, true, room_key, sec_a), "sec_a");
    std::vector<uint8_t> open_b;
    require(chachapoly_open_raw(sec_a.seal_resp_key.data(), zero_nonce, th_a, 32,
                                sealed_b.data(), sealed_b.size(), open_b), "open_b");
    require(std::string(reinterpret_cast<const char*>(open_b.data()), open_b.size()) == cands_b, "cands_b roundtrip");

    require(sec_a.i2r_key == sec_b.i2r_key && sec_a.r2i_key == sec_b.r2i_key && sec_a.punch_key == sec_b.punch_key,
            "session keys match");

    const std::string cands_a = "{\"candidates\":[\"203.0.113.10:40001\"]}";
    std::vector<uint8_t> sealed_a, open_a;
    require(chachapoly_seal_raw(sec_a.seal_fin_key.data(), zero_nonce, th_a, 32,
                                reinterpret_cast<const uint8_t*>(cands_a.data()), cands_a.size(),
                                sealed_a), "seal_a");
    require(chachapoly_open_raw(sec_b.seal_fin_key.data(), zero_nonce, th_b, 32,
                                sealed_a.data(), sealed_a.size(), open_a), "open_a");
    require(std::string(reinterpret_cast<const char*>(open_a.data()), open_a.size()) == cands_a, "cands_a roundtrip");

    // Authenticated OSFPv2 UDP punch probe (45 bytes: monotonic counter + challenge + HMAC)
    uint8_t challenge[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t punch[kOsfpV2Len];
    require(!encode_auth_punch_cpp(sec_a.punch_key, room, false, pid_a, pid_b, 0, challenge, punch),
            "counter=0 punch must be rejected");
    require(encode_auth_punch_cpp(sec_a.punch_key, room, false, pid_a, pid_b, 1, challenge, punch),
            "encode punch");
    bool is_ack = true;
    std::string sender;
    uint64_t out_ctr = 0;
    uint8_t out_ch[8] = {};
    require(verify_auth_punch_cpp(sec_b.punch_key, room, pid_b, punch, kOsfpV2Len,
                                  is_ack, sender, out_ctr, out_ch), "verify punch");
    require(!is_ack && sender == pid_a && out_ctr == 1 && std::memcmp(out_ch, challenge, 8) == 0,
            "punch fields");
    require(!verify_auth_punch_cpp(sec_b.punch_key, room, "cccc3333", punch, kOsfpV2Len,
                                   is_ack, sender, out_ctr, out_ch),
            "reject wrong target_peer_id");
    punch[kOsfpV2Len - 1] ^= 0x01;
    require(!verify_auth_punch_cpp(sec_b.punch_key, room, pid_b, punch, kOsfpV2Len,
                                   is_ack, sender, out_ctr, out_ch),
            "reject tampered punch tag");

    // Authenticated OSFR chunk & OSFA ACK MAC tags
    const uint8_t chunk_data[] = {'a', 'b', 'c', 'd'};
    uint8_t osfr_tag[16] = {}, osfr_tag_check[16] = {};
    require(compute_osfr_chunk_tag_cpp(sec_a.punch_key, room, pid_a, pid_b, 7, 0, 2,
                                       chunk_data, sizeof(chunk_data), osfr_tag), "osfr tag");
    require(compute_osfr_chunk_tag_cpp(sec_b.punch_key, room, pid_a, pid_b, 7, 0, 2,
                                       chunk_data, sizeof(chunk_data), osfr_tag_check) &&
            ct_eq(osfr_tag, osfr_tag_check, 16), "osfr tag matches");
    require(compute_osfr_chunk_tag_cpp(sec_b.punch_key, room, pid_a, pid_b, 8, 0, 2,
                                       chunk_data, sizeof(chunk_data), osfr_tag_check) &&
            !ct_eq(osfr_tag, osfr_tag_check, 16), "osfr tag rejects msg_id tamper");
    require(compute_osfr_chunk_tag_cpp(sec_b.punch_key, room, pid_a, pid_b, 7, 1, 2,
                                       chunk_data, sizeof(chunk_data), osfr_tag_check) &&
            !ct_eq(osfr_tag, osfr_tag_check, 16), "osfr tag rejects chunk_idx tamper");
    require(compute_osfr_chunk_tag_cpp(sec_b.punch_key, room, pid_a, pid_b, 7, 0, 3,
                                       chunk_data, sizeof(chunk_data), osfr_tag_check) &&
            !ct_eq(osfr_tag, osfr_tag_check, 16), "osfr tag rejects total_chunks tamper");
    const uint8_t bad_chunk[] = {'a', 'b', 'c', 'X'};
    require(compute_osfr_chunk_tag_cpp(sec_b.punch_key, room, pid_a, pid_b, 7, 0, 2,
                                       bad_chunk, sizeof(bad_chunk), osfr_tag_check) &&
            !ct_eq(osfr_tag, osfr_tag_check, 16), "osfr tag rejects payload tamper");
    require(compute_osfr_chunk_tag_cpp(sec_b.punch_key, room, "cccc3333", pid_b, 7, 0, 2,
                                       chunk_data, sizeof(chunk_data), osfr_tag_check) &&
            !ct_eq(osfr_tag, osfr_tag_check, 16), "osfr tag rejects sender tamper");

    uint8_t osfa_tag[16] = {}, osfa_tag_check[16] = {};
    require(compute_osfa_ack_tag_cpp(sec_b.punch_key, room, pid_b, pid_a, 7, 0, osfa_tag), "osfa tag");
    require(compute_osfa_ack_tag_cpp(sec_a.punch_key, room, pid_b, pid_a, 7, 0, osfa_tag_check) &&
            ct_eq(osfa_tag, osfa_tag_check, 16), "osfa tag matches");
    require(compute_osfa_ack_tag_cpp(sec_a.punch_key, room, pid_b, pid_a, 7, 1, osfa_tag_check) &&
            !ct_eq(osfa_tag, osfa_tag_check, 16), "osfa tag rejects chunk_idx tamper");
    require(compute_osfa_ack_tag_cpp(sec_a.punch_key, room, pid_b, pid_a, 9, 0, osfa_tag_check) &&
            !ct_eq(osfa_tag, osfa_tag_check, 16), "osfa tag rejects msg_id tamper");

    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    std::cout << "[ok] 3-step handshake, candidate sealing, OSFPv2 punch, and OSFR/OSFA MACs passed\n";
}

static void test_endpoint_policy() {
    using namespace osf_crypto;
    EndpointInfo ep;
    std::string err;

    require(!parse_endpoint_checked_cpp("mqtt://broker.emqx.io:1883", "8883", false, true, false, ep, err),
            "reject non-loopback mqtt://");
    require(!parse_endpoint_checked_cpp("tcp://203.0.113.10:39660", "39660", true, true, false, ep, err),
            "reject non-loopback tcp://");
    require(parse_endpoint_checked_cpp("mqtt://broker.emqx.io:1883?insecure=1", "8883", false, true, false, ep, err) &&
            !ep.use_tls && ep.allow_insecure, "allow explicit ?insecure=1");
    require(parse_endpoint_checked_cpp("mqtt://127.0.0.1:1883", "8883", false, true, false, ep, err) &&
            !ep.use_tls, "allow loopback mqtt://");
    require(parse_endpoint_checked_cpp("127.0.0.1:39660", "39660", true, false, false, ep, err) &&
            !ep.use_tls, "bare loopback relay stays plaintext");
    require(parse_endpoint_checked_cpp("relay.example.com:39660", "39660", true, false, false, ep, err) &&
            ep.use_tls, "bare non-loopback relay defaults to TLS");
    require(parse_endpoint_checked_cpp("tls://relay.example.com:39660?pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "39660", true, true, false, ep, err) && ep.use_tls && ep.has_pin, "TLS pin parses");
    require(!parse_endpoint_checked_cpp("mqtt://127.0.0.1:1883?pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "8883", false, true, false, ep, err), "reject ?pin= on mqtt://");
    require(!parse_endpoint_checked_cpp("tcp://127.0.0.1:39660?pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "39660", true, true, false, ep, err), "reject ?pin= on tcp://");
    require(!parse_endpoint_checked_cpp("127.0.0.1:39660?pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "39660", true, false, false, ep, err), "reject ?pin= on bare loopback plaintext");
    std::cout << "[ok] Endpoint TLS/loopback policy checks passed\n";
}

int main() {
    (void)psa_crypto_init();
    test_rfc8032_ed25519_vector();
    require(test_cross_language_vectors(), "cross-language vectors failed");
    test_three_step_handshake_and_osfpv2();
    test_endpoint_policy();
    std::cout << "ALL bridge_crypto_test CHECKS PASSED\n";
    return 0;
}
