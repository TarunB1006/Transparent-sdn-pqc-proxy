// Transparent post-quantum proxy for the OpenFlow control channel.
//
// One program, two roles (sw = switch side, ctrl = controller side) and several
// channel modes that share the same event loop, so that a comparison between
// them measures the protocols and not the implementations:
//   native    ML-KEM-1024 + ML-DSA-87 handshake that sends key identifiers
//             instead of pinned public keys
//   native-kem  the same channel authenticated with static ML-KEM-1024 keys and
//             no signatures (the KEMTLS-PDK idea applied to this protocol)
//   native-hybrid  native-kem whose ephemeral exchange also contains X25519, so
//             recorded traffic stays secret unless both ML-KEM and X25519 are broken
//   tls-rpk   TLS 1.3 with raw public keys (RFC 7250)
//   tls-x509  TLS 1.3 with certificate chains
//   tls-psk   TLS 1.3 with one external pre-shared key per switch proxy and an
//             ephemeral ML-KEM exchange (psk_dhe_ke), so no signatures either
// All cryptography comes from OpenSSL 3.5. See PROTOCOL.md for the wire format.

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fstream>
#include <map>
#include <memory>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

using std::string;
using Clock = std::chrono::steady_clock;

struct Error : std::runtime_error { using std::runtime_error::runtime_error; };
[[noreturn]] static void fail(string m) {
    if (unsigned long e = ERR_peek_last_error()) {
        char b[200];
        ERR_error_string_n(e, b, sizeof b);
        m += string(" (") + b + ")";
    }
    ERR_clear_error();
    throw Error(m);
}
static void need(bool ok, const char* m) { if (!ok) fail(m); }
static const uint8_t* u8(const string& s) { return reinterpret_cast<const uint8_t*>(s.data()); }
static uint8_t* u8(string& s) { return reinterpret_cast<uint8_t*>(s.data()); }

template <class T, void (*F)(T*)> struct Del { void operator()(T* p) const { F(p); } };
using Pkey = std::unique_ptr<EVP_PKEY, Del<EVP_PKEY, EVP_PKEY_free>>;
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, Del<EVP_PKEY_CTX, EVP_PKEY_CTX_free>>;
using MdCtx = std::unique_ptr<EVP_MD_CTX, Del<EVP_MD_CTX, EVP_MD_CTX_free>>;
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, Del<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>>;

// ---------------------------------------------------------------- options
struct Options {
    string role, listen, connect, mode = "native", key, cert, ca, trust, groups = "MLKEM1024";
    string bind;                // controller side: file binding each switch key to its datapath ID
    size_t pad = 256;
    double rekey_secs = 3600;
    uint64_t rekey_records = 1u << 24;
    int max_pending = 256;
    double hs_rate = 0;      // handshakes per second and source, 0 = unlimited
    double hs_timeout = 10;
    int upstream_window = 0;    // controller side: connections to the controller not yet answered, 0 = unlimited
    bool priority = false;      // controller side: order PACKET_IN messages by DSCP
    double urgent_rate = 200;   // urgent PACKET_INs per second, ingress port and class, 0 = unlimited
    size_t window = 8;          // PACKET_INs the controller works on at a time
    size_t queue_max = 65536;   // PACKET_INs waiting in the proxy
    bool skip_peer_auth = false;
    string claim_id;            // test build only: native-kem switch side announces this key's ID
    bool verbose = false;
    bool sw() const { return role == "sw"; }
};
static Options opt;

// ---------------------------------------------------------------- crypto
constexpr size_t KEM_PK = 1568, KEM_CT = 1568, X_LEN = 32, SIG_LEN = 4627, ID_LEN = 32, NONCE_LEN = 32;

static string sha256(const string& d) {
    string o(32, 0);
    need(EVP_Digest(d.data(), d.size(), u8(o), nullptr, EVP_sha256(), nullptr), "sha256");
    return o;
}
static string hmac(const string& k, const string& d) {
    string o(32, 0);
    unsigned n = 32;
    need(HMAC(EVP_sha256(), k.data(), int(k.size()), u8(d), d.size(), u8(o), &n), "hmac");
    return o;
}
// HKDF-SHA256; every output needed here fits into one expansion block.
static string expand(const string& prk, const string& info, size_t len) {
    return hmac(prk, info + '\x01').substr(0, len);
}
static string key_id(EVP_PKEY* k) {
    size_t n = 0;
    need(EVP_PKEY_get_raw_public_key(k, nullptr, &n) == 1, "raw public key");
    string raw(n, 0);
    need(EVP_PKEY_get_raw_public_key(k, u8(raw), &n) == 1, "raw public key");
    return sha256(raw);
}
static string sign(EVP_PKEY* k, const string& msg) {
    MdCtx c(EVP_MD_CTX_new());
    size_t n = 0;
    need(EVP_DigestSignInit_ex(c.get(), nullptr, nullptr, nullptr, nullptr, k, nullptr) == 1 &&
         EVP_DigestSign(c.get(), nullptr, &n, u8(msg), msg.size()) == 1, "sign");
    string s(n, 0);
    need(EVP_DigestSign(c.get(), u8(s), &n, u8(msg), msg.size()) == 1, "sign");
    s.resize(n);
    return s;
}
static bool verify(EVP_PKEY* k, const string& msg, const string& sig) {
    MdCtx c(EVP_MD_CTX_new());
    bool ok = EVP_DigestVerifyInit_ex(c.get(), nullptr, nullptr, nullptr, nullptr, k, nullptr) == 1 &&
              EVP_DigestVerify(c.get(), u8(sig), sig.size(), u8(msg), msg.size()) == 1;
    ERR_clear_error();
    return ok;
}
struct Kem {
    static Pkey keygen(string& pk) {
        Pkey k(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024"));
        need(k != nullptr, "ML-KEM keygen");
        size_t n = KEM_PK;
        pk.assign(n, 0);
        need(EVP_PKEY_get_raw_public_key(k.get(), u8(pk), &n) == 1 && n == KEM_PK, "ML-KEM pk");
        return k;
    }
    static string encaps(const string& pk, string& ct) {
        Pkey k(EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-1024", nullptr, u8(pk), pk.size()));
        need(k != nullptr, "invalid ML-KEM public key");
        return encaps(k.get(), ct);
    }
    static string encaps(EVP_PKEY* k, string& ct) {
        PkeyCtx c(EVP_PKEY_CTX_new(k, nullptr));
        size_t cn = KEM_CT, sn = 32;
        string ss(sn, 0);
        ct.assign(cn, 0);
        need(EVP_PKEY_encapsulate_init(c.get(), nullptr) == 1 &&
             EVP_PKEY_encapsulate(c.get(), u8(ct), &cn, u8(ss), &sn) == 1 &&
             cn == KEM_CT && sn == 32, "encapsulate");
        return ss;
    }
    static string decaps(EVP_PKEY* k, const string& ct) {
        PkeyCtx c(EVP_PKEY_CTX_new(k, nullptr));
        size_t sn = 32;
        string ss(sn, 0);
        need(EVP_PKEY_decapsulate_init(c.get(), nullptr) == 1 &&
             EVP_PKEY_decapsulate(c.get(), u8(ss), &sn, u8(ct), ct.size()) == 1 && sn == 32,
             "decapsulate");
        return ss;
    }
};

struct X25519 {
    static Pkey keygen(string& pk) {
        Pkey k(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"));
        need(k != nullptr, "X25519 keygen");
        size_t n = X_LEN;
        pk.assign(n, 0);
        need(EVP_PKEY_get_raw_public_key(k.get(), u8(pk), &n) == 1 && n == X_LEN, "X25519 pk");
        return k;
    }
    // Fails for low-order peer points, whose shared secret would be all zero.
    static string derive(EVP_PKEY* k, const string& peer) {
        Pkey p(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, u8(peer), peer.size()));
        need(p != nullptr, "invalid X25519 public key");
        PkeyCtx c(EVP_PKEY_CTX_new(k, nullptr));
        size_t n = X_LEN;
        string ss(n, 0);
        need(EVP_PKEY_derive_init(c.get()) == 1 && EVP_PKEY_derive_set_peer(c.get(), p.get()) == 1 &&
             EVP_PKEY_derive(c.get(), u8(ss), &n) == 1 && n == X_LEN, "X25519");
        return ss;
    }
};

// ---------------------------------------------------------------- trust file
// A PEM bundle of authorized peer public keys. It is re-read when it changes,
// so overlapping keys allow rotation and removing a key revokes live sessions.
using Trust = std::map<string, std::shared_ptr<EVP_PKEY>>;
static std::shared_ptr<const Trust> load_trust() {
    static std::mutex mu;
    static std::shared_ptr<const Trust> cached;
    static struct stat last {};
    std::lock_guard<std::mutex> g(mu);
    struct stat st {};
    if (stat(opt.trust.c_str(), &st) != 0) { cached.reset(); return std::make_shared<Trust>(); }
    if (cached && st.st_mtim.tv_sec == last.st_mtim.tv_sec && st.st_mtim.tv_nsec == last.st_mtim.tv_nsec &&
        st.st_size == last.st_size && st.st_ino == last.st_ino)
        return cached;
    auto t = std::make_shared<Trust>();
    if (FILE* f = fopen(opt.trust.c_str(), "r")) {
        while (EVP_PKEY* k = PEM_read_PUBKEY(f, nullptr, nullptr, nullptr))
            (*t)[key_id(k)] = std::shared_ptr<EVP_PKEY>(k, EVP_PKEY_free);
        fclose(f);
    }
    ERR_clear_error();
    last = st;
    cached = t;
    return t;
}
static Pkey identity;
static string identity_id;

// tls-psk: the trust file holds one "identity hexkey" line per switch proxy, with
// 48-byte keys. The controller side lists all of them, a switch proxy its own. It is
// read again when it changes, like the public keys, and # starts a comment.
using Psks = std::map<string, string>;
static std::shared_ptr<const Psks> load_psks() {
    static std::mutex mu;
    static std::shared_ptr<const Psks> cached;
    static struct stat last {};
    std::lock_guard<std::mutex> g(mu);
    struct stat st {};
    if (stat(opt.trust.c_str(), &st) != 0) { cached.reset(); return std::make_shared<Psks>(); }
    if (cached && st.st_mtim.tv_sec == last.st_mtim.tv_sec && st.st_mtim.tv_nsec == last.st_mtim.tv_nsec &&
        st.st_size == last.st_size && st.st_ino == last.st_ino)
        return cached;
    auto t = std::make_shared<Psks>();
    std::ifstream f(opt.trust);
    for (string line; std::getline(f, line);) {
        std::istringstream l(line);
        string id, hex, key(48, 0);
        size_t n = 0;
        if (!(l >> id >> hex) || id[0] == '#') continue;
        if (id.size() <= 128 && OPENSSL_hexstr2buf_ex(u8(key), key.size(), &n, hex.c_str(), '\0') == 1 && n == key.size())
            (*t)[id] = key;
        else fprintf(stderr, "ignored an invalid pre-shared key\n");
    }
    ERR_clear_error();
    last = st;
    cached = t;
    return t;
}
// Controller side, --bind: one "key-id datapath-id" line per switch. The key ID is the
// hex SHA-256 of the raw public key (native, native-kem, tls-rpk) or the identity of
// the pre-shared key (tls-psk); the datapath ID has 16 hex digits, colons allowed.
// Fail-closed: a key without a line is refused before the controller sees anything,
// and a FEATURES_REPLY that announces another datapath ID closes the channel before it
// reaches the controller. Re-read when it changes, like the trust file.
using Bindings = std::map<string, uint64_t>;
static std::shared_ptr<const Bindings> load_bindings() {
    static std::mutex mu;
    static std::shared_ptr<const Bindings> cached;
    static struct stat last {};
    std::lock_guard<std::mutex> g(mu);
    struct stat st {};
    if (stat(opt.bind.c_str(), &st) != 0) { cached.reset(); return std::make_shared<Bindings>(); }
    if (cached && st.st_mtim.tv_sec == last.st_mtim.tv_sec && st.st_mtim.tv_nsec == last.st_mtim.tv_nsec &&
        st.st_size == last.st_size && st.st_ino == last.st_ino)
        return cached;
    auto t = std::make_shared<Bindings>();
    std::ifstream f(opt.bind);
    for (string line; std::getline(f, line);) {
        std::istringstream l(line);
        string id, dp;
        if (!(l >> id >> dp) || id[0] == '#') continue;
        dp.erase(std::remove(dp.begin(), dp.end(), ':'), dp.end());
        bool ok = dp.size() == 16 && dp.find_first_not_of("0123456789abcdefABCDEF") == string::npos;
        if (ok && opt.mode != "tls-psk") {
            string raw(ID_LEN, 0);
            size_t n = 0;
            ok = id.size() == 2 * ID_LEN && OPENSSL_hexstr2buf_ex(u8(raw), raw.size(), &n, id.c_str(), '\0') == 1 && n == ID_LEN;
            id = raw;
        }
        if (ok) (*t)[id] = std::stoull(dp, nullptr, 16);
        else fprintf(stderr, "ignored an invalid binding\n");
    }
    ERR_clear_error();
    last = st;
    cached = t;
    return t;
}
static uint64_t bound_dpid(const string& peer) {
    auto b = load_bindings();
    auto it = b->find(peer);
    if (it == b->end()) fail("no datapath ID is bound to this key");
    return it->second;
}
static void dpid_mismatch(uint64_t d) {
    char e[96];
    snprintf(e, sizeof e, "datapath ID %016llx is not bound to this key", (unsigned long long)d);
    fail(e);
}
// One OpenFlow message from the switch; `announced` keeps the last datapath ID it claimed.
static void check_dpid(const string& m, const string& peer, std::optional<uint64_t>& announced) {
    if (m.size() < 16 || uint8_t(m[1]) != 6) return;                // FEATURES_REPLY in every version
    uint64_t d = 0;
    for (int i = 8; i < 16; i++) d = d << 8 | uint8_t(m[i]);
    announced = d;
    if (d != bound_dpid(peer)) {
        dpid_mismatch(d);
    }
}

static bool still_trusted(const string& id) { return opt.mode == "tls-psk" ? load_psks()->count(id) : load_trust()->count(id); }

// ---------------------------------------------------------------- channels
// A channel converts between plaintext application bytes and network bytes.
// Every violation throws, and the connection is then closed (fail closed).
struct Channel {
    bool ready = false;    // peer authenticated, application data may flow
    bool closed = false;   // peer sent an authenticated close
    string peer_id;        // SHA-256 of the raw peer key, empty for X.509
    virtual ~Channel() = default;
    virtual void start(string& net) = 0;
    virtual void on_net(const char* d, size_t n, string& net, string& app) = 0;
    virtual void send(const char* d, size_t n, string& net) = 0;
    virtual void tick(string&) {}
    virtual void close(string& net) = 0;
};

constexpr size_t MAX_PLAIN = 16384, TAG = 16;

class RecordKey {
    CipherCtx ctx_{EVP_CIPHER_CTX_new()};
    string iv_;
    uint64_t seq_ = 0;
    bool seal_ = true;
    string nonce() {
        need(seq_ < (1ull << 32), "record limit reached");
        string n = iv_;
        for (int i = 0; i < 8; i++) n[11 - i] = char(n[11 - i] ^ char(seq_ >> (8 * i)));
        seq_++;
        return n;
    }
public:
    void set(const string& chain, const char* label, bool seal) {
        string k = expand(chain, string(label) + " key", 32);
        iv_ = expand(chain, string(label) + " iv", 12);
        seq_ = 0;
        seal_ = seal;
        need(EVP_CipherInit_ex(ctx_.get(), EVP_aes_256_gcm(), nullptr, u8(k), nullptr, seal), "key");
        OPENSSL_cleanse(k.data(), k.size());
    }
    uint64_t count() const { return seq_; }
    void seal(const string& aad, const string& pt, string& out) {
        string n = nonce();
        int l = 0;
        size_t at = out.size();
        out.resize(at + pt.size() + TAG);
        need(EVP_EncryptInit_ex(ctx_.get(), nullptr, nullptr, nullptr, u8(n)) &&
             EVP_EncryptUpdate(ctx_.get(), nullptr, &l, u8(aad), int(aad.size())) &&
             EVP_EncryptUpdate(ctx_.get(), u8(out) + at, &l, u8(pt), int(pt.size())) &&
             EVP_EncryptFinal_ex(ctx_.get(), u8(out) + at + l, &l) &&
             EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_AEAD_GET_TAG, TAG, u8(out) + at + pt.size()), "seal");
    }
    string open(const string& aad, const uint8_t* ct, size_t n) {
        string iv = nonce(), pt(n - TAG, 0);
        int l = 0;
        bool ok = EVP_DecryptInit_ex(ctx_.get(), nullptr, nullptr, nullptr, u8(iv)) &&
                  EVP_DecryptUpdate(ctx_.get(), nullptr, &l, u8(aad), int(aad.size())) &&
                  EVP_DecryptUpdate(ctx_.get(), u8(pt), &l, ct, int(n - TAG)) &&
                  EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_AEAD_SET_TAG, TAG, const_cast<uint8_t*>(ct) + n - TAG) &&
                  EVP_DecryptFinal_ex(ctx_.get(), u8(pt) + l, &l);
        if (!ok) fail("record authentication failed");
        return pt;
    }
};

class NativeChannel : public Channel {
    enum Type : uint8_t { DATA = 0, AUTH = 1, REKEY1 = 2, REKEY2 = 3, REKEY3 = 4, CLOSE = 5 };
    enum State { WAIT_M1, WAIT_M2, WAIT_AUTH, OPEN };
    static inline std::atomic<size_t> pick_{0};   // which pinned controller key native-kem tries
    const bool client_, hybrid_ = opt.mode == "native-hybrid", kem_ = hybrid_ || opt.mode == "native-kem";
    const size_t epk_len_ = KEM_PK + (hybrid_ ? X_LEN : 0), ect_len_ = KEM_CT + (hybrid_ ? X_LEN : 0);   // ephemeral part
    const size_t EARLY = 8 + NONCE_LEN + epk_len_ + ID_LEN + KEM_CT;   // m1 before the sealed id
    const size_t m1_len_ = kem_ ? EARLY + ID_LEN + TAG : 8 + NONCE_LEN + KEM_PK;
    const size_t m2_len_ = kem_ ? NONCE_LEN + ect_len_ + KEM_CT + 32 : NONCE_LEN + KEM_CT + ID_LEN + SIG_LEN;
    State st_;
    string in_, m1_, transcript_, chain_, next_chain_, rekey_pk_;
    Pkey eph_, xeph_;
    string ss1_;
    RecordKey tx_, rx_;
    uint64_t records_ = 0;
    Clock::time_point keyed_at_;
    bool rekeying_ = false;

    string hello_magic() const { return string("PQSDN\x03", 6) + (hybrid_ ? '\x03' : kem_ ? '\x02' : '\x01') + '\0'; }  // version, suite
    const char* tx_label() const { return client_ ? "c2s" : "s2c"; }
    const char* rx_label() const { return client_ ? "s2c" : "c2s"; }

    // The ephemeral exchange of the handshake and of every rekeying. In native-hybrid,
    // X25519 follows ML-KEM in the public key, the ciphertext and the secret.
    string eph_keygen() {
        string pk, x;
        eph_ = Kem::keygen(pk);
        if (hybrid_) xeph_ = X25519::keygen(x);
        return pk + x;
    }
    string eph_encaps(const string& pk, string& ct) {
        string ss = Kem::encaps(pk.substr(0, KEM_PK), ct);
        if (!hybrid_) return ss;
        string x;
        Pkey k = X25519::keygen(x);
        string sx = X25519::derive(k.get(), pk.substr(KEM_PK));
        ct += x;
        string both = ss + sx;
        OPENSSL_cleanse(ss.data(), ss.size());
        OPENSSL_cleanse(sx.data(), sx.size());
        return both;
    }
    string eph_decaps(const string& ct) {
        string ss = Kem::decaps(eph_.get(), ct.substr(0, KEM_CT));
        eph_.reset();
        if (!hybrid_) return ss;
        string sx = X25519::derive(xeph_.get(), ct.substr(KEM_CT));
        xeph_.reset();
        string both = ss + sx;
        OPENSSL_cleanse(ss.data(), ss.size());
        OPENSSL_cleanse(sx.data(), sx.size());
        return both;
    }
    void record(Type t, const char* d, size_t n, string& net) {
        string pt;
        size_t total = 3 + n, b = opt.pad ? opt.pad : 1;
        total = (total + b - 1) / b * b;
        pt.reserve(total);
        pt += char(t);
        pt += char(n >> 8);
        pt += char(n);
        pt.append(d, n);
        pt.resize(total, 0);
        uint32_t len = htonl(uint32_t(total + TAG));
        string hdr(reinterpret_cast<char*>(&len), 4);
        net += hdr;
        tx_.seal(hdr, pt, net);
        records_++;
    }
    void establish(const string& ss) {
        chain_ = hmac(transcript_, ss);    // HKDF-Extract(salt = transcript hash, ss)
        tx_.set(chain_, tx_label(), true);
        rx_.set(chain_, rx_label(), false);
        keyed_at_ = Clock::now();
        records_ = 0;
    }
    string mix(string ss, const string& pk, const string& ct) {
        string prk = hmac(chain_, ss);
        OPENSSL_cleanse(ss.data(), ss.size());
        return expand(prk, "rekey" + sha256(pk + ct), 32);
    }
    void rekey_done() {
        chain_.swap(next_chain_);
        OPENSSL_cleanse(next_chain_.data(), next_chain_.size());
        next_chain_.clear();
        keyed_at_ = Clock::now();
        records_ = 0;
        rekeying_ = false;
        if (opt.verbose) fprintf(stderr, "rekeyed\n");
    }
    std::shared_ptr<EVP_PKEY> trusted(const string& id) {
        auto t = load_trust();
        auto it = t->find(id);
        need(it != t->end(), "peer key is not authorized");
        return it->second;
    }
    // native-kem: ss1 authenticates the controller, ss3 the switch, and the
    // ephemeral ss2 gives forward secrecy. The switch identifier is sealed under ss1.
    void start_kem(string& net) {
        auto t = load_trust();
        need(!t->empty(), "no authorized peer keys");
        auto it = t->begin();
        std::advance(it, pick_ % t->size());
        peer_id = it->first;
        string ct;
        ss1_ = Kem::encaps(it->second.get(), ct);
        m1_ += peer_id + ct;
        RecordKey early;
        early.set(hmac(sha256(m1_), ss1_), "early", true);
        string sealed;
        early.seal(m1_, opt.claim_id.empty() ? identity_id : opt.claim_id, sealed);
        m1_ += sealed;
        net += m1_;
    }
    void on_m1_kem(const string& m, string& net) {
        need(m.compare(8 + NONCE_LEN + epk_len_, ID_LEN, identity_id) == 0, "addressed to another controller key");
        string ss1 = Kem::decaps(identity.get(), m.substr(EARLY - KEM_CT, KEM_CT));
        RecordKey early;
        string head = m.substr(0, EARLY);
        early.set(hmac(sha256(head), ss1), "early", false);
        peer_id = early.open(head, u8(m) + EARLY, ID_LEN + TAG);
        auto sw = trusted(peer_id);       // refused before any further work
        string ct2, ct3, m2(NONCE_LEN, 0);
        string ss = ss1 + eph_encaps(m.substr(8 + NONCE_LEN, epk_len_), ct2);
        ss += Kem::encaps(sw.get(), ct3);
        need(RAND_bytes(u8(m2), NONCE_LEN) == 1, "random");
        m2 += ct2 + ct3;
        transcript_ = sha256(m + m2);
        establish(ss);
        net += m2 + expand(chain_, "controller confirm", 32);
        OPENSSL_cleanse(ss.data(), ss.size());
        OPENSSL_cleanse(ss1.data(), ss1.size());
        st_ = WAIT_AUTH;
    }
    void on_m2_kem(const string& m, string& net) {
        const size_t body = NONCE_LEN + ect_len_ + KEM_CT;
        transcript_ = sha256(m1_ + m.substr(0, body));
        string ss = ss1_ + eph_decaps(m.substr(NONCE_LEN, ect_len_));
        ss += Kem::decaps(identity.get(), m.substr(NONCE_LEN + ect_len_, KEM_CT));
        establish(ss);
        OPENSSL_cleanse(ss.data(), ss.size());
        OPENSSL_cleanse(ss1_.data(), ss1_.size());
        string want = expand(chain_, "controller confirm", 32);
        // A test attacker that claims another switch's ID goes on regardless of the result.
        need(!opt.claim_id.empty() || CRYPTO_memcmp(want.data(), m.data() + body, 32) == 0, "controller confirmation invalid");
        record(AUTH, "", 0, net);
        st_ = OPEN;
        ready = true;
    }
    void on_m1(const string& m, string& net) {
        need(m.compare(0, 8, hello_magic()) == 0, "unknown protocol, version or suite");
        if (kem_) return on_m1_kem(m, net);
        string ct, ss = Kem::encaps(m.substr(8 + NONCE_LEN), ct);
        string m2(NONCE_LEN, 0);
        need(RAND_bytes(u8(m2), NONCE_LEN) == 1, "random");
        m2 += ct + identity_id;
        m2 += sign(identity.get(), "pqsdn-v3 controller" + sha256(m + m2));
        transcript_ = sha256(m + m2);
        net += m2;
        establish(ss);
        OPENSSL_cleanse(ss.data(), ss.size());
        st_ = WAIT_AUTH;
    }
    void on_m2(const string& m, string& net) {
        if (kem_) return on_m2_kem(m, net);
        const size_t body = NONCE_LEN + KEM_CT + ID_LEN;
        peer_id = m.substr(NONCE_LEN + KEM_CT, ID_LEN);
        if (!opt.skip_peer_auth)
            need(verify(trusted(peer_id).get(), "pqsdn-v3 controller" + sha256(m1_ + m.substr(0, body)),
                        m.substr(body)), "controller signature invalid");
        transcript_ = sha256(m1_ + m);
        string ss = Kem::decaps(eph_.get(), m.substr(NONCE_LEN, KEM_CT));
        eph_.reset();
        establish(ss);
        OPENSSL_cleanse(ss.data(), ss.size());
        string a = identity_id + sign(identity.get(), "pqsdn-v3 switch" + transcript_);
        record(AUTH, a.data(), a.size(), net);
        st_ = OPEN;
        ready = true;
    }
    void on_record(const string& pt, string& net, string& app) {
        need(pt.size() >= 3, "short record");
        Type t = Type(uint8_t(pt[0]));
        size_t n = size_t(uint8_t(pt[1])) << 8 | uint8_t(pt[2]);
        need(3 + n <= pt.size(), "bad record length");
        string d = pt.substr(3, n);
        records_++;
        if (st_ == WAIT_AUTH) {
            need(t == AUTH && n == (kem_ ? 0 : ID_LEN + SIG_LEN), "switch authentication expected");
            if (!kem_) peer_id = d.substr(0, ID_LEN);
            if (!kem_ && !opt.skip_peer_auth)
                need(verify(trusted(peer_id).get(), "pqsdn-v3 switch" + transcript_, d.substr(ID_LEN)),
                     "switch signature invalid");
            st_ = OPEN;
            ready = true;
            return;
        }
        switch (t) {
        case DATA: app += d; return;
        case CLOSE: closed = true; return;
        case REKEY1: {
            need(!client_ && !rekeying_ && n == epk_len_, "unexpected rekey request");
            string ct, ss = eph_encaps(d, ct);
            next_chain_ = mix(ss, d, ct);
            record(REKEY2, ct.data(), ct.size(), net);
            tx_.set(next_chain_, tx_label(), true);
            rekeying_ = true;
            return;
        }
        case REKEY2:
            need(client_ && rekeying_ && n == ect_len_, "unexpected rekey response");
            next_chain_ = mix(eph_decaps(d), rekey_pk_, d);
            rx_.set(next_chain_, rx_label(), false);
            record(REKEY3, "", 0, net);
            tx_.set(next_chain_, tx_label(), true);
            rekey_done();
            return;
        case REKEY3:
            need(!client_ && rekeying_ && n == 0, "unexpected rekey finish");
            rx_.set(next_chain_, rx_label(), false);
            rekey_done();
            return;
        default: fail("unexpected record type");
        }
    }

public:
    explicit NativeChannel(bool client) : client_(client), st_(client ? WAIT_M2 : WAIT_M1) {}
    ~NativeChannel() override {
        if (client_ && kem_ && st_ == WAIT_M2) pick_++;   // rotation: try the next pinned key
        OPENSSL_cleanse(ss1_.data(), ss1_.size());
        OPENSSL_cleanse(chain_.data(), chain_.size());
        OPENSSL_cleanse(next_chain_.data(), next_chain_.size());
    }
    void start(string& net) override {
        if (!client_) return;
        string pk = eph_keygen(), nonce(NONCE_LEN, 0);
        need(RAND_bytes(u8(nonce), NONCE_LEN) == 1, "random");
        m1_ = hello_magic() + nonce + pk;
        if (kem_) return start_kem(net);
        net += m1_;
    }
    void on_net(const char* d, size_t n, string& net, string& app) override {
        in_.append(d, n);
        size_t at = 0;
        for (;;) {
            size_t have = in_.size() - at;
            if (st_ == WAIT_M1 || st_ == WAIT_M2) {
                size_t want = st_ == WAIT_M1 ? m1_len_ : m2_len_;
                if (st_ == WAIT_M1 && have >= 8)
                    need(in_.compare(at, 8, hello_magic()) == 0, "unknown protocol, version or suite");
                if (have < want) break;
                string m = in_.substr(at, want);
                at += want;
                st_ == WAIT_M1 ? on_m1(m, net) : on_m2(m, net);
                continue;
            }
            if (have < 4) break;
            uint32_t len;
            memcpy(&len, in_.data() + at, 4);
            len = ntohl(len);
            need(len >= TAG + 3 && len <= MAX_PLAIN + TAG, "invalid record length");
            if (have < 4 + size_t(len)) break;
            string pt = rx_.open(in_.substr(at, 4), u8(in_) + at + 4, len);
            at += 4 + len;
            need(!closed, "record after close");
            on_record(pt, net, app);
        }
        in_.erase(0, at);
    }
    void send(const char* d, size_t n, string& net) override {
        const size_t cap = MAX_PLAIN / (opt.pad ? opt.pad : 1) * (opt.pad ? opt.pad : 1) - 3;
        while (n) {
            size_t k = std::min(n, cap);
            record(DATA, d, k, net);
            d += k;
            n -= k;
        }
    }
    void tick(string& net) override {
        if (!client_ || st_ != OPEN || rekeying_) return;
        if (records_ < opt.rekey_records &&
            std::chrono::duration<double>(Clock::now() - keyed_at_).count() < opt.rekey_secs) return;
        rekey_pk_ = eph_keygen();
        record(REKEY1, rekey_pk_.data(), rekey_pk_.size(), net);
        rekeying_ = true;
    }
    void close(string& net) override { if (st_ == OPEN) record(CLOSE, "", 0, net); }
};

static SSL_CTX* tls_ctx;
static int accept_untrusted(int, X509_STORE_CTX*) { return 1; }

static const unsigned char SESSION_CONTEXT[] = {'p', 'q', 's', 'd', 'n'};
// External pre-shared keys in the form OpenSSL expects for AES-256-GCM with SHA-384.
static SSL_SESSION* psk_session(SSL* s, const string& key) {
    static const unsigned char suite[] = {0x13, 0x02};      // TLS_AES_256_GCM_SHA384
    SSL_SESSION* x = SSL_SESSION_new();
    const SSL_CIPHER* c = SSL_CIPHER_find(s, suite);
    if (x && c && SSL_SESSION_set1_master_key(x, u8(key), key.size()) && SSL_SESSION_set_cipher(x, c) &&
        SSL_SESSION_set_protocol_version(x, TLS1_3_VERSION) &&
        SSL_SESSION_set1_id_context(x, SESSION_CONTEXT, sizeof SESSION_CONTEXT)) return x;
    SSL_SESSION_free(x);
    return nullptr;
}
static int psk_client(SSL* s, const EVP_MD* md, const unsigned char** id, size_t* n, SSL_SESSION** out) {
    const string& own = *static_cast<const string*>(SSL_get_app_data(s));
    *out = nullptr;
    if (md && !EVP_MD_is_a(md, "SHA384")) return 1;         // retry with another hash: offer nothing
    auto t = load_psks();
    auto i = t->find(own);
    if (i == t->end()) return 0;
    *id = u8(own);
    *n = own.size();
    return (*out = psk_session(s, i->second)) != nullptr;
}
static int psk_server(SSL* s, const unsigned char* id, size_t n, SSL_SESSION** out) {
    *out = nullptr;                                         // unknown: no key, and no certificate to fall back to
    const string name(reinterpret_cast<const char*>(id), n);
    auto t = load_psks();
    auto i = t->find(name);
    if (i == t->end()) return 1;
    *static_cast<string*>(SSL_get_app_data(s)) = name;
    return (*out = psk_session(s, i->second)) != nullptr;
}

static void init_tls() {
    tls_ctx = SSL_CTX_new(TLS_method());
    need(tls_ctx && SSL_CTX_set_min_proto_version(tls_ctx, TLS1_3_VERSION) &&
         SSL_CTX_set1_groups_list(tls_ctx, opt.groups.c_str()) &&
         SSL_CTX_set_ciphersuites(tls_ctx, "TLS_AES_256_GCM_SHA384"), "TLS setup");
    SSL_CTX_set_num_tickets(tls_ctx, 0);
    SSL_CTX_set_session_cache_mode(tls_ctx, SSL_SESS_CACHE_OFF);
    if (opt.pad > 1) need(SSL_CTX_set_block_padding(tls_ctx, opt.pad), "TLS padding");
    SSL_CTX_set_verify(tls_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       opt.skip_peer_auth ? accept_untrusted : nullptr);
    if (opt.mode == "tls-x509") {
        need(SSL_CTX_use_certificate_chain_file(tls_ctx, opt.cert.c_str()) == 1, "certificate");
        need(SSL_CTX_load_verify_locations(tls_ctx, opt.ca.c_str(), nullptr) == 1, "CA file");
    }
    if (opt.mode == "tls-rpk") need(SSL_CTX_dane_enable(tls_ctx) == 1, "DANE");   // needed for expected RPKs
    if (opt.mode == "tls-psk") {
        SSL_CTX_set_psk_use_session_callback(tls_ctx, psk_client);
        SSL_CTX_set_psk_find_session_callback(tls_ctx, psk_server);
        need(SSL_CTX_set_session_id_context(tls_ctx, SESSION_CONTEXT, sizeof SESSION_CONTEXT) == 1, "TLS context");
        return;
    }
    need(SSL_CTX_use_PrivateKey(tls_ctx, identity.get()) == 1, "TLS key");
}

class TlsChannel : public Channel {
    SSL* ssl_;
    const bool client_;
    void flush(string& net) {
        char b[16384];
        int n;
        while ((n = BIO_read(SSL_get_wbio(ssl_), b, sizeof b)) > 0) net.append(b, size_t(n));
    }
    void check(int r) {
        int e = SSL_get_error(ssl_, r);
        if (e == SSL_ERROR_ZERO_RETURN) closed = true;
        else if (e != SSL_ERROR_WANT_READ) fail("TLS failure");
    }
    void handshake(string& net) {
        int r = SSL_do_handshake(ssl_);
        if (r != 1) { check(r); flush(net); return; }
        if (opt.mode == "tls-rpk") {
            EVP_PKEY* p = SSL_get0_peer_rpk(ssl_);
            need(p != nullptr, "raw public key not negotiated");
            peer_id = key_id(p);
        }
        if (opt.mode == "tls-psk") need(SSL_session_reused(ssl_) == 1 && !peer_id.empty(), "pre-shared key not used");
        ready = true;
        flush(net);
    }
public:
    explicit TlsChannel(bool client) : ssl_(SSL_new(tls_ctx)), client_(client) {
        need(ssl_ != nullptr, "SSL_new");
        SSL_set_bio(ssl_, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        if (opt.mode == "tls-rpk") {
            static const unsigned char types[] = {TLSEXT_cert_type_rpk};
            need(SSL_set1_server_cert_type(ssl_, types, 1) && SSL_set1_client_cert_type(ssl_, types, 1), "RPK");
            if (!opt.skip_peer_auth) {
                auto t = load_trust();
                need(!t->empty(), "no authorized peer keys");
                need(SSL_dane_enable(ssl_, nullptr) == 1, "DANE");
                for (auto& k : *t) need(SSL_add_expected_rpk(ssl_, k.second.get()) == 1, "expected RPK");
            }
        } else if (opt.mode == "tls-psk") {
            SSL_set_app_data(ssl_, &peer_id);     // identity of the key: chosen here or found by the server
            auto t = load_psks();
            need(!t->empty(), "no pre-shared keys");
            if (client_) peer_id = t->begin()->first;
        } else if (client_ && !opt.skip_peer_auth) {
            need(SSL_set1_host(ssl_, "ctrl") == 1, "TLS host name");
        }
        client ? SSL_set_connect_state(ssl_) : SSL_set_accept_state(ssl_);
    }
    ~TlsChannel() override { SSL_free(ssl_); ERR_clear_error(); }
    void start(string& net) override { if (client_) handshake(net); }
    void on_net(const char* d, size_t n, string& net, string& app) override {
        need(BIO_write(SSL_get_rbio(ssl_), d, int(n)) == int(n), "BIO");
        if (!ready) handshake(net);
        if (!ready) return;
        char b[16384];
        int r;
        while ((r = SSL_read(ssl_, b, sizeof b)) > 0) app.append(b, size_t(r));
        check(r);
        flush(net);
    }
    void send(const char* d, size_t n, string& net) override {
        if (n) need(SSL_write(ssl_, d, int(n)) == int(n), "SSL_write");
        flush(net);
    }
    void close(string& net) override { if (ready) { SSL_shutdown(ssl_); flush(net); } }
};

// ---------------------------------------------------------------- sockets
struct Fd {
    int fd = -1;
    Fd() = default;
    explicit Fd(int f) : fd(f) {}
    Fd(const Fd&) = delete;
    Fd& operator=(Fd&& o) noexcept { std::swap(fd, o.fd); return *this; }
    ~Fd() { if (fd >= 0) ::close(fd); }
};
static addrinfo* resolve(const string& hp, bool passive) {
    size_t c = hp.rfind(':');
    need(c != string::npos, "address must be host:port");
    addrinfo h{}, *r = nullptr;
    h.ai_socktype = SOCK_STREAM;
    if (passive) h.ai_flags = AI_PASSIVE;
    need(getaddrinfo(hp.substr(0, c).c_str(), hp.substr(c + 1).c_str(), &h, &r) == 0, "cannot resolve address");
    return r;
}
static void tune(int fd) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
}
static int dial(const string& hp) {
    addrinfo* a = resolve(hp, false);
    int fd = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int r = fd < 0 ? -1 : connect(fd, a->ai_addr, a->ai_addrlen);
    freeaddrinfo(a);
    if (r != 0) { if (fd >= 0) ::close(fd); fail("cannot connect to " + hp); }
    tune(fd);
    return fd;
}
// Returns false at end of file.
static bool read_some(int fd, char* b, size_t cap, size_t& n) {
    ssize_t r = recv(fd, b, cap, 0);
    n = r > 0 ? size_t(r) : 0;
    if (r == 0) return false;
    if (r < 0 && errno != EAGAIN && errno != EINTR) fail("connection reset");
    return true;
}
static void write_some(int fd, string& b) {
    ssize_t r = ::send(fd, b.data(), b.size(), MSG_NOSIGNAL);
    if (r > 0) b.erase(0, size_t(r));
    else if (errno != EAGAIN && errno != EINTR) fail("connection reset");
}

// ---------------------------------------------------------------- priority
// Controller side only, after decryption, so the DSCP value is never visible on
// the network. The proxy hands the controller a small window of PACKET_INs and
// keeps the rest in three queues shared by all switches. A PACKET_OUT that returns
// the same packet frees its slot and the slots of older requests, which the
// controller has passed without an answer. Requests stay counted while the
// controller is silent, so a pause cannot build up a hidden backlog that urgent
// requests would have to wait behind. The window grows only during silence, for
// applications that never answer. All other messages pass at once.
class OfStream {       // cuts a byte stream into OpenFlow messages
    string buf_;
public:
    template <class F> void feed(const char* d, size_t n, F&& each) {
        buf_.append(d, n);
        size_t at = 0;
        while (buf_.size() - at >= 8) {
            size_t len = size_t(uint8_t(buf_[at + 2])) << 8 | uint8_t(buf_[at + 3]);
            need(len >= 8, "invalid OpenFlow length");
            if (buf_.size() - at < len) break;
            each(buf_.substr(at, len));
            at += len;
        }
        buf_.erase(0, at);
    }
};

struct PacketInfo { int dscp = 0; uint32_t port = 0; bool lldp = false; };
// The inner packet is chosen by hosts, so every read is bounds checked.
static PacketInfo inspect(const string& m) {
    PacketInfo r;
    auto b = [&](size_t i) -> unsigned { return i < m.size() ? uint8_t(m[i]) : 0; };
    auto h = [&](size_t i) { return b(i) << 8 | b(i + 1); };
    if (b(0) < 4) return r;                          // OpenFlow 1.3 and later
    const size_t mlen = h(26), mend = 24 + mlen;
    for (size_t o = 28; o + 4 <= mend && o + 4 <= m.size(); o += 4 + b(o + 3))
        if (h(o) == 0x8000 && b(o + 2) >> 1 == 0 && b(o + 3) == 4) { r.port = h(o + 4) << 16 | h(o + 6); break; }
    size_t e = 24 + (mlen + 7) / 8 * 8 + 2 + 12;     // EtherType of the inner frame
    for (int tags = 0; tags < 2 && (h(e) == 0x8100 || h(e) == 0x88a8); tags++) e += 4;
    r.lldp = h(e) == 0x88cc;
    if (h(e) == 0x0800) r.dscp = int(b(e + 3) >> 2);
    else if (h(e) == 0x86dd) r.dscp = int((h(e + 2) >> 6) & 63);
    return r;
}

// Identifies a packet in a PACKET_IN and in the PACKET_OUT that answers it: the
// buffer number, or the packet itself when the switch does not buffer it.
static uint64_t packet_key(const string& m) {
    auto h = [&](size_t i) -> size_t { return i + 1 < m.size() ? size_t(uint8_t(m[i])) << 8 | uint8_t(m[i + 1]) : 0; };
    const uint64_t buffer = h(8) << 16 | h(10);
    if (buffer != 0xffffffff) return buffer;
    const size_t at = uint8_t(m[1]) == 10 ? 24 + (h(26) + 7) / 8 * 8 + 2 : 24 + h(16);
    return std::hash<std::string_view>{}(std::string_view(m).substr(std::min(at, m.size()))) | uint64_t(1) << 63;
}

class Scheduler {
public:
    static constexpr int STRANGE = 16;
    struct Sent { Clock::time_point at; uint64_t key; };
    struct Bucket { double tokens; Clock::time_point at; };
    struct Conn {
        Fd wake{eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)};
        string out;                                  // released, not yet written
        std::deque<Sent> inflight;
        int strange = STRANGE;                       // answers in a row that match no request
        bool counting = true;                        // after many of them: only count answers
        std::map<uint64_t, Bucket> budgets;          // per ingress port and class
    };
private:
    static constexpr size_t MAX_WINDOW = 4096, MAX_BUDGETS = 4096, MAX_GAP = 512;
    static constexpr double BURST = 20;
    static constexpr std::chrono::milliseconds ANSWER_TIME{50}, GIVE_UP{1000};
    struct Item { Conn* c; string m; uint64_t key; };
    std::mutex mu_;
    std::set<Conn*> conns_;
    std::deque<Item> q_[3];
    size_t outstanding_ = 0, window_ = opt.window, dropped_ = 0;
    double gap_ = 0;                                 // recent requests without an answer between two answers
    Clock::time_point answer_{}, widened_{};         // last sign of life, last change of the window

    // 0 to 2: queue, -1: pass at once. LLDP belongs to topology discovery, is cheap
    // and never answered, so it would only block the window.
    int level(Conn& c, const string& m, Clock::time_point now) {
        const PacketInfo i = inspect(m);
        int l = 2;
        if (i.lldp) l = -1;
        else if (i.dscp == 46 || i.dscp == 48 || i.dscp == 56) l = 0;   // EF, CS6, CS7
        else if (i.dscp == 34 || i.dscp == 36 || i.dscp == 38) l = 1;   // AF41 to AF43
        if (l == 2 || opt.urgent_rate <= 0) return l;
        // Hosts choose what they send, so each ingress port has a budget per class.
        const uint64_t key = uint64_t(i.port) << 2 | uint64_t(l + 1);
        auto f = c.budgets.find(key);
        if (f == c.budgets.end()) {
            if (c.budgets.size() >= MAX_BUDGETS) return 2;
            f = c.budgets.emplace(key, Bucket{BURST, now}).first;
        }
        Bucket& b = f->second;
        b.tokens = std::min(BURST, b.tokens + opt.urgent_rate * std::chrono::duration<double>(now - b.at).count());
        b.at = now;
        if (b.tokens < 1) return 2;
        b.tokens -= 1;
        return l;
    }
    void pump(Conn* self, Clock::time_point now) {
        while (outstanding_ < window_) {
            auto* q = !q_[0].empty() ? &q_[0] : !q_[1].empty() ? &q_[1] : &q_[2];
            if (q->empty()) return;
            Conn* c = q->front().c;
            c->out += q->front().m;
            const uint64_t q_key = q->front().key;
            q->pop_front();
            if (outstanding_ == 0) answer_ = widened_ = now;     // the controller was idle until now
            c->inflight.push_back({now, q_key});
            outstanding_++;
            if (c != self) (void)!eventfd_write(c->wake.fd, 1);
        }
    }
    // Forgets requests sent before the given time, on all connections.
    void forget(Clock::time_point before) {
        for (Conn* c : conns_)
            for (; !c->inflight.empty() && c->inflight.front().at < before; outstanding_--) c->inflight.pop_front();
    }
    // Silence: a paused controller gets a little more work, one that has not
    // answered for a second is taken for one that never does.
    void stalled(Clock::time_point now) {
        if (outstanding_ < window_ || now - widened_ < ANSWER_TIME) return;
        widened_ = now;
        if (now - answer_ < GIVE_UP) { window_ += opt.window; return; }
        window_ = std::min(MAX_WINDOW, window_ * 2);
        if (window_ == MAX_WINDOW) forget(now);
    }
public:
    void add(Conn* c) { std::lock_guard<std::mutex> g(mu_); conns_.insert(c); }
    void remove(Conn* c) {
        std::lock_guard<std::mutex> g(mu_);
        outstanding_ -= c->inflight.size();
        c->inflight.clear();
        for (auto& q : q_) {
            std::deque<Item> keep;
            for (auto& i : q) if (i.c != c) keep.push_back(std::move(i));
            q.swap(keep);
        }
        conns_.erase(c);
        pump(nullptr, Clock::now());
    }
    void submit(Conn* c, string m) {
        if (uint8_t(m[1]) != 10) { std::lock_guard<std::mutex> g(mu_); c->out += m; return; }   // not a PACKET_IN
        std::lock_guard<std::mutex> g(mu_);
        const auto now = Clock::now();
        const int l = level(*c, m, now);
        if (l < 0) { c->out += m; return; }
        const uint64_t key = packet_key(m);
        q_[l].push_back({c, std::move(m), key});
        if (q_[0].size() + q_[1].size() + q_[2].size() > opt.queue_max) {   // drop the newest least urgent one
            (!q_[2].empty() ? q_[2] : !q_[1].empty() ? q_[1] : q_[0]).pop_back();
            if (dropped_++ % 10000 == 0) fprintf(stderr, "queue full, %zu PACKET_INs dropped\n", dropped_);
        }
        pump(c, now);
    }
    void answered(Conn* c, const string& m) {
        std::lock_guard<std::mutex> g(mu_);
        const uint64_t key = packet_key(m);
        const auto now = Clock::now();
        auto find = [&](std::deque<Sent>& d) { return std::find_if(d.begin(), d.end(), [&](const Sent& s) { return s.key == key; }); };
        Conn* from = c;                              // the answer may leave through another switch
        auto i = find(c->inflight);
        if (i == c->inflight.end())
            for (Conn* o : conns_)
                if (auto j = find(o->inflight); j != o->inflight.end()) { from = o; i = j; break; }
        auto& f = from->inflight;
        size_t skipped = 0;
        if (i != f.end()) {
            c->strange = 0;
            c->counting = false;
            skipped = size_t(i - f.begin());
            const auto at = i->at;
            f.erase(f.begin(), i + 1);
            outstanding_ -= skipped + 1;
            forget(at - ANSWER_TIME);                // the controller has passed these as well
        } else {
            // Sent by the controller on its own, unless there are many in a row: then
            // it rewrites packets, answers are only counted, and old requests expire.
            if (f.empty() || (c->strange < STRANGE && ++c->strange < STRANGE)) return;
            const size_t n = std::min(f.size(), c->counting ? size_t(1) : size_t(STRANGE));
            c->counting = true;                      // the ignored ones count from now on
            f.erase(f.begin(), f.begin() + long(n));
            outstanding_ -= n;
            forget(now - GIVE_UP);
        }
        gap_ = std::min(double(MAX_GAP), std::max(double(skipped), gap_ * 31 / 32));
        window_ = opt.window + size_t(gap_);                 // unanswered requests do not use up the window
        answer_ = widened_ = now;
        pump(c, now);
    }
    // Moves released messages to the connection and returns true while answers are due.
    bool collect(Conn* c, string& to_app) {
        std::lock_guard<std::mutex> g(mu_);
        const auto now = Clock::now();
        stalled(now);
        pump(c, now);
        to_app += c->out;
        c->out.clear();
        return outstanding_ > 0;
    }
};
static Scheduler& scheduler() { static Scheduler* s = new Scheduler; return *s; }   // outlives all threads
struct Scheduled {     // registration of one connection
    Scheduler::Conn conn;
    OfStream up, down;
    Scheduled() { need(conn.wake.fd >= 0, "eventfd"); scheduler().add(&conn); }
    ~Scheduled() { scheduler().remove(&conn); }
};

// ---------------------------------------------------------------- connection
// Connections whose peer is not authenticated yet. One source address can hold at
// most three quarters of the slots, so it cannot lock out everyone else.
class Pending {
    static inline std::mutex mu_;
    static inline std::map<string, int> by_source_;
    static inline int total_ = 0;
    string src_;
    bool held_ = true;
    explicit Pending(string src) : src_(std::move(src)) {}
public:
    static std::shared_ptr<Pending> take(const string& src) {
        std::lock_guard<std::mutex> g(mu_);
        auto it = by_source_.find(src);
        if (total_ >= opt.max_pending || (it != by_source_.end() && it->second >= std::max(1, opt.max_pending * 3 / 4)))
            return nullptr;
        total_++;
        by_source_[src]++;
        return std::shared_ptr<Pending>(new Pending(src));
    }
    void release() {
        if (!held_) return;
        held_ = false;
        std::lock_guard<std::mutex> g(mu_);
        total_--;
        if (--by_source_[src_] == 0) by_source_.erase(src_);
    }
    ~Pending() { release(); }
};

// Controller side: connections to the controller that it has not answered yet. A
// controller that is busy accepts slowly; when its listen queue is full the kernel
// drops the next connection request and TCP retries only after about one second.
// Authenticated channels therefore wait here instead, until fewer than
// --upstream-window connections are unanswered. A connection counts as answered when
// the controller sends its first bytes (OpenFlow HELLO), or after one second.
class UpstreamGate {
    static inline std::mutex mu_;
    static inline std::condition_variable cv_;
    static inline int used_ = 0;
    bool held_ = false;
    Clock::time_point at_{};
public:
    void acquire() {
        if (opt.upstream_window <= 0) return;
        std::unique_lock<std::mutex> l(mu_);
        cv_.wait_for(l, std::chrono::seconds(2), [] { return used_ < opt.upstream_window; });
        used_++;            // also after the wait timed out: never worse than without the gate
        held_ = true;
        at_ = Clock::now();
    }
    void release() {
        if (!held_) return;
        held_ = false;
        { std::lock_guard<std::mutex> g(mu_); used_--; }
        cv_.notify_one();
    }
    bool held() const { return held_; }
    bool expired(Clock::time_point now) const { return held_ && now - at_ > std::chrono::seconds(1); }
    ~UpstreamGate() { release(); }
};

static void relay(int accepted, Pending& slot) {
    constexpr size_t HIGH = 1 << 20;
    const bool client = opt.sw();
    Fd app(client ? accepted : -1), net(client ? -1 : accepted);
    tune(accepted);
    if (client) net = Fd(dial(opt.connect));
    UpstreamGate gate;
    OfStream bind_up;      // --bind: messages from the switch, checked before forwarding
    std::optional<uint64_t> announced;
    std::unique_ptr<Channel> ch;
    if (opt.mode.rfind("native", 0) == 0) ch = std::make_unique<NativeChannel>(client);
    else ch = std::make_unique<TlsChannel>(client);
    string to_net, to_app, fresh;
    std::unique_ptr<Scheduled> sched;
    if (opt.priority) sched = std::make_unique<Scheduled>();
    ch->start(to_net);
    const auto begin = Clock::now();
    auto checked = begin;
    bool app_eof = false;
    std::vector<char> buf(MAX_PLAIN - 1024);
    for (;;) {
        if (ch->ready && app.fd < 0) {                                 // only after authentication
            if (!opt.bind.empty()) bound_dpid(ch->peer_id);             // fail-closed, before the controller
            gate.acquire();
            app = Fd(dial(opt.connect));
        }
        if (ch->ready) slot.release();
        const bool waiting = sched && scheduler().collect(&sched->conn, to_app);
        if (ch->closed && to_app.empty()) return;
        if (app_eof && to_net.empty()) return;
        pollfd p[3] = {{net.fd, 0, 0}, {app.fd, 0, 0}, {sched ? sched->conn.wake.fd : -1, POLLIN, 0}};
        if (to_app.size() < HIGH && !ch->closed) p[0].events |= POLLIN;
        if (!to_net.empty()) p[0].events |= POLLOUT;
        if (ch->ready && to_net.size() < HIGH && !app_eof) p[1].events |= POLLIN;
        if (!to_app.empty()) p[1].events |= POLLOUT;
        if (!p[1].events) p[1].fd = -1;
        if (poll(p, 3, waiting ? 20 : gate.held() ? 50 : 500) < 0 && errno != EINTR) fail("poll");
        const auto now = Clock::now();
        if (gate.expired(now)) gate.release();
        if (!ch->ready && std::chrono::duration<double>(now - begin).count() > opt.hs_timeout)
            fail("handshake timeout");
        size_t n;
        eventfd_t woken;
        if (p[2].revents & POLLIN) (void)!eventfd_read(sched->conn.wake.fd, &woken);
        if (p[0].revents & POLLOUT) write_some(net.fd, to_net);
        if (p[1].revents & POLLOUT) write_some(app.fd, to_app);
        if (p[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            bool more = read_some(net.fd, buf.data(), buf.size(), n);
            if (n && !sched) {
                const size_t before = to_app.size();
                ch->on_net(buf.data(), n, to_net, to_app);
                if (!opt.bind.empty())
                    bind_up.feed(to_app.data() + before, to_app.size() - before, [&](const string& m) { check_dpid(m, ch->peer_id, announced); });
            }
            if (n && sched) {
                ch->on_net(buf.data(), n, to_net, fresh);
                if (!opt.bind.empty())
                    bind_up.feed(fresh.data(), fresh.size(), [&](const string& m) { check_dpid(m, ch->peer_id, announced); });
                sched->up.feed(fresh.data(), fresh.size(), [&](string m) { scheduler().submit(&sched->conn, std::move(m)); });
                fresh.clear();
            }
            if (!more && !ch->closed) fail("channel truncated without an authenticated close");
        }
        if (p[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            bool more = read_some(app.fd, buf.data(), buf.size(), n);
            if (n || !more) gate.release();                            // the controller answered
            if (n) ch->send(buf.data(), n, to_net);
            if (n && sched) sched->down.feed(buf.data(), n, [&](const string& m) {
                if (uint8_t(m[1]) == 13) scheduler().answered(&sched->conn, m);   // PACKET_OUT
            });
            if (!more) { app_eof = true; ch->close(to_net); }
        }
        if (ch->ready && !app_eof) ch->tick(to_net);
        if (ch->ready && !opt.skip_peer_auth && !ch->peer_id.empty() && now - checked > std::chrono::milliseconds(500)) {
            checked = now;
            if (!still_trusted(ch->peer_id)) fail("peer key was revoked");
            if (!opt.bind.empty()) {                                   // binding removed or changed: close
                const uint64_t b = bound_dpid(ch->peer_id);
                if (announced && *announced != b) dpid_mismatch(*announced);
            }
        }
        if (sched) scheduler().collect(&sched->conn, to_app);
        // Send at once when possible instead of waiting for another poll round.
        if (!to_net.empty()) write_some(net.fd, to_net);
        if (!to_app.empty() && app.fd >= 0) write_some(app.fd, to_app);
    }
}

static bool rate_ok(const string& src) {
    if (opt.hs_rate <= 0) return true;
    struct Bucket { double tokens; Clock::time_point at; };
    static std::map<string, Bucket> b;    // used by the accept loop only
    const auto now = Clock::now();
    const double burst = std::max(1.0, opt.hs_rate);
    if (b.size() > 65536) b.clear();
    auto& x = b.try_emplace(src, Bucket{burst, now}).first->second;
    x.tokens = std::min(burst, x.tokens + opt.hs_rate * std::chrono::duration<double>(now - x.at).count());
    x.at = now;
    if (x.tokens < 1) return false;
    x.tokens -= 1;
    return true;
}

static void serve() {
    addrinfo* a = resolve(opt.listen, true);
    int s = socket(a->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    need(s >= 0 && bind(s, a->ai_addr, a->ai_addrlen) == 0 && listen(s, 1024) == 0, "cannot listen");
    freeaddrinfo(a);
    fprintf(stderr, "ready role=%s mode=%s pad=%zu\n", opt.role.c_str(), opt.mode.c_str(), opt.pad);
    for (;;) {
        sockaddr_storage ss{};
        socklen_t sl = sizeof ss;
        int c = accept4(s, reinterpret_cast<sockaddr*>(&ss), &sl, SOCK_CLOEXEC);
        if (c < 0) { if (errno == EMFILE || errno == ENFILE) usleep(10000); continue; }
        char host[64] = "?";
        getnameinfo(reinterpret_cast<sockaddr*>(&ss), sl, host, sizeof host, nullptr, 0, NI_NUMERICHOST);
        if (!rate_ok(host)) { ::close(c); continue; }
        auto slot = Pending::take(host);
        if (!slot) { ::close(c); continue; }
        try {
            std::thread([c, slot = std::move(slot)] {
                try { relay(c, *slot); }
                catch (const std::exception& e) { fprintf(stderr, "closed: %s\n", e.what()); }
            }).detach();
        } catch (const std::system_error&) { ::close(c); }
    }
}

int main(int argc, char** argv) try {
    signal(SIGPIPE, SIG_IGN);
    std::map<string, string*> str = {{"--role", &opt.role}, {"--listen", &opt.listen}, {"--connect", &opt.connect},
        {"--mode", &opt.mode}, {"--key", &opt.key}, {"--cert", &opt.cert}, {"--ca", &opt.ca},
        {"--trust", &opt.trust}, {"--groups", &opt.groups}, {"--bind", &opt.bind}};
    for (int i = 1; i < argc; i++) {
        string a = argv[i];
        if (a == "--verbose") { opt.verbose = true; continue; }
        if (a == "--priority") { opt.priority = true; continue; }
#ifdef NEGATIVE_CONTROLS
        if (a == "--insecure-skip-peer-auth") { opt.skip_peer_auth = true; continue; }
        // Attacker for the key-theft experiment: claim the identity of the switch whose public
        // key is in the given file, while holding a different (for example stolen) private key.
        if (a == "--attack-claim-id" && i + 1 < argc) {
            FILE* f = fopen(argv[++i], "r");
            need(f != nullptr, "cannot open --attack-claim-id");
            Pkey k(PEM_read_PUBKEY(f, nullptr, nullptr, nullptr));
            fclose(f);
            need(k != nullptr, "cannot parse --attack-claim-id");
            opt.claim_id = key_id(k.get());
            continue;
        }
#endif
        need(i + 1 < argc, ("unknown option or missing value: " + a).c_str());
        string v = argv[++i];
        if (str.count(a)) *str[a] = v;
        else if (a == "--pad") opt.pad = std::stoul(v);
        else if (a == "--rekey-secs") opt.rekey_secs = std::stod(v);
        else if (a == "--rekey-records") opt.rekey_records = std::stoull(v);
        else if (a == "--max-pending") opt.max_pending = std::stoi(v);
        else if (a == "--urgent-rate") opt.urgent_rate = std::stod(v);
        else if (a == "--window") opt.window = std::stoul(v);
        else if (a == "--queue-max") opt.queue_max = std::stoul(v);
        else if (a == "--hs-rate") opt.hs_rate = std::stod(v);
        else if (a == "--hs-timeout") opt.hs_timeout = std::stod(v);
        else if (a == "--upstream-window") opt.upstream_window = std::stoi(v);
        else fail("unknown option " + a);
    }
    need(opt.role == "sw" || opt.role == "ctrl", "--role must be sw or ctrl");
    need(opt.mode == "native" || opt.mode == "native-kem" || opt.mode == "native-hybrid" || opt.mode == "tls-rpk" || opt.mode == "tls-x509" || opt.mode == "tls-psk", "unknown --mode");
    need(opt.mode != "tls-psk" || !opt.skip_peer_auth, "tls-psk always authenticates");
    need(!opt.priority || (!opt.sw() && opt.window >= 1 && opt.queue_max >= 1), "--priority is for the controller side and needs --window and --queue-max above 0");
    need(opt.pad <= 8192, "--pad must be at most 8192");
    need(opt.bind.empty() || (!opt.sw() && opt.mode != "tls-x509" && !opt.skip_peer_auth),
         "--bind is for the controller side, with a key mode (not tls-x509)");
    need(opt.upstream_window == 0 || (!opt.sw() && opt.upstream_window > 0), "--upstream-window is for the controller side and must be positive");
    need(opt.mode != "tls-x509" || (!opt.cert.empty() && !opt.ca.empty()), "tls-x509 needs --cert and --ca");
    need(opt.mode == "tls-x509" || !opt.trust.empty() || opt.skip_peer_auth, "--trust is required");
    if (opt.mode != "tls-psk") {
        FILE* f = fopen(opt.key.c_str(), "r");
        need(f != nullptr, "cannot open --key");
        identity.reset(PEM_read_PrivateKey(f, nullptr, nullptr, nullptr));
        fclose(f);
        need(identity != nullptr, "cannot parse --key");
    }
    if (opt.mode == "native") need(EVP_PKEY_is_a(identity.get(), "ML-DSA-87"), "native mode needs an ML-DSA-87 key");
    if (opt.mode == "native-kem" || opt.mode == "native-hybrid")
        need(EVP_PKEY_is_a(identity.get(), "ML-KEM-1024") && !opt.skip_peer_auth, "native-kem and native-hybrid need an ML-KEM-1024 key");
    if (identity && opt.mode != "tls-x509") identity_id = key_id(identity.get());
    if (opt.mode.rfind("tls", 0) == 0) init_tls();
    serve();
} catch (const std::exception& e) {
    fprintf(stderr, "pqcproxy: %s\n", e.what());
    return 1;
}
