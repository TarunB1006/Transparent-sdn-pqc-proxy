// Median cost of single ML-KEM-1024 and ML-DSA-87 operations in OpenSSL 3.5.4.
// g++ -O2 -std=c++17 bench_prim.cpp -I$O/include -L$O/lib -lcrypto -Wl,-rpath,$O/lib -o build/bench_prim
#include <openssl/evp.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <vector>
using C = std::chrono::steady_clock;
static void ok(int r) { if (r <= 0) { puts("openssl error"); exit(1); } }
struct Op { const char* n; std::function<void()> f; std::vector<double> v; };
int main() {
    EVP_PKEY* k = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024");
    EVP_PKEY* s = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87");
    if (!k || !s) return 1;
    std::vector<unsigned char> ct(1568), ss(32), sig(4627), msg(64, 7);
    std::vector<Op> ops;
    auto run = [&](const char* n, std::function<void()> f) { ops.push_back({n, f, {}}); };
    run("ML-KEM-1024 keygen", [&] { EVP_PKEY_free(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-1024")); });
    std::function<void()> enc = [&] { auto* c = EVP_PKEY_CTX_new(k, nullptr); size_t a = ct.size(), b = ss.size();
        ok(EVP_PKEY_encapsulate_init(c, nullptr)); ok(EVP_PKEY_encapsulate(c, ct.data(), &a, ss.data(), &b)); EVP_PKEY_CTX_free(c); };
    run("ML-KEM-1024 encaps", enc);
    run("ML-KEM-1024 decaps", [&] { auto* c = EVP_PKEY_CTX_new(k, nullptr); size_t b = ss.size();
        ok(EVP_PKEY_decapsulate_init(c, nullptr)); ok(EVP_PKEY_decapsulate(c, ss.data(), &b, ct.data(), ct.size())); EVP_PKEY_CTX_free(c); });
    run("ML-DSA-87 sign", [&] { auto* m = EVP_MD_CTX_new(); size_t l = sig.size(); msg[0]++;
        ok(EVP_DigestSignInit_ex(m, nullptr, nullptr, nullptr, nullptr, s, nullptr)); ok(EVP_DigestSign(m, sig.data(), &l, msg.data(), msg.size())); EVP_MD_CTX_free(m); });
    run("ML-DSA-87 verify", [&] { auto* m = EVP_MD_CTX_new();
        ok(EVP_DigestVerifyInit_ex(m, nullptr, nullptr, nullptr, nullptr, s, nullptr)); ok(EVP_DigestVerify(m, sig.data(), sig.size(), msg.data(), msg.size())); EVP_MD_CTX_free(m); });
    // Operations are interleaved so that changes of the clock frequency affect all of them.
    for (int i = 0; i < 2200; i++)
        for (auto& o : ops) {
            auto a = C::now(); o.f(); auto b = C::now();
            if (i >= 200) o.v.push_back(std::chrono::duration<double, std::micro>(b - a).count());
        }
    for (auto& o : ops) { std::sort(o.v.begin(), o.v.end()); printf("%s,%.1f,%.1f\n", o.n, o.v[1000], o.v[1900]); }
}
