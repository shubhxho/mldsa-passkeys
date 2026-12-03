// Times keygen / sign / verify for each ML-DSA parameter set and ES256.
//   ./bench [iterations]
#include <chrono>
#include <cstdio>
#include <cstdlib>

#include "mldsa_passkeys/cose.hpp"
#include "mldsa_passkeys/mldsa.hpp"

using namespace mldsa_pk;
using Clock = std::chrono::steady_clock;

template <class F>
static double per_op_us(int n, F&& f) {
  auto t0 = Clock::now();
  for (int i = 0; i < n; ++i) f(i);
  return std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / n;
}

static volatile std::size_t sink;

int main(int argc, char** argv) {
  int n = argc > 1 ? std::atoi(argv[1]) : 1000;
  if (n <= 0) n = 1000;
  std::printf("%d iterations; times are microseconds per operation\n", n);
  std::printf("%-10s %10s %10s %10s\n", "alg", "keygen", "sign", "verify");
  Bytes msg(64, 0x42);
  for (const auto* p : {&mldsa::kMlDsa44, &mldsa::kMlDsa65, &mldsa::kMlDsa87}) {
    std::array<std::uint8_t, 32> seed{};
    double kg = per_op_us(n, [&](int i) {
      seed[0] = std::uint8_t(i);
      sink = mldsa::keygen(*p, seed).second.size();
    });
    auto [sk, pk] = mldsa::keygen(*p, seed);
    std::array<std::uint8_t, 32> rnd{};
    Bytes sig;
    double sg = per_op_us(n, [&](int i) {
      rnd[0] = std::uint8_t(i);
      rnd[1] = std::uint8_t(i >> 8);
      sig = *sk.sign(msg, {}, rnd);
    });
    double vf = per_op_us(n, [&](int) { sink = mldsa::verify(*p, pk, msg, {}, sig); });
    std::printf("%-10s %10.1f %10.1f %10.1f\n", p->name, kg, sg, vf);
  }
  auto key = PrivateKey::generate(Alg::Es256);
  Bytes sig;
  double kg = per_op_us(n, [&](int) { sink = PrivateKey::generate(Alg::Es256).public_key().size(); });
  double sg = per_op_us(n, [&](int) { sig = key.sign(msg); });
  double vf = per_op_us(n, [&](int) { sink = verify_signature(Alg::Es256, key.public_key(), msg, sig); });
  std::printf("%-10s %10.1f %10.1f %10.1f   (OpenSSL)\n", "ES256", kg, sg, vf);
  return 0;
}
