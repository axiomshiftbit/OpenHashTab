// SPDX-License-Identifier: GPL-3.0-or-later
#include "ExtendedHash.h"
#include "ExtendedHashVectors.h"
extern "C" {
#include "KeccakHash.h"
#include "KangarooTwelve.h"
}
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

static size_t checks;
// One update crossing 2^32 input bits used to wrap Kupyna's size_t arithmetic
// on x86. Compare it with smaller updates and exercise carry into bit 64.
static void CheckKupynaLength() {
  std::vector<uint8_t> input((size_t{1} << 29) + 17, 0x5a);
  const auto run = [&](auto context, auto initialize, auto update, auto finish, size_t bytes) {
    initialize(&context);
    update(&context, input.data(), input.size());
    if (context.total != uint64_t{input.size()} * 8 || context.total_high != 0)
      throw std::runtime_error("Kupyna length truncated at 2^32 bits");
    uint8_t once[64]{}, streamed[64]{};
    finish(&context, once);
    initialize(&context);
    for (size_t offset = 0; offset < input.size(); offset += 1024 * 1024)
      update(&context, input.data() + offset, std::min(size_t{1024 * 1024}, input.size() - offset));
    finish(&context, streamed);
    if (std::memcmp(once, streamed, bytes)) throw std::runtime_error("Kupyna large-update partition mismatch");
    initialize(&context);
    context.total = UINT64_MAX - 7;
    context.total_high = 17;
    update(&context, input.data(), 1);
    if (context.total != 0 || context.total_high != 18)
      throw std::runtime_error("Kupyna lost carry into the high length word");
    ++checks;
  };
  run(kupyna256_ctx_t{}, kupyna256_init, kupyna256_update, kupyna256_final, 32);
  run(kupyna512_ctx_t{}, kupyna512_init, kupyna512_update, kupyna512_final, 64);
}
static std::string Unhex(std::string_view hex) {
  std::string result;
  for (size_t i = 0; i < hex.size(); i += 2)
    result += static_cast<char>(std::stoul(std::string(hex.substr(i, 2)), nullptr, 16));
  return result;
}
// Seed only the chunk count to exercise the 32 TiB transition without
// reading 32 TiB. Expected prefixes come from the pinned 64-bit implementation.
static void CheckKangarooTwelveLength() {
  constexpr const char* answers[] = {
    "adc7ee69aea51301b20d06f00b7f9e86ef47341d6d3f62183aae911e2c67b8be5d29cd5f5a470e4144085e45d2ed362878f49a9ec71e6368bc3fbcbdae8c7cd1",
    "48e72ceef82cf5b2f8045a0e2e16c8583ea152c8ebdd8c7541eae6ae940b401723f88311ab14b95fbdca9158c998134eb3a59a7cf2e9673b38cdf82b424f461b",
    "0b87ff778ea61505b57713cc50ea1e4bc61bf5dae0d1f50f77b496575ac2985189173a5eb93c7cf3a7645bad72385bee6a7f48681decbfdecd46c3dd4821d5e3",
    "993730a345d655e129c2d0a95a8486d66ef17f21d3f807c5a778e80d3b9215a3cd1d1a811b9cdf5dde74915e60fb6de7bc311f249a31ead66e8ef36be077673a",
    "1acea2a92f2462c60309213353916c1123e2658906148a887590b36184915889cc9a6d875bc43a6e5c6f3a925c0779a9c8d3fe39dcb65fc9f0d15ba3c251ac8f",
    "f193f52224c7b01fff2dc087c5b646b9bd90e8a24e778752b97a741bf5cea6dd3fb9adc252f48c46d1e681ac303c66f19780f6d1d6943c9d2ec0d6328cb8f6f3",
    "1bc0a8d0b1daa0bee624ea5b9b1226c475ae7baa3729df507480a8a8b6e6a7c50c56c1403a15de21be1f50cb68bec6f408efc9c060d084b89a6d1ed7047df512",
    "fb7029170f3dd670c840098b4d454a07220f3d3cbb47b1590acaa295d3c01f04046a082521de68e4c94e1ffe98a5fa331f1731979b2114859f74885fb3002f40",
  };
  const unsigned char input[8193]{};
  for (unsigned i = 0; i < std::size(answers); ++i) {
    const auto expected = Unhex(answers[i]);
    for (const auto length : {32u, 33u, 64u}) {
      KangarooTwelve_Instance context{};
      unsigned char output[64]{};
      if (KangarooTwelve_Initialize(&context, length) || KangarooTwelve_Update(&context, input, sizeof(input)) ||
          context.blockNumber != 1 || context.queueAbsorbedLen != 1)
        throw std::runtime_error("K12 first chunk");
      context.blockNumber = i < 4 ? UINT32_MAX - 1 : UINT32_MAX;
      if (KangarooTwelve_Update(&context, input, 8189 + i % 4) || KangarooTwelve_Final(&context, output, input, 0) ||
          std::memcmp(output, expected.data(), length) != 0)
        throw std::runtime_error("K12 chunk count overflow near 32 TiB");
      ++checks;
    }
  }
}
static void Check(const std::string& name, const std::string& input, const std::string& expected, size_t chunk) {
  const auto run = [&](auto context) {
    const auto size = context.GetOutputSize();
    std::vector<uint8_t> output(size + 32, 0xa5);
    // Offset input and output deliberately: callers do not promise alignment.
    const std::string unaligned = "x" + input;
    context.Update(nullptr, 0);
    for (size_t i = 0; i < input.size(); i += chunk)
      context.Update(unaligned.data() + 1 + i, std::min(chunk, input.size() - i));
    context.Update(nullptr, 0);
    context.Finish(output.data() + 15);
    for (size_t i = 0; i < output.size(); ++i)
      if ((i < 15 || i >= 15 + size) && output[i] != 0xa5) throw std::runtime_error(name + " output overrun");
    std::string actual;
    for (size_t i = 0; i < size; ++i) {
      char pair[3];
      std::snprintf(pair, sizeof(pair), "%02x", output[i + 15]);
      actual += pair;
    }
    if (actual != expected) throw std::runtime_error(name + " mismatch: length=" + std::to_string(input.size()) + " chunk=" + std::to_string(chunk));
    ++checks;
  };
  if (name == "BLAKE2b-256") { run(oht::Blake2b<32>{}); return; }
  if (name == "BLAKE2b-512") { run(oht::Blake2b<64>{}); return; }
  if (name == "BLAKE2s-256") { run(oht::Blake2s{}); return; }
  if (name == "Ascon-Hash256") { run(oht::Ascon<oht::AsconMode::Hash>{}); return; }
  if (name == "Ascon-XOF128-256") { run(oht::Ascon<oht::AsconMode::Xof>{}); return; }
  if (name == "Ascon-CXOF128-256") { run(oht::Ascon<oht::AsconMode::Cxof>{}); return; }
  if (name == "KT256-512") { run(oht::Kt256{}); return; }
  if (name == "TurboSHAKE128-256") { run(oht::TurboShake<128, 32>{}); return; }
  if (name == "TurboSHAKE256-512") { run(oht::TurboShake<256, 64>{}); return; }
  if (name == "Kupyna-256") { run(oht::Kupyna256{}); return; }
  if (name == "Kupyna-384") { run(oht::Kupyna384{}); return; }
  if (name == "Kupyna-512") { run(oht::Kupyna512{}); return; }
  if (name == "Skein-256-256") { run(oht::Skein256_256{}); return; }
  if (name == "Skein-512-256") { run(oht::Skein512_256{}); return; }
  if (name == "Skein-512-512") { run(oht::Skein512_512{}); return; }
  if (name == "Skein-1024-1024") { run(oht::Skein1024_1024{}); return; }
  if (name == "Groestl-224") { run(oht::Groestl224{}); return; }
  if (name == "Groestl-256") { run(oht::Groestl256{}); return; }
  if (name == "Groestl-384") { run(oht::Groestl384{}); return; }
  if (name == "Groestl-512") { run(oht::Groestl512{}); return; }
  if (name == "JH-224") { run(oht::Jh224{}); return; }
  if (name == "JH-256") { run(oht::Jh256{}); return; }
  if (name == "JH-384") { run(oht::Jh384{}); return; }
  if (name == "JH-512") { run(oht::Jh512{}); return; }
  if (name == "Whirlpool") { run(oht::Whirlpool{}); return; }
  throw std::runtime_error("Missing portable test algorithm: " + name);
}
// Independently generated with Python hashlib (FIPS 202). This also covers
// the existing 24-round backend, not only the new 12-round TurboSHAKE callers.
static void CheckFips202Alignment() {
  struct Vector { unsigned rate, capacity, fixed_bits, suffix; const char* expected; };
  const Vector vectors[] = {
    {1088, 512, 256, 6, "ba7f1834cddbba9f82cd4dcf7a106bb2e615fec90020f5a5de8efff8d49198b6"},
    {1344, 256, 0, 31, "b4347102639420d3f094d275cc1311e91cab7e047cf624679f20b81f5c9e2a9c"},
    {1088, 512, 0, 31, "9d780b699069ff9c378acd8857081da4efe44787ead6b5c92d8213445d4b1ebaf8f18ee78ae5c80640470731ab70162961625d053467abafe60dcb7950fc84bd"},
  };
  std::vector<uint8_t> input(1025);
  for (size_t i = 0; i < 1024; ++i) input[i + 1] = static_cast<uint8_t>(i % 251);
  for (const auto& vector : vectors) for (const size_t chunk : {1u, 7u, 127u, 1024u}) {
    Keccak_HashInstance context{};
    Keccak_HashInitialize(&context, vector.rate, vector.capacity, vector.fixed_bits, static_cast<unsigned char>(vector.suffix));
    for (size_t i = 0; i < 1024; i += chunk)
      Keccak_HashUpdate(&context, input.data() + 1 + i, std::min(chunk, size_t{1024} - i) * 8);
    const auto expected = Unhex(vector.expected);
    std::vector<uint8_t> output(expected.size() + 2, 0xa5);
    Keccak_HashFinal(&context, output.data() + 1);
    if (!vector.fixed_bits) Keccak_HashSqueeze(&context, output.data() + 1, expected.size() * 8);
    if (output.front() != 0xa5 || output.back() != 0xa5 ||
        std::memcmp(output.data() + 1, expected.data(), expected.size())) throw std::runtime_error("FIPS 202 unaligned input/output mismatch");
    ++checks;
  }
}
int main() {
  try {
    CheckKupynaLength();
    CheckKangarooTwelveLength();
    CheckFips202Alignment();
    for (const auto& vector : extended_vectors) {
      const auto input = Unhex(vector.input_hex);
      for (const size_t chunk : {1u, 7u, 31u, 127u, 8192u}) Check(vector.name, input, vector.expected, chunk);
    }
    for (const auto& vector : extended_long_vectors) {
      std::string input(vector.size, 0);
      for (size_t i = 0; i < input.size(); ++i) input[i] = static_cast<char>(i % 251);
      for (const auto chunk : {size_t{127}, size_t{8192}, size_t{8193}, input.size()}) Check(vector.name, input, vector.expected, chunk);
    }
    std::printf("PASS: %zu hash checks: independent answers, unaligned buffers, guards and large Kupyna updates\n", checks);
    return 0;
  } catch (const std::exception& error) {
    std::fprintf(stderr, "FAIL: %s\n", error.what());
    return 1;
  }
}
