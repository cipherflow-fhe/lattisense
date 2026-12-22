#include "multiparty/mpbfv/bfv.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <stdexcept>
#include <utility>

#include "multiparty/collective_keygen.h"
#include "multiparty/common.h"
#include "schemes/base/internal.h"

namespace fhe_ops_lib {

BfvRefreshProtocol::BfvRefreshProtocol(const BfvParameter& param, double noise_sigma) : _parameter(param.copy()) {
    CHECK(CreateBfvRefreshProtocol(_parameter.get(), noise_sigma, &_value));
}

Handle BfvRefreshProtocol::sample_crp(uint8_t (&seed)[32]) const {
    uint64_t handle = 0;
    CHECK(SampleBfvRefreshCRP(get(), _parameter.get(), seed, 0, &handle));
    return own_handle(handle);
}

RefreshShare
BfvRefreshProtocol::gen_share(const SecretKey& secret_key, const BfvCiphertext& ct, const Handle& crp) const {
    uint64_t handle = 0;
    CHECK(AllocateBfvRefreshShare(get(), ct.level(), _parameter.max_level(), &handle));
    RefreshShare share(std::move(handle));
    CHECK(GenBfvRefreshShare(get(), secret_key.get(), ct.get(), crp.get(), share.get()));
    return share;
}

void BfvRefreshProtocol::aggregate_shares(const RefreshShare& share1,
                                          const RefreshShare& share2,
                                          RefreshShare& share_out) const {
    CHECK(AggregateBfvRefreshShares(get(), share1.get(), share2.get(), share_out.get()));
}

void BfvRefreshProtocol::finalize(const BfvCiphertext& ct,
                                  const Handle& crp,
                                  const RefreshShare& aggregate,
                                  BfvCiphertext& out) const {
    uint64_t handle = 0;
    CHECK(FinalizeBfvRefresh(get(), _parameter.get(), ct.get(), crp.get(), aggregate.get(), &handle));
    out = BfvCiphertext(std::move(handle));
}

MultipartyBfvContext
MultipartyBfvContext::create_random_context(const BfvParameter& param, mpcomm::Task& task, double noise_sigma) {
    if (task.party_count() < 2) {
        throw std::invalid_argument("multiparty context requires at least two parties");
    }
    if (!std::isfinite(noise_sigma * noise_sigma) || noise_sigma <= 0) {
        throw std::invalid_argument("multiparty noise sigma must be finite and positive");
    }
    if (param.is_empty()) {
        throw std::runtime_error("BFV parameter is not set");
    }

    MultipartyBfvContext context(task, noise_sigma);
    context._parameter = param.copy();
    context._encoder = BfvEncoder(context._parameter);
    context._key_generator = KeyGenerator(context._parameter);
    context._local_share = SecretKey(context._key_generator);

    context._public_key = PublicKey(context._parameter, context._local_share, task);
    context._encryptor = Encryptor(context._parameter, context._public_key);
    context._evaluation_key_set = EvaluationKeySet(RelinKey(context._parameter, context._local_share, task), {});
    context._evaluator = BfvEvaluator(context._parameter, context._evaluation_key_set);
    return context;
}

MultipartyBfvContext
MultipartyBfvContext::create_empty_context(const BfvParameter& param, mpcomm::Task& task, double noise_sigma) {
    if (task.party_count() < 2) {
        throw std::invalid_argument("multiparty context requires at least two parties");
    }
    if (!std::isfinite(noise_sigma * noise_sigma) || noise_sigma <= 0) {
        throw std::invalid_argument("multiparty noise sigma must be finite and positive");
    }
    if (param.is_empty()) {
        throw std::runtime_error("BFV parameter is not set");
    }

    MultipartyBfvContext context(task, noise_sigma);
    context._parameter = param.copy();
    context._encoder = BfvEncoder(context._parameter);
    context._key_generator = KeyGenerator(context._parameter);
    context._evaluation_key_set = EvaluationKeySet(RelinKey(), {});
    context._evaluator = BfvEvaluator(context._parameter, context._evaluation_key_set);
    return context;
}

void MultipartyBfvContext::gen_rotation_keys() {
    const int log_slots = _parameter.log_n() - 1;
    std::vector<int32_t> rotations;
    rotations.reserve(2 * log_slots - 1);
    for (int i = 0; i < log_slots; ++i) {
        rotations.push_back(1 << i);
    }
    for (int i = 0; i < log_slots - 1; ++i) {
        rotations.push_back(-(1 << i));
    }
    gen_rotation_keys(rotations, true);
    _enable_naf_decomposed_rotation_keys = true;
}

void MultipartyBfvContext::gen_rotation_keys(const std::vector<int32_t>& rotations, bool include_swap_rows) {
    std::vector<uint64_t> elements(rotations.size() + (include_swap_rows ? 1 : 0));
    CHECK(GetGaloisElementsForRotations(_parameter.get(), const_cast<int32_t*>(rotations.data()), rotations.size(),
                                        include_swap_rows, elements.data()));
    std::sort(elements.begin(), elements.end());
    elements.erase(std::unique(elements.begin(), elements.end()), elements.end());
    for (const auto element : elements) {
        _evaluation_key_set.set_galois_key(GaloisKey(_parameter, _local_share, element, _task));
    }
    _evaluator = BfvEvaluator(_parameter, _evaluation_key_set);
    _enable_naf_decomposed_rotation_keys = false;
}

BfvPlaintext MultipartyBfvContext::decrypt(const BfvCiphertext& ct) {
    const KeySwitchProtocol protocol(_parameter, _noise_sigma);
    uint64_t zero_key_handle = 0;
    CHECK(CreateZeroSecretKey(_parameter.get(), &zero_key_handle));
    const SecretKey zero_key(std::move(zero_key_handle));
    auto aggregate = protocol.allocate_share(ct);
    protocol.gen_share(ct, _local_share, zero_key, aggregate);
    const auto messages = _task.broadcast_and_receive(aggregate.serialize());
    for (const auto& message : messages) {
        const auto share = KeySwitchShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    BfvCiphertext switched(_parameter, ct.level());
    protocol.finalize(ct, aggregate, switched);
    const Decryptor zero_decryptor(_parameter, zero_key);
    uint64_t plaintext_handle = 0;
    CHECK(BfvDecrypt(zero_decryptor.get(), switched.get(), &plaintext_handle));
    return BfvPlaintext(std::move(plaintext_handle));
}

BfvPlaintext MultipartyBfvContext::decrypt(const BfvCiphertext& ct, mpcomm::PartyId recipient) {
    const KeySwitchProtocol protocol(_parameter, _noise_sigma);
    uint64_t zero_key_handle = 0;
    CHECK(CreateZeroSecretKey(_parameter.get(), &zero_key_handle));
    const SecretKey zero_key(std::move(zero_key_handle));
    auto aggregate = protocol.allocate_share(ct);
    protocol.gen_share(ct, _local_share, zero_key, aggregate);
    if (_task.party_id() != recipient) {
        _task.send(recipient, aggregate.serialize());
        return {};
    }

    const auto messages = _task.receive_all();
    for (const auto& message : messages) {
        const auto share = KeySwitchShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    BfvCiphertext switched(_parameter, ct.level());
    protocol.finalize(ct, aggregate, switched);
    const Decryptor zero_decryptor(_parameter, zero_key);
    uint64_t plaintext_handle = 0;
    CHECK(BfvDecrypt(zero_decryptor.get(), switched.get(), &plaintext_handle));
    return BfvPlaintext(std::move(plaintext_handle));
}

BfvCiphertext MultipartyBfvContext::key_switch(const BfvCiphertext& ct, const PublicKey& recipient_key) {
    const PublicKeySwitchProtocol protocol(_parameter, _noise_sigma);
    auto aggregate = protocol.allocate_share(ct);
    protocol.gen_share(ct, _local_share, recipient_key, aggregate);
    const auto messages = _task.broadcast_and_receive(aggregate.serialize());
    for (const auto& message : messages) {
        const auto share = PublicKeySwitchShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    BfvCiphertext ciphertext(_parameter, ct.level());
    protocol.finalize(ct, aggregate, ciphertext);
    return ciphertext;
}

BfvCiphertext MultipartyBfvContext::key_switch(const BfvCiphertext& ct,
                                               const PublicKey& recipient_key,
                                               mpcomm::PartyId output_party,
                                               mpcomm::ChannelId channel_id) {
    const PublicKeySwitchProtocol protocol(_parameter, _noise_sigma);
    auto aggregate = protocol.allocate_share(ct);
    protocol.gen_share(ct, _local_share, recipient_key, aggregate);
    if (_task.party_id() != output_party) {
        _task.send(output_party, aggregate.serialize(), channel_id);
        return {};
    }

    const auto messages = _task.receive_all(channel_id);
    for (const auto& message : messages) {
        const auto share = PublicKeySwitchShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    BfvCiphertext ciphertext(_parameter, ct.level());
    protocol.finalize(ct, aggregate, ciphertext);
    return ciphertext;
}

BfvCiphertext MultipartyBfvContext::refresh(const BfvCiphertext& ct) {
    const BfvRefreshProtocol protocol(_parameter, _noise_sigma);
    uint8_t seed[32];
    jointly_sample_seed(_task, seed);
    const auto crp = protocol.sample_crp(seed);
    auto aggregate = protocol.gen_share(_local_share, ct, crp);
    const auto messages = _task.broadcast_and_receive(aggregate.serialize());
    for (const auto& message : messages) {
        const auto share = RefreshShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    BfvCiphertext out;
    protocol.finalize(ct, crp, aggregate, out);
    return out;
}

BfvCiphertext
MultipartyBfvContext::refresh(const BfvCiphertext& ct, mpcomm::PartyId output_party, mpcomm::ChannelId channel_id) {
    const BfvRefreshProtocol protocol(_parameter, _noise_sigma);
    uint8_t seed[32];
    jointly_sample_seed(_task, seed, channel_id);
    const auto crp = protocol.sample_crp(seed);
    auto aggregate = protocol.gen_share(_local_share, ct, crp);
    if (_task.party_id() != output_party) {
        _task.send(output_party, aggregate.serialize(), channel_id);
        return {};
    }
    const auto messages = _task.receive_all(channel_id);
    for (const auto& message : messages) {
        const auto share = RefreshShare::deserialize(message.second);
        protocol.aggregate_shares(aggregate, share, aggregate);
    }
    BfvCiphertext out;
    protocol.finalize(ct, crp, aggregate, out);
    return out;
}

void BfvContextInternal::set_local_secret_key_share(BfvContext& ctx, const SecretKey& share) {
    // The caller owns the share for the duration of run().
    dynamic_cast<MultipartyBfvContext&>(ctx)._local_share = keep_handle<SecretKey>(share.get());
}

}  // namespace fhe_ops_lib
