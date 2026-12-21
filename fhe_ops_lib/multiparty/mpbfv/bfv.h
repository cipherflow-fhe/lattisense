#pragma once

#include <cstddef>
#include <cstdint>

#include "mpcomm/mpcomm.h"
#include "multiparty/common.h"
#include "schemes/bfv/bfv.h"

namespace fhe_ops_lib {

class BfvRefreshProtocol : public Handle {
public:
    BfvRefreshProtocol(const BfvParameter& param, double noise_sigma);
    Handle sample_crp(uint8_t (&seed)[32]) const;
    RefreshShare gen_share(const SecretKey& secret_key, const BfvCiphertext& ct, const Handle& crp) const;
    void aggregate_shares(const RefreshShare& share1, const RefreshShare& share2, RefreshShare& share_out) const;
    void finalize(const BfvCiphertext& ct, const Handle& crp, const RefreshShare& aggregate, BfvCiphertext& out) const;

private:
    BfvParameter _parameter;
};

// The borrowed task must outlive this context and must not be moved while the context is in use.
// Keep its endpoint alive and run operations in the same order on each channel on all parties.
// Do not reuse a channel after a communication failure.
class MultipartyBfvContext : public BfvContext {
public:
    // Generates a local secret key share and collectively generates the public and relinearization keys on channel 0.
    static MultipartyBfvContext
    create_random_context(const BfvParameter& param, mpcomm::Task& task, double noise_sigma);
    static MultipartyBfvContext create_empty_context(const BfvParameter& param, mpcomm::Task& task, double noise_sigma);

    // All parties request the same rotations on channel 0. Keys are uncompressed at maximum level.
    void gen_rotation_keys();
    void gen_rotation_keys(const std::vector<int32_t>& rotations, bool include_swap_rows = false);

    const SecretKey& local_secret_key_share() const {
        return _local_share;
    }
    double noise_sigma() const {
        return _noise_sigma;
    }
    mpcomm::PartyId party_id() const {
        return _task.party_id();
    }
    mpcomm::Task& task() const {
        return _task;
    }
    std::size_t party_count() const {
        return _task.party_count();
    }

    // Collective decryption always uses channel 0.
    BfvPlaintext decrypt(const BfvCiphertext& ct);
    // All participants contribute; only the recipient gets a plaintext, other parties get an empty one.
    BfvPlaintext decrypt(const BfvCiphertext& ct, mpcomm::PartyId recipient);

    // All participants must authorize the same ciphertext and recipient key.
    BfvCiphertext key_switch(const BfvCiphertext& ct, const PublicKey& recipient_key);
    // Only output_party finalizes. It is a joint-key member, not the external owner of recipient_key.
    BfvCiphertext key_switch(const BfvCiphertext& ct, const PublicKey& recipient_key, mpcomm::PartyId output_party);

    // All parties receive the refreshed ciphertext. Discard the context after a refresh failure.
    BfvCiphertext refresh(const BfvCiphertext& ct);
    // Only output_party receives the result. Other parties return an empty ciphertext.
    BfvCiphertext refresh(const BfvCiphertext& ct, mpcomm::PartyId output_party);
    // The runner supplies the local share and the channel assigned by the compiled graph.
    BfvCiphertext refresh(const BfvCiphertext& ct,
                          const SecretKey& share,
                          mpcomm::PartyId output_party,
                          mpcomm::ChannelId channel_id);

private:
    MultipartyBfvContext(mpcomm::Task& task, double noise_sigma) : _task(task), _noise_sigma(noise_sigma) {}

    SecretKey _local_share;
    mpcomm::Task& _task;
    double _noise_sigma;
};

}  // namespace fhe_ops_lib
