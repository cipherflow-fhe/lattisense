# Multiparty

Both BFV and CKKS multiparty contexts require at least two parties and borrow a
task. Keep the task and its endpoint alive for the lifetime of the context.
Context creation jointly samples a fresh seed before collective key generation.
Each refresh jointly samples another fresh seed for its public CRP. Each exchange
broadcasts one 32-byte random contribution per party and sums the contributions
modulo `2^256`; this assumes every participant is honest and broadcasts the same
contribution to every peer. These seeds are used only for public CRPs, never for
private keys, noise, or masks.

All parties must authorize the same input ciphertext and run collective
operations in the same order within each logical channel. Context setup,
decryption, key switch and ordinary refresh calls use channel 0. The runner
uses the compiled `channel_id` for each refresh, allowing concurrent refreshes
on distinct channels. `refresh(ct)` returns the refreshed ciphertext to every party.
With `refresh(ct, output_party)`, all parties agree on the same group member as
the output party. That party receives the result and the others return an empty
ciphertext. After a refresh fails, all parties must discard their contexts and
create new ones.

For CKKS, call `CkksRefreshProtocol::get_minimum_level_for_refresh(param, scale,
party_count)` to determine the minimum input level before encryption. Refresh
uses the actual ciphertext scale to check that level. Both schemes return a
ciphertext at the maximum level.
