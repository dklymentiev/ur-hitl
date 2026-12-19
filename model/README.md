# Symbolic model of hitl v2 (ProVerif)

`hitl.pv.in` models the fresh-assurance path with the relay (network and service) as the attacker.
It goes through `cpp`; each `-D` flag removes one binding. `run.sh` builds every variant and prints
the ProVerif results. Build the image once: `docker build -t hitl-proverif .` (ProVerif 2.05 from opam).

| Variant | Q1 content secret | Q2 answer secret | Q3 injective agreement | Q4 no re-pairing |
|---|---|---|---|---|
| FULL | holds | holds | holds | holds |
| NO_SEALED_COPY_CHECK (page uses the answer key from the body) | holds | attack | holds | holds |
| NO_CROSS_BINDING (no payload_hash / manifest_salt) | holds | holds | holds | attack |
| NO_SINGLE_USE (caller accepts a record more than once) | holds | holds | attack (non-injective holds) | holds |
| NO_RECORD_CHECK (caller checks the signature only) | holds | holds | attack | holds |
| NO_CREATION_HASH (record without creation_hash) | holds | holds | holds | holds |

Q0, a reachability check, finds the honest run in every variant, so no result is vacuous.

Without `creation_hash` the model still proves everything: within the model the sealed-copy check and
`config_hash`/`payload_hash` already bind every field of the body. What it adds lies outside the
model: `ttl` and `created_at` through the body the caller kept, and evidence that needs no manifest.

Out of this model: the served client code, time, answer padding and length, PRF wrapping on the
device. Device sessions and the key statement chain have models of their own, below.

## Answer indistinguishability (`hitl-equiv.pv.in`)

Q2 above is reachability: the attacker cannot derive the answer term. That leaves open whether it can
tell one answer from another. `hitl-equiv.pv.in` asks that as observational equivalence: two runs that
differ only in the answer the person gives to an honest caller's request, "yes" on the left and "no"
on the right, with the question public (the attacker knows exactly what was asked). The person gives
that answer whenever the page shows an honest caller's manifest or payload, whatever it is paired
with, and some public function of the request to everything the attacker builds itself. `run-equiv.sh`
runs it.

| Variant | Result |
|---|---|
| FULL | equivalence holds |
| CONTENT_DIFF (the question differs too) | equivalence holds |
| NO_SEALED_COPY_CHECK | trace: the answer is sealed to the attacker's key |
| NO_CROSS_BINDING | trace: an honest payload is shown under the attacker's manifest and answered to its key |
| LEAK_ANSWER (sanity: the page also sends the answer in clear) | trace |

The two ablation traces show that the sealed-copy check and the cross-binding are each needed for
the answer to stay hidden in this stronger sense. Without the cross-binding Q2 still holds (the
attacker's manifest changes the decision term), but the equivalence fails. The symbolic model does
not see lengths: the padding of the answer (spec, "Response record") is what hides its length.

## Device sessions (`hitl-session.pv.in`)

The fresh path and the session path together: an unlocked device's gesture signs a delegation to a
session key, and answers to requests whose sealed policy is `session` are then signed by that key.
Q3 is injective agreement over both paths; Q6 says a request whose policy is `fresh` is accepted only
with a fresh gesture over exactly that answer. `run-paths.sh` runs it.

| Variant | Q2 answer secret | Q3 agreement (both paths) | Q6 fresh needs a gesture |
|---|---|---|---|
| FULL | holds | holds | holds |
| LEAK_SESSION (every session key given to the attacker) | holds | attack | holds |
| NO_POLICY_CHECK (caller takes a session answer whatever its policy) | holds | holds | holds |
| NO_POLICY_CHECK + LEAK_SESSION | holds | attack | attack |
| PAGE_IGNORES_POLICY (page signs with the session whatever the policy) | holds | holds | holds; no fresh answer completes |

Both paths are reachable in every variant except PAGE_IGNORES_POLICY, where the caller refuses every
session answer to a fresh request, so no fresh request completes. A leaked session key lets the
attacker sign answers to `session` requests, as the spec says, but not to `fresh` ones. The page's
reading of the sealed policy and the caller's own policy check each keep `fresh` safe: either one is
enough while session keys are safe; once one leaks, the caller's check is what remains. The leak is
of the signing key only: Q2 holding under it does not cover a browser compromise that also takes the
unwrapped encryption key.

## Key statement chain (`hitl-chain.pv.in`)

G5: every credential a caller trusts for a recipient was created by that recipient's own devices.
Statement 1 is pinned through the out-of-band fingerprint; statement 2 must name statement 1 and be
signed by a credential statement 1 lists. One pin and one later statement per chain, repeated without
bound. `run-paths.sh` runs it.

| Variant | Q7 trusted credentials are the recipient's own |
|---|---|
| FULL | holds |
| NO_SIGNER_CHECK (statement 2 checked against a credential it lists itself) | attack |
| NO_FINGERPRINT (statement 1 pinned on the service's word) | attack |
| NO_PREV_CHECK | holds |

`prev` adds nothing inside this bounded model, as `creation_hash` adds nothing in hitl.pv.in: with one
statement after the pin, the signer check already ties statement 2 to the pinned set. It matters for
longer chains (order, forks) and is what lets the fingerprint commit to the whole history. Withholding
of newer statements, epochs, retirement and time are out of the model.
