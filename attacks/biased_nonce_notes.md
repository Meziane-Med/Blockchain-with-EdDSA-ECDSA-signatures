# Biased ECDSA nonces: theory notes (member 4, T4.6)

Purely theoretical. No key recovery from biased nonces was implemented or run in this project.
Sources are listed in `report/references.bib`, each with a verification comment.

## 1. Definition
ECDSA needs a fresh nonce `k`, uniform in `[1, n-1]`, for every signature. RFC 6979 Section 1 says even slight biases
in that process may be turned into attacks [rfc6979]. A nonce is biased when an observer learns anything about it:
top bits zero, fixed bits, short nonce, or a few bits leaked by a side channel.

## 2. Why it breaks the key
`s_i = k_i^-1 (z_i + r_i d) mod n` gives, for every public signature,

    k_i = a_i + b_i * d  (mod n),   a_i = z_i / s_i,   b_i = r_i / s_i

`a_i` and `b_i` are computable from public data. Uniform `k_i`: every `d` fits, nothing leaks.
Small `k_i`: `a_i + b_i d mod n` must fall in a short interval, which constrains `d`; many signatures
constrain it further.

Simple example: if every nonce has its top 8 bits equal to zero, each signature tells the attacker that one
8-bit piece of information about `k_i` is known, and the attacker collects many such constraints on the same `d`.

## 3. Hidden Number Problem (HNP)
Boneh and Venkatesan: recover a hidden `alpha` from known `t_i` and the most significant bits of `alpha * t_i mod p`
[bonehvenkatesan96]. Setting `alpha = d` and `t_i = b_i` gives the relation above.

## 4. Research timeline (all verified, see the bibliography file)
- Boneh, Venkatesan, CRYPTO 1996: defines the HNP [bonehvenkatesan96].
- Howgrave-Graham, Smart, DCC 2001: heuristic lattice attack on DSA with partially known nonces [howgravegraham01].
- Nguyen, Shparlinski, J. Cryptology 2002: provable attack on DSA [nguyenshparlinski02].
- Nguyen, Shparlinski, DCC 2003: provable attack on ECDSA [nguyenshparlinski03].
- Breitner, Heninger, FC 2019: keys recovered from real biased signatures in cryptocurrencies [breitnerheninger19].

## 5. Deterministic ECDSA (RFC 6979)
`k` comes from HMAC_DRBG seeded with the private key and the message hash (Section 3.2); no RNG is needed at signing time.
Rejection sampling, not reduction modulo q, avoids bias (end of Section 3.2). NIST FIPS 186-5 keeps the deterministic variant [fips1865].

## 6. Limitations
- Key generation still needs real randomness (RFC 6979 Sections 1 and 4).
- Determinism may help side-channel attacks; the private key is used twice (RFC 6979 Section 4).
- Fault attacks exploit missing randomness [poddebniak18].
- This project's Python code is not constant time.

## 7. Report text
See `report/chapters/06_security.tex`, subsection "Biased nonces: theoretical analysis".

## 8. Likely questions
- *Why is reuse worse than bias?* Reuse gives an exact equation system solvable by hand (T4.3); bias needs many signatures and lattices.
- *Did you break a key with biased nonces?* No. This part is theory; only nonce reuse was demonstrated, in the lab.
- *Why does RFC 6979 not use `k mod n`?* Reduction would introduce bias, which is exactly what the attacks exploit.
- *Is deterministic ECDSA always safe?* No: side channels and fault attacks remain.
