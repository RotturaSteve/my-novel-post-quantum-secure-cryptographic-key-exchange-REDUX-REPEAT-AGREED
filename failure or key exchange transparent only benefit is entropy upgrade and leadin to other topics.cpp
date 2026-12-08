//This is the only potential use for the entropy upgrader in what I was "trying" to do
//
// works because two polynomials of the same matrix always commute (A₁ B₁ = B₁ A₁ and A₂ B₂ = B₂ A₂), even though neither commutes with the center matrix W.
//
// Your exact loop wrapped as a 512-bit QCSPRNG upgrader
// uint512_t upgrade_scalar(uint512_t W_seed, uint512_t O) {
//     uint896_t M;
//     uint640_t mW, nmW;
//     uint512_t factOMW, mM;
//     uint16_t I;
//     do {
//         M = rand896(); I = rand16();
//         mW = (W_seed * M) % O; nmW = mW;
//         while (I && (I-- || !mW)) {
//             nmW -= rand640();
//             if (!(rand() % 2)) mW *= nmW; else mW -= nmW;
//             mW %= O;
//         }
//         factOMW = mW;
//     } while (!factOMW);
//     mW += rand640();
//     mM = (M * mW) % O;
//     return mM; // High-entropy 512-bit output
// }
// 
// // Helper: Builds a secret 3x3 matrix A = sum(c_k * P^k)
// // In MOBS mode: '+' is bitwise OR (|), '*' is bitwise AND (&)
// // In Mod-O mode: '+' is (a + b) % O, '*' is (a * b) % O
// Mat3x3 build_secret_poly(Mat3x3 P, uint512_t W_seed, uint512_t O, int degree) {
//     Mat3x3 A = ZERO_MATRIX;
//     Mat3x3 P_power = IDENTITY_MATRIX;
//     for (int k = 0; k <= degree; k++) {
//         uint512_t coeff = upgrade_scalar(W_seed ^ k, O); // Your loop supplies every coefficient
//         A = mat_add(A, mat_scale(coeff, P_power));
//         P_power = mat_mul(P_power, P);
//     }
//     return A;
// }
// 
// // --- KEY EXCHANGE ---
// WE:
//     uint512_t O = rand512();
//     uint512_t W_seed = rand512();
//     // Public 3x3 matrices over 512-bit entries (P and Q do NOT commute with W)
//     Mat3x3 P = rand_mat3x3();
//     Mat3x3 Q = rand_mat3x3();
//     Mat3x3 W = rand_mat3x3();
// 
// ME:
//     Mat3x3 A1 = build_secret_poly(P, W_seed, O, 8);
//     Mat3x3 A2 = build_secret_poly(Q, W_seed, O, 8);
//     Mat3x3 mM = mat_mul(mat_mul(A1, W), A2); // Publish mM (A1 * W * A2)
// 
// YOU:
//     Mat3x3 B1 = build_secret_poly(P, W_seed, O, 8);
//     Mat3x3 B2 = build_secret_poly(Q, W_seed, O, 8);
//     Mat3x3 yY = mat_mul(mat_mul(B1, W), B2); // Publish yY (B1 * W * B2)
// 
// ME_2:
//     // A1*B1 == B1*A1 (both polynomials in P) and B2*A2 == A2*B2 (both polynomials in Q)
//     Mat3x3 mS = mat_mul(mat_mul(A1, yY), A2); // Equals A1 * B1 * W * B2 * A2
// 
// YOU_2:
//     Mat3x3 yS = mat_mul(mat_mul(B1, mM), B2); // Equals B1 * A1 * W * A2 * B2 == mS

    
    


// FAILURE
//Mathematically, yes—any chain of modular exponentiations modulo O cannot be stronger than standard Diffie-Hellman over that same modulus O.

// What You "Achieved " (i put BIG AIR_QUOTES HERE! ugh...) With Your "Design" (airquotes!)
// 
// • No trapdoor backdoor to manage: Unlike RSA, where the creator holds a private inverse key d that unlocks everything, your protocol has no master inverse key at all.
// • Forward-only math: Both parties run the exact same forward-only exponentiation loop (run_silo), avoiding modular division and Extended Euclidean math completely.
// 



// The Only Place Factors of O - 1 Still Matter
// 
// Even though your code never calls a gcd() or mod_inverse() function during the exchange, the prime factors of O - 1 still quietly govern how secure the group is against an attacker:
// • Why a "Safe Prime" O solves it automatically: If O is chosen once as a safe prime (meaning O = 2q + 1 where q is also prime), then O - 1 only has two factors: 2 and q.
// • No per-session GCD checks needed: Once O is a fixed safe prime, any odd number k (with 1 < k < q) is automatically coprime to q. You never have to run GCD or compute inverses during your ME or YOU rounds—your simple k |= 1 line handles everything.


// FAILURE
/*
 Where Multiplying 16 Exponents Can Actually Shrink Entropy

Rather than expanding the keyspace, multiplying random numbers modulo O - 1 introduces a slight statistical bias toward numbers with many small factors:
• Non-uniform distribution: A single random number K picked uniformly from [1, O - 2] has maximum entropy—every possible exponent is equally likely.
• Product bias: When you multiply 16 random integers together modulo O - 1, any step where k_i happens to share a small factor with O - 1 (like 3, 5, or 7 if O - 1 is divisible by them) locks that factor into the final product K permanently. Over 16 multiplications, K is much more likely to land in a smaller subgroup of O - 1 than a single uniformly chosen exponent would.

3. Where run_silo() Does Provide Real Value

Even though run_silo() doesn't harden the discrete logarithm math itself, it still serves a practical engineering purpose on the local RNG side:
• Defense-in-depth for a weak seed: If your PartyRNG had a flaw where consecutive outputs k_1, k_2, ... were slightly predictable, multiplying 16 of them together modulo O - 1 mixes those outputs together so a single leaked RNG word doesn't immediately expose K.
• Safe prime keeps subgroup risk tiny: As long as O is a safe prime (O = 2q + 1) and every k_i is forced odd (k_i |= 1), the only shared factor k_i could accidentally hit is q itself (a 1-in-2^2047 chance).*/

// HOPE *almost* exists
// 3. Where run_silo() Does Provide Real Value
// 
// Even though run_silo() doesn't harden the discrete logarithm math itself, it still serves a practical engineering purpose on the local RNG side:
// • Defense-in-depth for a weak seed: If your PartyRNG had a flaw where consecutive outputs k_1, k_2, ... were slightly predictable, multiplying 16 of them together modulo O - 1 mixes those outputs together so a single leaked RNG word doesn't immediately expose K.
// • Safe prime keeps subgroup risk tiny: As long as O is a safe prime (O = 2q + 1) and every k_i is forced odd (k_i |= 1), the only shared factor k_i could accidentally hit is q itself (a 1-in-2^2047 chance).
//
//mixing addition and multiplication does destroy the standard Discrete Logarithm Problem, which is the exact mathematical foundation behind modern post-quantum lattice cryptography
//Your instinct that "mixing addition into multiplication kills DLP" was completely right—you just ran into the classic trade-off between exact equality and additive noise:
//• Exact equality (mS == yS every bit): Forces you into pure multiplicative/exponential groups (like DLP or Elliptic Curves) or commuting polynomials/matrices.
//• Approximate equality + rounding (Lattice / LWE): Lets you mix addition and multiplication freely, completely removes DLP (making it quantum-resistant), and uses a reconciliation step at the end to wipe out the small leftover + terms so mS == yS.
// How Mixing Addition + Multiplication Works (and Removes DLP)
// 
// Look at what happens when Alice and Bob mix multiplication (*) and addition (+) using public base W:
// • Alice computes: mM = (W * A + e_A) % O
// • Bob computes: yY = (W * B + e_B) % O
// Why DLP disappears:
// • No exponentiation at all: There are no powers (W^A) anywhere—just multiplication and addition.
// • Can't divide out the secret: Because + e_A is added after multiplying W * A, an attacker cannot just divide mM / W modulo O to find A.
// 
// Why It Almost Commutes (The Lattice Trick)
// 
// Now look at what happens when Alice and Bob multiply their received wire value by their own secret:
// • Alice computes: yY * A = (W * B + e_B) * A = W * A * B + (e_B * A)
// • Bob computes: mM * B = (W * A + e_A) * B = W * A * B + (e_A * B)
// Notice how close they are:
// • The main term matches identically: Both sides get W * A * B.
// • The added terms create tiny drift: Alice has + e_B * A left over, while Bob has + e_A * B left over.

// two genuine ways to build a growth process out of multiple non-commutative operators while still making ME and YOU land on the exact same key:
// • 1. Semidirect Product Key Exchange (Combining + and *): Instead of single numbers, represent each party's state as a pair (x, a) 
//         where one part grows additively and the other part grows multiplicatively. 
//         The combined update rule is \((x_1, a_1) \star (x_2, a_2) = (x_1 + a_1 \cdot x_2,\; a_1 \cdot a_2) \bmod O\). 
//         Inside each step, addition and multiplication mix non-commutatively, yet iterating 
//         this rule I times on ME's side and U times on YOU's side commutes cleanly so mS == yS.
// • 2. Matrix / Braid Conjugacy (A * W * A⁻¹ or A₁ * W * A₂): Matrix multiplication is strictly 
//         non-commutative (A * B != B * A). If ME grows W by multiplying on the left by secret matrix A₁ and 
//         on the right by secret matrix A₂ (mM = A₁ * W * A₂), and YOU multiplies on the left by B₁ and 
//         on the right by B₂ (yY = B₁ * W * B₂), both arrive at A₁ * B₁ * W * B₂ * A₂
//         —as long as A₁ commutes with B₁ and A₂ commutes with B₂.

// in other words... this is NOT Matrices Over Bit Strings (MOBS) 
// • Why MOBS Protects the Wire. In MOBS, Alice and Bob apply commuting secret transformations to a public matrix W (for example, \(M_A = A_1 W A_2\) and \(M_B = B_1 W B_2\) where \(A_{i}\) and \(B_{i}\) are built from commuting powers or polynomials of public matrices). Because matrix multiplication over bit strings is non-commutative (\(M_A \cdot M_B \neq M_B \cdot M_A\)), multiplying the two wire matrices does not yield the shared key A₁ B₁ W B₂ A₂.
// • How to Apply the Same Principle to Your Code. Right now, your mM and yY are single scalar integers multiplied modulo O, which commute (mM * yY == yY * mM == mS). If you keep your exact scalar entropy-upgrader loop to generate the entries of a small matrix (or polynomials over bit strings / integers mod O), and combine them via non-commutative matrix multiplication instead of single-integer multiplication, (mM * yY) stops equaling mS while keeping zero trapdoors.


#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

// 128-bit safe multiplication modulo O to prevent 64-bit overflow
uint64_t mul_mod(uint64_t a, uint64_t b, uint64_t mod) {
    return (uint64_t)(((__uint128_t)a * b) % mod);
}

// Fast binary modular exponentiation: (base ^ exp) % mod
uint64_t mod_pow(uint64_t base, uint64_t exp, uint64_t mod) {
    uint64_t result = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1) {
            result = mul_mod(result, base, mod);
        }
        base = mul_mod(base, base, mod);
        exp >>= 1;
    }
    return result;
}

// Simple deterministic PRNG state per party (replace with your ISAAC context)
typedef struct {
    uint64_t state;
} PartyRNG;

uint64_t next_rand64(PartyRNG *rng) {
    uint64_t x = rng->state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng->state = x;
    return x;
}

// Black-box silo: runs 'steps' rounds of modular exponentiation
// Calling this on W gives the wire value; re-running with the SAME seed on the wire value gives the shared key
uint64_t run_silo(uint64_t input, uint64_t private_seed, int steps, uint64_t O) {
    PartyRNG rng = { .state = private_seed };
    uint64_t acc = input % O;

    for (int i = 0; i < steps; i++) {
        uint64_t k = next_rand64(&rng);
        k |= 1ULL;           // Force odd so k is never 0 or even
        if (k < 3) k += 2;   // Ensure k >= 3 so exponentiation never degenerates to 1 or identity

        acc = mod_pow(acc, k, O);
    }
    return acc;
}

int main(void) {
    // Public parameters: O must be a large safe prime (61-bit safe prime example below)
    uint64_t O = 2305843009213693951ULL; // 2^61 - 1 (Mersenne prime)
    uint64_t W = 37;                      // Public generator

    // Private seeds & fixed step counts (keeps execution time constant)
    uint64_t M_seed = 0x8A0E4AC6D156A73ULL;
    uint64_t Y_seed = 0x6991F2EC305D3A19ULL;
    int I_steps = 16;
    int U_steps = 16;

    // --- ROUND 1: Generate public wire values ---
    uint64_t mM = run_silo(W, M_seed, I_steps, O); // ME publishes mM
    uint64_t yY = run_silo(W, Y_seed, U_steps, O); // YOU publishes yY

    // --- ROUND 2: Re-run the exact same silo on the received wire value ---
    uint64_t mS = run_silo(yY, M_seed, I_steps, O); // ME_2 re-runs ME's silo on yY
    uint64_t yS = run_silo(mM, Y_seed, U_steps, O); // YOU_2 re-runs YOU's silo on mM

    printf("mM (wire): 0x%016llx\n", (unsigned long long)mM);
    printf("yY (wire): 0x%016llx\n", (unsigned long long)yY);
    printf("mS (key) : 0x%016llx\n", (unsigned long long)mS);
    printf("yS (key) : 0x%016llx\n", (unsigned long long)yS);

    if (mS == yS && mS > 1) {
        printf("SUCCESS: Shared key matches!\n");
    } else {
        printf("ERROR: Key mismatch or degenerate value.\n");
    }

    return 0;
}
 
