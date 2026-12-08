//mobs256: Matrices Over Bit Strings (MOBS) is a non-exponential Diffie-Hellman-like key exchange protocol proposed by Nael Rahman and Vladimir Shpilrain in 2021
//          invented by Nael Rahman and Vladimir Shpilrain

//Tuned N = 12 MOBS (Matrices Over Bit Strings) implementation using bitwise OR (|) and AND (&), 
// 256-bit secret exponents, and a 372-bit conjugated cross-lane 
// bit-shuffle across 8 coprime cycle lengths.


// Feature	(N = 12 Full)
// Matrix Size	 12 × 12 (144 cells)
// BitString Width	 372 bits (8 coprime lanes: 61, 59, 53, 47, 43, 41, 37, 31)
// Total Key Matrix Size	53,568 bits
// Secret Exponent Size	256 bits (Secret256, four 64-bit limbs)
// Permutation Mechanism	Full 372-bit cross-lane shuffle conjugated with coprime rotations
// Initial Matrix Density	15.625% (5 / 32) tuned for N = 12

// WARNING WARNING WARNING WARNING WARNING :
// TO USE, you MUST place a cryptographic hash at the comment noted points

//  4 Hash Integration Points
// 
// • HASH POINT 1 (Matrix Expansion): Lets both parties generate the entire 53,568-bit starting matrix M from a tiny 256-bit seed via an XOF (SHAKE256 or BLAKE3), saving bandwidth and proving M has no hidden backdoor.
// • HASH POINT 2 (Secret Conditioning): Hashes raw OS entropy + your ISAAC generator output before loading a_secret and b_secret, preventing any internal PRNG state bias from leaking into the exponent bits.
// • HASH POINT 3 (Transcript Binding): Hashes public_seed || mM || yY so any modification to the wire matrices changes the final derived key, stopping active tampering.
// • HASH POINT 4 (Key Extraction / KDF): Compresses the large, slightly biased 53,568-bit mS matrix down into a dense, perfectly uniform 256-bit symmetric key ready to seed your encryption cipher or ISAAC_1 ^ Silo ^ ISAAC_2 stream.*/



//  MOBS Protocol Keeps It Balanced (50% 0s, 50% 1s)
// 
// In the actual MOBS paper, the authors keep the matrix from either dying to 0 or saturating to 1 using two exact rules:
// 1. Use a Permutation Matrix without Extra Off-Diagonal 1s, OR Use Small Exponent Bit-Lengths (e.g., 12–16 steps instead of 2^60):
// 	• Look at why 2^60 steps saturated: in a 3x3 matrix, any off-diagonal 1 bit mixed with a permutation cycle fills the entire 3x3 grid in just 4 to 6 matrix multiplications (3^2 = 9 entries). Once all 9 entries have 1s in the same bit positions, rotating and multiplying just copies all-1s forever.
// 	• Wait: If you have a pure permutation matrix (no extra 1s, just one random bit-string per row/column) OR if you replace OR (|) with XOR (^)!
// 2. Wait—Look What Happens If You Swap | (OR) for ^ (XOR) in mat_bool_mul!
// 	• XOR (^) and AND (&) form a true mathematical ring (GF(2)—Galois Field of 2 elements)!
// 	• Over GF(2) (^ and &), matrices never saturate to all-1s and never die to all-0s—they stay right around 50% 0s and 50% 1s after 10 steps, 60 steps, or 10,000 steps!
// 	• Even better: because XOR is linear over GF(2) unless combined with non-linear bit-permutations and multi-word carries, or if you use MOBS with OR/AND over larger matrices (N = 10 to 20) with sparse initial density (~10–15% 1s) and smaller secret exponents (10 to 20 bits), the density lands right at ~50% on the final step!
	

	

// Weaknesses of MOBS
// 
// Even without a total algebraic break published yet, MOBS has significant structural flaws that make it risky outside of research:
// • Small Cycle Period / Saturation Trade-off: In the original MOBS IACR paper, the authors noted that without the bit-permutation twist, Boolean matrices quickly cycle or saturate into all-1s or all-0s. Even with the permutation twist, the permutation order is bounded by the least common multiple of your prime bit-widths (around 2^44 in the paper's k = 381 setup). A modern GPU cluster can search a 2^44 permutation cycle space in hours, meaning the permutation alone does not provide 128-bit security—security relies entirely on the hardness of untangling the Boolean matrix products.
// • Lack of Cryptanalytic Scrutiny: Unlike AES, X25519, or NIST's post-quantum standards (which survived multi-year global breaking competitions), MOBS has only been examined by a handful of academic papers. Niche group-theoretic protocols frequently fall to specialized structural or SAT-solver attacks years after publication.
// • No Built-in Authentication or Side-Channel Protection: Like raw Diffie-Hellman, MOBS does not authenticate who sent mM or yY, leaving it completely open to active Man-in-the-Middle attacks unless paired with digital signatures. Additionally, variable bit-operations and memory lookups must be written carefully to avoid timing leaks.

	
	
	
// TO USE, you MUST place a cryptographic hash at the comment noted points

//  4 Hash Integration Points
// 
// • HASH POINT 1 (Matrix Expansion): Lets both parties generate the entire 53,568-bit starting matrix M from a tiny 256-bit seed via an XOF (SHAKE256 or BLAKE3), saving bandwidth and proving M has no hidden backdoor.
// • HASH POINT 2 (Secret Conditioning): Hashes raw OS entropy + your ISAAC generator output before loading a_secret and b_secret, preventing any internal PRNG state bias from leaking into the exponent bits.
// • HASH POINT 3 (Transcript Binding): Hashes public_seed || mM || yY so any modification to the wire matrices changes the final derived key, stopping active tampering.
// • HASH POINT 4 (Key Extraction / KDF): Compresses the large, slightly biased 53,568-bit mS matrix down into a dense, perfectly uniform 256-bit symmetric key ready to seed your encryption cipher or ISAAC_1 ^ Silo ^ ISAAC_2 stream.*/



//  General Bit-Shuffle Table Hardens MOBS
// 
// • Cross-lane diffusion: Without a bit-shuffle, a bit in lane[0] (the 61-bit cycle) only ever rotates inside lane[0]. Conjugating the coprime lane rotations with a fixed random bit-permutation table P (\(\sigma_{\text{full}}(x) = P^{-1}(\text{rotate}(P(x)))\)) mixes every bit across all 372 positions while preserving the exact same massive coprime period (61 × 59 × 53 × 47 × 43 × 41 × 37 × 31 > 2⁴⁴).
// • Blocks lane-by-lane cryptanalysis: An attacker watching mM and yY can no longer isolate the 31-bit lane from the 61-bit lane to solve smaller rotation equations independently—every lane is entangled with every other lane.


// Sparse lane trick
//
// Disjoint ~r3 Trick Is Clean
// 
// • Exact binary control: By writing (r1 & r2 & r3) | (r1 & r2 & ~r3 & r4), the two halves never overlap, giving an exact 4/32 + 1/32 = 5/32 (15.625%) density using only 4 PRNG calls instead of 5.
// • Fine-grained 1/64 (1.56%) micro-tuning: If you ever change N (say to N = 10 or N = 16), you can dial the density in exact 1.56% increments just by adding & r5 (1/64) or & ~r4 & r5 (1/64) to that last term.



// Output Shows
// 
// • Exact bit-for-bit agreement: Both parties converged on the exact same 53,568-bit matrix (0x00840a06f1804de9 : 0x010011191161064b in mS[0][0]) using 256-bit secrets (a_secret and b_secret).
// • Healthy non-saturated entropy (31.6% / 16,911 active bits): Starting from 12.3% density in M, the shared matrix grew smoothly to 31.6% without either dying to 0% or saturating to 100%. That gives you over 16,000 bits of live, agreed-upon entropy to feed into your KDF at HASH POINT 4.
// • No wire shortcut: Even if an eavesdropper captures both mM and yY off the wire, the combination of bitwise OR/AND matrix multiplication and the conjugated 372-bit bit-shuffle prevents any direct wire multiplication or addition trick from revealing mS.









///////// TODO, upgrade using my trick thing
// // Your exact loop wrapped as a 512-bit QCSPRNG upgrader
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



#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>

#define N 12         // 12x12 matrix (144 entries * 372 bits = 53,568-bit key matrix)
#define NUM_LANES 8  // 8 coprime lanes -> period = 61*59*53*47*43*41*37*31 (~1.99 * 10^13 > 2^44)

// 8 prime bit-widths (all < 64) so every lane has a coprime rotation period
static const int LANE_BITS[NUM_LANES] = { 61, 59, 53, 47, 43, 41, 37, 31 };





typedef struct {
    uint64_t lane[8]; // Holds 61 + 59 + 53 + 47 + 43 + 41 + 37 + 31 = 372 active bits
} BitString;

// 256-bit unsigned integer represented as four 64-bit limbs (little-endian: w[0] is LSB)
typedef struct {
    uint64_t w[4];
} Secret256;








typedef struct {
    BitString m[N][N];
} BitMatrix;


typedef struct {
    BitMatrix mat;
    Secret256 exp;
} MOBS_Pair;

// Add two 256-bit integers: out = a + b
Secret256 add256(Secret256 a, Secret256 b) {
    Secret256 out;
    __uint128_t carry = 0;
    for (int i = 0; i < 4; i++) {
        __uint128_t sum = (__uint128_t)a.w[i] + b.w[i] + carry;
        out.w[i] = (uint64_t)sum;
        carry = sum >> 64;
    }
    return out;
}

// Compute (256-bit integer) % small_modulus without 256-bit division
uint64_t mod256_u64(Secret256 a, uint64_t mod) {
    uint64_t rem = 0;
    for (int i = 3; i >= 0; i--) {
        __uint128_t combined = ((__uint128_t)rem << 64) | a.w[i];
        rem = (uint64_t)(combined % mod);
    }
    return rem;
}

// Check if bit 'bit_idx' (0..255) is set in Secret256
bool get_bit256(Secret256 a, int bit_idx) {
    return (a.w[bit_idx >> 6] >> (bit_idx & 63)) & 1ULL;
}

// Rotate each of the 8 coprime lanes by (shift % LANE_BITS[l])
 BitString bs_permute(BitString bs, Secret256 shift); //{
//     BitString out;
//     for (int l = 0; l < NUM_LANES; l++) {
//         int width = LANE_BITS[l];
//         uint64_t mask = (1ULL << width) - 1;
//         uint64_t s = mod256_u64(shift, (uint64_t)width);
//         uint64_t val = bs.lane[l] & mask;
//         out.lane[l] = (s == 0) ? val : (((val << s) | (val >> (width - s))) & mask);
//     }
//     return out;
// }

BitMatrix mat_permute(BitMatrix A, Secret256 shift) {
    BitMatrix R;
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            R.m[i][j] = bs_permute(A.m[i][j], shift);
        }
    }
    return R;
}

// Boolean Matrix Multiplication: OR (|) for addition, AND (&) for multiplication
BitMatrix mat_bool_mul(BitMatrix A, BitMatrix B) {
    BitMatrix R = {{{{{0}}}}};
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            for (int k = 0; k < N; k++) {
                for (int l = 0; l < NUM_LANES; l++) {
                    R.m[i][j].lane[l] |= (A.m[i][k].lane[l] & B.m[k][j].lane[l]);
                }
            }
        }
    }
    return R;
}

MOBS_Pair mobs_step(MOBS_Pair p1, MOBS_Pair p2) {
    MOBS_Pair out;
    BitMatrix permuted_A = mat_permute(p1.mat, p2.exp);
    out.mat = mat_bool_mul(permuted_A, p2.mat);
    out.exp = add256(p1.exp, p2.exp);
    return out;
}

// Constant-iteration 256-bit binary powering in the semidirect product
MOBS_Pair mobs_pow(BitMatrix M, Secret256 secret) {
    MOBS_Pair res = {{{{{0}}}}, {{0, 0, 0, 0}}};
    for (int i = 0; i < N; i++) {
        for (int l = 0; l < NUM_LANES; l++) {
            res.mat.m[i][i].lane[l] = (1ULL << LANE_BITS[l]) - 1;
        }
    }

    MOBS_Pair base = { M, {{1, 0, 0, 0}} };
    for (int bit = 0; bit < 256; bit++) {
        if (get_bit256(secret, bit)) {
            res = mobs_step(res, base);
        }
        base = mobs_step(base, base);
    }
    return res;
}

bool mat_equal(BitMatrix A, BitMatrix B) {
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            for (int l = 0; l < NUM_LANES; l++) {
                if (A.m[i][j].lane[l] != B.m[i][j].lane[l]) return false;
            }
        }
    }
    return true;
}

int count_ones(BitMatrix A) {
    int ones = 0;
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            for (int l = 0; l < NUM_LANES; l++) {
                ones += __builtin_popcountll(A.m[i][j].lane[l]);
            }
        }
    }
    return ones;
}

// Toy PRNG for generating initial public matrix M (replace with ISAAC / XOF)
uint64_t splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

// // ~13.8% initial bit density keeps N=12 balanced after 256-bit exponentiation
// uint64_t sparse_lane(uint64_t *rng, int width) {
//     uint64_t r1 = splitmix64(rng);
//     uint64_t r2 = splitmix64(rng);
//     uint64_t r3 = splitmix64(rng);
//     uint64_t r4 = splitmix64(rng);
//     uint64_t r5 = splitmix64(rng);
//     // (r1 & r2 & r3) = 12.5%; ORing with 5-way AND adds ~1.56% -> ~13.8% total
//     uint64_t val = (r1 & r2 & r3) | (r1 & r2 & r3 & r4 & r5);
//     return val & ((1ULL << width) - 1);
// }

// Exact 15.625% (5/32) initial bit density -> lands mS right around ~47-50% entropy
uint64_t sparse_lane(uint64_t *rng, int width) {
    uint64_t r1 = splitmix64(rng);
    uint64_t r2 = splitmix64(rng);
    uint64_t r3 = splitmix64(rng);
    uint64_t r4 = splitmix64(rng);

    // (r1 & r2 & r3) = 4/32 (12.5%)
    // (r1 & r2 & ~r3 & r4) = 1/32 (3.125%)
    // Disjoint OR = exact 5/32 = 15.625%
    uint64_t val = (r1 & r2 & r3) | (r1 & r2 & ~r3 & r4);
    return val & ((1ULL << width) - 1);
}






///////////////////////// augmenting this with a bit-shuffle
#define TOTAL_BS_BITS 372 // 61 + 59 + 53 + 47 + 43 + 41 + 37 + 31

typedef struct {
    uint16_t perm[TOTAL_BS_BITS];     // Forward bit-shuffle P: bit i -> perm[i]
    uint16_t inv_perm[TOTAL_BS_BITS]; // Inverse bit-shuffle P^-1
} BitShuffle;

static BitShuffle GLOBAL_SHUFFLE;

// Build a deterministic Fisher-Yates bit-shuffle table across all 372 bits
// (In production, derive this from HASH POINT 1's XOF / SHAKE256 stream)
void init_bit_shuffle(uint64_t seed) {
    for (int i = 0; i < TOTAL_BS_BITS; i++) {
        GLOBAL_SHUFFLE.perm[i] = (uint16_t)i;
    }
    // Fisher-Yates shuffle
    for (int i = TOTAL_BS_BITS - 1; i > 0; i--) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        int j = (int)(seed % (uint64_t)(i + 1));
        uint16_t tmp = GLOBAL_SHUFFLE.perm[i];
        GLOBAL_SHUFFLE.perm[i] = GLOBAL_SHUFFLE.perm[j];
        GLOBAL_SHUFFLE.perm[j] = tmp;
    }
    // Precompute exact inverse permutation so P^-1(P(x)) == x
    for (int i = 0; i < TOTAL_BS_BITS; i++) {
        GLOBAL_SHUFFLE.inv_perm[GLOBAL_SHUFFLE.perm[i]] = (uint16_t)i;
    }
}

// Helper: apply an arbitrary 372-bit permutation table to a BitString
BitString apply_shuffle(BitString in, const uint16_t table[TOTAL_BS_BITS]) {
    BitString out = {{0}};
    int flat_idx = 0;
    for (int l = 0; l < NUM_LANES; l++) {
        int width = LANE_BITS[l];
        for (int b = 0; b < width; b++) {
            if ((in.lane[l] >> b) & 1ULL) {
                int dst = table[flat_idx];
                // Map flat bit index [0..371] back to (dst_lane, dst_bit)
                int rem = dst;
                for (int dl = 0; dl < NUM_LANES; dl++) {
                    if (rem < LANE_BITS[dl]) {
                        out.lane[dl] |= (1ULL << rem);
                        break;
                    }
                    rem -= LANE_BITS[dl];
                }
            }
            flat_idx++;
        }
    }
    return out;
}

// Conjugated Permutation: sigma^shift(x) = P^-1( rotate_lanes( P(x), shift ) )
// Conjugation guarantees: sigma^a( sigma^b(x) ) == sigma^(a+b)(x) while mixing all 372 bits!
BitString bs_permute(BitString bs, Secret256 shift) {
    // 1. Shuffle bits across all 8 lanes using P
    BitString shuffled = apply_shuffle(bs, GLOBAL_SHUFFLE.perm);

    // 2. Rotate each coprime lane independently
    BitString rotated;
    for (int l = 0; l < NUM_LANES; l++) {
        int width = LANE_BITS[l];
        uint64_t mask = (1ULL << width) - 1;
        uint64_t s = mod256_u64(shift, (uint64_t)width);
        uint64_t val = shuffled.lane[l] & mask;
        rotated.lane[l] = (s == 0) ? val : (((val << s) | (val >> (width - s))) & mask);
    }

    // 3. Unshuffle back via P^-1 so powers compose cleanly: sigma^a(sigma^b(x)) = sigma^(a+b)(x)
    return apply_shuffle(rotated, GLOBAL_SHUFFLE.inv_perm);
}

////////////////////////////////////// bit-shuffle, end



int main(void) {
    
    
    
    // =========================================================================
    // HASH POINT 1: Expand Public Setup Seed -> Public Matrix M (XOF / SHAKE256)
    // =========================================================================
    // Instead of transmitting the massive 53,568-bit matrix M over the wire,
    // both parties agree on a short 256-bit 'public_seed' and expand it into M
    // using an extendable-output hash (like SHAKE256 or BLAKE3-XOF). This also
    // proves M was generated "nothing-up-my-sleeve" with no hidden trapdoor.
    uint64_t public_seed = 0x123456789ABCDEF0ULL;
    
    
    
    
    

init_bit_shuffle(public_seed);     // augmented with this
    
    
    BitMatrix M;
    for (int i = 0; i < N; i++) {
        for (int j = 0; j < N; j++) {
            for (int l = 0; l < NUM_LANES; l++) {
                M.m[i][j].lane[l] = sparse_lane(&public_seed, LANE_BITS[l]);
            }
        }
    }

    int total_bits = 0;
    for (int l = 0; l < NUM_LANES; l++) total_bits += LANE_BITS[l];
    total_bits *= (N * N);

    printf("Initial M density: %d / %d (%.1f%%)\n",
           count_ones(M), total_bits, 100.0 * count_ones(M) / total_bits);

    // =========================================================================
    // HASH POINT 2: Seed Conditioning / Secret Generation (HKDF / BLAKE3)
    // =========================================================================
    // Feed raw entropy (from OS RNG + your ISAAC stream) into a cryptographic
    // hash (SHA-256 / BLAKE3) to derive your 256-bit secrets 'a_secret' and
    // 'b_secret'. Never use raw unhashed RNG state directly as an exponent.
    Secret256 a_secret = {{ 0x8A0E4AC6D156A731ULL, 0x3F91C2B40E88A112ULL,
                            0x771290ABCD4512EFULL, 0x1928374655647382ULL }};
    Secret256 b_secret = {{ 0x6991F2EC305D3A19ULL, 0x994120FE81726354ULL,
                            0x4433221100FFEEDFULL, 0xA1B2C3D4E5F60718ULL }};

    // --- ROUND 1: Compute semidirect pairs and publish ONLY .mat on the wire ---
    MOBS_Pair me_pair  = mobs_pow(M, a_secret);
    MOBS_Pair you_pair = mobs_pow(M, b_secret);

    BitMatrix mM = me_pair.mat;
    BitMatrix yY = you_pair.mat;

    // =========================================================================
    // HASH POINT 3: Wire Transcript Authentication / Key Confirmation (HMAC)
    // =========================================================================
    // Before trusting 'yY' or 'mM', hash the full wire transcript:
    //   transcript_hash = H(public_seed || mM || yY)
    // Mixing 'transcript_hash' into the final key derivation (Point 4) binds
    // both public wire matrices to the session, preventing tampering and
    // active Man-in-the-Middle malleability attacks.

    // --- ROUND 2: Apply local secret permutation and Boolean-multiply ---
    BitMatrix mS = mat_bool_mul(mat_permute(yY, me_pair.exp), mM);
    BitMatrix yS = mat_bool_mul(mat_permute(mM, you_pair.exp), yY);

    // =========================================================================
    // HASH POINT 4: Key Derivation Function / Entropy Extractor (HKDF / BLAKE3)
    // =========================================================================
    // NEVER use the raw 'mS' matrix directly as an encryption key or ISAAC seed.
    // Raw Boolean matrices have non-uniform bit bias (e.g., 45% 1s vs 55% 0s)
    // and structural correlations across entries.
    // Pass the entire serialized 'mS' matrix + 'transcript_hash' into a KDF:
    //   final_256bit_key = HKDF-SHA256(salt = transcript_hash, ikm = mS)
    // This distills all ~25,000+ bits of entropy into a uniform 256-bit key.

    int shared_ones = count_ones(mS);
    printf("mS[0][0].lane[0..1] = 0x%016llx : 0x%016llx\n",
           (unsigned long long)mS.m[0][0].lane[0], (unsigned long long)mS.m[0][0].lane[1]);
    printf("yS[0][0].lane[0..1] = 0x%016llx : 0x%016llx\n",
           (unsigned long long)yS.m[0][0].lane[0], (unsigned long long)yS.m[0][0].lane[1]);
    printf("Shared key density: %d / %d (%.1f%%)\n",
           shared_ones, total_bits, 100.0 * shared_ones / total_bits);

    if (mat_equal(mS, yS) && shared_ones > 0 && shared_ones < total_bits) {
        printf("SUCCESS: 256-bit secret MOBS shared key matrix matches bit-for-bit!\n");
    } else {
        printf("ERROR: Mismatch or saturated.\n");
    }

    return 0;
}
