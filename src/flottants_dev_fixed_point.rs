use tfhe::prelude::*;
use tfhe::{FheBool, PublicKey, ClientKey};
use std::time::Instant;

struct FheFloat {
    signe: FheBool,
    mantisse: [FheBool; 63], // index 0 = MSB, index 62 = LSB - 8 bits pour la partie entière, 55 pour la partie fractionnaire
}

pub fn main() {
    let config = tfhe::ConfigBuilder::default().build();
    let (cks, sks) = tfhe::generate_keys(config);
    tfhe::set_server_key(sks);
    let pks = PublicKey::new(&cks);

    let f1 = reel_au_fhefloat(4.2, &pks); 
    let f2 = reel_au_fhefloat(3.5, &pks);  

    let now = Instant::now();
    let fsum = add_flottants(&f1, &f2, &pks);
    let elapsed = now.elapsed();
    println!("Opération homomorphique effectuée en: {:.2?}", elapsed);
    
    // A commenter pour ignorer les calculs intermédiaires
    let _fdiff = sub_flottants(&f1, &f2, &pks);
    let _fmult = mult_flottants(&f1, &f2, &pks);
    let _fdiv = div_flottants(&f1, &f2, &pks);
    
    let f1_decrypted = fhefloat_au_reel(&f1, &cks);
    let f2_decrypted = fhefloat_au_reel(&f2, &cks);
    let fsum_decrypted = fhefloat_au_reel(&fsum, &cks);

    println!("{f1_decrypted} + {f2_decrypted} = {fsum_decrypted}");
}

fn add_flottants(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
    let same_sign = !(f1.signe.clone() ^ f2.signe.clone());

    // Magnitude paths
    let sum_mag = add_mantisse(&f1.mantisse, &f2.mantisse, pks);

    // Compare to decide which magnitude is larger when signs differ
    let (gt, _lt, eq) = cmp_mag(&f1.mantisse, &f2.mantisse, pks);
    let a_ge_b = gt.clone() | eq.clone(); // f1 >= f2

    let hi_mag = mux_bits(&a_ge_b, &f1.mantisse, &f2.mantisse);
    let lo_mag = mux_bits(&a_ge_b, &f2.mantisse, &f1.mantisse);
    let diff_mag = sub_mantisse(&hi_mag, &lo_mag, pks);

    // Choose magnitude: if same_sign then sum else diff
    let mantisse = mux_bits(&same_sign, &sum_mag, &diff_mag);

    // Choose sign:
    // if same_sign => sign = f1.signe
    // else if eq (magnitudes equal) => +0 (sign = 0)
    // else sign of the larger magnitude
    let sign_of_larger = a_ge_b.if_then_else(&f1.signe, &f2.signe);
    let sign_when_opposite = eq.if_then_else(&FheBool::encrypt(false, pks), &sign_of_larger);
    let signe = same_sign.if_then_else(&f1.signe, &sign_when_opposite);

    FheFloat { signe, mantisse }
}

fn sub_flottants(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
    // f1 - f2 == f1 + (-f2) ; with sign-magnitude, negation flips the sign bit
    let neg_f2 = FheFloat { signe: !f2.signe.clone(), mantisse: array_init::array_init(|i| f2.mantisse[i].clone()) };
    add_flottants(f1, &neg_f2, pks)
}

// Vector mux, MSB-first 63 bits
fn mux_bits(cond: &FheBool, x: &[FheBool; 63], y: &[FheBool; 63]) -> [FheBool; 63] {
    array_init::array_init(|i| cond.if_then_else(&x[i], &y[i]))
}

// Compare magnitudes a ? b (MSB-first)
// Returns (gt, lt, eq)
fn cmp_mag(a: &[FheBool; 63], b: &[FheBool; 63], pks: &PublicKey) -> (FheBool, FheBool, FheBool) {
    let mut gt = FheBool::encrypt(false, pks);
    let mut lt = FheBool::encrypt(false, pks);
    let mut eq = FheBool::encrypt(true, pks); // still equal on prefix
    for i in 0..63 {
        let ai = &a[i];
        let bi = &b[i];
        let a_gt_b_here = ai & !bi;
        let b_gt_a_here = !ai & bi;
        // gate: only first differing bit counts -> mask with eq
        gt = gt | (eq.clone() & a_gt_b_here);
        lt = lt | (eq.clone() & b_gt_a_here);
        let axb = ai ^ bi;
        eq = eq & !axb; // stays equal if bits are equal
    }
    (gt, lt, eq)
}

// Add magnitudes (MSB-first), returns sum and drops final carry (fixed width)
fn add_mantisse(a: &[FheBool; 63], b: &[FheBool; 63], pks: &PublicKey) -> [FheBool; 63] {
    let mut out: [FheBool; 63] = array_init::array_init(|_| FheBool::encrypt(false, pks));
    let mut carry = FheBool::encrypt(false, pks);
    for i in (0..63).rev() {
        let s = (a[i].clone() ^ b[i].clone()) ^ carry.clone();
        let cout = (a[i].clone() & b[i].clone())
                 | (carry.clone() & a[i].clone())
                 | (carry.clone() & b[i].clone());
        out[i] = s;
        carry = cout;
    }
    out
}

// Subtract magnitudes a - b assuming a >= b (MSB-first)
fn sub_mantisse(a: &[FheBool; 63], b: &[FheBool; 63], pks: &PublicKey) -> [FheBool; 63] {
    let mut out: [FheBool; 63] = array_init::array_init(|_| FheBool::encrypt(false, pks));
    let mut borrow = FheBool::encrypt(false, pks);
    for i in (0..63).rev() {
        let ai = a[i].clone();
        let bi = b[i].clone();
        let d = ai.clone() ^ bi.clone() ^ borrow.clone();
        // borrow_out = (!a & b) | ((!a | b) & borrow)
        let b1 = (!ai.clone() & bi.clone()) |
                 (((!ai) | bi) & borrow.clone());
        out[i] = d;
        borrow = b1;
    }
    out
}

fn mult_flottants(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
    // --- helpers ------------------------------------------------------------
    #[inline]
    fn zero(pks: &PublicKey) -> FheBool { FheBool::encrypt(false, pks) }
    #[inline]
    fn one(pks: &PublicKey) -> FheBool { FheBool::encrypt(true, pks) }

    // Convert your MSB-first [0..62] to little-endian (LSB-first) Vec
    fn to_le(bits_msb: &[FheBool; 63]) -> Vec<FheBool> {
        // LSB is mantisse[62]
        (0..63).map(|i| bits_msb[62 - i].clone()).collect()
    }

    // Convert back from little-endian Vec (len=63) to your MSB-first array
    fn from_le_63(le: &[FheBool]) -> [FheBool; 63] {
        use array_init::array_init;
        array_init(|i| le[62 - i].clone())
    }

    // Ripple-carry add of same-length bit-vectors (little-endian)
    fn add_le_same_len(a: &[FheBool], b: &[FheBool], pks: &PublicKey) -> Vec<FheBool> {
        let n = a.len();
        let mut out = vec![FheBool::encrypt(false, pks); n];
        let mut carry = FheBool::encrypt(false, pks);
        for i in 0..n {
            // sum = a ^ b ^ carry
            let s = (&a[i] ^ &b[i]) ^ &carry;
            // cout = (a&b) ^ (a&carry) ^ (b&carry)
            let ab = &a[i] & &b[i];
            let ac = &a[i] & &carry;
            let bc = &b[i] & &carry;
            let cout = ab ^ ac ^ bc;
            out[i] = s;
            carry = cout;
        }
        // we drop the final carry (consistent with fixed width)
        out
    }

    // Add a public constant (little-endian), given as a bit index where the '1' sits
    fn add_public_one_at(acc: &mut [FheBool], bit_index: usize, pks: &PublicKey) {
        // Build a one-hot vector and add once
        let n = acc.len();
        let mut c = FheBool::encrypt(false, pks);
        for i in 0..n {
            // bi = (i == bit_index) ? 1 : 0  (public)
            let bi = if i == bit_index { one(pks) } else { zero(pks) };
            // sum/propagate
            let s = (&acc[i] ^ &bi) ^ &c;
            let ab = &acc[i] & &bi;
            let ac = &acc[i] & &c;
            let bc = &bi & &c;
            let cout = ab ^ ac ^ bc;
            acc[i] = s;
            c = cout;
        }
        // final carry is dropped (fixed width)
    }
    // ------------------------------------------------------------------------

    // Little-endian views of operands (bit 0 is LSB)
    let a_le = to_le(&f1.mantisse); // 63 bits
    let b_le = to_le(&f2.mantisse); // 63 bits

    // The raw product has up to 126 bits (63+63).
    let mut prod_le = vec![zero(pks); 126];

    // Schoolbook by ROW (not by single bit):
    // For each bit j of b, form a "row" (a & b[j]) << j, then add it once.
    for j in 0..63 {
        // Build the partial row of length 126 (only positions i+j get set)
        let mut row = vec![zero(pks); 126];

        // If b[j] = 1 (encrypted), row[i+j] = a[i] & b[j], else 0.
        // No branching: the AND handles the selection homomorphically.
        for i in 0..63 {
            let pp = &a_le[i] & &b_le[j];
            row[i + j] = pp;
        }

        // Accumulate with one ripple add over 126 bits
        prod_le = add_le_same_len(&prod_le, &row, pks);
    }

    // --- fixed-point rescale Q8.55 × Q8.55 -> Q16.110 then >> 55 ----------------
    // Round-to-nearest: add 1 << (55-1) before the shift
    add_public_one_at(&mut prod_le, 54, pks); // add 2^54 to product

    // Now take bits [55 .. 55+63) as the rescaled mantissa (still little-endian slice)
    let out_slice_le = &prod_le[55..(55 + 63)];
    let mantisse = from_le_63(out_slice_le);

    // Sign = XOR of input signs
    let signe = f1.signe.clone() ^ f2.signe.clone();

    FheFloat { signe, mantisse }
}

fn div_flottants(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
    // ---- helpers (ONLY XOR/AND/OR on FheBool) --------------------------------
    #[inline] fn z(p: &PublicKey) -> FheBool { FheBool::encrypt(false, p) }
    #[inline] fn o(p: &PublicKey) -> FheBool { FheBool::encrypt(true,  p) }

    // Convert MSB-first [0..62] to little-endian Vec (bit 0 = LSB).
    fn msb_to_le(a: &[FheBool; 63]) -> Vec<FheBool> {
        (0..63).map(|i| a[62 - i].clone()).collect()
    }
    // Shift-left by 1 in little-endian and inject a bit at LSB.
    fn shl1_inject(rem: &mut [FheBool], in_bit: &FheBool) {
        for i in (1..rem.len()).rev() { rem[i] = rem[i - 1].clone(); }
        rem[0] = in_bit.clone();
    }
    // Ripple subtract: a - b (LE, same len). Returns (diff, borrow_out).
    fn sub_le(a: &[FheBool], b: &[FheBool], p: &PublicKey) -> (Vec<FheBool>, FheBool) {
        let n = a.len();
        let mut out = vec![FheBool::encrypt(false, p); n];
        let mut borrow = z(p);
        for i in 0..n {
            // d = a ^ b ^ borrow
            let d = (&a[i] ^ &b[i]) ^ &borrow;
            // borrow' = (!a & b) | ((!a | b) & borrow)
            let na = a[i].clone() ^ &o(p);        // !a
            let t1 = &na & &b[i];
            let t2 = (&na | &b[i]) & &borrow;
            borrow = t1 | t2;
            out[i] = d;
        }
        (out, borrow)
    }
    // a >= b (LE, same len) via subtract-borrow
    fn ge_le(a: &[FheBool], b: &[FheBool], p: &PublicKey) -> FheBool {
        let (_d, borrow) = sub_le(a, b, p);
        borrow ^ &o(p) // !borrow
    }
    // Bitwise mux: sel? y : x   implemented as x ⊕ (sel & (x ⊕ y))
    #[inline]
    fn mux(x: &FheBool, y: &FheBool, sel: &FheBool) -> FheBool {
        x ^ &((&(x ^ y)) & sel)
    }
    // OR-reduce == nonzero; return 1 if vector is zero
    fn is_zero(bits: &[FheBool], p: &PublicKey) -> FheBool {
        let mut acc = z(p);
        for b in bits { acc = acc | b; }
        acc ^ &o(p) // !acc
    }
    // Add 1 to the LSB of an MSB-first 63-bit vector (propagate towards MSB).
    fn add_one_to_msb_vec_lsb(q_msb: &mut [FheBool], carry_in: &FheBool) {
        // LSB is index 62 in MSB-first
        let mut c = carry_in.clone();
        for idx in (0..63).rev() {
            let s = &q_msb[idx] ^ &c;
            c = &q_msb[idx] & &c;
            q_msb[idx] = s;
            // stop early if carry becomes 0 would save gates, but we keep constant-time
        }
        // final carry dropped (fixed width)
    }
    // ----------------------------------------------------------------------------

    // Scale: we want floor((A << 55) / B), so we feed 63+55 bits of A followed by 55 zeros.
    let a_stream_msb: Vec<FheBool> = {
        let mut v = f1.mantisse.iter().cloned().collect::<Vec<_>>(); // 63 MSB→LSB
        v.extend((0..55).map(|_| z(pks))); // append 55 zeros
        v
    };

    // Divisor in little-endian, remainder in LE (width 63 is enough).
    let b_le = msb_to_le(&f2.mantisse);
    let mut rem_le = vec![z(pks); 63];

    // Quotient we build MSB-first (matches your mantisse layout).
    let mut q_msb = vec![z(pks); 63];

    // Divide-by-zero mask
    let div_by_zero = is_zero(&b_le, pks);

    // Main restoring long division (118 steps)
    for t in 0..(63 + 55) {
        // rem = (rem << 1) | next_bit
        let next_bit = &a_stream_msb[t]; // MSB-first stream
        shl1_inject(&mut rem_le, next_bit);

        // trial subtract
        let (diff, _bo) = sub_le(&rem_le, &b_le, pks);
        let ge = ge_le(&rem_le, &b_le, pks); // ge == 1 → we keep diff

        // rem = ge ? diff : rem
        for i in 0..rem_le.len() {
            rem_le[i] = mux(&rem_le[i], &diff[i], &ge);
        }

        // After consuming the 55 fractional zero-bits, the produced ge are the 63 quotient bits MSB→LSB
        if t >= 55 {
            let msb_index = t - 55; // 0..62
            q_msb[msb_index] = ge;
        }
    }

    // Optional round-to-nearest: if (2*rem) >= divisor then add 1 to LSB of q.
    let enable_rounding = true;
    if enable_rounding {
        // rem2 = rem << 1 (LE)
        let mut rem2 = vec![z(pks); 63];
        for i in (1..63).rev() { rem2[i] = rem_le[i - 1].clone(); }
        rem2[0] = z(pks);
        let round_up = ge_le(&rem2, &b_le, pks);
        add_one_to_msb_vec_lsb(&mut q_msb, &round_up);
    }

    // Zero result if divide-by-zero
    let not_div0 = div_by_zero.clone() ^ &o(pks);
    for i in 0..63 {
        q_msb[i] = &q_msb[i] & &not_div0;
    }

    // Build output
    let mut mantisse: [FheBool; 63] = array_init::array_init(|_| z(pks));
    for i in 0..63 {
        mantisse[i] = q_msb[i].clone(); // already MSB-first
    }
    let sign = (&f1.signe ^ &f2.signe) & &not_div0;

    FheFloat { signe: sign, mantisse }
}

fn reel_au_fhefloat(mut reel: f64, pks: &PublicKey) -> FheFloat {
    let signe = if reel < 0.0 { FheBool::encrypt(true, pks) } else { FheBool::encrypt(false, pks) };

    reel = reel.abs();
    let partie_entiere = reel.floor();
    let mut partie_fractionnaire = reel - partie_entiere;

    let mut mantisse: [FheBool; 63] = array_init::array_init(|_| FheBool::encrypt(false, pks));
    let mut n = partie_entiere as u8;
    
    // partie entière
    let mut i = 0;
    while n > 0 {
        let bit = n % 2;
        mantisse[7 - i] = FheBool::encrypt(bit == 1, pks);
        n /= 2;
        i += 1;
    }

    // partie fractionnaire
    for i in 0..55 {
        partie_fractionnaire *= 2.0;
        if partie_fractionnaire >= 1.0 {
            mantisse[8 + i] = FheBool::encrypt(true, pks);
            partie_fractionnaire -= 1.0;
        } else {
            mantisse[8 + i] = FheBool::encrypt(false, pks);
        }
    }

    FheFloat {
        signe,
        mantisse,
    }
}

fn fhefloat_au_reel(f: &FheFloat, cks: &ClientKey) -> f64 {
    let signe = f.signe.decrypt(cks);
    let mut reel: f64 = 0.0;

    // partie entière
    for i in 0..8 {
        let bit = f.mantisse[i].decrypt(cks);
        if bit {
            reel += 2.0_f64.powi((7 - i) as i32);
        }
    }

    // partie fractionnaire
    for i in 0..55 {
        let bit = f.mantisse[8 + i].decrypt(cks);
        if bit {
            reel += 2.0_f64.powi(-(i as i32 + 1));
        }
    }

    if signe {
        -reel
    } else {
        reel
    }
}