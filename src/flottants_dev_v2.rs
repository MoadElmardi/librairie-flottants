use std::usize::MAX;
use std::vec;

use tfhe::{prelude::*, FheUint};
use tfhe::{FheBool, FheUint8, PublicKey, ClientKey};

#[derive(Clone)]
struct FheFloat {
    signe: FheBool,
    exposant: FheUint8,
    mantisse: [FheBool; 55], // index 0 = MSB, index 54 = LSB
}

pub fn main() {
    let config = tfhe::ConfigBuilder::default().build();
    let (cks, sks) = tfhe::generate_keys(config);
    tfhe::set_server_key(sks);
    let pks = PublicKey::new(&cks);

    let f1 = FheFloat {
        signe: FheBool::encrypt(false, &pks),
        exposant: FheUint8::encrypt(10u8, &pks),
        mantisse: array_init::array_init(|i| FheBool::encrypt(i < 54, &pks)), // 0.111...1 (54 uns)
    };
    let f2 = FheFloat {
        signe: FheBool::encrypt(false, &pks),
        exposant: FheUint8::encrypt(12u8, &pks),
        mantisse: array_init::array_init(|i| FheBool::encrypt(i < 53, &pks)), // 0.111...1 (53 uns)
    };
    let fsum = add_flottants(&f1, &f2, &pks);
    let fsum_decrypted = FheFloat {
        signe: fsum.signe.decrypt(&cks),
        exposant: fsum.exposant.decrypt(&cks),
        mantisse: array_init::array_init(|i| fsum.mantisse[i].decrypt(&cks)),
    };
    println!("f1: signe {}, exposant {}, mantisse {:?}", f1.signe.decrypt(&cks), f1.exposant.decrypt(&cks), array_init::array_init(|i| f1.mantisse[i].decrypt(&cks)));
    println!("f2: signe {}, exposant {}, mantisse {:?}", f2.signe.decrypt(&cks), f2.exposant.decrypt(&cks), array_init::array_init(|i| f2.mantisse[i].decrypt(&cks)));
    println!("fsum: signe {}, exposant {}, mantisse {:?}", fsum_decrypted.signe, fsum_decrypted.exposant, fsum_decrypted.mantisse);
}

fn reel_au_FheFloat(mut reel: f32, pks: &PublicKey) -> FheFloat {
    let signe = if reel < 0.0 { FheBool::encrypt(true, pks) } else { FheBool::encrypt(false, pks) };

    reel = reel.abs();
    let partie_entiere = reel.floor();
    let mut partie_fractionnaire = reel - partie_entiere;

    let mut mantisse = [FheBool::encrypt(false, pks); 55];
    let mut n = partie_entiere as u32;

    let buffer = vec![];
    
    while n > 1 {
        let bit = n % 2;
        buffer.push(FheBool::encrypt(bit == 1, pks));
        n /= 2;
        i += 1;
    }
    //buffer.push(FheBool::encrypt(true, pks)); // le bit de poids fort (1)
    buffer.reverse();
    for (i, b) in buffer.iter().enumerate() {
        mantisse[i] = b.clone();
    }



    // cas spéciaux pour [0, 1[
    if n == 0 {
        if partie_fractionnaire == 0.0 {
            // le nombre est 0.0
            return FheFloat {
                signe,
                exposant: FheUint8::encrypt(0u8, pks),
                mantisse,
            };
        }
        // partie_entiere = 0, partie_fractionnaire > 0
        let mut i = 0;
        let mut count = 0; // nombre de bits dans la mantisse
        while partie_fractionnaire > 0.0 && i < 55 {
            partie_fractionnaire *= 2.0;
            if partie_fractionnaire >= 1.0 {
                mantisse[i] = FheBool::encrypt(true, pks);
                partie_fractionnaire -= 1.0;
            } else if i > 0 {
                mantisse[i] = FheBool::encrypt(false, pks);
            } else { count += 1; } // on ne compte pas le premier 0
            i += 1; 
        }
    } 
    // [1, +inf[
    // else {
    //     while n > 0 
    // }
}

fn add_flottants(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
    // on assume que f2 a le plus grand exposant

    let diff = abs_diff_u8(&f1.exposant, &f2.exposant, pks);

    const MAX_SHIFT: usize = 31;
    let m1_shifted = barrel_shift_right::<55>(&f1.mantisse, &diff, MAX_SHIFT, pks);

    let (sum_bits, carry_out) = add_bits_with_carry::<55>(&m1_shifted, &f2.mantisse, pks);

    let (mantisse_norm, exposant_norm) = normalize_on_overflow::<55>(&sum_bits, &carry_out, &f2.exposant, pks);

    let signe = f1.signe.clone(); // on assume que f1 et f2 ont le même signe

    FheFloat {
        signe,
        exposant: exposant_norm,
        mantisse: mantisse_norm,
    }
}

fn abs_diff_u8(a: &FheUint8, b: &FheUint8, pks: &PublicKey) -> FheUint8 {
    let a_lt_b = a.lt(b); // FheBool
    let diff1 = b - a;
    let diff2 = a - b;
    a_lt_b.if_then_else(&diff1, &diff2)
}

fn barrel_shift_right<const N: usize>(
    m: &[FheBool; N], 
    k: &FheUint8,     // nombre chiffré de bits à décaler 
    max_shift: usize, // décalage maximum autorisé (31)
    pks: &PublicKey,
) -> [FheBool; N] {
    let k_clamped = clamp_shift_u8(k, max_shift as u8, pks);

    let levels: usize = (usize::BITS - (max_shift as usize).leading_zeros()) as usize;

    let zero = FheBool::encrypt(false, pks);
    let mut cur: [FheBool; N] = m.clone();

    for s in 0..levels {
        let sh = 1usize << s;
        let ks = bit_is_one_u8(&k_clamped, s as u8, pks);

        // création de shifted = cur >> sh avec une longueur N
        let mut shifted: [FheBool; N] = array_init::array_init(|_| zero.clone());
        for j in 0..N {
            if j < sh {
                shifted[j] = zero.clone();                
            } else {
                shifted[j] = cur[j - sh].clone();
            }
        }
        // cur = ks ? shifted : cur
        cur = mux_array(&ks, &shifted, &cur);
    }
    cur
}

// limiter k à max_shift pour éviter les décalages absurdes
fn clamp_shift_u8(k: &FheUint8, max_shift: u8, pks: &PublicKey) -> FheUint8 {
    let max_ct = FheUint8::encrypt(max_shift, pks);
    let is_gt = k.gt(&max_ct);
    is_gt.if_then_else(&max_ct, k)
}

fn bit_is_one_u8(k: &FheUint8, s: u8, pks: &PublicKey) -> FheBool {
    let one = FheUint8::encrypt(1u8, pks);
    let shifted = k >> s;
    let masked = &shifted & &one;
    masked.eq(&one)
}

fn mux_array<const N: usize>(sel: &FheBool, x: &[FheBool; N], y: &[FheBool; N]) -> [FheBool; N] {
    let mut out: [FheBool; N] = array_init::array_init(|_| sel.if_then_else(&x[0], &y[0]));
    for i in 0..N {
        out[i] = sel.if_then_else(&x[i], &y[i]);
    }
    out 
}


fn add_bits_with_carry<const N: usize>(a: &[FheBool; N], b: &[FheBool; N], pks: &PublicKey) -> ([FheBool; N], FheBool) {
    let mut sum: [FheBool; N] = array_init::array_init(|_| FheBool::encrypt(false, pks));
    let mut carry = FheBool::encrypt(false, pks);

    let mut i = N;
    while i > 0 {
        let j = i - 1; // index de droite à gauche (LSB à N - 1)
        let s = (a[j].clone() ^ b[j].clone()) ^ carry.clone();
        let c = (a[j].clone() & b[j].clone())
              | (a[j].clone() & carry.clone())
              | (b[j].clone() & carry.clone());
        sum[j] = s;
        carry = c;
        i -= 1;
    }
    (sum, carry)
}

fn normalize_on_overflow<const N: usize>(sum: &[FheBool; N], carry_out: &FheBool, exposant: &FheUint8, pks: &PublicKey) -> ([FheBool; N], FheUint8) {
    let mut shifted: [FheBool; N] = array_init::array_init(|_| FheBool::encrypt(false, pks));
    shifted[0] = carry_out.clone(); // MSB = carry
    for j in 1..N {
        shifted[j] = sum[j - 1].clone();
    }

    let sum_norm = mux_array(carry_out, &shifted, sum);

    let one = FheUint8::encrypt(1u8, pks);
    let exp_plus = exposant + &one;
    let exp_norm = carry_out.if_then_else(&exp_plus, exposant);

    (sum_norm, exp_norm)
}
