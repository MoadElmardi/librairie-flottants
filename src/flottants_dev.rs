use tfhe::prelude::*;
use tfhe::{FheBool, FheUint8, PublicKey, ClientKey};

#[derive(Clone)]
struct FheFloat {
    signe: FheBool,
    exposant: FheUint8,
    mantisse: Vec<FheBool>,
}

const BIAIS: u8 = 127; // Biais pour l'exposant (pour des flottants sur 8 bits)
const _LEVELS: usize = 8; // Nombre de niveaux pour le barrel shifter (log2(max_shift+1))

pub fn main() {
    let config = tfhe::ConfigBuilder::default().build();
    let (cks, sks) = tfhe::generate_keys(config);
    tfhe::set_server_key(sks);
    let pks = PublicKey::new(&cks);

    // let flottant1 = FheFloat {
    //     signe: FheBool::encrypt(false, &cks),
    //     exposant: FheUint8::encrypt(2u8, &cks),
    //     mantisse: vec![FheBool::encrypt(true, &cks), FheBool::encrypt(false, &cks), FheBool::encrypt(false, &cks), FheBool::encrypt(true, &cks), FheBool::encrypt(true, &cks), 
    //                     FheBool::encrypt(true, &cks), FheBool::encrypt(true, &cks), FheBool::encrypt(true, &cks)],
    // };

    // let flottant2 = FheFloat {
    //     signe: FheBool::encrypt(false, &cks),
    //     exposant: FheUint8::encrypt(7u8, &cks),
    //     mantisse: vec![FheBool::encrypt(true, &cks), FheBool::encrypt(false, &cks), FheBool::encrypt(true, &cks), FheBool::encrypt(true, &cks), FheBool::encrypt(true, &cks), 
    //                     FheBool::encrypt(true, &cks), FheBool::encrypt(false, &cks)],
    // };

    // let flottant3 = FheFloat {
    //     signe: FheBool::encrypt(false, &cks),
    //     exposant: FheUint8::encrypt(3, &cks),
    //     mantisse: vec![FheBool::encrypt(true, &cks), FheBool::encrypt(false, &cks), FheBool::encrypt(false, &cks), FheBool::encrypt(true, &cks), FheBool::encrypt(false, &cks),
    //                     FheBool::encrypt(false, &cks), FheBool::encrypt(true, &cks),],
    // };

    // let flottant4 = FheFloat {
    //     signe: FheBool::encrypt(false, &cks),
    //     exposant: FheUint8::encrypt(3, &cks),
    //     mantisse: vec![FheBool::encrypt(true, &cks), FheBool::encrypt(false, &cks), FheBool::encrypt(false, &cks),
    //                     FheBool::encrypt(true, &cks), FheBool::encrypt(true, &cks), FheBool::encrypt(true, &cks),],
    // };

    // fn add_ecole(a: &Vec<FheBool>, b: &Vec<FheBool>, pks: &PublicKey) {
    //     let mut resultat = Vec::new();
    //     let mut carry = FheBool::encrypt(false, pks);
    //     for (ai, bi) in a.iter().zip(b.iter()) {
    //         let sum = (ai ^ bi) ^ (&carry);
    //         carry = (ai & bi) | (ai & (&carry)) | (bi & (&carry));
    //         resultat.push(sum);
    //     }
    // }

    fn reel_au_binaire(mut reel: f32, pks: &PublicKey) -> FheFloat {
        let signe = if reel < 0.0 { FheBool::encrypt(true, pks) } else { FheBool::encrypt(false, pks) };
        let exposant;
        
        reel = reel.abs();
        let partie_entiere = reel.floor();
        let mut partie_fractionnaire = reel - partie_entiere;

        
        let mut mantisse = Vec::new();
        let mut mantisse_fractionnaire = Vec::new();
        let mut n = partie_entiere as u32;
        
        // Cas spéciaux pour [0, 1[
        if n == 0 {
            if partie_fractionnaire == 0.0 {
                // Le nombre est zéro
                return FheFloat {
                    signe: FheBool::encrypt(true, pks),
                    exposant: FheUint8::encrypt(0 as u8, pks),
                    mantisse: vec![FheBool::encrypt(false, pks); 8], // Mantisse de 8 bits à zéro
                };
            }
            
            let mut count = 1;
            while partie_fractionnaire > 0.0 {
                partie_fractionnaire *= 2.0;
                let bit = partie_fractionnaire.floor();
                if bit == 1.0 {
                    mantisse_fractionnaire.push(FheBool::encrypt(true, pks));
                }
                else if mantisse_fractionnaire.len() > 0 {
                    mantisse_fractionnaire.push(FheBool::encrypt(false, pks));
                }
                else { count += 1; }
                partie_fractionnaire -= bit;
            }
            
            mantisse_fractionnaire.reverse();
            mantisse = mantisse_fractionnaire.clone();

            count = BIAIS - count;
            exposant = FheUint8::encrypt(count, pks);

            return FheFloat { signe, exposant, mantisse };
        }
        // [1, +inf[
        else {
            while n > 0 {
                let bit = n % 2;
                mantisse.push(FheBool::encrypt(bit == 1, pks));
                n /= 2;
            }
            exposant = FheUint8::encrypt((mantisse.len() as u8) - 1 + BIAIS, pks);
        }

        // Traitement de la partie fractionnaire
        while partie_fractionnaire > 0.0 {
            partie_fractionnaire *= 2.0;
            let bit = partie_fractionnaire.floor();
            mantisse_fractionnaire.push(FheBool::encrypt(bit == 1.0, pks));
            partie_fractionnaire -= bit;
        }
        mantisse_fractionnaire.reverse();
        mantisse_fractionnaire.extend(mantisse);
        mantisse = mantisse_fractionnaire;

        FheFloat { signe, exposant, mantisse }
    }

    fn binaire_au_reel(flottant: &FheFloat, cks: &ClientKey) -> f32 {
        let signe: bool = flottant.signe.decrypt(cks);
        let exposant_biaise: u8 = flottant.exposant.decrypt(cks);
        let exposant: i16 = exposant_biaise as i16 - BIAIS as i16;

        println!("Exposant déchiffré: {}", exposant);

        let mut mantisse: Vec<bool> = flottant.mantisse.iter().map(|b| b.decrypt(cks)).collect();

        mantisse.reverse();

        println!("Mantisse déchiffrée: {:?}", mantisse);

        let mut valeur = 0.0;

        for i in 0..mantisse.len() {
            if mantisse[i] {
                valeur += 2f32.powi((exposant as i32) - (i as i32));
                println!("Ajout de 2^{} => valeur = {}", (exposant as i32) - (i as i32), valeur);
            }
        }

        // for (i, bit) in mantisse.iter().enumerate() {
        //     if *bit {
        //         if i as i32 - exposant as i32 >= 0 {
        //             valeur += 2f32.powi((i as i32) - (exposant as i32));
        //         } else {
        //             valeur += 2f32.powi(-((exposant as i32) - (i as i32)));
        //         }
        //     }
        // }

        if signe { -valeur } else { valeur }
    }

    fn mux_vec(b: &FheBool, x: &[FheBool], y: &[FheBool], pks: &PublicKey) -> Vec<FheBool> {  
        let n = x.len();
        let mut z = y.to_vec();
        z.resize_with(n, || FheBool::encrypt(false, pks)); // on ajoute des zéros en fin si y est plus petit que x

        x.iter()
            .zip(z.iter())
            .map(|(xi, zi)| b.if_then_else(xi, zi))
            .collect()
    }

    fn bit_est_un_u8(a: &FheUint8, i: u8, pks: &PublicKey) -> FheBool {
        let un = FheUint8::encrypt(1u8, pks);
        let mask = &un << FheUint8::encrypt(i, pks);
        let and_result = a & &mask;
        and_result.eq(&mask)
    }

    fn barrel_shift_right(mantisse: &[FheBool], a: &FheUint8, pks: &PublicKey) -> Vec<FheBool> {
        // On propage au fil des étapes
        let mut mantisse: Vec<FheBool> = mantisse.to_vec();

        for s in 0.._LEVELS {
            let n = mantisse.len();
            let sh = 1usize << s;             // décalage de cette étape (1,2,4,8,…)

            // Bit de contrôle chiffré: ks=1 => on applique le décalage de 2^s
            let ks = bit_est_un_u8(&a, s as u8, pks);

            // Préparer la version "décalée de sh"
            let mut shifted = Vec::new();
            let len = n + sh; // taille temporaire avec les zéros en tête
            for j in 0..len {
                if j < sh {
                    shifted.push(FheBool::encrypt(false, pks)); // zéros en tête
                } else {
                    shifted.push(mantisse[j - sh].clone());
                }
            }

            // let diff_len = shifted.len() - n;
            // let mut buffer = mantisse.clone();
            // buffer.resize_with(diff_len, || FheBool::encrypt(false, pks)); // on ajoute des zéros en fin

            // Sélection chiffrée: si ks=1 on prend shifted, sinon on garde mantisse
            mantisse = mux_vec(&ks, &shifted, &mantisse, pks);
        }

        mantisse
    }     

    // Fonction pour additionner deux flottants
    fn add_flottants(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
        // On assume que f2 a le plus grand exposant

        let mut exposant = f1.exposant.clone().max(&f2.exposant.clone());
        
        let mut mantisse = Vec::new();
        let mut f1_mantisse = f1.mantisse.clone();
        let mut f2_mantisse = f2.mantisse.clone();

        f1_mantisse.resize_with(8, || FheBool::encrypt(false, pks));
        // f2_mantisse.resize_with(101, || FheBool::encrypt(false, pks));

        // assert_eq!(f1_mantisse.len(), f2_mantisse.len());

        let diff_taille = (f1.mantisse.len() as i32 - f2.mantisse.len() as i32).abs() as usize;
        let comparaison_chiffree = &f1.exposant.eq(&exposant);
        let diff_exposant = &comparaison_chiffree.if_then_else(&(&f1.exposant.clone() - &f2.exposant.clone()), 
                                                                    &(&f2.exposant.clone() - &f1.exposant.clone()));
        let diff_exposant_taille = diff_exposant - FheUint8::encrypt(diff_taille as u8, pks);
        
        let mut carry = FheBool::encrypt(false, pks);

        // Ajout des zéros à la mantisse du flottant avec le plus petit exposant
        // f1_mantisse.resize_with(diff_len, || FheBool::encrypt(false, pks));

        // Décalage de la mantisse du flottant avec le plus grand exposant
        // for _ in diff_exposant_taille {
        //     f2_mantisse.insert(0, FheBool::encrypt(false, pks));
        // }

        f2_mantisse = barrel_shift_right(&f2_mantisse, &diff_exposant_taille, pks);

        for (b1, b2) in f1_mantisse.iter().zip(f2_mantisse.iter()) {
            let sum = (b1 ^ b2) ^ (&carry);
            carry = (b1 & b2) | (b1 & (&carry)) | (b2 & (&carry));
            mantisse.push(sum);
        }

        mantisse.push(carry.clone());

        let one  = FheUint8::encrypt(1u8, pks); 
        let zero = FheUint8::encrypt(0u8, pks);

        // inc = 1 if carry==1 else 0 (all encrypted)
        let inc = carry.if_then_else(&one, &zero);

        // exposant = exposant + inc (always executed, oblivious)
        exposant = &exposant + &inc;
        
        let signe = f1.signe.clone(); // A améliorer : gérer le signe correctement

        FheFloat { signe, exposant, mantisse }
    }

    // fn add_flottants_2(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) {

    //     let mut mantisse = Vec::new();

    //     let mut carry = FheBool::encrypt(false, pks);

    //     for i in 0..f1.mantisse.len() {
    //         let bit1 = f1.mantisse[i].clone();
    //         let poids_i = f1.exposant.clone() + i as u8 - f1.mantisse.len() as u8 + 1u8;
    //         let mut condition = FheBool::encrypt(false, pks); 
    //         let poids_j = f2.exposant.clone() + i as u8 - f2.mantisse.len() as u8 + 1u8;
    //         let eq = poids_i.eq(&poids_j);
    //         let bit2 = eq.if_then_else(&f2.mantisse[i], &FheBool::encrypt(false, pks));
    //         let sum = bit1.clone() ^ bit2.clone() ^ (&carry);
    //         carry = (bit1.clone() & bit2.clone()) | (bit1 & (&carry)) | (bit2 & (&carry));
    //         mantisse.push(sum);
            
    //         for j in 0..f2.mantisse.len() {
    //             let poids_j = f2.exposant.clone() + j as u8 - f2.mantisse.len() as u8 + 1u8;
    //             let eq = poids_i.eq(&poids_j);
    //             condition = condition | eq;
    //         }
    //         let bit2 = condition.if_then_else(&f1.mantisse[i], &FheBool::encrypt(false, pks));
    //         let sum = bit1.clone() ^ bit2.clone() ^ (&carry);
    //         carry = (bit1.clone() & bit2.clone()) | (bit1 & (&carry)) | (bit2 & (&carry));
    //         mantisse.push(sum);
    //     }
    // }

    // fn sub_flottants(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
    //     let mut f2_neg = f2.clone();
    //     f2_neg.signe = !f2_neg.signe;
    //     add_flottants(f1, &f2_neg, pks)
    // }

    fn mult_flottants(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
        if f1.mantisse.len() < f2.mantisse.len() {
            mult_flottants_d(f2, f1, pks)
        } else {
            mult_flottants_d(f1, f2, pks)
        }
    }

    fn mult_flottants_d(f1: &FheFloat, f2: &FheFloat, pks: &PublicKey) -> FheFloat {
        let exposant = f1.exposant.clone() + f2.exposant.clone() + 1 - BIAIS; 
        let sum_len = f1.mantisse.len() + f2.mantisse.len();
        let mut mantisse = vec![FheBool::encrypt(false, pks); sum_len];
        
        let mut f1_mantisse = f1.mantisse.clone();
        let mut f2_mantisse = f2.mantisse.clone();

        f1_mantisse.resize_with(sum_len, || FheBool::encrypt(false, pks));
        f2_mantisse.resize_with(sum_len, || FheBool::encrypt(false, pks));

        let min_len = f2.mantisse.len();
        let max_len = f1.mantisse.len();     
        
        for i in 0..min_len {
            let mut buffer = Vec::new();
            for _ in 0..i {
                buffer.push(FheBool::encrypt(false, pks));
            }
            for b1 in &f1_mantisse { 
                let mult = f2_mantisse[i].clone() & b1;
                buffer.push(mult);
            }
            
            let mut carry = FheBool::encrypt(false, pks);
            for j in 0..sum_len {
                let bit1 = buffer[j].clone();
                let bit2 = mantisse[j].clone();
                let sum = (bit1.clone() ^ bit2.clone()) ^ (&carry);
                carry = (bit1.clone() & bit2.clone()) | (bit1 & (&carry)) | (bit2 & (&carry));
                mantisse[j] = sum;
                mantisse[max_len + i] = carry.clone();
            }
            // if i == min_len - 1 {
            //     mantisse.push(carry);
            // }

        }
        let signe = f1.signe.clone() ^ f2.signe.clone();

        FheFloat { signe, exposant, mantisse }
    }

                


    //**************** TESTS ****************//

    let flottant1 = reel_au_binaire(2.5, &pks);
    let flottant2 = reel_au_binaire(7.25, &pks);
    let _flottant3 = reel_au_binaire(3.15, &pks);

    // let buffer = barrel_shift_right(&flottant1.mantisse, &FheUint8::encrypt(3u8, &pks), &pks);
    // let buffer_dec = buffer.iter().map(|b| b.decrypt(&cks)).collect::<Vec<bool>>();
    // println!("Décalage de la mantisse de 3 : {:?}", buffer_dec);

    // Addition de deux flottants
    let resultat_add = add_flottants(&flottant1, &flottant2, &pks);
    let _signe_add: bool = resultat_add.signe.decrypt(&cks);
    let _exposant_add: u8 = resultat_add.exposant.decrypt(&cks);
    let _mantisse_add: Vec<bool> = resultat_add.mantisse.iter().map(|b| b.decrypt(&cks)).collect();

    println!("Résultat de l'addition :");
    println!("Signe : {}", _signe_add);
    println!("Exposant : {}", _exposant_add);
    println!("Mantisse : {:?}", _mantisse_add);

    let _r = binaire_au_reel(&resultat_add, &cks);
    println!("Résultat de l'addition (décodé) : {}", _r);

    // Multplication de deux flottants
    // let resultat_mult = mult_flottants(&flottant1, &flottant2, &pks);
    // let signe_mult: bool = resultat_mult.signe.decrypt(&cks);
    // let exposant_mult: u8 = resultat_mult.exposant.decrypt(&cks);
    // let mantisse_mult: Vec<bool> = resultat_mult.mantisse.iter().map(|b| b.decrypt(&cks)).collect();   

    // println!("Résultat de la multiplication :");
    // println!("Signe : {}", signe_mult);
    // println!("Exposant : {}", exposant_mult);
    // println!("Mantisse : {:?}", mantisse_mult);

    // let r = binaire_au_reel(&resultat_mult, &cks);
    // println!("\nRésultat de la multiplication (décodé) : {}", r);

    // let resultat_mult2 = mult_flottants(&resultat_mult, &flottant3, &pks);
    // let signe_mult2: bool = resultat_mult2.signe.decrypt(&cks);
    // let exposant_mult2: u8 = resultat_mult2.exposant.decrypt(&cks);
    // let mantisse_mult2: Vec<bool> = resultat_mult2.mantisse.iter().map(|b| b.decrypt(&cks)).collect();

    // println!("\nRésultat de la multiplication par 3.15 :");
    // println!("Signe : {}", signe_mult2);
    // println!("Exposant : {}", exposant_mult2);
    // println!("Mantisse : {:?}", mantisse_mult2);
    
    // let r2 = binaire_au_reel(&resultat_mult2, &cks);
    // println!("Résultat de la multiplication (décodé) : {}", r2);


    // let reel = 7.25;
    // let flottant_reel = reel_au_binaire(reel, &pks);
    // let signe_reel: bool = flottant_reel.signe.decrypt(&cks);
    // let exposant_reel: u8 = flottant_reel.exposant.decrypt(&cks);
    // let mantisse_reel: Vec<bool> = flottant_reel.mantisse.iter().map(|b| b.decrypt(&cks)).collect();
    // println!("\nConversion du réel {} en flottant :", reel);
    // println!("Signe : {}", signe_reel);
    // println!("Exposant : {}", exposant_reel);
    // println!("Mantisse : {:?}", mantisse_reel);

}