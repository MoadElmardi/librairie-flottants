// mod flottants_dev;
// mod flottants_dev_v2;
mod flottants_dev_fixed_point;

// use flottants_dev::main as tfhe_main;
// use flottants_dev_v2::main as tfhe_main_v2;
use flottants_dev_fixed_point::main as tfhe_main_fixed_point;

fn main() {
    // tfhe_main();
    // tfhe_main_v2();
    tfhe_main_fixed_point();
}