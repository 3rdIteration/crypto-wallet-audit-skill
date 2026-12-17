// build.rs — rng module build guard (fixture repo)
fn main() {
    if cfg!(feature = "emulator") {
        println!("cargo:rustc-cfg=rng_emulator");
    } else if cfg!(feature = "mcu_stm32") {
        println!("cargo:rustc-cfg=rng_stm32");
    } else if cfg!(feature = "mcu_nrf52") {
        println!("cargo:rustc-cfg=rng_nrf52");
    } else {
        // unsupported target: refuse to build rather than fall back
        bail_unsupported!();
    }
}
