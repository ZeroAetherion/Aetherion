//! Link the kernel with its higher-half linker script.

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "none" {
        println!("cargo:rustc-link-arg-bin=aetherion-kernel=-T{dir}/linker.ld");
        println!("cargo:rustc-link-arg-bin=aetherion-kernel=-zmax-page-size=0x1000");
        println!("cargo:rustc-link-arg-bin=aetherion-kernel=--no-dynamic-linker");
        // A static PIE (KASLR). Every relocation slot keeps its link-time
        // value in the file, so the image normalized by the slide equals the
        // file's bytes (PCR 8 stays a function of the build); no relocation
        // may touch text.
        println!("cargo:rustc-link-arg-bin=aetherion-kernel=-pie");
        println!("cargo:rustc-link-arg-bin=aetherion-kernel=--apply-dynamic-relocs");
        println!("cargo:rustc-link-arg-bin=aetherion-kernel=-ztext");
        println!("cargo:rustc-link-arg-bin=aetherion-kernel=-znorelro");
    }
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=build.rs");
    // The commit `cargo xtask` builds (printed next to the version).
    println!("cargo:rerun-if-env-changed=AETHERION_COMMIT");
}
