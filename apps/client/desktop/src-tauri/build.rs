use std::env;
use std::fs;
use std::path::PathBuf;

fn precompile_wasi_artifact(name: &str, cfg_flag: &str) {
    println!("cargo::rustc-check-cfg=cfg({cfg_flag})");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let wasm_path = manifest_dir
        .join("..")
        .join("..")
        .join("..")
        .join("..")
        .join("core")
        .join("dist")
        .join(format!("{name}.wasm"));

    println!("cargo:rerun-if-changed={}", wasm_path.display());

    if !wasm_path.exists() {
        return;
    }

    let wasm_bytes = fs::read(&wasm_path).expect("failed to read WASI artifact");
    let mut config = wasmtime::Config::new();
    config.wasm_gc(true);
    config.wasm_function_references(true);
    config.wasm_simd(true);
    config.wasm_tail_call(true);

    let engine = wasmtime::Engine::new(&config).expect("failed to init wasmtime AOT engine");
    match engine.precompile_module(&wasm_bytes) {
        Ok(cwasm) => {
            let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
            let out_path = out_dir.join(format!("{name}.cwasm"));
            fs::write(&out_path, cwasm).expect("failed to write precompiled .cwasm");
            println!("cargo:rustc-cfg={cfg_flag}");
        }
        Err(err) => {
            println!("cargo:warning=Wasmtime AOT precompile skipped for {name}.wasm: {err}");
        }
    }
}

fn main() {
    precompile_wasi_artifact("nmkem", "has_aot_nmkem");
    precompile_wasi_artifact("nmlc", "has_aot_nmlc");
    tauri_build::build();
}
