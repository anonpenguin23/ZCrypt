//! uniffi's binding generator, built from the same uniffi version as the library so the Swift and
//! Kotlin it writes match the scaffolding compiled into `libzcrypt_react_native`.
fn main() {
    uniffi::uniffi_bindgen_main()
}
