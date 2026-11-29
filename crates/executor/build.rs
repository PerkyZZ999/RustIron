//! W839: some tests compare the product's units and SELinux files with the
//! internal lab copies in `lab/`. The public repository has no `lab/`, so
//! those tests are built only where it exists (`rustiron_lab_records`).

fn main() {
    println!("cargo::rustc-check-cfg=cfg(rustiron_lab_records)");
    println!("cargo::rerun-if-changed=../../lab");
    if std::path::Path::new("../../lab").is_dir() {
        println!("cargo::rustc-cfg=rustiron_lab_records");
    }
}
