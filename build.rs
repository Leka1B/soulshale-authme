//! Embeds `assets/messages/*.yml` into the plugin binary.

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=assets/messages");
    let dir = Path::new("assets/messages");
    let mut names: Vec<String> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        if let Some(name) = name.to_str()
            && name.ends_with(".yml")
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    let mut generated = String::from("pub(crate) const EMBEDDED_MESSAGES: &[(&str, &str)] = &[\n");
    for name in &names {
        writeln!(
            generated,
            "    ({name:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/assets/messages/{name}\"))),"
        )?;
    }
    generated.push_str("];\n");
    let out = Path::new(&std::env::var("OUT_DIR")?).join("embedded_messages.rs");
    fs::write(out, generated)?;
    Ok(())
}
