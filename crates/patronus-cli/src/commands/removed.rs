//! Commands of the first SD-WAN prototype. They edited a sample YAML file that nothing read, or
//! printed fixed text, and said "done". They are gone; the names stay so that a script that
//! still calls one gets an error that says what to use (exit 2), never a success.

pub fn removed(command: &str, use_instead: &str) -> anyhow::Result<()> {
    eprintln!(
        "error: `patronus {command}` was removed: it did not change the router (it only edited a sample file or printed example text).\n\
         {use_instead}"
    );
    std::process::exit(2);
}
