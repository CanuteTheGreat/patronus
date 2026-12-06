//! Checkpoints from the embedded boot log service.
use std::{
    fs::File,
    io::{self, Read},
};

/// Read the previous boot's checkpoint. The writer keeps this below 48 KiB.
pub fn previous_boot() -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    File::open("/data/patronus-boot-logs/previous.log")?
        .take(48 * 1024)
        .read_to_end(&mut contents)?;
    Ok(contents)
}
