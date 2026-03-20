mod emulator;

use std::{path::PathBuf};

use crate::emulator::{Emulator, error::Result};

fn get_hyperion_dll_path() -> String {
    let local_app_data = std::env::var("LOCALAPPDATA").expect("failed to get %localappdata% environment variable");
    let versions = PathBuf::from(local_app_data).join("Roblox").join("Versions");

    let entries = std::fs::read_dir(versions).expect("failed to read Roblox\\Versions directory");

    let most_recent = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let metadata = entry.metadata().ok()?;
            let created_at = metadata.created().ok()?;
            Some((entry, created_at))
        })
        .max_by_key(|(_, created_at)| *created_at)
        .map(|(entry, _)| entry);

    match most_recent {
        Some(entry) => entry
            .path()
            .join("RobloxPlayerBeta.dll")
            .to_string_lossy()
            .into_owned(),
        None => panic!("roblox hyperion dll not found")
    }
}

fn main() -> Result<()> {
	let hyperion_dll_path = get_hyperion_dll_path();

    let mut emu = Emulator::new();

    emu.load_system_dlls()?;
	emu.load_main(hyperion_dll_path)?;

    emu.start()
}
