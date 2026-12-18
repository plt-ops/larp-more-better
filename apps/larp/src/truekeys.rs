//! Pinned, embedded TrueKeys keyboard backend; never starts for controller sessions.
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};
const BUILD: &str = "b99f876b74d4a77f03af5f878223b27bd647b5c35a79d5decd9f716504239e93";
const TIMESTAMP: u32 = 0x6AF7_83D4;
const IMAGE_SIZE: u32 = 0x0B06_D000;
fn directory() -> Result<PathBuf> {
    Ok(std::env::current_exe()?
        .parent()
        .context("No runtime directory")?
        .join("truekeys"))
}
pub fn import_directory(bytes: &[u8]) -> Result<[u32; 2]> {
    let at = larp_pe::layout::data_directory_offset(bytes, 1).context("No import directory")?;
    Ok([
        larp_pe::layout::read_u32(bytes, at).context("Missing import RVA")?,
        larp_pe::layout::read_u32(bytes, at + 4).context("Missing import size")?,
    ])
}
pub fn validate(bytes: &[u8], exe: &Path) -> Result<()> {
    ensure!(
        cfg!(windows),
        "Embedded TrueKeys is currently supported on Windows only"
    );
    ensure!(
        blake3::hash(bytes).to_hex().as_str() == BUILD,
        "TrueKeys requires the exact supported game image"
    );
    let info = larp_pe::ImageInfo::parse(bytes)?;
    ensure!(
        info.timestamp == TIMESTAMP && info.size_of_image == IMAGE_SIZE,
        "TrueKeys requires its supported game build"
    );
    // Reject a second installed runtime; never rename or patch the user's game DLLs.
    ensure!(
        !exe.parent()
            .unwrap_or(Path::new("."))
            .join("amd_fidelityfx_loader_xbox_original.dll")
            .exists(),
        "A TrueKeys stand-in DLL is installed in the game folder; use a clean game DLL before starting the embedded backend"
    );
    let dir = directory()?;
    ensure!(
        dir.join("input_icons_truekeys.gfx").is_file(),
        "Missing TrueKeys configuration or icon library in {}",
        dir.display()
    );
    seed_config(&dir)?;
    Ok(())
}

fn seed_config(dir: &Path) -> Result<()> {
    use std::io::Write;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join("truekeys.ini"))
    {
        Ok(mut file) => file
            .write_all(include_bytes!(
                "../../../vendor/truekeys/config/truekeys.ini"
            ))
            .context("Writing initial TrueKeys controls")?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("Creating TrueKeys controls"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_controls_are_created_once_and_never_overwrite_custom_controls() {
        let dir = std::env::temp_dir().join(format!("lmb-truekeys-seed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("truekeys.ini");
        super::seed_config(&dir).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            include_bytes!("../../../vendor/truekeys/config/truekeys.ini")
        );
        std::fs::write(&path, "my custom controls").unwrap();
        super::seed_config(&dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "my custom controls"
        );
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
/// # Safety
/// The supported image is mapped and bound; no title thread runs yet.
#[cfg(windows)]
pub unsafe fn start(base: usize, imports: [u32; 2]) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let dir = directory()?;
    let config = std::fs::read_to_string(dir.join("truekeys.ini"))
        .context("Reading TrueKeys logging setting")?;
    let logging = truekeys_runtime::configure_logging(&config);
    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    wide.push(b'\\' as u16);
    // SAFETY: caller's checked image and original import directory.
    ensure!(
        unsafe { truekeys_runtime::start_embedded(base, imports, &wide) },
        "TrueKeys host initialization failed; enable logging = on in truekeys/truekeys.ini for diagnostics"
    );
    tracing::info!(directory = %dir.display(), logging, "input: embedded TrueKeys owns keyboard, mouse and keyboard prompts");
    Ok(())
}

#[cfg(not(windows))]
pub unsafe fn start(_: usize, _: [u32; 2]) -> Result<()> {
    anyhow::bail!("Embedded TrueKeys requires Windows")
}
