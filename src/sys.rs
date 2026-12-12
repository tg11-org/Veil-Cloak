//! Runs the system's network programs and reads kernel settings.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

/// Runs a program and returns its standard output.
pub fn run(program: &str, args: &[&str]) -> Result<String> {
    run_with_input(program, args, "")
}

/// Like [`run`], with standard input. Secrets must be passed this way,
/// because other users can read command lines.
pub fn run_with_input(program: &str, args: &[&str], input: &str) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {program}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A program that does not read its input closes the pipe early. Its
        // exit status says whether that matters.
        let _ = stdin.write_all(input.as_bytes());
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn succeeds(program: &str, args: &[&str]) -> bool {
    run(program, args).is_ok()
}

pub fn interface_exists(name: &str) -> bool {
    // Not /sys/class/net: that shows the namespace in which /sys was mounted.
    fs::read_to_string("/proc/net/dev").is_ok_and(|text| {
        text.lines()
            .filter_map(|line| line.split_once(':'))
            .any(|(interface, _)| interface.trim() == name)
    })
}

pub fn read_sysctl(path: &str) -> Result<String> {
    let file = Path::new("/proc/sys").join(path);
    Ok(fs::read_to_string(&file)
        .with_context(|| format!("cannot read {}", file.display()))?
        .trim()
        .to_owned())
}

/// Changes a kernel setting, unless it already has the value.
pub fn write_sysctl(path: &str, value: &str) -> Result<()> {
    if read_sysctl(path)? == value {
        return Ok(());
    }
    let file = Path::new("/proc/sys").join(path);
    fs::write(&file, value).with_context(|| format!("cannot write {}", file.display()))
}

/// Reads a WireGuard private key, after checking who else can read it.
pub fn read_private_key(path: &Path) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::metadata(path).with_context(|| format!("cannot read {}", path.display()))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        bail!(
            "{} is accessible to other users; run: chmod 600 {}",
            path.display(),
            path.display()
        );
    }
    let key = fs::read_to_string(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .trim()
        .to_owned();
    crate::config::check_key(&key).with_context(|| format!("{}", path.display()))?;
    Ok(key)
}

/// Creates a private key file that only this user can read, and returns the
/// public key. Never replaces an existing file.
pub fn generate_key(path: &Path) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let private = run("wg", &["genkey"])?;
    let public = run_with_input("wg", &["pubkey"], &private)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(private.as_bytes())?;
    Ok(public.trim().to_owned())
}

pub fn is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // /proc/self is owned by the effective user of this process.
    fs::metadata("/proc/self").is_ok_and(|metadata| metadata.uid() == 0)
}
