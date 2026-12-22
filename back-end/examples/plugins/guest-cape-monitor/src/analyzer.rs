//! CAPE's Windows analyzer: the per-run copy, `analysis.conf` and the
//! analyzer process.

use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use collector_support::child::Child;

/// `cape_options` keys that would break attach mode or the side channel.
const REFUSED_OPTIONS: [&str; 5] = ["free", "manual", "package", "malbox_port", "malbox_token"];

/// What `analysis.conf` is rendered from.
#[derive(Debug)]
pub struct Conf<'a> {
    /// CAPE task id; also seeds the stop folder name.
    pub id: i64,
    /// Resultserver shim port on 127.0.0.1.
    pub port: u16,
    /// Status shim port for `malbox_attach`.
    pub status_port: u16,
    pub token: &'a str,
    /// Sample path in the guest.
    pub target: &'a str,
    pub file_name: &'a str,
    /// Validated extra options (`key=value`).
    pub options: &'a [String],
    pub timeout: u64,
    /// UTC, `%Y%m%dT%H:%M:%S`.
    pub clock: &'a str,
    pub upload_max_size: u64,
    pub terminate_processes: bool,
    /// Auxiliary modules by their `analysis.conf` key.
    pub aux: &'a [(&'a str, bool)],
}

/// Render `analysis.conf` (one `[analysis]` INI section, read by
/// `lib/core/config.py`).
pub fn render_conf(c: &Conf<'_>) -> String {
    let flag = |b: bool| u8::from(b);
    let mut options = format!("malbox_port={},malbox_token={}", c.status_port, c.token);
    for option in c.options {
        options.push(',');
        options.push_str(option);
    }
    // CAPE tries getboolean before getint: bare 0 and 1 change the stop
    // folder seed to "False" or "True". A sign forces integer parsing.
    let mut conf = format!(
        "[analysis]\n\
         id = {id:+}\n\
         ip = 127.0.0.1\n\
         port = {port}\n\
         category = file\n\
         target = {target}\n\
         file_name = {file_name}\n\
         package = malbox_attach\n\
         options = {options}\n\
         timeout = {timeout}\n\
         enforce_timeout = 1\n\
         clock = {clock}\n\
         upload_max_size = {upload_max_size}\n\
         do_upload_max_size = 1\n\
         terminate_processes = {terminate}\n\
         enable_trim = 0\n",
        id = c.id,
        port = c.port,
        target = c.target,
        file_name = c.file_name,
        timeout = c.timeout,
        clock = c.clock,
        upload_max_size = c.upload_max_size,
        terminate = flag(c.terminate_processes),
    );
    for (key, enabled) in c.aux {
        conf.push_str(&format!("{key} = {}\n", flag(*enabled)));
    }
    conf
}

/// Check the `cape_options` parameter: `key=value` entries without commas
/// or line breaks, and none of the keys attach mode reserves.
pub fn validate_options(options: &[String]) -> Result<Vec<String>, String> {
    options
        .iter()
        .map(|entry| {
            let entry = entry.trim();
            let Some((key, _)) = entry.split_once('=') else {
                return Err(format!("cape_options: {entry} is not key=value"));
            };
            let key = key.trim();
            if key.is_empty() || entry.contains([',', '\n', '\r']) {
                return Err(format!("cape_options: {entry} is not key=value"));
            }
            if REFUSED_OPTIONS.contains(&key) {
                return Err(format!("cape_options: {key} is not allowed"));
            }
            Ok(entry.to_string())
        })
        .collect()
}

/// `len` random lowercase letters and digits.
pub fn random_name(len: usize) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..len)
        .map(|_| char::from(ALPHABET[usize::from(rand::random::<u8>()) % ALPHABET.len()]))
        .collect()
}

/// Copy the directory tree `src` to `dst`.
pub fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &to)?;
        } else {
            fs::copy(entry.path(), to)?;
        }
    }
    Ok(())
}

/// The last `max` bytes of `path`, as text.
pub fn tail(path: &Path, max: u64) -> String {
    let read = || -> io::Result<Vec<u8>> {
        let mut file = crate::bundle::open_regular(path)?;
        let start = file.metadata()?.len().saturating_sub(max);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        file.take(max).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    String::from_utf8_lossy(&read().unwrap_or_default())
        .trim()
        .to_owned()
}

/// Start Python under the collector's kill-on-close Job before it can
/// create children. Keep its console output separate from the SDK stream.
#[cfg(windows)]
pub fn spawn(python: &Path, dir: &Path, output: &Path) -> io::Result<Child> {
    use std::process::{Command, Stdio};
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let out = fs::File::create(output)?;
    let err = out.try_clone()?;
    Child::spawn(
        Command::new(python)
            .arg("analyzer.py")
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err),
        CREATE_NO_WINDOW,
    )
}

#[cfg(not(windows))]
pub fn spawn(_python: &Path, _dir: &Path, _output: &Path) -> io::Result<Child> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "CAPE's analyzer runs only on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analysis_conf_rendering() {
        let options = vec!["procdump=0".to_string(), "unpacker=2".to_string()];
        let aux = [("screenshots_windows", true), ("amsi_etw", false)];
        let mut input = Conf {
            id: 77,
            port: 50123,
            status_port: 8000,
            token: "abc",
            target: r"C:\Users\malbox\AppData\Local\Temp\malbox\sample.exe",
            file_name: "sample.exe",
            options: &options,
            timeout: 300,
            clock: "20261221T19:45:00",
            upload_max_size: 104_857_600,
            terminate_processes: false,
            aux: &aux,
        };
        assert_eq!(
            render_conf(&input),
            "[analysis]\n\
             id = +77\n\
             ip = 127.0.0.1\n\
             port = 50123\n\
             category = file\n\
             target = C:\\Users\\malbox\\AppData\\Local\\Temp\\malbox\\sample.exe\n\
             file_name = sample.exe\n\
             package = malbox_attach\n\
             options = malbox_port=8000,malbox_token=abc,procdump=0,unpacker=2\n\
             timeout = 300\n\
             enforce_timeout = 1\n\
             clock = 20261221T19:45:00\n\
             upload_max_size = 104857600\n\
             do_upload_max_size = 1\n\
             terminate_processes = 0\n\
             enable_trim = 0\n\
             screenshots_windows = 1\n\
             amsi_etw = 0\n"
        );
        for id in [0, 1] {
            input.id = id;
            assert_eq!(
                render_conf(&input).lines().nth(1),
                Some(format!("id = +{id}").as_str())
            );
        }
    }

    #[test]
    fn tail_reads_only_the_requested_suffix() {
        use std::io::Write;
        let mut log = tempfile::NamedTempFile::new().expect("log");
        log.seek(SeekFrom::Start(1 << 20)).expect("seek");
        log.write_all(b"previous\nlast\n").expect("write log");
        let path = log.into_temp_path();
        assert_eq!(tail(&path, 5), "last");
        assert_eq!(tail(&path, 0), "");
        fs::write(&path, b"short").expect("short log");
        assert_eq!(tail(&path, 2000), "short");
    }

    #[test]
    fn cape_options_are_validated() {
        let ok = validate_options(&[" procdump=0 ".into(), "arguments=a b".into()]).expect("valid");
        assert_eq!(ok, ["procdump=0", "arguments=a b"]);
        for (entry, error) in [
            ("free=1", "cape_options: free is not allowed"),
            ("manual=yes", "cape_options: manual is not allowed"),
            ("package=exe", "cape_options: package is not allowed"),
            (
                "malbox_token=x",
                "cape_options: malbox_token is not allowed",
            ),
            ("procdump", "cape_options: procdump is not key=value"),
            ("a=1,free=1", "cape_options: a=1,free=1 is not key=value"),
        ] {
            assert_eq!(validate_options(&[entry.into()]).expect_err(entry), error);
        }
    }

    #[test]
    fn random_names_are_lowercase_alphanumeric() {
        let name = random_name(8);
        assert_eq!(name.len(), 8);
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
    }
}
