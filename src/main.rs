//! `blob-table` command-line tool: inspect, create and extract `.bt` files.

use std::error::Error as StdError;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use argh::FromArgs;
use blob_table::{HEADER_LEN, INDEX_RECORD_LEN, Reader, Writer};

type CliResult<T = ()> = Result<T, Box<dyn StdError>>;

const IO_BUF_LEN: usize = 256 * 1024;

#[derive(FromArgs)]
/// Read and write Blob Table (.bt) files.
struct Cli {
    #[argh(subcommand)]
    command: Command,
}

#[derive(FromArgs)]
#[argh(subcommand)]
enum Command {
    Info(InfoCmd),
    Verify(VerifyCmd),
    Pack(PackCmd),
    Unpack(UnpackCmd),
}

#[derive(FromArgs)]
#[argh(subcommand, name = "info")]
/// Show the header and index of a .bt file. Only the header/index checksum is
/// verified; payloads are not read.
struct InfoCmd {
    /// the .bt file to inspect
    #[argh(positional)]
    file: PathBuf,
}

#[derive(FromArgs)]
#[argh(subcommand, name = "verify")]
/// Read blobs and verify their payload checksums.
struct VerifyCmd {
    /// the .bt file to verify
    #[argh(positional)]
    file: PathBuf,

    /// indices of the blobs to verify (default: all)
    #[argh(positional)]
    blobs: Vec<usize>,
}

#[derive(FromArgs)]
#[argh(subcommand, name = "pack")]
/// Pack files into a .bt file, one blob per file, in argument order.
/// Payloads are stored as-is; file names are not recorded.
struct PackCmd {
    /// the .bt file to create
    #[argh(positional)]
    output: PathBuf,

    /// files to pack
    #[argh(positional)]
    files: Vec<PathBuf>,

    /// overwrite the output file if it exists
    #[argh(switch, short = 'f')]
    force: bool,
}

#[derive(FromArgs)]
#[argh(subcommand, name = "unpack")]
/// Extract blobs from a .bt file as blob-NNNN.bin (NNNN = blob index).
struct UnpackCmd {
    /// the .bt file to read
    #[argh(positional)]
    file: PathBuf,

    /// indices of the blobs to extract (default: all)
    #[argh(positional)]
    blobs: Vec<usize>,

    /// output directory (default: current directory)
    #[argh(option, short = 'o', default = "PathBuf::from(\".\")")]
    output: PathBuf,

    /// skip payload checksum verification
    #[argh(switch)]
    no_verify: bool,

    /// overwrite existing output files
    #[argh(switch, short = 'f')]
    force: bool,
}

fn main() -> ExitCode {
    let cli: Cli = argh::from_env();
    let result = match cli.command {
        Command::Info(cmd) => info(cmd),
        Command::Verify(cmd) => verify(cmd),
        Command::Pack(cmd) => pack(cmd),
        Command::Unpack(cmd) => unpack(cmd),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Prefixes an error with a path for context.
fn at<T, E: StdError>(path: &Path, r: Result<T, E>) -> CliResult<T> {
    r.map_err(|e| format!("{}: {e}", path.display()).into())
}

/// Exclusively creates a fresh temporary file next to `target`, never touching an
/// existing file: names that are already taken are skipped.
fn create_temp(target: &Path) -> io::Result<(PathBuf, File)> {
    const ATTEMPTS: u32 = 100;
    let base = target.file_name().unwrap_or_default();
    let pid = std::process::id();
    for n in 0..ATTEMPTS {
        let mut name = base.to_os_string();
        name.push(format!(".tmp-{pid}-{n}"));
        let path = target.with_file_name(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not find a free temporary file name",
    ))
}

fn open_reader(path: &Path) -> CliResult<Reader<File>> {
    let file = at(path, File::open(path))?;
    at(path, Reader::open(file))
}

/// Resolves the blob indices given on the command line (empty = all), checking bounds.
fn select_blobs(requested: &[usize], count: usize) -> CliResult<Vec<usize>> {
    if let Some(&bad) = requested.iter().find(|&&i| i >= count) {
        return Err(format!("blob {bad} out of range ({count} blobs in file)").into());
    }
    Ok(if requested.is_empty() {
        (0..count).collect()
    } else {
        requested.to_vec()
    })
}

fn info(cmd: InfoCmd) -> CliResult {
    // Opening the reader verifies the header/index checksum.
    let reader = open_reader(&cmd.file)?;
    let records = reader.records();
    let payload: u64 = records.iter().map(|r| u64::from(r.length)).sum();
    let index_len = records.len() * INDEX_RECORD_LEN;

    println!("file:     {}", cmd.file.display());
    println!("version:  {}", reader.version());
    println!("records:  {}", records.len());
    println!(
        "index:    {} bytes (header {HEADER_LEN} + index {index_len}), checksum ok",
        HEADER_LEN + index_len
    );
    println!("payload:  {payload} bytes");
    if records.is_empty() {
        return Ok(());
    }

    println!();
    println!(
        "{:>6}  {:>14}  {:>10}  {:>10}",
        "#", "offset", "length", "crc32c"
    );
    for (i, r) in records.iter().enumerate() {
        println!(
            "{i:>6}  {:>14}  {:>10}  {:#010x}",
            r.offset, r.length, r.checksum
        );
    }
    Ok(())
}

fn verify(cmd: VerifyCmd) -> CliResult {
    let mut reader = open_reader(&cmd.file)?;
    let selected = select_blobs(&cmd.blobs, reader.len())?;
    let mut failures = 0usize;
    for &i in &selected {
        let status = reader
            .open_blob(i, true)
            .map_err(io::Error::from)
            .and_then(|mut blob| io::copy(&mut blob, &mut io::sink()));
        match status {
            Ok(_) => println!("{i:>6}  ok"),
            Err(e) => {
                failures += 1;
                println!("{i:>6}  FAILED: {e}");
            }
        }
    }
    if failures > 0 {
        return Err(format!("{failures} of {} blobs failed verification", selected.len()).into());
    }
    println!("all {} blobs ok", selected.len());
    Ok(())
}

fn pack(cmd: PackCmd) -> CliResult {
    if cmd.files.is_empty() {
        return Err("no input files given".into());
    }
    let count = u32::try_from(cmd.files.len()).map_err(|_| "too many input files")?;

    // Validate every input before touching the output.
    for path in &cmd.files {
        let meta = at(path, fs::metadata(path))?;
        if !meta.is_file() {
            return Err(format!("{}: not a regular file", path.display()).into());
        }
        if meta.len() > u64::from(u32::MAX) {
            return Err(format!("{}: larger than the 4 GiB blob limit", path.display()).into());
        }
    }
    if let Ok(out) = cmd.output.canonicalize()
        && cmd
            .files
            .iter()
            .any(|p| p.canonicalize().is_ok_and(|p| p == out))
    {
        return Err(format!("{}: output is also an input", cmd.output.display()).into());
    }

    // Without -f, claim the output name up front so an existing file is never touched.
    if !cmd.force {
        at(
            &cmd.output,
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&cmd.output),
        )?;
    }
    let created_placeholder = !cmd.force;

    // Write to a temporary file next to the output and rename it into place on
    // success, so an existing archive is only replaced by a complete one.
    let (tmp, out) = match create_temp(&cmd.output) {
        Ok(t) => t,
        Err(e) => {
            if created_placeholder {
                let _ = fs::remove_file(&cmd.output);
            }
            return at(&cmd.output, Err(e));
        }
    };

    let result = (|| -> CliResult<u64> {
        let mut writer = at(
            &tmp,
            Writer::new(BufWriter::with_capacity(IO_BUF_LEN, out), count),
        )?;
        let mut total = 0;
        for path in &cmd.files {
            let input = at(path, File::open(path))?;
            total += at(path, writer.add_blob_from(input))?;
        }
        let file = at(&tmp, writer.finish())?;
        let file = at(&tmp, file.into_inner().map_err(|e| e.into_error()))?;
        at(&tmp, file.sync_all())?;
        drop(file);
        at(&cmd.output, fs::rename(&tmp, &cmd.output))?;
        Ok(total)
    })();

    match result {
        Ok(total) => {
            println!(
                "wrote {} ({count} blobs, {total} payload bytes)",
                cmd.output.display()
            );
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            if created_placeholder {
                let _ = fs::remove_file(&cmd.output);
            }
            Err(e)
        }
    }
}

fn unpack(cmd: UnpackCmd) -> CliResult {
    let mut reader = open_reader(&cmd.file)?;
    let source = at(&cmd.file, cmd.file.canonicalize())?;
    let count = reader.len();
    let selected = select_blobs(&cmd.blobs, count)?;
    at(&cmd.output, fs::create_dir_all(&cmd.output))?;

    let width = count.saturating_sub(1).to_string().len().max(4);
    let mut failures = 0usize;
    for &i in &selected {
        let path = cmd.output.join(format!("blob-{i:0width$}.bin"));
        let result = if path.canonicalize().is_ok_and(|p| p == source) {
            Err(format!("{}: destination is the source archive", path.display()).into())
        } else {
            extract_one(&mut reader, i, &path, !cmd.no_verify, cmd.force)
        };
        if let Err(e) = result {
            eprintln!("error: {e}");
            failures += 1;
        }
    }
    let ok = selected.len() - failures;
    println!(
        "extracted {ok} of {} blobs to {}",
        selected.len(),
        cmd.output.display()
    );
    if failures > 0 {
        return Err(format!("{failures} blobs failed").into());
    }
    Ok(())
}

fn extract_one(
    reader: &mut Reader<File>,
    index: usize,
    path: &Path,
    verify: bool,
    force: bool,
) -> CliResult {
    // With -f, write to a temporary file and rename it over the destination only
    // once the blob has been fully read and verified, so a failure never touches
    // an existing file. Without -f, claim the destination name exclusively; on
    // failure only that newly created file is removed.
    let (written, file) = if force {
        at(path, create_temp(path))?
    } else {
        let file = at(
            path,
            OpenOptions::new().write(true).create_new(true).open(path),
        )?;
        (path.to_path_buf(), file)
    };
    let result = (|| -> io::Result<()> {
        let mut blob = reader.open_blob(index, verify)?;
        let mut out = BufWriter::with_capacity(IO_BUF_LEN, file);
        io::copy(&mut blob, &mut out)?;
        out.flush()?;
        drop(out);
        if force {
            fs::rename(&written, path)?;
        }
        Ok(())
    })();
    if let Err(e) = result {
        // Don't leave a partial or unverified file behind.
        let _ = fs::remove_file(&written);
        return Err(format!("blob {index}: {e}").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_temp_skips_existing_names() {
        let dir = std::env::temp_dir().join(format!("blob-table-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.bt");
        let taken = dir.join(format!("out.bt.tmp-{}-0", std::process::id()));
        fs::write(&taken, b"unrelated").unwrap();

        let (tmp, file) = create_temp(&target).unwrap();
        drop(file);
        assert_ne!(tmp, taken);
        assert_eq!(fs::read(&taken).unwrap(), b"unrelated");

        let _ = fs::remove_dir_all(&dir);
    }
}
