//! A simple signature verification program.
//!
//! See <https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=872271> for
//! the motivation.

use std::borrow::Cow;
use std::io::Read;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::process::exit;
use std::sync::OnceLock;

use anyhow::Context;

use clap::FromArgMatches;

use sequoia_openpgp as openpgp;

use crate::openpgp::{
    Cert,
    KeyHandle,
    Packet,
    Result,
    parse::PacketParser,
    parse::PacketParserResult,
    parse::Parse,
};
use crate::openpgp::parse::stream::{
    DetachedVerifierBuilder,
    MessageLayer,
    MessageStructure,
    VerificationHelper,
    GoodChecksum,
    VerificationError,
    Verifier,
    VerifierBuilder,
};
use crate::openpgp::cert::prelude::*;
use openpgp::armor::Kind;
use openpgp::armor::ReaderMode;
use openpgp::parse::Dearmor;
use openpgp::parse::PacketParserBuilder;

mod cli;
use cli::time::Time;

/// Returns stdin.
///
/// It is standard to `-` to mean read from `stdin` instead of a file.
/// Because it is almost always an error to use `-` more than once,
/// this errors out with a helpful error message in this case.
fn stdin(option: &'static str) -> Result<std::io::Stdin> {
    static OPTION: OnceLock<&'static str> = OnceLock::new();

    match OPTION.set(option) {
        Ok(()) => {
            Ok(std::io::stdin())
        }
        Err(_) => {
            let previous = OPTION.get().unwrap();
            Err(anyhow::anyhow!(
                "Can't use - to read from stdin multiple times \
                 (used with {} and {})",
                previous, option))
        }
    }
}

enum FileInfo {
    Stdout,
    // On Unix: a regular file's device id and inode.  (Devices like
    // /dev/null return Unknown.)
    Metadata(u64, u64),
    Unknown,
}

impl FileInfo {
    fn is_stdout(&self) -> bool {
        matches!(self, FileInfo::Stdout)
    }
}

/// Opens a file for writing.
///
/// Returns the file handle as well as some information about the
/// file.
fn open(cli: &cli::SqvCommand, filename: Option<&Path>)
    -> Result<(FileInfo, Box<dyn std::io::Write>)>
{
    let file: (FileInfo, Box<dyn io::Write>) = if let Some(n) = filename {
        if n.as_os_str().as_encoded_bytes() == b"-" {
            (FileInfo::Stdout, Box::new(io::stdout()))
        } else {
            let mut overwrite = cli.overwrite;

            // Imply --overwrite if writing to a special file.
            #[cfg(unix)]
            if ! overwrite {
                use std::os::unix::fs::FileTypeExt;

                if let Ok(metadata) = std::fs::metadata(n) {
                    let ft = metadata.file_type();
                    if ft.is_char_device()
                        || ft.is_block_device()
                        || ft.is_fifo()
                        || ft.is_socket()
                    {
                        overwrite = true;
                    }
                }
            }

            let file = std::fs::File::options()
                .write(true)
                .create(overwrite) // choose create() when allowing overwrite
                .create_new(!overwrite) // else insist on new file
                .open(n)
                .with_context(|| {
                    format!("Opening {}", n.display())
                })?;

            let mut file_info = FileInfo::Unknown;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;

                if let Ok(metadata) = file.metadata() {
                    if metadata.is_file() {
                        file_info = FileInfo::Metadata(
                            metadata.dev(), metadata.ino());
                    }
                }
            }

            (file_info, Box::new(file))
        }
    } else {
        (FileInfo::Stdout, Box::new(io::stdout()))
    };

    Ok(file)
}

struct VHelper<'a> {
    not_before: Option<std::time::SystemTime>,
    not_after: std::time::SystemTime,

    good: usize,
    total: usize,
    threshold: usize,

    keyrings: &'a [PathBuf],

    verification_output: Box<dyn std::io::Write>,
}

impl std::fmt::Debug for VHelper<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("VHelper")
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("good", &self.good)
            .field("total", &self.total)
            .field("threshold", &self.threshold)
            .field("keyrings", &self.keyrings)
            .finish()
    }
}

impl<'a> VHelper<'a> {
    fn new(threshold: usize,
           not_before: Option<std::time::SystemTime>,
           not_after: std::time::SystemTime,
           keyrings: &'a [PathBuf],
           verification_output: Box<dyn std::io::Write>)
        -> Self
    {
        VHelper {
            not_before: not_before,
            not_after: not_after,
            good: 0,
            total: 0,
            threshold: threshold,
            keyrings: keyrings,
            verification_output,
        }
    }
}

impl VerificationHelper for VHelper<'_> {
    fn get_certs(&mut self, ids: &[crate::KeyHandle]) -> Result<Vec<Cert>> {
        let mut certs = Vec::with_capacity(ids.len());

        // Load relevant keys from the keyring.
        for filename in self.keyrings.iter() {
            let parser = if filename.as_os_str().as_encoded_bytes() == b"-" {
                CertParser::from_reader(stdin("--keyring")?)
            } else {
                CertParser::from_file(filename)
            };
            let parser = parser
                .map_err(|err| {
                    let Ok(mut file) = std::fs::File::open(filename) else {
                        return err;
                    };
                    let mut buffer = [0; 0x0C];
                    let Ok(()) = file.read_exact(&mut buffer) else {
                        return err;
                    };
                    if buffer.ends_with(b"KBXf") {
                        anyhow::anyhow!("File appears to be in keybox format, \
                                         which is not supported")
                    } else {
                        err
                    }
                })
                .with_context(|| format!("Failed to parse keyring {:?}",
                                         filename))?;
            for cert in parser
                .unvalidated_cert_filter(|cert, _| {
                    // We don't skip keys that are valid (not revoked,
                    // alive, etc.) so that
                    cert.keys().key_handles(ids.iter()).next().is_some()
                })
            {
                certs.push(cert.with_context(|| {
                    format!("Malformed certificate in keyring {:?}", filename)
                })?);
            }
        }

        // Dedup.  To avoid cloning the certificates, we don't use
        // Vec::dedup.
        certs.sort_by(|a, b| a.fingerprint().cmp(&b.fingerprint()));
        let count = certs.len();
        let (certs, errs) = certs.into_iter().fold(
            (Vec::with_capacity(count), Vec::new()),
            |(mut certs, mut errs), a| {
                if certs.is_empty() {
                    certs.push(a);
                } else if certs[certs.len() - 1].fingerprint() == a.fingerprint() {
                    // Merge `a` into the last element.
                    match certs.pop().expect("non-empty vec").merge_public(a) {
                        Ok(cert) => certs.push(cert),
                        Err(err) => errs.push(err),
                    }
                } else {
                    certs.push(a);
                }

                (certs, errs)
            });

        if !errs.is_empty() {
            eprintln!("Error merging duplicate keys:");
            for err in errs.iter() {
                eprintln!("  {}", err);
            }
            Err(errs.into_iter().next().expect("non-empty vec"))
        } else {
            Ok(certs)
        }
    }

    fn check(&mut self, structure: MessageStructure) -> Result<()> {
        use self::VerificationError::*;

        let mut signers = Vec::with_capacity(2);
        let mut verification_err = None;

        for layer in structure.into_iter() {
            match layer {
                MessageLayer::SignatureGroup { results } =>
                    for result in results {
                        self.total += 1;
                        match result {
                            Ok(GoodChecksum { sig, ka, .. }) => {
                                match (sig.signature_creation_time(),
                                                self.not_before,
                                                self.not_after)
                                {
                                    (None, _, _) => {
                                        eprintln!("Malformed signature:");
                                        print_error_chain(&anyhow::anyhow!(
                                            "no signature creation time"));
                                    },
                                    (Some(t), Some(not_before), not_after) => {
                                        if t < not_before {
                                            eprintln!(
                                                "Signature by {:X} was created before \
                                                 the --not-before date.",
                                                ka.key().fingerprint());
                                        } else if t > not_after {
                                            eprintln!(
                                                "Signature by {:X} was created after \
                                                 the --not-after date.",
                                                ka.key().fingerprint());
                                        } else {
                                            signers.push(ka.cert().fingerprint());
                                        }
                                    }
                                    (Some(t), None, not_after) => {
                                        if t > not_after {
                                            eprintln!(
                                                "Signature by {:X} was created after \
                                                 the --not-after date.",
                                                ka.key().fingerprint());
                                        } else {
                                            signers.push(ka.cert().fingerprint());
                                        }
                                    }
                                };
                            }
                            Err(MalformedSignature { error, .. }) => {
                                eprintln!("Signature is malformed:");
                                print_error_chain(&error);
                            }
                            Err(MissingKey { sig, .. }) => {
                                let issuers = sig.get_issuers();
                                eprintln!("Missing key {}, which is needed to \
                                           verify signature.",
                                          issuers
                                              .first()
                                              .map(|issuer| {
                                                  Cow::Owned(issuer.to_string())
                                              })
                                              .unwrap_or_else(|| {
                                                  Cow::Borrowed("<unknown issuer>")
                                              }));
                            }
                            Err(UnboundKey { cert, error, .. }) => {
                                eprintln!("Signing key on {:X} is not bound:",
                                          cert.fingerprint());
                                print_error_chain(&error);
                            }
                            Err(BadKey { ka, error, .. }) => {
                                eprintln!("Signing key on {:X} is bad:",
                                          ka.cert().fingerprint());
                                print_error_chain(&error);
                            }
                            Err(BadSignature { error, .. }) => {
                                eprintln!("Verifying signature:");
                                print_error_chain(&error);
                                if verification_err.is_none() {
                                    verification_err = Some(error)
                                }
                            }

                            Err(UnknownSignature { sig, .. }) => {
                                eprintln!("Verifying signature:");
                                print_error_chain(sig.error());
                                if verification_err.is_none() {
                                    verification_err =
                                        Some(anyhow::anyhow!("{}", sig.error()));
                                }
                            }

                            Err(e) => {
                                eprintln!("Verifying signature: {}", e);
                                if verification_err.is_none() {
                                    verification_err =
                                        Some(anyhow::anyhow!("{}", e));
                                }
                            }
                        }
                    }
                MessageLayer::Compression { .. } => (),
                _ => unreachable!(),
            }
        }

        // Dedup the keys so that it is not possible to exceed the
        // threshold by duplicating signatures or by using the same
        // key.
        signers.sort();
        signers.dedup();

        self.good = signers.len();
        for signer in signers {
            writeln!(self.verification_output, "{:X}", signer)?;
        }

        Ok(())
    }
}

fn print_error_chain(err: &anyhow::Error) {
    eprintln!("           {}", err);
    err.chain().skip(1).for_each(|cause| eprintln!("  because: {}", cause));
}


fn main() -> Result<()> {
    let matches = cli::build().get_matches();
    let cli = cli::SqvCommand::from_arg_matches(&matches)?;

    if cli.data.is_none() && cli.detached.is_none()
        && ! cli.message && ! cli.cleartext
    {
        return Err(anyhow::anyhow!(
            "Either `--signature-file`, `--message`, or `--cleartext` \
             must be given."));
    }

    let verbose = cli.verbose;

    let good_threshold = cli.signatures;
    if good_threshold < 1 {
        eprintln!("Value passed to --signatures must be >= 1 (got: {:?}).",
                  good_threshold);
        exit(2);
    }

    // Parse the --time argument to get the session reference time.
    // If not given, defaults to the current time.
    let ref_time = cli.time.as_ref()
        .map(|at| at.to_system_time(std::time::SystemTime::now()))
        .transpose()
        .with_context(|| format!("Error parsing --time: {}",
                                 cli.time.as_ref().unwrap()))?
        .unwrap_or_else(std::time::SystemTime::now);

    let not_before: Option<std::time::SystemTime> =
        if let Some(ref t) = cli.not_before {
            Some(Time::parse_iso8601(&t, chrono::NaiveTime::from_hms_opt(0, 0, 0).unwrap())
                 .context(format!("Bad value passed to --not-before: {:?}", t))?
                 .into())
        } else {
            None
        };
    let not_after: std::time::SystemTime =
        if let Some(ref t) = cli.not_after {
            Some(Time::parse_iso8601(&t, chrono::NaiveTime::from_hms_opt(23, 59, 59).unwrap())
                 .context(format!("Bad value passed to --not-after: {:?}", t))?
                 .into())
        } else {
            None
        }.unwrap_or(ref_time);

    let (verification_output_info, verification_output)
        = open(&cli, cli.verification_output.as_deref())?;

    let h = VHelper::new(good_threshold, not_before, not_after, &cli.keyring,
                         verification_output);

    let t = cli.policy_as_of.as_ref()
        .map(|at| at.to_system_time(ref_time))
        .transpose()
        .with_context(|| format!("Error parsing --policy-as-of: {}",
                                 cli.policy_as_of.as_ref().unwrap()))?
        .unwrap_or(ref_time);

    let mut p = sequoia_policy_config::ConfiguredStandardPolicy::at(t);
    p.parse_default_config()?;
    let p = p.build();

    // Dispatch.
    let h = if cli.data.is_some() || cli.detached.is_some() {
        let sig = cli.detached.as_ref().unwrap_or(&cli.file);
        let data = cli.data.as_ref().unwrap_or(&cli.file);

        let v = if sig.as_os_str().as_encoded_bytes() == b"-" {
            DetachedVerifierBuilder::from_reader(stdin("--signature-file")?)?
        } else {
            DetachedVerifierBuilder::from_file(sig)?
        };
        let mut v = v.with_policy(&p, Some(ref_time), h)
            .map_err(|err| {
                // Check if the user reversed the arguments.
                if data.as_os_str().as_encoded_bytes() != b"-" {
                    if let Ok(ppr) = PacketParser::from_file(data) {
                        if let PacketParserResult::Some(pp) = ppr {
                            if let Packet::Signature(_) = pp.packet {
                                eprintln!(
                                    "Hint: Data file ({}) appears to contain \
                                     an OpenPGP signature, perhaps you \
                                     reversed the arguments.",
                                    data.display());
                            }
                        }
                    }
                }
                err
            })?;
        if data.as_os_str().as_encoded_bytes() == b"-" {
            v.verify_reader(stdin("FILE")?)?;
        } else {
            v.verify_file(data)?;
        }

        // We parsed the detached signature.  See if there is another
        // signature.
        let reader = v.reader();
        if let Some(reader) = reader {
            let ppr = PacketParserBuilder::from_buffered_reader(reader)
                .and_then(
                    |builder| builder
                        .dearmor(Dearmor::Enabled(
                            ReaderMode::Tolerant(Some(Kind::Signature))))
                        .build());
            if let Ok(PacketParserResult::Some(_)) = ppr {
                eprintln!(
                    "WARNING: The signature file ({}) contains multiple \
                     ASCII-armored signature blocks.  sqv only considers \
                     the first valid ASCII-armored signature block.  This \
                     could be a signature smuggling attack.  Double check \
                     the signer's certificate.  If these are your \
                     signatures, consider merging them into a single \
                     ASCII-armored signature block using `sq packet join`.",
                    if let Some(filename) = cli.detached {
                        filename.display().to_string()
                    } else {
                        "stdin".into()
                    });
            }
        }

        v.into_helper()
    } else {
        assert!(cli.message || cli.cleartext);
        let (info, mut sink) = open(&cli, cli.output.as_deref())?;

        if verification_output_info.is_stdout() && info.is_stdout() {
            return Err(anyhow::anyhow!("\
                The verified data (--output) and the verification \
                information (--verification-output) must not both be \
                written to stdout."));
        } else if let FileInfo::Metadata(v_dev, v_info)
            = verification_output_info
        {
            if let FileInfo::Metadata(o_dev, o_info) = info {
                if v_dev == o_dev && v_info == o_info {
                    return Err(anyhow::anyhow!(
                        "The verified data (--output{}{}) and the verification \
                         information (--verification-output{}{}) must not be \
                         written to the same file.",
                        if cli.output.is_some() {
                            "="
                        } else {
                            ""
                        },
                        if let Some(f) = cli.output.as_ref() {
                            f.display().to_string()
                        } else {
                            "".into()
                        },
                        if cli.verification_output.is_some() {
                            "="
                        } else {
                            ""
                        },
                        if let Some(f) = cli.verification_output.as_ref() {
                            f.display().to_string()
                        } else {
                            "".into()
                        },
                    ));
                }
            }
        }

        let v = if cli.file.as_os_str().as_encoded_bytes() == b"-" {
            VerifierBuilder::from_reader(stdin("FILE")?)?
        } else {
            VerifierBuilder::from_file(&cli.file)?
        };
        let mut v = v.with_policy(&p, Some(ref_time), h)?;

        let type_check = |v: &Verifier<_>| {
            if let Some(csf) = v.processing_csf_message() {
                if cli.message && csf {
                    return Err(anyhow::anyhow!(
                        "Found a cleartext signed message, but you asked to \
                         check an inline signed message using --message.  \
                         If this is unexpected, this is could be a type \
                         confusion attack."));
                }
                if cli.cleartext && ! csf {
                    return Err(anyhow::anyhow!(
                        "Found an inline signed message, but you asked to \
                         check a cleartext signed message using --cleartext.  \
                         If this is unexpected, this is could be a type \
                         confusion attack."));
                }
            }

            Ok(())
        };
        type_check(&v)?;

        io::copy(&mut v, &mut sink)?;

        type_check(&v)?;

        // We parsed the signed message.  See if there is another
        // message.
        let reader = v.reader();
        if let Some(reader) = reader {
            let ppr = PacketParserBuilder::from_buffered_reader(reader)
                .and_then(
                    |builder| builder
                        .dearmor(Dearmor::Enabled(ReaderMode::Tolerant(None)))
                        .build());
            if let Ok(PacketParserResult::Some(_)) = ppr {
                eprintln!(
                    "WARNING: The input file ({}) contains multiple \
                     inline signed messages.  sqv only considers \
                     the first valid inline signed message.  This \
                     could be a signature smuggling attack.  Double check \
                     the signer's certificate.  If these are your \
                     signatures, consider merging them into a single \
                     inline signed message using \
                     `sq sign --message --merge FILE1 FILE2`.",
                    cli.file.display());
            }
        }

        v.into_helper()
    };

    if verbose {
        eprintln!("{} of {} signatures are valid (threshold is: {}).",
                  h.good, h.total, good_threshold);
    }

    exit(if h.good >= good_threshold { 0 } else { 1 });
}
