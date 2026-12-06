use assert_cmd::Command;
use predicates::prelude::*;
use std::path;

/// Verifies a detached signature.
#[test]
fn detached() {
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--signature-file=a-cypherpunks-manifesto.txt.ed25519.sig",
            "a-cypherpunks-manifesto.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Conflicts with --output.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output=authenticated.txt",
            "--signature-file=a-cypherpunks-manifesto.txt.ed25519.sig",
            "a-cypherpunks-manifesto.txt",
        ])
        .assert()
        .failure();

    // Read the signature from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/a-cypherpunks-manifesto.txt.ed25519.sig").expect("can read file")
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--signature-file=-",
            "a-cypherpunks-manifesto.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Read the data from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/a-cypherpunks-manifesto.txt").expect("can read file")
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--signature-file=a-cypherpunks-manifesto.txt.ed25519.sig",
            "-",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Read the keyring from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/emmelie-dorothea-dina-samantha-awina-ed25519.pgp").expect("can read file")
        .args(&[
            "--keyring",
            "-",
            "--signature-file=a-cypherpunks-manifesto.txt.ed25519.sig",
            "a-cypherpunks-manifesto.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));
}

/// Verifies a detached signature using the legacy form.
#[test]
fn detached_legacy() {
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "a-cypherpunks-manifesto.txt.ed25519.sig",
            "a-cypherpunks-manifesto.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Read the signature from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/a-cypherpunks-manifesto.txt.ed25519.sig").expect("can read file")
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "-",
            "a-cypherpunks-manifesto.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Read the data from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/a-cypherpunks-manifesto.txt").expect("can read file")
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "a-cypherpunks-manifesto.txt.ed25519.sig",
            "-",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Read the keyring from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/emmelie-dorothea-dina-samantha-awina-ed25519.pgp").expect("can read file")
        .args(&[
            "--keyring",
            "-",
            "a-cypherpunks-manifesto.txt.ed25519.sig",
            "a-cypherpunks-manifesto.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));
}

/// Verifies an inline-signed message.
#[test]
fn inline_signed_message() {
    let p = tempfile::tempdir().unwrap();
    let auth = p.path().join("authenticated.txt").display().to_string();

    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Make sure --cleartext rejects inline signed messages.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--cleartext",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .failure();

    let reference = path::Path::new("tests").join("data")
        .join("a-cypherpunks-manifesto.txt");
    assert_eq!(std::fs::read(&auth).unwrap(),
               std::fs::read(&reference).unwrap());

    // Requires --output.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .failure();

    // Read the message from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/a-cypherpunks-manifesto.pgp").expect("can read file")
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--message",
            "-",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));


    // Read the keyring from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/emmelie-dorothea-dina-samantha-awina-ed25519.pgp").expect("can read file")
        .args(&[
            "--overwrite",
            "--keyring",
            "-",
            "--output", &auth,
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Write to /dev/null without using --overwrite.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", "/dev/null",
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));
}

/// Verifies an cleartext-signed message.
#[test]
fn cleartext_signed_message() {
    let p = tempfile::tempdir().unwrap();
    let auth = p.path().join("authenticated.txt").display().to_string();

    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--cleartext",
            "a-cypherpunks-manifesto.csf",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Make sure --message rejects cleartext signed messages.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--message",
            "a-cypherpunks-manifesto.csf",
        ])
        .assert()
        .failure();

    // Read the message from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/a-cypherpunks-manifesto.csf").expect("can read file")
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--cleartext",
            "-",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // Read the keyring from stdin.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .pipe_stdin("tests/data/emmelie-dorothea-dina-samantha-awina-ed25519.pgp").expect("can read file")
        .args(&[
            "--overwrite",
            "--keyring",
            "-",
            "--output", &auth,
            "--cleartext",
            "a-cypherpunks-manifesto.csf",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    let reference = path::Path::new("tests").join("data")
        .join("a-cypherpunks-manifesto.txt");
    let auth =
        String::from_utf8(std::fs::read(&auth).unwrap()).unwrap();
    let reference =
        String::from_utf8(std::fs::read(&reference).unwrap()).unwrap();
    assert_eq!(auth.trim_end(), reference.trim_end());

    // Requires --output.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--cleartext",
            "a-cypherpunks-manifesto.csf",
        ])
        .assert()
        .failure();
}

/// Verifies overwrite switch.
#[test]
fn overwrite() {
    let p = tempfile::tempdir().unwrap();
    let auth = p.path().join("authenticated.txt").display().to_string();

    // create an output file
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--cleartext",
            "a-cypherpunks-manifesto.csf",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    // repeat procedure - this has to fail
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--cleartext",
            "a-cypherpunks-manifesto.csf",
        ])
        .assert()
        .failure();

    // repeat again - this time with '--overwrite', this should succeed
    // like the first incarnation (eg: same output)
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &auth,
            "--overwrite",
            "--cleartext",
            "a-cypherpunks-manifesto.csf",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));
}

// Check that the --signer-file alias works.
#[test]
fn signer_file() {
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--signer-file",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--signature-file=a-cypherpunks-manifesto.txt.ed25519.sig",
            "a-cypherpunks-manifesto.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));
}

/// Test --verification-output.
#[test]
fn verification_output() {
    let p = tempfile::tempdir().unwrap();
    let data = p.path().join("data.txt").display().to_string();
    let verification = p.path().join("verification.txt").display().to_string();

    // --output to stdout, --verification-output to a file.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", "-",
            "--verification-output", &verification,
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("A Cypherpunk's Manifesto\n"));
    let verification_output = std::fs::read(&verification)
        .expect("can read file");
    assert!(
        predicate::eq(b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8])
            .eval(&verification_output[..]));

    // --output and --verification-output go to files.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &data,
            "--verification-output", &verification,
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(b"" as &[u8]));

    let data_output = std::fs::read(&data).expect("can read file");
    assert!(
        predicate::str::starts_with("A Cypherpunk's Manifesto\n")
            .eval(&String::from_utf8_lossy(&data_output)));
    let verification_output = std::fs::read(&verification)
        .expect("can read file");
    assert!(
        predicate::eq(b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8])
            .eval(&verification_output[..]));

    // --output goes to a file, --verification-output goes to stdout.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &data,
            "--verification-output", "-",
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]));

    let data_output = std::fs::read(&data).expect("can read file");
    assert!(
        predicate::str::starts_with("A Cypherpunk's Manifesto\n")
            .eval(&String::from_utf8_lossy(&data_output)));

    // Sending both --output and --verification-output to stdout is
    // not allowed.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", "-",
            "--verification-output", "-",
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .failure();

    // Sending both --output and --verification-output to the same
    // regular file is not allowed.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", &data,
            "--verification-output", &data,
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .failure();

    // Sending both --output and --verification-output to the same
    // device is allowed.
    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", "/dev/null",
            "--verification-output", "/dev/null",
            "--message",
            "a-cypherpunks-manifesto.pgp",
        ])
        .assert()
        .success()
        .stdout(predicate::eq(b"" as &[u8]));
}

/// Test multiple ASCII-armor blocks.
#[test]
fn multiple_ascii_armor_blocks_message() {
    let data = path::Path::new("tests")
        .join("data")
        .join("a-cypherpunks-manifesto.pgp");
    let data = std::fs::read(&data).expect("can read test data");

    assert!(predicate::str::starts_with("-----BEGIN PGP MESSAGE-----\n")
            .eval(&String::from_utf8_lossy(&data)));

    let mut message = data.clone();

    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", "/dev/null",
            "--verification-output", "/dev/null",
            "--message", "-",
        ])
        .write_stdin(message.clone())
        .assert()
        .success()
        .stdout(predicate::eq(b"" as &[u8]))
        .stderr(predicate::eq(b"" as &[u8]));

    // Add a second copy.  This should cause a warning.
    message.push(b'\n');
    message.extend_from_slice(&data);

    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--overwrite",
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--output", "/dev/null",
            "--verification-output", "/dev/null",
            "--message", "-",
        ])
        .write_stdin(message)
        .assert()
        .success()
        .stdout(predicate::eq(b"" as &[u8]))
        .stderr(predicate::str::starts_with("WARNING: "));
}

/// Test multiple ASCII-armor blocks.
#[test]
fn multiple_ascii_armor_blocks_signature() {
    let data = path::Path::new("tests")
        .join("data")
        .join("a-cypherpunks-manifesto.txt.ed25519.sig");
    let data = std::fs::read(&data).expect("can read test data");

    assert!(predicate::str::starts_with("-----BEGIN PGP SIGNATURE-----\n")
            .eval(&String::from_utf8_lossy(&data)));

    let mut sig = data.clone();

    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--signature-file=-",
            "a-cypherpunks-manifesto.txt",
        ])
        .write_stdin(sig.clone())
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]))
        .stderr(predicate::eq(b"" as &[u8]));

    // Add a second copy.  This should cause a warning.
    sig.push(b'\n');
    sig.extend_from_slice(&data);

    Command::cargo_bin("sqv").expect("have sqv")
        .current_dir(path::Path::new("tests").join("data"))
        .args(&[
            "--keyring",
            "emmelie-dorothea-dina-samantha-awina-ed25519.pgp",
            "--signature-file=-",
            "a-cypherpunks-manifesto.txt",
        ])
        .write_stdin(sig)
        .assert()
        .success()
        .stdout(predicate::eq(
            b"8E8C33FA4626337976D97978069C0C348DD82C19\n" as &[u8]))
        .stderr(predicate::str::starts_with("WARNING: "));
}
