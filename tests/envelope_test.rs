use age::secrecy::ExposeSecret;
use envseal::utils::envelope::read_identity_files;
use std::fs;

#[test]
fn malformed_identity_file_does_not_hide_valid_identity() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad_key");
    let good = dir.path().join("identity.txt");
    fs::write(&bad, "not an age identity").unwrap();
    fs::write(
        &good,
        age::x25519::Identity::generate()
            .to_string()
            .expose_secret(),
    )
    .unwrap();

    let files = vec![bad.display().to_string(), good.display().to_string()];
    assert_eq!(read_identity_files(&files).len(), 1);
}
