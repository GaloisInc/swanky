/// This build script reads the build-time environment variable SCHMIVITZ_VERSION or defaults to the
/// latest git hash and uses this value for domain separation. This is an extremely conservative
/// choice which ensures that any change to transcript generation will result in domain separation.
/// In production builds, one would want to set SCHMIVITZ_VERSION and only change it when a change
/// is made that affects transcript generation, with the understanding that this will break
/// compatibility with older proofs.
use std::process::Command;

fn main() {
    let schmivitz_version: String = match option_env!("SCHMIVITZ_VERSION") {
        Some(v) => String::from(v),
        None => {
            let git_output = Command::new("git").args(["rev-parse", "HEAD"]).output();

            match git_output {
                Ok(o) if o.status.success() => String::from_utf8(o.stdout)
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
                _ => {
                    panic!(
                        "Failed to fetch hash for git HEAD in build script. Set SCHMIVITZ_VERSION manually."
                    )
                }
            }
        }
    };

    // Pass the version to rustc as an environment variable
    println!("cargo::rustc-env=SCHMIVITZ_VERSION={schmivitz_version}");

    // Ensure Cargo re-runs the build script when the commit changes or the environment variable changes
    println!("cargo::rerun-if-changed=.git/HEAD");
    println!("cargo::rerun-if-changed=.git/refs/heads/");
    println!("cargo::rerun-if-env-changed=SCHMIVITZ_VERSION");
}
