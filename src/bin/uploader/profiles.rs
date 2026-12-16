//! The uploader's destination profiles.
//!
//! Each profile is a 0600 file `<name>.json` in the directory given by `--profile-dir`, owned by
//! the uploader account. It is the only place a destination credential exists. The rest of the
//! process sees nonsecret summaries (`name`, `scheme`, `destination`) and resolves a profile by
//! name.

use anyhow::{Context, Result, bail, ensure};
use portstamp::preflight::{DestinationProfile, MAX_PROFILES, ProfileSummary, valid_profile_name};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Clone, Default)]
pub struct Profiles {
    entries: BTreeMap<String, DestinationProfile>,
}

impl Profiles {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn load(dir: Option<&Path>) -> Result<Self> {
        let Some(dir) = dir else {
            return Ok(Self::empty());
        };
        let meta = std::fs::symlink_metadata(dir)
            .with_context(|| format!("reading profile directory {}", dir.display()))?;
        ensure!(
            meta.is_dir(),
            "profile directory {} is not a real directory",
            dir.display()
        );
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        ensure!(
            meta.uid() == euid,
            "profile directory {} must be owned by the uploader uid {euid}",
            dir.display()
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "profile directory {} must not be group- or world-writable",
            dir.display()
        );
        let mut entries = BTreeMap::new();
        for item in std::fs::read_dir(dir)
            .with_context(|| format!("reading profile directory {}", dir.display()))?
        {
            let item = item?;
            let path = item.path();
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("a profile file name is not UTF-8"))?;
            let Some(stem) = name.strip_suffix(".json") else {
                bail!("profile file {} is not named <name>.json", path.display());
            };
            ensure!(
                valid_profile_name(stem),
                "profile file {} is not named with a lowercase profile name",
                path.display()
            );
            let meta = std::fs::symlink_metadata(&path)
                .with_context(|| format!("reading profile file {}", path.display()))?;
            ensure!(
                meta.is_file(),
                "profile file {} is not a regular file",
                path.display()
            );
            ensure!(
                meta.uid() == euid,
                "profile file {} must be owned by the uploader uid {euid}",
                path.display()
            );
            ensure!(
                meta.mode() & 0o077 == 0,
                "profile file {} must be mode 0600 or 0400",
                path.display()
            );
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("reading profile file {}", path.display()))?;
            let profile = DestinationProfile::load(&text, stem)
                .with_context(|| format!("reading profile {}", path.display()))?;
            ensure!(
                entries.len() < MAX_PROFILES,
                "more than {MAX_PROFILES} destination profiles are configured"
            );
            entries.insert(stem.to_owned(), profile);
        }
        Ok(Self { entries })
    }

    pub fn summaries(&self) -> Result<Vec<ProfileSummary>> {
        let mut summaries = Vec::with_capacity(self.entries.len());
        for (name, profile) in &self.entries {
            summaries.push(profile.summary(name)?);
        }
        Ok(summaries)
    }

    pub fn get(&self, name: &str) -> Option<&DestinationProfile> {
        self.entries.get(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_profile(dir: &Path, destination: &str, mode: u32) -> std::path::PathBuf {
        let path = dir.join("lab.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "format": "portstamp-destination-profile/1",
                "destination": destination,
                "username": "fixture-user",
                "secret": "fixture-secret-value",
            })
            .to_string(),
        )
        .expect("writing profile fixture");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("setting profile mode");
        path
    }

    fn fixture_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("setting directory mode");
        dir
    }

    #[test]
    fn a_group_or_world_readable_profile_is_refused() {
        for mode in [0o644, 0o640] {
            let dir = fixture_dir();
            write_profile(dir.path(), "https://registry.example/repo", mode);
            let error = Profiles::load(Some(dir.path()))
                .err()
                .unwrap_or_else(|| panic!("mode {mode:o} was accepted"));
            assert!(
                format!("{error:#}").contains("0600 or 0400"),
                "mode {mode:o}: {error:#}"
            );
        }
        let dir = fixture_dir();
        write_profile(dir.path(), "oci://registry.example/repo", 0o600);
        Profiles::load(Some(dir.path())).expect("a 0600 profile is accepted");
    }

    #[test]
    fn a_profile_destination_with_userinfo_or_query_is_refused_before_advertising() {
        let secret = "fixture-secret-value";
        for destination in [
            "oci://user:fixture-secret-value@registry.example/repo:1",
            "oci://registry.example/repo?credential=fixture-secret-value",
            "s3://bucket/prefix?x=fixture-secret-value",
            "nfs:///srv/export?x=fixture-secret-value",
        ] {
            let dir = fixture_dir();
            write_profile(dir.path(), destination, 0o600);
            let error = Profiles::load(Some(dir.path()))
                .err()
                .unwrap_or_else(|| panic!("insecure destination was accepted"));
            let text = format!("{error:#}");
            assert!(
                !text.contains(secret),
                "error leaked the secret for {destination}: {text}"
            );
        }
        let dir = fixture_dir();
        write_profile(dir.path(), "oci://registry.example/repo", 0o600);
        let profiles = Profiles::load(Some(dir.path())).expect("valid profile");
        let summaries = profiles.summaries().expect("summaries");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].destination, "oci://registry.example/repo");
    }
}
