//! Locating a Chromium-family browser. The auditor never downloads one.

use std::{
    env,
    path::{Path, PathBuf},
};

const NAMES: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "chrome",
    "microsoft-edge",
    "microsoft-edge-stable",
    "msedge",
];

/// Absolute locations checked after `PATH`.
fn well_known() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if cfg!(target_os = "macos") {
        for app in [
            "Google Chrome.app/Contents/MacOS/Google Chrome",
            "Chromium.app/Contents/MacOS/Chromium",
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ] {
            out.push(Path::new("/Applications").join(app));
        }
    } else if cfg!(windows) {
        for var in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(base) = env::var_os(var) {
                let base = PathBuf::from(base);
                out.push(base.join(r"Google\Chrome\Application\chrome.exe"));
                out.push(base.join(r"Microsoft\Edge\Application\msedge.exe"));
                out.push(base.join(r"Chromium\Application\chrome.exe"));
            }
        }
    } else {
        out.push(PathBuf::from("/snap/bin/chromium"));
    }
    out
}

/// First of `names` found as a file in one of `dirs`.
pub fn find_in(dirs: &[PathBuf], names: &[&str]) -> Option<PathBuf> {
    for name in names {
        for dir in dirs {
            let mut candidates = vec![dir.join(name)];
            if cfg!(windows) {
                candidates.push(dir.join(format!("{name}.exe")));
            }
            if let Some(found) = candidates.into_iter().find(|c| c.is_file()) {
                return Some(found);
            }
        }
    }
    None
}

/// `explicit` (must exist), then `AUDITOR_BROWSER`, then `PATH`, then
/// well-known install locations.
pub fn find(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return if path.is_file() {
            Ok(path.to_path_buf())
        } else {
            Err(format!("browser path {} is not a file", path.display()))
        };
    }
    if let Some(path) = env::var_os("AUDITOR_BROWSER") {
        let path = PathBuf::from(path);
        return if path.is_file() {
            Ok(path)
        } else {
            Err(format!("AUDITOR_BROWSER={} is not a file", path.display()))
        };
    }
    let dirs: Vec<PathBuf> = env::var_os("PATH")
        .map(|p| env::split_paths(&p).collect())
        .unwrap_or_default();
    find_in(&dirs, NAMES)
        .or_else(|| well_known().into_iter().find(|p| p.is_file()))
        .ok_or_else(|| {
            "no Chromium, Chrome or Edge found (install one, set AUDITOR_BROWSER or pass --browser-path)"
                .to_string()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn find_in_prefers_name_order_then_directory_order() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("chromium"), "").unwrap();
        fs::write(b.join("google-chrome"), "").unwrap();
        let found = find_in(&[a.clone(), b.clone()], &["google-chrome", "chromium"]).unwrap();
        assert_eq!(found, b.join("google-chrome"));
        assert_eq!(find_in(std::slice::from_ref(&a), &["google-chrome"]), None);
        // Directories are not browsers.
        fs::create_dir_all(a.join("chrome")).unwrap();
        assert_eq!(find_in(&[a], &["chrome"]), None);
    }

    #[test]
    fn explicit_path_must_exist() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("my-chrome");
        fs::write(&file, "").unwrap();
        assert_eq!(find(Some(&file)).unwrap(), file);
        assert!(find(Some(&dir.path().join("missing"))).is_err());
    }
}
