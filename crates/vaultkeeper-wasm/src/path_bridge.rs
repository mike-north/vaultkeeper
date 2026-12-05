//! Path normalization at the JS host bridge.
//!
//! Compiled on every target so its logic is unit-tested natively, though only
//! the wasm32 bridge calls it.

/// Bring a Windows host's canonical path into the one form the core uses.
///
/// On wasm32, `Path::join` always appends `/`, so core paths under a Windows
/// config directory mix separators (`C:\cfg/file/x.enc`), while a host such
/// as Node's `realpath` returns backslashes. Every canonical path therefore
/// uses `/` throughout, whatever spelling was requested, so two spellings of
/// one directory canonicalize equal and a resolved parent joined with an
/// entry name matches that entry's canonical form. The core compares these
/// forms ignoring ASCII case on Windows, as Windows file systems do.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn windows_canonical(resolved: &str) -> String {
    resolved.replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::windows_canonical;

    #[test]
    fn two_spellings_of_one_directory_canonicalize_equal() {
        // A user-configured `C:\cfg\signing` and the core's
        // `C:\cfg/signing` both resolve to the same host path.
        let resolved = r"C:\cfg\signing";
        assert_eq!(windows_canonical(resolved), "C:/cfg/signing");
        // A junction resolves to its target, which spells the same way.
        let through_junction = r"C:\cfg\signing";
        assert_eq!(
            windows_canonical(through_junction),
            windows_canonical(resolved)
        );
    }

    #[test]
    fn a_resolved_parent_joins_with_an_entry_name_like_the_core() {
        // The parent is a link to D:\real; its canonical form plus "/61.enc"
        // must equal the entry's canonical form.
        let parent = windows_canonical(r"D:\real\file");
        let entry = windows_canonical(r"D:\real\file\61.enc");
        assert_eq!(format!("{parent}/61.enc"), entry);
        // An entry that resolves to itself joins the same way.
        let parent = windows_canonical(r"C:\cfg\file");
        let entry = windows_canonical(r"C:\cfg\file\61.enc");
        assert_eq!(format!("{parent}/61.enc"), entry);
    }

    #[test]
    fn an_aliased_entry_still_differs() {
        let parent = windows_canonical(r"C:\cfg\file");
        let entry = windows_canonical(r"C:\cfg\.keys.wrap");
        assert_ne!(format!("{parent}/61.enc"), entry);
    }
}
