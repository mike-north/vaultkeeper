//! Path normalization at the JS host bridge.
//!
//! Compiled on every target so its logic is unit-tested natively, though only
//! the wasm32 bridge calls it.

/// Bring a Windows host's canonical path into the form the core compares it
/// against.
///
/// On wasm32, `Path::join` always appends `/`, so core paths under a Windows
/// config directory mix separators (`C:\cfg/file/x.enc`), while a host such
/// as Node's `realpath` returns backslashes and may change letter case. The
/// core's alias check compares the resolved path with the requested one, and
/// with the resolved parent joined to the entry name.
///
/// - A path that resolves to itself (ignoring separators and ASCII case, as
///   Windows file systems do) is returned exactly as requested.
/// - Any other result uses `/` throughout, which is how the core joins a
///   resolved parent with an entry name.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn windows_canonical(requested: &str, resolved: &str) -> String {
    let resolved = resolved.replace('\\', "/");
    if resolved.eq_ignore_ascii_case(&requested.replace('\\', "/")) {
        requested.to_string()
    } else {
        resolved
    }
}

#[cfg(test)]
mod tests {
    use super::windows_canonical;

    #[test]
    fn a_path_that_resolves_to_itself_is_returned_as_requested() {
        let requested = r"C:\Users\me\.vaultkeeper/file/61.enc";
        assert_eq!(
            windows_canonical(requested, r"C:\Users\me\.vaultkeeper\file\61.enc"),
            requested
        );
        assert_eq!(
            windows_canonical(requested, r"c:\users\ME\.vaultkeeper\file\61.enc"),
            requested
        );
    }

    #[test]
    fn a_resolved_parent_joins_with_an_entry_name_like_the_core() {
        // The parent is a link to D:\real; its canonical form plus "/61.enc"
        // must equal the entry's canonical form.
        let parent = windows_canonical(r"C:\cfg/file", r"D:\real\file");
        let entry = windows_canonical(r"C:\cfg/file/61.enc", r"D:\real\file\61.enc");
        assert_eq!(format!("{parent}/61.enc"), entry);
    }

    #[test]
    fn an_aliased_entry_still_differs() {
        let parent = windows_canonical(r"C:\cfg/file", r"C:\cfg\file");
        let entry = windows_canonical(r"C:\cfg/file/61.enc", r"C:\cfg\.keys.wrap");
        assert_ne!(format!("{parent}/61.enc"), entry);
    }
}
