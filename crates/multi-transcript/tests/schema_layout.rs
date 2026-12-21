// SPDX-License-Identifier: Apache-2.0

//! The layout rules of the schemas: every schema folder has an entry in the schema documents,
//! every document entry names a real folder, and the versions of each folder run from `v1.bare`
//! with no gap.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The schemas directory of this crate.
fn schemas_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schemas")
        .join("vbare")
}

/// The folders of the schemas directory, one entry per schema folder.
///
/// The schema-compiler module name of one schema file is the folder and the version joined by an
/// underscore, and a folder whose name cannot carry that prefix is no schema folder: the build
/// script rejects it first. The layout rules skip such a folder.
fn folders() -> Vec<(String, PathBuf)> {
    let mut found: Vec<(String, PathBuf)> = fs::read_dir(schemas_dir())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .filter(|entry| {
            let name = entry.file_name().into_string().unwrap();
            module_prefix(name.as_str())
        })
        .map(|entry| (entry.file_name().into_string().unwrap(), entry.path()))
        .collect();
    found.sort();
    found
}

/// Whether a folder name can carry the schema-compiler module prefix: the folder name of
/// `transcript/v1.bare` prefixes the `transcript_v1` module. The name must be a Rust identifier,
/// so one name of ASCII letters, digits and underscores that starts with a letter or an
/// underscore passes, and every other name is no schema folder.
fn module_prefix(name: &str) -> bool {
    let Some(head) = name.chars().next() else {
        return false;
    };
    (head.is_ascii_alphabetic() || head == '_')
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// The version number of one schema file: `v1.bare` is version 1.
fn version_number(folder: &str, file_name: &str) -> u16 {
    let Some((stem, extension)) = file_name.rsplit_once('.') else {
        panic!("`{file_name}` in the {folder} folder has no file type");
    };
    assert_eq!(
        extension, "bare",
        "`{file_name}` in the {folder} folder is not a schema file"
    );
    let version = stem.strip_prefix('v').unwrap_or_else(|| {
        panic!("`{file_name}` in the {folder} folder does not carry a version prefix");
    });
    version.parse().unwrap_or_else(|_| {
        panic!("`{file_name}` in the {folder} folder carries no version number");
    })
}

/// The `## <folder>` entries of the schema documents.
fn document_entries() -> BTreeSet<String> {
    let readme = fs::read_to_string(schemas_dir().join("README.md")).expect("schemas are readable");
    let mut entries = BTreeSet::new();
    for line in readme.lines() {
        let Some(entry) = line.strip_prefix("## ") else {
            continue;
        };
        entries.insert(entry.trim().to_string());
    }
    entries
}

#[test]
fn document_covers_every_folder() {
    let found = folders();
    assert!(!found.is_empty(), "the crate has no schema folder");
    let entries = document_entries();
    for (name, _) in found {
        assert!(
            entries.contains(&name),
            "schemas/README.md has no `## {name}` section"
        );
    }
}

#[test]
fn document_entry_names_a_real_folder() {
    let entries = document_entries();
    assert!(!entries.is_empty(), "schemas/README.md documents no folder");
    let found = folders();
    for entry in entries {
        assert!(
            found.iter().any(|(name, _)| name == &entry),
            "schemas/README.md documents the `{entry}` folder, \
             but the schemas directory holds no such folder"
        );
    }
}

#[test]
fn versions_run_from_v1_without_gap() {
    let found = folders();
    assert!(!found.is_empty(), "the crate has no schema folder");
    for (name, folder) in found {
        let mut versions: Vec<u16> = fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_type().unwrap().is_file())
            .map(|entry| {
                let file_name = entry.file_name().into_string().unwrap();
                version_number(&name, &file_name)
            })
            .collect();
        versions.sort_unstable();
        assert!(
            !versions.is_empty(),
            "the {name} folder holds no schema file"
        );
        for (index, version) in versions.iter().copied().enumerate() {
            let expected = u16::try_from(index + 1).expect("schema version above u16");
            assert_eq!(
                version, expected,
                "the versions of the {name} folder run from v1"
            );
        }
    }
}
