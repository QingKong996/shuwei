use std::path::Path;

use shuwei_core::{Error, FileAccess, PathRule, Policy};

fn workspace() -> &'static Path {
    if cfg!(windows) {
        Path::new(r"C:\workspace")
    } else {
        Path::new("/workspace")
    }
}

#[test]
fn the_most_specific_ancestor_wins_regardless_of_rule_order() {
    use FileAccess::{Deny, ReadOnly, ReadWrite};

    let root = workspace();
    let output = root.join("output");
    let denied = output.join("private");
    let reopened = denied.join("public");
    let rules = [
        PathRule::new(&output, ReadWrite),
        PathRule::new(&reopened, ReadOnly),
        PathRule::new(root, ReadOnly),
        PathRule::new(&denied, Deny),
    ];

    let policy = Policy::new(rules.clone()).unwrap();
    assert_eq!(policy, Policy::new(rules.into_iter().rev()).unwrap());
    assert_eq!(policy.explicit_access(root), Some(ReadOnly));
    assert_eq!(policy.explicit_access(output.join("file")), Some(ReadWrite));
    assert_eq!(policy.explicit_access(denied.join("file")), Some(Deny));
    assert_eq!(
        policy.explicit_access(reopened.join("file")),
        Some(ReadOnly)
    );
    assert_eq!(
        policy.explicit_access(output.join("private-other")),
        Some(ReadWrite)
    );
    assert_eq!(
        policy.explicit_access(root.with_file_name("workspace-other")),
        None
    );
}

#[test]
fn equivalent_paths_cannot_specify_different_access() {
    let path = workspace();
    let error = Policy::new([
        PathRule::new(path, FileAccess::ReadOnly),
        PathRule::new(path.join("."), FileAccess::ReadWrite),
    ])
    .unwrap_err();
    assert!(matches!(error, Error::InvalidPolicy { .. }));
}

#[test]
fn relative_and_parent_paths_are_rejected() {
    let parent_path = workspace().join("..").join("outside");
    for path in [Path::new("relative"), parent_path.as_path()] {
        let error = Policy::new([PathRule::new(path, FileAccess::ReadWrite)]).unwrap_err();
        assert!(matches!(error, Error::InvalidPolicy { .. }));
    }
}
