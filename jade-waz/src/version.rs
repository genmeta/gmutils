//! Cargo requirements select among stable WAZ release identities.
use semver::{Op, Version, VersionReq};

pub fn release(raw: &str) -> Option<Version> {
    let version = Version::parse(raw).ok()?;
    (version.pre.is_empty() && version.build.is_empty()).then_some(version)
}

pub fn release_version(raw: &str) -> bool {
    release(raw).is_some()
}

// Cargo comparators intersect in a single interval on stable releases. A
// strict lower bound can exclude the entire prefix (e.g. >1.2 excludes 1.2.x).
pub fn minimum_stable(req: &VersionReq) -> Option<Version> {
    let mut floor = Version::new(0, 0, 0);
    for cmp in &req.comparators {
        if matches!(cmp.op, Op::Less | Op::LessEq) {
            continue;
        }
        let mut v = Version::new(cmp.major, cmp.minor.unwrap_or(0), cmp.patch.unwrap_or(0));
        if cmp.op == Op::Greater && !cmp.matches(&v) {
            if cmp.patch.is_some() && v.patch < u64::MAX {
                v.patch += 1;
            } else if cmp.minor.is_some() && v.minor < u64::MAX {
                v = Version::new(v.major, v.minor + 1, 0);
            } else {
                v = Version::new(v.major.checked_add(1)?, 0, 0);
            }
        }
        floor = floor.max(v);
    }
    req.matches(&floor).then_some(floor)
}

pub fn host_requirement(raw: &str) -> Option<(Version, VersionReq)> {
    let req = VersionReq::parse(raw).ok()?;
    Some((minimum_stable(&req)?, req))
}

/// Check the lower bound of the entire intersection, including partial
/// comparators. A stable minimum alone cannot rule out an earlier prerelease
/// admitted by a comparator such as >=99.0.0-alpha.
pub fn excludes_older_hosts(raw: &str, first_supported: &Version) -> bool {
    first_supported.pre.is_empty()
        && first_supported.build.is_empty()
        && host_requirement(raw).is_some_and(|(minimum, req)| {
            minimum >= *first_supported && req.comparators.iter().all(|cmp| cmp.pre.is_empty())
        })
}

pub fn dependency_requirement(raw: &str) -> Option<VersionReq> {
    host_requirement(raw).map(|(_, req)| req)
}

pub fn satisfies(actual: &str, expected: &str) -> bool {
    Requirement::dependency(expected).is_some_and(|req| req.matches(actual))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requirement {
    Exact(Version),
    Range(VersionReq),
}

impl Requirement {
    pub fn dependency(raw: &str) -> Option<Self> {
        let req = dependency_requirement(raw)?;
        if let [cmp] = req.comparators.as_slice()
            && cmp.op == Op::Exact
            && let (Some(minor), Some(patch)) = (cmp.minor, cmp.patch)
        {
            return Some(Self::Exact(Version::new(cmp.major, minor, patch)));
        }
        Some(Self::Range(req))
    }

    pub fn matches(&self, actual: &str) -> bool {
        release(actual).is_some_and(|version| self.accepts(&version))
    }

    pub fn accepts(&self, version: &Version) -> bool {
        match self {
            Self::Exact(expected) => version == expected,
            Self::Range(range) => range.matches(version),
        }
    }

    pub fn overlaps(&self, other: &VersionReq) -> bool {
        match self {
            Self::Exact(pin) => other.matches(pin),
            Self::Range(range) => {
                let (Some(a), Some(b)) = (minimum_stable(range), minimum_stable(other)) else {
                    return false;
                };
                let first = a.max(b);
                range.matches(&first) && other.matches(&first)
            }
        }
    }

    pub fn select<'a>(
        &self,
        versions: impl DoubleEndedIterator<Item = &'a Version>,
    ) -> Option<&'a Version> {
        versions.rev().find(|version| self.accepts(version))
    }
}
