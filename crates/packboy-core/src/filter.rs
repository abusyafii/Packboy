use std::fs;
use std::path::{Path, PathBuf};

/// Parsed glob / `.gitignore`-compatible rule.
#[derive(Debug, Clone)]
struct Rule {
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
    has_slash: bool,
    /// Relative directory prefix where this rule originated (empty for root / CLI rules).
    base_dir: String,
}

impl Rule {
    fn parse(raw_line: &str, base_dir: &str, allow_negation: bool) -> Option<Self> {
        let mut s = raw_line.trim_end_matches(['\r', '\n']);
        if s.is_empty() || s.starts_with('#') {
            return None;
        }
        // Ignore lines containing only whitespace.
        if s.trim().is_empty() {
            return None;
        }

        let mut negated = false;
        if allow_negation && s.starts_with('!') {
            negated = true;
            s = &s[1..];
        } else if let Some(rest) = s.strip_prefix(r"\#").or_else(|| s.strip_prefix(r"\!")) {
            s = rest;
        }

        if s.is_empty() {
            return None;
        }

        let dir_only = s.ends_with('/');
        if dir_only {
            s = s.trim_end_matches('/');
        }
        if s.is_empty() {
            return None;
        }

        let anchored = s.starts_with('/');
        if anchored {
            s = s.trim_start_matches('/');
        }
        if s.is_empty() {
            return None;
        }

        let has_slash = s.contains('/');
        Some(Self {
            pattern: s.to_string(),
            negated,
            dir_only,
            anchored,
            has_slash,
            base_dir: base_dir.to_string(),
        })
    }

    fn matches(&self, rel_path: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }

        // Scope check for rules originating from a nested `.gitignore`.
        let scoped = if self.base_dir.is_empty() {
            rel_path
        } else if let Some(rest) = rel_path.strip_prefix(&self.base_dir) {
            if let Some(stripped) = rest.strip_prefix('/') {
                stripped
            } else {
                return false;
            }
        } else {
            return false;
        };

        if scoped.is_empty() {
            return false;
        }

        if self.anchored || self.has_slash {
            glob_match(&self.pattern, scoped)
        } else {
            // Unanchored basename pattern: matches the final segment OR any segment if pattern matches basename.
            let name = scoped.rsplit('/').next().unwrap_or(scoped);
            glob_match(&self.pattern, name) || glob_match(&self.pattern, scoped)
        }
    }
}

/// Pure-Rust glob matcher supporting `*`, `?`, `**` (across `/`), and `[abc]`/`[a-z]`/`[!a-z]`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    // Iterative / memoized DP over (pi, ti) to guarantee O(|p| * |t|) worst-case time (zero ReDoS).
    let m = p.len();
    let n = t.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;

    for i in (0..m).rev() {
        if p[i] == '*' {
            let is_double = i + 1 < m && p[i + 1] == '*';
            if is_double {
                // `**/` can match zero directories (skip `**/` completely).
                let skip_slash = if i + 2 < m && p[i + 2] == '/' {
                    i + 3
                } else {
                    i + 2
                };
                for j in (0..=n).rev() {
                    let mut ok = dp[skip_slash][j] || dp[i + 2][j];
                    if !ok && j < n {
                        ok = dp[i][j + 1];
                    }
                    dp[i][j] = ok;
                }
            } else {
                // Single `*` matches any sequence except `/`.
                for j in (0..=n).rev() {
                    let mut ok = dp[i + 1][j];
                    if !ok && j < n && t[j] != '/' {
                        ok = dp[i][j + 1];
                    }
                    dp[i][j] = ok;
                }
            }
        } else if p[i] == '?' {
            for j in 0..n {
                if t[j] != '/' && dp[i + 1][j + 1] {
                    dp[i][j] = true;
                }
            }
        } else if p[i] == '[' {
            if let Some((close_idx, negated, ranges, singles)) = parse_char_class(&p[i + 1..]) {
                let next_pi = i + 1 + close_idx + 1;
                for j in 0..n {
                    if t[j] != '/' {
                        let in_set = singles.contains(&t[j])
                            || ranges.iter().any(|&(a, b)| t[j] >= a && t[j] <= b);
                        if (in_set ^ negated) && dp[next_pi][j + 1] {
                            dp[i][j] = true;
                        }
                    }
                }
            } else {
                for j in 0..n {
                    if t[j] == '[' && dp[i + 1][j + 1] {
                        dp[i][j] = true;
                    }
                }
            }
        } else {
            for j in 0..n {
                if p[i] == t[j] && dp[i + 1][j + 1] {
                    dp[i][j] = true;
                }
            }
        }
    }

    dp[0][0]
}

fn parse_char_class(slice: &[char]) -> Option<(usize, bool, Vec<(char, char)>, Vec<char>)> {
    if slice.is_empty() {
        return None;
    }
    let mut idx = 0;
    let negated = if slice[0] == '!' || slice[0] == '^' {
        idx = 1;
        true
    } else {
        false
    };
    let mut ranges = Vec::new();
    let mut singles = Vec::new();

    while idx < slice.len() {
        if slice[idx] == ']' && (idx > usize::from(negated)) {
            return Some((idx, negated, ranges, singles));
        }
        if idx + 2 < slice.len() && slice[idx + 1] == '-' && slice[idx + 2] != ']' {
            ranges.push((slice[idx], slice[idx + 2]));
            idx += 3;
        } else {
            singles.push(slice[idx]);
            idx += 1;
        }
    }
    None
}

/// Evaluates CLI `--exclude` globs and optional `.gitignore` rules while scanning directories.
#[derive(Debug, Clone, Default)]
pub struct InputFilter {
    exclude_rules: Vec<Rule>,
    gitignore_rules: Vec<Rule>,
    pub respect_gitignore: bool,
    loaded_gitignore_dirs: Vec<PathBuf>,
}

impl InputFilter {
    pub fn new(exclude_patterns: &[String], respect_gitignore: bool) -> Self {
        let mut exclude_rules = Vec::new();
        for pat in exclude_patterns {
            if let Some(r) = Rule::parse(pat, "", false) {
                exclude_rules.push(r);
            }
        }
        Self {
            exclude_rules,
            gitignore_rules: Vec::new(),
            respect_gitignore,
            loaded_gitignore_dirs: Vec::new(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.respect_gitignore || !self.exclude_rules.is_empty()
    }

    /// Loads `.gitignore` inside `dir` (if present and `respect_gitignore` is enabled).
    pub fn load_gitignore_in(&mut self, dir: &Path, rel_dir: &str) {
        if !self.respect_gitignore {
            return;
        }
        if self.loaded_gitignore_dirs.iter().any(|d| d == dir) {
            return;
        }
        self.loaded_gitignore_dirs.push(dir.to_path_buf());

        let gi_path = dir.join(".gitignore");
        let Ok(content) = fs::read_to_string(&gi_path) else {
            return;
        };
        for line in content.lines() {
            if let Some(rule) = Rule::parse(line, rel_dir, true) {
                self.gitignore_rules.push(rule);
            }
        }
    }

    /// Returns `true` if `rel_path` (relative to the walked input root, `/` separated) should be excluded.
    pub fn is_excluded(&self, rel_path: &str, is_dir: bool) -> bool {
        if rel_path.is_empty() {
            return false;
        }

        // 1. Check `.gitignore` rules in order (last matching rule wins, supporting `!negation`).
        if self.respect_gitignore {
            let mut ignored = false;
            for rule in &self.gitignore_rules {
                if rule.matches(rel_path, is_dir) {
                    ignored = !rule.negated;
                }
            }
            if ignored {
                return true;
            }
        }

        // 2. Explicit `--exclude` patterns always exclude when matched.
        for rule in &self.exclude_rules {
            if rule.matches(rel_path, is_dir) {
                return true;
            }
        }

        false
    }
}

/// Converts a relative `Path` into a normalized forward-slash string.
pub fn rel_path_to_unix(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn glob_patterns_work_for_wildcards_doublestar_and_char_classes() {
        assert!(glob_match("*.tmp", "cache.tmp"));
        assert!(!glob_match("*.tmp", "dir/cache.tmp"));
        assert!(glob_match("**/*.tmp", "a/b/cache.tmp"));
        assert!(glob_match("**/*.tmp", "cache.tmp"));
        assert!(glob_match("build/**/out?.bin", "build/x/y/out1.bin"));
        assert!(!glob_match("build/**/out?.bin", "build/x/out12.bin"));
        assert!(glob_match("log_[0-9].txt", "log_7.txt"));
        assert!(!glob_match("log_[0-9].txt", "log_a.txt"));
        assert!(glob_match("log_[!0-9].txt", "log_a.txt"));
    }

    #[test]
    fn gitignore_and_exclude_rules_respect_negation_and_dir_only() {
        let tmp = TempDir::new().unwrap();
        fs::write(
            tmp.path().join(".gitignore"),
            "# comment\ntarget/\n*.log\n!important.log\n/root_only.txt\n",
        )
        .unwrap();

        let mut filter = InputFilter::new(&["*.bak".into(), "node_modules/".into()], true);
        filter.load_gitignore_in(tmp.path(), "");

        assert!(filter.is_excluded("target", true));
        assert!(!filter.is_excluded("target", false)); // dir-only rule
        assert!(filter.is_excluded("debug.log", false));
        assert!(filter.is_excluded("sub/debug.log", false));
        assert!(!filter.is_excluded("important.log", false)); // negated!
        assert!(filter.is_excluded("root_only.txt", false));
        assert!(!filter.is_excluded("sub/root_only.txt", false)); // anchored!
        assert!(filter.is_excluded("foo.bak", false)); // CLI exclude
        assert!(filter.is_excluded("web/node_modules", true));
    }
}
