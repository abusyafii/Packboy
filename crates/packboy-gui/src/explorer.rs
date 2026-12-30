use packboy_core::format::spec::{EntryKind, FileEntry};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionState {
    Unchecked,
    Partial,
    Checked,
}

#[derive(Debug, Clone)]
pub struct TreeNode {
    pub name: String,
    pub full_path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub file_count: usize,
    pub children: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct VisibleRow {
    pub node_idx: usize,
    pub depth: usize,
    pub name: String,
    pub full_path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub file_count: usize,
    pub is_expanded: bool,
    pub selection: SelectionState,
}

/// Hierarchical explorer model for inspecting archives with expand/collapse and checkbox selection.
#[derive(Debug, Clone)]
pub struct ArchiveTree {
    nodes: Vec<TreeNode>,
    roots: Vec<usize>,
    expanded: HashSet<String>,
    selected_leaves: HashSet<String>,
    all_leaves: Vec<(String, u64)>,
    pub visible_limit: usize,
}

impl ArchiveTree {
    pub const PAGE_SIZE: usize = 200;

    pub fn from_entries(entries: &[FileEntry]) -> Self {
        let mut nodes: Vec<TreeNode> = Vec::new();
        let mut path_to_idx: HashMap<String, usize> = HashMap::new();
        let mut roots: Vec<usize> = Vec::new();
        let mut all_leaves: Vec<(String, u64)> = Vec::new();
        let mut selected_leaves: HashSet<String> = HashSet::new();

        // Helper closure to ensure a directory chain exists and return its node index.
        fn ensure_dir(
            dir_path: &str,
            nodes: &mut Vec<TreeNode>,
            path_to_idx: &mut HashMap<String, usize>,
            roots: &mut Vec<usize>,
        ) -> usize {
            if let Some(&idx) = path_to_idx.get(dir_path) {
                return idx;
            }
            let (parent_idx, name) = if let Some((parent, leaf)) = dir_path.rsplit_once('/') {
                let p = ensure_dir(parent, nodes, path_to_idx, roots);
                (Some(p), leaf.to_string())
            } else {
                (None, dir_path.to_string())
            };
            let idx = nodes.len();
            nodes.push(TreeNode {
                name,
                full_path: dir_path.to_string(),
                kind: EntryKind::Directory,
                size: 0,
                file_count: 0,
                children: Vec::new(),
            });
            path_to_idx.insert(dir_path.to_string(), idx);
            if let Some(p) = parent_idx {
                nodes[p].children.push(idx);
            } else {
                roots.push(idx);
            }
            idx
        }

        for entry in entries {
            let norm = entry.path.trim_matches('/');
            if norm.is_empty() {
                continue;
            }
            if entry.kind == EntryKind::Directory {
                ensure_dir(norm, &mut nodes, &mut path_to_idx, &mut roots);
            } else {
                let (parent_idx, name) = if let Some((parent, leaf)) = norm.rsplit_once('/') {
                    let p = ensure_dir(parent, &mut nodes, &mut path_to_idx, &mut roots);
                    (Some(p), leaf.to_string())
                } else {
                    (None, norm.to_string())
                };
                if path_to_idx.contains_key(norm) {
                    continue;
                }
                let idx = nodes.len();
                nodes.push(TreeNode {
                    name,
                    full_path: norm.to_string(),
                    kind: entry.kind,
                    size: entry.size,
                    file_count: 1,
                    children: Vec::new(),
                });
                path_to_idx.insert(norm.to_string(), idx);
                if let Some(p) = parent_idx {
                    nodes[p].children.push(idx);
                } else {
                    roots.push(idx);
                }
                all_leaves.push((norm.to_string(), entry.size));
                selected_leaves.insert(norm.to_string());
            }
        }

        let mut tree = Self {
            nodes,
            roots,
            expanded: HashSet::new(),
            selected_leaves,
            all_leaves,
            visible_limit: Self::PAGE_SIZE,
        };

        // Sort all levels (directories first, then case-insensitive name) & compute directory rollups.
        let root_ids = tree.roots.clone();
        tree.sort_and_rollup();

        // Auto-expand top-level root directories so users see contents immediately.
        for &r in &root_ids {
            if tree.nodes[r].kind == EntryKind::Directory {
                tree.expanded.insert(tree.nodes[r].full_path.clone());
            }
        }

        tree
    }

    fn sort_vec(&self, indices: &mut [usize]) {
        indices.sort_by(|&a, &b| {
            let na = &self.nodes[a];
            let nb = &self.nodes[b];
            let a_is_dir = na.kind == EntryKind::Directory;
            let b_is_dir = nb.kind == EntryKind::Directory;
            b_is_dir
                .cmp(&a_is_dir)
                .then_with(|| na.name.to_ascii_lowercase().cmp(&nb.name.to_ascii_lowercase()))
        });
    }

    fn sort_and_rollup(&mut self) {
        fn rollup_node(idx: usize, nodes: &mut [TreeNode]) -> (u64, usize) {
            if nodes[idx].kind != EntryKind::Directory {
                return (nodes[idx].size, 1);
            }
            let mut children = std::mem::take(&mut nodes[idx].children);
            children.sort_by(|&a, &b| {
                let na = &nodes[a];
                let nb = &nodes[b];
                let a_dir = na.kind == EntryKind::Directory;
                let b_dir = nb.kind == EntryKind::Directory;
                b_dir
                    .cmp(&a_dir)
                    .then_with(|| na.name.to_ascii_lowercase().cmp(&nb.name.to_ascii_lowercase()))
            });
            let mut total_size = 0u64;
            let mut total_files = 0usize;
            for &c in &children {
                let (s, f) = rollup_node(c, nodes);
                total_size = total_size.saturating_add(s);
                total_files += f;
            }
            nodes[idx].children = children;
            nodes[idx].size = total_size;
            nodes[idx].file_count = total_files;
            (total_size, total_files)
        }

        let mut roots = std::mem::take(&mut self.roots);
        self.sort_vec(&mut roots);
        for &r in &roots {
            rollup_node(r, &mut self.nodes);
        }
        self.roots = roots;
    }

    pub fn toggle_expand(&mut self, dir_path: &str) {
        if !self.expanded.remove(dir_path) {
            self.expanded.insert(dir_path.to_string());
        }
    }

    pub fn expand_all(&mut self) {
        for n in &self.nodes {
            if n.kind == EntryKind::Directory {
                self.expanded.insert(n.full_path.clone());
            }
        }
    }

    pub fn collapse_all(&mut self) {
        self.expanded.clear();
    }

    pub fn select_all(&mut self) {
        for (p, _) in &self.all_leaves {
            self.selected_leaves.insert(p.clone());
        }
    }

    pub fn select_none(&mut self) {
        self.selected_leaves.clear();
    }

    pub fn show_more(&mut self) {
        self.visible_limit = self.visible_limit.saturating_add(Self::PAGE_SIZE);
    }

    pub fn total_file_count(&self) -> usize {
        self.all_leaves.len()
    }

    pub fn selected_file_count(&self) -> usize {
        self.selected_leaves.len()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.all_leaves
            .iter()
            .filter(|(p, _)| self.selected_leaves.contains(p))
            .map(|(_, s)| *s)
            .sum()
    }

    pub fn is_all_selected(&self) -> bool {
        self.selected_leaves.len() == self.all_leaves.len()
    }

    fn collect_descendant_leaves(&self, node_idx: usize, out: &mut Vec<String>) {
        let node = &self.nodes[node_idx];
        if node.kind != EntryKind::Directory {
            out.push(node.full_path.clone());
            return;
        }
        for &c in &node.children {
            self.collect_descendant_leaves(c, out);
        }
    }

    pub fn node_selection_state(&self, node_idx: usize) -> SelectionState {
        let node = &self.nodes[node_idx];
        if node.kind != EntryKind::Directory {
            return if self.selected_leaves.contains(&node.full_path) {
                SelectionState::Checked
            } else {
                SelectionState::Unchecked
            };
        }
        let mut total = 0usize;
        let mut checked = 0usize;
        fn count_sel(
            idx: usize,
            nodes: &[TreeNode],
            selected: &HashSet<String>,
            total: &mut usize,
            checked: &mut usize,
        ) {
            let n = &nodes[idx];
            if n.kind != EntryKind::Directory {
                *total += 1;
                if selected.contains(&n.full_path) {
                    *checked += 1;
                }
            } else {
                for &c in &n.children {
                    count_sel(c, nodes, selected, total, checked);
                }
            }
        }
        count_sel(node_idx, &self.nodes, &self.selected_leaves, &mut total, &mut checked);
        if total == 0 || checked == 0 {
            SelectionState::Unchecked
        } else if checked == total {
            SelectionState::Checked
        } else {
            SelectionState::Partial
        }
    }

    pub fn toggle_select_node(&mut self, node_idx: usize) {
        if node_idx >= self.nodes.len() {
            return;
        }
        let state = self.node_selection_state(node_idx);
        let mut leaves = Vec::new();
        self.collect_descendant_leaves(node_idx, &mut leaves);
        if state == SelectionState::Checked {
            for p in leaves {
                self.selected_leaves.remove(&p);
            }
        } else {
            for p in leaves {
                self.selected_leaves.insert(p);
            }
        }
    }

    /// Computes visible tree rows (respecting expand/collapse and search filter) up to `visible_limit`.
    /// Returns `(rows, total_matching_rows)`.
    pub fn visible_rows(&self, filter: &str) -> (Vec<VisibleRow>, usize) {
        let needle = filter.trim().to_ascii_lowercase();
        let mut rows = Vec::new();
        let mut total_count = 0usize;

        if needle.is_empty() {
            for &r in &self.roots {
                self.walk_unfiltered(r, 0, &mut rows, &mut total_count);
            }
        } else {
            // Precompute which nodes match or contain a matching descendant.
            let mut has_match = vec![false; self.nodes.len()];
            fn mark_matches(
                idx: usize,
                nodes: &[TreeNode],
                needle: &str,
                has_match: &mut [bool],
            ) -> bool {
                let mut ok = nodes[idx].full_path.to_ascii_lowercase().contains(needle);
                for &c in &nodes[idx].children {
                    if mark_matches(c, nodes, needle, has_match) {
                        ok = true;
                    }
                }
                has_match[idx] = ok;
                ok
            }
            for &r in &self.roots {
                mark_matches(r, &self.nodes, &needle, &mut has_match);
            }
            for &r in &self.roots {
                if has_match[r] {
                    self.walk_filtered(r, 0, &has_match, &mut rows, &mut total_count);
                }
            }
        }

        (rows, total_count)
    }

    fn walk_unfiltered(
        &self,
        idx: usize,
        depth: usize,
        out: &mut Vec<VisibleRow>,
        total_count: &mut usize,
    ) {
        let node = &self.nodes[idx];
        let is_expanded =
            node.kind == EntryKind::Directory && self.expanded.contains(&node.full_path);

        *total_count += 1;
        if out.len() < self.visible_limit {
            out.push(VisibleRow {
                node_idx: idx,
                depth,
                name: node.name.clone(),
                full_path: node.full_path.clone(),
                kind: node.kind,
                size: node.size,
                file_count: node.file_count,
                is_expanded,
                selection: self.node_selection_state(idx),
            });
        }

        if is_expanded {
            for &c in &node.children {
                self.walk_unfiltered(c, depth + 1, out, total_count);
            }
        }
    }

    fn walk_filtered(
        &self,
        idx: usize,
        depth: usize,
        has_match: &[bool],
        out: &mut Vec<VisibleRow>,
        total_count: &mut usize,
    ) {
        let node = &self.nodes[idx];
        let is_dir = node.kind == EntryKind::Directory;
        *total_count += 1;
        if out.len() < self.visible_limit {
            out.push(VisibleRow {
                node_idx: idx,
                depth,
                name: node.name.clone(),
                full_path: node.full_path.clone(),
                kind: node.kind,
                size: node.size,
                file_count: node.file_count,
                is_expanded: is_dir,
                selection: self.node_selection_state(idx),
            });
        }

        if is_dir {
            for &c in &node.children {
                if has_match[c] {
                    self.walk_filtered(c, depth + 1, has_match, out, total_count);
                }
            }
        }
    }

    /// Returns `Vec<String>` of explicit paths to extract (empty means extract all).
    pub fn build_selected_paths_for_extract(&self, filter: &str) -> Vec<String> {
        let needle = filter.trim().to_ascii_lowercase();
        if needle.is_empty() && self.is_all_selected() {
            return Vec::new();
        }
        self.all_leaves
            .iter()
            .filter(|(p, _)| {
                self.selected_leaves.contains(p)
                    && (needle.is_empty() || p.to_ascii_lowercase().contains(&needle))
            })
            .map(|(p, _)| p.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_file(path: &str, size: u64) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            kind: EntryKind::File,
            size,
            unix_mode: 0o644,
            mtime_secs: 0,
            symlink_target: None,
            blake3: [0u8; 32],
            chunks: Vec::new(),
        }
    }

    #[test]
    fn tree_synthesizes_dirs_and_handles_recursive_checkbox_selection() {
        let entries = vec![
            mk_file("proj/src/main.rs", 100),
            mk_file("proj/src/lib.rs", 250),
            mk_file("proj/README.md", 50),
        ];
        let mut tree = ArchiveTree::from_entries(&entries);
        assert_eq!(tree.total_file_count(), 3);
        assert_eq!(tree.selected_file_count(), 3);
        assert_eq!(tree.selected_bytes(), 400);

        // Find `proj/src` directory node and toggle it off.
        let (rows, _) = tree.visible_rows("");
        let src_row = rows.iter().find(|r| r.full_path == "proj/src").unwrap();
        assert_eq!(src_row.size, 350);
        assert_eq!(src_row.file_count, 2);

        tree.toggle_select_node(src_row.node_idx);
        assert_eq!(tree.selected_file_count(), 1);
        assert_eq!(tree.selected_bytes(), 50);

        // Root `proj` should now be Partial.
        let root_row = rows.iter().find(|r| r.full_path == "proj").unwrap();
        assert_eq!(
            tree.node_selection_state(root_row.node_idx),
            SelectionState::Partial
        );

        let selected = tree.build_selected_paths_for_extract("");
        assert_eq!(selected, vec!["proj/README.md".to_string()]);
    }
}
