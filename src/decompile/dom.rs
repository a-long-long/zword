//! Dominators and dominance frontiers.
//!
//! Dominators use the iterative algorithm of Cooper, Harvey and Kennedy over
//! reverse postorder. It needs no recursion, and the number of passes is
//! capped: a graph that does not converge within the cap is reported, never
//! looped on.

use super::limits::{Budget, LimitHit, MAX_DOMINATOR_PASSES, MAX_FRONTIER_ENTRIES};

pub const NONE: u32 = u32::MAX;

/// The edges of one node. Most nodes have one or two, held inline: a
/// graph of these is one allocation, not one per node.
pub type Edges = smallvec::SmallVec<[u32; 4]>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomTree {
    /// Immediate dominator per node. The entry is its own. A node that is
    /// not reachable from the entry has `NONE`.
    pub idom: Vec<u32>,
    /// Reachable nodes in reverse postorder, entry first.
    pub rpo: Vec<u32>,
    /// Position of each node in `rpo`, or `NONE`.
    pub rpo_index: Vec<u32>,
    /// Where each node's dominator-tree children start in `child_list`;
    /// one more entry than nodes, so node `n`'s run ends where `n + 1`'s
    /// starts.
    child_start: Vec<u32>,
    /// Every node's dominator-tree children, node by node, each run in
    /// reverse postorder: two lists instead of one per parent.
    child_list: Vec<u32>,
}

impl DomTree {
    /// The dominator-tree children of `node`, in reverse postorder.
    pub fn children(&self, node: usize) -> &[u32] {
        &self.child_list[self.child_start[node] as usize..self.child_start[node + 1] as usize]
    }

    /// Whether `a` dominates `b`. Every node dominates itself.
    pub fn dominates(&self, a: u32, mut b: u32) -> bool {
        if self.idom[a as usize] == NONE || self.idom[b as usize] == NONE {
            return false;
        }
        // Walking up from `b` visits strictly decreasing reverse postorder
        // positions, so the walk ends within the tree depth.
        while self.rpo_index[b as usize] > self.rpo_index[a as usize] {
            b = self.idom[b as usize];
        }
        a == b
    }
}

#[cfg(test)]
thread_local! {
    /// Nodes numbered and parent links followed by `Ancestry` on this
    /// thread: a work count for tests.
    pub(crate) static ANCESTRY_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline]
fn ancestry_step() {
    #[cfg(test)]
    ANCESTRY_STEPS.with(|count| count.set(count.get() + 1));
}

/// Ancestor queries over a forest given by one parent link per node (an
/// immediate-dominator array), answered from preorder entry and exit
/// numbers in constant time instead of a walk up the chain.
///
/// A node whose link is itself or out of range is a root. The answer is
/// the one the bounded walk up the links gives: `a` is `b` or one of the
/// nodes the walk from `b` visits. A node whose links run into a cycle has
/// no number, and a query on it (or on a node out of range) takes that
/// walk, bounded by the node count.
#[derive(Debug, Clone)]
pub struct Ancestry {
    parent: Vec<u32>,
    enter: Vec<u32>,
    exit: Vec<u32>,
}

impl Ancestry {
    pub fn new(parent: Vec<u32>) -> Self {
        let count = parent.len();
        let is_root = |node: usize| {
            let up = parent[node] as usize;
            up >= count || up == node
        };
        // Children in node order, as offsets into one flat list.
        let mut start = vec![0u32; count + 1];
        for node in 0..count {
            if !is_root(node) {
                start[parent[node] as usize + 1] += 1;
            }
        }
        for node in 0..count {
            start[node + 1] += start[node];
        }
        let mut fill = start.clone();
        let mut children = vec![0u32; start[count] as usize];
        for node in 0..count {
            if !is_root(node) {
                let slot = &mut fill[parent[node] as usize];
                children[*slot as usize] = node as u32;
                *slot += 1;
            }
        }
        let mut enter = vec![NONE; count];
        let mut exit = vec![NONE; count];
        let mut clock = 0u32;
        let mut stack: Vec<(u32, u32)> = Vec::new();
        for root in 0..count {
            if !is_root(root) {
                continue;
            }
            ancestry_step();
            enter[root] = clock;
            clock += 1;
            stack.push((root as u32, start[root]));
            while let Some(top) = stack.last_mut() {
                let node = top.0;
                if top.1 < start[node as usize + 1] {
                    let child = children[top.1 as usize];
                    top.1 += 1;
                    ancestry_step();
                    enter[child as usize] = clock;
                    clock += 1;
                    stack.push((child, start[child as usize]));
                } else {
                    exit[node as usize] = clock;
                    clock += 1;
                    stack.pop();
                }
            }
        }
        Self {
            parent,
            enter,
            exit,
        }
    }

    /// Whether `a` is `b` or an ancestor of `b`.
    pub fn is_ancestor(&self, a: u32, b: u32) -> bool {
        ancestry_step();
        let numbered = |node: u32| {
            self.enter
                .get(node as usize)
                .is_some_and(|&number| number != NONE)
        };
        if numbered(a) && numbered(b) {
            let (a, b) = (a as usize, b as usize);
            return self.enter[a] <= self.enter[b] && self.exit[b] <= self.exit[a];
        }
        let mut b = b;
        for _ in 0..=self.parent.len() {
            ancestry_step();
            if a == b {
                return true;
            }
            let Some(&up) = self.parent.get(b as usize) else {
                return false;
            };
            if up == b {
                return false;
            }
            b = up;
        }
        false
    }
}

/// Nodes reachable from `entry` in reverse postorder, by an iterative
/// depth-first search that visits successors in their listed order.
pub fn reverse_postorder(
    successors: &[Vec<u32>],
    entry: u32,
    budget: &mut Budget,
) -> Result<Vec<u32>, LimitHit> {
    reverse_postorder_by(
        successors.len(),
        |node| successors[node].as_slice(),
        entry,
        budget,
    )
}

/// [`reverse_postorder`] over `count` nodes whose successors `successors`
/// gives, for a graph whose edge lists live in its nodes.
pub(super) fn reverse_postorder_by<'g>(
    count: usize,
    successors: impl Fn(usize) -> &'g [u32],
    entry: u32,
    budget: &mut Budget,
) -> Result<Vec<u32>, LimitHit> {
    if entry as usize >= count {
        return Ok(Vec::new());
    }
    // Nearly every node is reachable: the order is made at its size.
    let mut order = Vec::with_capacity(count);
    let mut seen = vec![false; count];
    let mut stack = vec![(entry, 0usize)];
    seen[entry as usize] = true;
    while let Some((node, next)) = stack.last_mut() {
        budget.spend(1)?;
        let edges = successors(*node as usize);
        if let Some(&target) = edges.get(*next) {
            *next += 1;
            if (target as usize) < count && !seen[target as usize] {
                seen[target as usize] = true;
                stack.push((target, 0));
            }
        } else {
            order.push(*node);
            stack.pop();
        }
    }
    order.reverse();
    Ok(order)
}

pub fn dominators(
    successors: &[Vec<u32>],
    predecessors: &[Vec<u32>],
    entry: u32,
    budget: &mut Budget,
) -> Result<DomTree, LimitHit> {
    dominators_from(successors, predecessors, entry, budget)
}

/// [`dominators`] over borrowed or inline edge lists.
pub(super) fn dominators_from<S: AsRef<[u32]>, P: AsRef<[u32]>>(
    successors: &[S],
    predecessors: &[P],
    entry: u32,
    budget: &mut Budget,
) -> Result<DomTree, LimitHit> {
    let count = successors.len();
    let rpo = reverse_postorder_by(count, |node| successors[node].as_ref(), entry, budget)?;
    let mut rpo_index = vec![NONE; count];
    for (position, &node) in rpo.iter().enumerate() {
        rpo_index[node as usize] = position as u32;
    }
    let mut idom = vec![NONE; count];
    if rpo.is_empty() {
        return Ok(DomTree {
            idom,
            rpo,
            rpo_index,
            child_start: vec![0; count + 1],
            child_list: Vec::new(),
        });
    }
    idom[entry as usize] = entry;
    let mut changed = true;
    let mut passes = 0;
    while changed {
        passes += 1;
        if passes > MAX_DOMINATOR_PASSES {
            return Err(budget.limit());
        }
        changed = false;
        for &node in &rpo[1..] {
            let mut best = NONE;
            for &pred in predecessors[node as usize].as_ref() {
                budget.spend(1)?;
                if idom[pred as usize] == NONE {
                    continue;
                }
                best = if best == NONE {
                    pred
                } else {
                    intersect(&idom, &rpo_index, pred, best, budget)?
                };
            }
            if best != NONE && idom[node as usize] != best {
                idom[node as usize] = best;
                changed = true;
            }
        }
    }
    // Count each parent's children, then place them in reverse postorder.
    let mut child_start = vec![0u32; count + 1];
    for &node in &rpo[1..] {
        child_start[idom[node as usize] as usize + 1] += 1;
    }
    for index in 1..=count {
        child_start[index] += child_start[index - 1];
    }
    let mut next = child_start.clone();
    let mut child_list = vec![0u32; rpo.len() - 1];
    for &node in &rpo[1..] {
        let slot = &mut next[idom[node as usize] as usize];
        child_list[*slot as usize] = node;
        *slot += 1;
    }
    Ok(DomTree {
        idom,
        rpo,
        rpo_index,
        child_start,
        child_list,
    })
}

fn intersect(
    idom: &[u32],
    rpo_index: &[u32],
    mut a: u32,
    mut b: u32,
    budget: &mut Budget,
) -> Result<u32, LimitHit> {
    while a != b {
        budget.spend(1)?;
        while rpo_index[a as usize] > rpo_index[b as usize] {
            a = idom[a as usize];
        }
        while rpo_index[b as usize] > rpo_index[a as usize] {
            b = idom[b as usize];
        }
    }
    Ok(a)
}

/// Dominance frontier of every node, each sorted by reverse postorder
/// position. The total size is capped.
pub fn frontiers(
    tree: &DomTree,
    predecessors: &[Vec<u32>],
    budget: &mut Budget,
) -> Result<Vec<Vec<u32>>, LimitHit> {
    frontiers_from(tree, predecessors, budget)
}

/// Build each frontier directly in the edge-list type used by its caller.
pub(super) fn frontiers_from<P, F>(
    tree: &DomTree,
    predecessors: &[P],
    budget: &mut Budget,
) -> Result<Vec<F>, LimitHit>
where
    P: AsRef<[u32]>,
    F: AsRef<[u32]> + Clone + Default + Extend<u32>,
{
    let mut result = vec![F::default(); predecessors.len()];
    let mut entries = 0usize;
    for &node in &tree.rpo {
        let preds = predecessors[node as usize].as_ref();
        let reachable = preds
            .iter()
            .filter(|&&pred| tree.idom[pred as usize] != NONE)
            .count();
        let is_entry = tree.idom[node as usize] == node;
        // The entry has an implicit edge from outside the function, so an
        // entry with one recorded predecessor is a join too.
        if reachable < 2 && !(is_entry && reachable == 1) {
            continue;
        }
        let stop = if is_entry {
            NONE
        } else {
            tree.idom[node as usize]
        };
        for &pred in preds {
            if tree.idom[pred as usize] == NONE {
                continue;
            }
            let mut runner = pred;
            while runner != stop {
                budget.spend(1)?;
                let frontier = &mut result[runner as usize];
                if frontier.as_ref().last() != Some(&node) {
                    entries += 1;
                    if entries > MAX_FRONTIER_ENTRIES {
                        return Err(budget.limit());
                    }
                    frontier.extend([node]);
                }
                if tree.idom[runner as usize] == runner {
                    break;
                }
                runner = tree.idom[runner as usize];
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::decompile::limits::WORK_BUDGET;

    pub(crate) fn predecessors(successors: &[Vec<u32>]) -> Vec<Vec<u32>> {
        let mut result = vec![Vec::new(); successors.len()];
        for (node, edges) in successors.iter().enumerate() {
            for &target in edges {
                if !result[target as usize].contains(&(node as u32)) {
                    result[target as usize].push(node as u32);
                }
            }
        }
        result
    }

    /// SplitMix64, so tests need no external generator.
    pub(crate) struct Rng(pub u64);

    impl Rng {
        pub(crate) fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        pub(crate) fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    pub(crate) fn random_graph(rng: &mut Rng, nodes: usize) -> Vec<Vec<u32>> {
        (0..nodes)
            .map(|_| {
                let mut edges = Vec::new();
                for _ in 0..rng.below(3) {
                    let target = rng.below(nodes as u64) as u32;
                    if !edges.contains(&target) {
                        edges.push(target);
                    }
                }
                edges
            })
            .collect()
    }

    /// The bounded walk up parent links that `Ancestry` replaces.
    fn ancestor_by_walk(parent: &[u32], a: u32, mut b: u32) -> bool {
        for _ in 0..=parent.len() {
            if a == b {
                return true;
            }
            let Some(&up) = parent.get(b as usize) else {
                return false;
            };
            if up == b {
                return false;
            }
            b = up;
        }
        false
    }

    #[test]
    fn ancestry_answers_as_the_walk_does_on_any_links() {
        // Trees, forests, links out of range and cycles alike.
        let mut rng = Rng(0x5eed_a11c);
        for round in 0..400 {
            let nodes = 1 + rng.below(24) as usize;
            let parent: Vec<u32> = (0..nodes)
                .map(|node| match rng.below(10) {
                    0 => node as u32,
                    1 => nodes as u32 + rng.below(3) as u32,
                    2 | 3 => rng.below(nodes as u64) as u32,
                    _ if node == 0 => 0,
                    _ => rng.below(node as u64) as u32,
                })
                .collect();
            let ancestry = Ancestry::new(parent.clone());
            for a in 0..nodes as u32 + 3 {
                for b in 0..nodes as u32 + 3 {
                    assert_eq!(
                        ancestry.is_ancestor(a, b),
                        ancestor_by_walk(&parent, a, b),
                        "round {round}: {a} over {b} with links {parent:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn ancestry_on_a_deep_chain_costs_its_size_not_its_depth_per_query() {
        let nodes = 4_096u32;
        let parent: Vec<u32> = (0..nodes).map(|node| node.saturating_sub(1)).collect();
        ANCESTRY_STEPS.with(|steps| steps.set(0));
        let ancestry = Ancestry::new(parent);
        for b in 0..nodes {
            assert!(ancestry.is_ancestor(0, b));
            assert!(!ancestry.is_ancestor(b + 1, b));
        }
        let steps = ANCESTRY_STEPS.with(|steps| steps.get());
        // One walk: the query on the node past the end.
        assert!(steps <= 5 * u64::from(nodes), "{steps} steps");
    }

    /// Nodes reachable from the entry without passing through `removed`.
    fn reachable_without(successors: &[Vec<u32>], removed: Option<u32>) -> Vec<bool> {
        let mut seen = vec![false; successors.len()];
        if removed == Some(0) {
            return seen;
        }
        let mut pending = vec![0u32];
        seen[0] = true;
        while let Some(node) = pending.pop() {
            for &target in &successors[node as usize] {
                if Some(target) != removed && !seen[target as usize] {
                    seen[target as usize] = true;
                    pending.push(target);
                }
            }
        }
        seen
    }

    /// `dominates[a][b]` straight from the definition: every path from the
    /// entry to `b` passes through `a`.
    fn dominance_by_definition(successors: &[Vec<u32>]) -> Vec<Vec<bool>> {
        let reachable = reachable_without(successors, None);
        (0..successors.len())
            .map(|a| {
                let without = reachable_without(successors, Some(a as u32));
                (0..successors.len())
                    .map(|b| reachable[a] && reachable[b] && (a == b || !without[b]))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn diamond_loop_and_unreachable_nodes_have_the_textbook_dominators() {
        // 0 -> 1 -> {2, 3} -> 4 -> 1, 4 -> 5; node 6 is unreachable.
        let successors = vec![
            vec![1],
            vec![2, 3],
            vec![4],
            vec![4],
            vec![1, 5],
            vec![],
            vec![5],
        ];
        let preds = predecessors(&successors);
        let mut budget = Budget::new(WORK_BUDGET);
        let tree = dominators(&successors, &preds, 0, &mut budget).unwrap();
        assert_eq!(tree.idom, [0, 0, 1, 1, 1, 4, NONE]);
        assert_eq!(tree.rpo[0], 0);
        assert_eq!(tree.rpo.len(), 6);
        assert!(tree.dominates(1, 5) && !tree.dominates(2, 4) && !tree.dominates(6, 5));
        let frontier = frontiers(&tree, &preds, &mut budget).unwrap();
        assert_eq!(frontier[2], [4]);
        assert_eq!(frontier[3], [4]);
        assert_eq!(frontier[4], [1]);
        assert_eq!(frontier[1], [1]);
        assert!(frontier[0].is_empty() && frontier[5].is_empty());
    }

    #[test]
    fn entry_with_a_backedge_is_in_the_frontier_of_its_loop() {
        // A single block that loops to itself: the entry joins the external
        // edge with its backedge.
        let successors = vec![vec![0]];
        let preds = predecessors(&successors);
        let mut budget = Budget::new(WORK_BUDGET);
        let tree = dominators(&successors, &preds, 0, &mut budget).unwrap();
        let frontier = frontiers(&tree, &preds, &mut budget).unwrap();
        assert_eq!(frontier[0], [0]);
    }

    #[test]
    fn random_graphs_match_dominance_and_frontiers_by_definition() {
        let mut rng = Rng(0x5eed_d0d0);
        for round in 0..400 {
            let nodes = 1 + rng.below(14) as usize;
            let successors = random_graph(&mut rng, nodes);
            let preds = predecessors(&successors);
            let mut budget = Budget::new(WORK_BUDGET);
            let tree = dominators(&successors, &preds, 0, &mut budget).unwrap();
            let expected = dominance_by_definition(&successors);
            for a in 0..nodes {
                for b in 0..nodes {
                    assert_eq!(
                        tree.dominates(a as u32, b as u32),
                        expected[a][b],
                        "round {round}: {a} dom {b} in {successors:?}"
                    );
                }
            }
            for node in 0..nodes {
                let idom = tree.idom[node];
                if !expected[0][node] {
                    assert_eq!(idom, NONE);
                    continue;
                }
                if node == 0 {
                    assert_eq!(idom, 0);
                    continue;
                }
                // The immediate dominator is the strict dominator that every
                // other strict dominator dominates.
                assert!(expected[idom as usize][node] && idom as usize != node);
                for other in 0..nodes {
                    if other != node && expected[other][node] {
                        assert!(expected[other][idom as usize]);
                    }
                }
            }
            // DF(x) = { y : x dominates a predecessor of y, and x does not
            // strictly dominate y }.
            let frontier = frontiers(&tree, &preds, &mut budget).unwrap();
            for x in 0..nodes {
                let mut expected_frontier: Vec<u32> = (0..nodes)
                    .filter(|&y| {
                        expected[0][y]
                            && preds[y].iter().any(|&p| expected[x][p as usize])
                            && !(expected[x][y] && x != y)
                    })
                    .map(|y| y as u32)
                    .collect();
                let mut actual = frontier[x].clone();
                actual.sort_unstable();
                expected_frontier.sort_unstable();
                assert_eq!(
                    actual, expected_frontier,
                    "round {round}: DF({x}) in {successors:?}"
                );
            }
        }
    }

    #[test]
    fn exhausted_budget_is_reported_instead_of_looping() {
        let successors = vec![vec![1], vec![2], vec![0]];
        let preds = predecessors(&successors);
        let mut budget = Budget::new(2);
        assert!(dominators(&successors, &preds, 0, &mut budget).is_err());
    }
}
