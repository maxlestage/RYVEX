//! The blocks where a value in memory is best in a register.
//!
//! Each block of a region gives what its reads there are worth; each way into
//! the blocks chosen, from one that is not, costs a load. What is chosen, of
//! all the parts of the region, gives the most: a minimum cut of a graph,
//! where a block on the side of the source has the register, one on the other
//! side loses its reads, and an edge from a block to its predecessor is cut
//! where the value is loaded between the two.

use std::collections::VecDeque;

/// A capacity that nothing cuts.
pub const NEVER: u64 = 1 << 60;

/// A graph of blocks, by their number from 0.
#[derive(Default)]
pub struct Cut {
    /// The edges, each followed by the one back: where it goes, and what it
    /// still lets pass.
    to: Vec<(u32, u64)>,
    /// The edges of each node.
    of: Vec<Vec<u32>>,
    /// Those of the search.
    level: Vec<u32>,
    next: Vec<u32>,
}

const SOURCE: usize = 0;
const SINK: usize = 1;

/// The node of a block, and the one of the loads where it starts.
fn node(b: usize) -> usize {
    2 + 2 * b
}

impl Cut {
    /// A graph of `blocks` blocks, without an edge.
    pub fn new(blocks: usize) -> Cut {
        Cut { of: vec![vec![]; 2 + 2 * blocks], ..Cut::default() }
    }

    fn edge(&mut self, a: usize, b: usize, most: u64) {
        let at = self.to.len() as u32;
        self.to.extend([(b as u32, most), (a as u32, 0)]);
        self.of[a].push(at);
        self.of[b].push(at + 1);
    }

    /// What the register is worth in the block `b`.
    pub fn worth(&mut self, b: usize, worth: u64) {
        self.edge(SOURCE, node(b), worth);
    }

    /// A load where the block `b` starts, unless its predecessors all have
    /// the register ([`Cut::from`]), costs `load`.
    pub fn start(&mut self, b: usize, load: u64) {
        self.edge(node(b), node(b) + 1, load);
    }

    /// The block `b` goes on from `u`, or from one that never has the
    /// register: a load at the end of `u` costs `load`, [`NEVER`] where there
    /// can be none.
    pub fn from(&mut self, b: usize, u: Option<usize>, load: u64) {
        self.edge(node(b) + 1, u.map_or(SINK, node), load);
    }

    /// The size of the graph, for a bound on the work.
    pub fn size(&self) -> usize {
        self.of.len() + self.to.len()
    }

    /// Whether the register is for each of the blocks: as few of them as give
    /// the most.
    pub fn chosen(mut self) -> Vec<bool> {
        while self.levels() {
            self.next = vec![0; self.of.len()];
            while self.path() {}
        }
        (0..self.of.len() / 2 - 1).map(|b| self.level[node(b)] != u32::MAX).collect()
    }

    /// The distance of each node from the source by edges that let something
    /// pass; whether the sink has one.
    fn levels(&mut self) -> bool {
        self.level = vec![u32::MAX; self.of.len()];
        self.level[SOURCE] = 0;
        let mut todo = VecDeque::from([SOURCE]);
        while let Some(a) = todo.pop_front() {
            for &e in &self.of[a] {
                let (b, left) = self.to[e as usize];
                if left > 0 && self.level[b as usize] == u32::MAX {
                    self.level[b as usize] = self.level[a] + 1;
                    todo.push_back(b as usize);
                }
            }
        }
        self.level[SINK] != u32::MAX
    }

    /// Lets as much as one of the shortest ways from the source to the sink
    /// does pass by it; whether there was one.
    fn path(&mut self) -> bool {
        let mut way: Vec<u32> = vec![];
        let mut at = SOURCE;
        while at != SINK {
            let Some(&e) = self.of[at].get(self.next[at] as usize) else {
                // Nothing passes by here any more.
                let Some(e) = way.pop() else { return false };
                at = self.to[e as usize ^ 1].0 as usize;
                self.next[at] += 1;
                continue;
            };
            let (b, left) = self.to[e as usize];
            if left > 0 && self.level[b as usize] == self.level[at] + 1 {
                way.push(e);
                at = b as usize;
            } else {
                self.next[at] += 1;
            }
        }
        let most = way.iter().map(|&e| self.to[e as usize].1).min().unwrap_or(0);
        for e in way {
            self.to[e as usize].1 -= most;
            self.to[e as usize ^ 1].1 += most;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain of blocks from one that has no register: 0 is worth 10 and
    /// starts by a load of 4; 1 is worth nothing, and 2 is worth 3.
    fn chain(third: u64, alone: bool) -> Vec<bool> {
        let mut cut = Cut::new(3);
        for (b, worth) in [(0, 10), (2, third)] {
            cut.worth(b, worth);
        }
        (0..3).for_each(|b| cut.start(b, 4));
        cut.from(0, None, if alone { 1 } else { NEVER });
        cut.from(1, Some(0), NEVER);
        cut.from(2, Some(1), NEVER);
        cut.chosen()
    }

    #[test]
    fn the_blocks_that_give_the_most() {
        assert_eq!(chain(3, false), [true, true, true]);
        assert_eq!(chain(0, false), [true, false, false]);
        // A part that costs more than it gives, beside one that does not:
        // through a block of a loop that would be loaded at each turn.
        let mut cut = Cut::new(4);
        cut.worth(0, 10);
        cut.worth(3, 5);
        for (b, load) in [(0, 6), (1, 100), (2, 100), (3, 1)] {
            cut.start(b, load);
        }
        cut.from(0, None, NEVER);
        cut.from(1, Some(0), NEVER);
        cut.from(1, None, NEVER);
        cut.from(2, Some(1), NEVER);
        cut.from(3, Some(2), NEVER);
        assert_eq!(cut.chosen(), [true, false, false, true]);
        // Worth less than its load, but where the block before may do it.
        let one = |end| {
            let mut cut = Cut::new(1);
            cut.worth(0, 3);
            cut.start(0, 4);
            cut.from(0, None, end);
            cut.chosen()
        };
        assert_eq!((one(NEVER), one(2)), (vec![false], vec![true]));
    }
}
