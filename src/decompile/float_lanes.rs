//! What a floating-point register holds where paths meet (semantic profile
//! bit 60).
//!
//! A loop that skips some of its rounds joins its sum twice: at its head, and
//! where the skipped round meets the others. Each of the two joins takes the
//! other. A walk that steps over nothing but a join's own value goes round
//! between them, up to its limit, and says that the register holds a vector:
//! the return then showed what the integer register was left with, and the
//! additions, which nothing read any more, were gone.
//!
//! Joins that lead into each other hold one value. So only what comes into
//! such a group from outside counts, and every join is looked at once. Such a
//! value can be made from one of the joins, as `s = -s` in a loop is: it is
//! asked with the lane the other values give, and the answer has to bear that
//! out.

use smallvec::SmallVec;

use super::calls::{FloatLane, own_lane};
use super::hir::{Function, Op, ValueId};

/// The joins and other values of one group.
const MAX_GROUP: usize = 64;
/// All values one question looks at.
const MAX_VALUES: usize = 256;
/// The values between one group and another inside it, as many as
/// `calls::written_lane` follows.
const MAX_DEPTH: u8 = 4;
/// How often the lane of a group is taken for granted and asked again.
const MAX_ROUNDS: usize = 4;

type Values = SmallVec<[ValueId; 8]>;

/// The joins that `value`, a join, leads back to, itself first, and the values
/// that come into them from outside. `None` for more than [`MAX_GROUP`].
fn group(function: &Function, value: ValueId) -> Option<(Values, Values)> {
    let (mut joins, mut entering): (Values, Values) = (smallvec::smallvec![value], Values::new());
    let mut next = 0;
    while let Some(&join) = joins.get(next) {
        next += 1;
        let Op::Phi { inputs, .. } = &function.value(join).op else {
            continue;
        };
        for &(_, input) in inputs {
            let list = match function.value(input).op {
                Op::Phi { .. } => &mut joins,
                _ => &mut entering,
            };
            if !list.contains(&input) {
                list.push(input);
            }
        }
        if joins.len() + entering.len() > MAX_GROUP {
            return None;
        }
    }
    Some((joins, entering))
}

/// `calls::written_lane` of a join. A path that hands the register on whole
/// says nothing against the lane another one wrote; two different lanes leave
/// a register; a vector on any path leaves nothing.
pub(super) fn joined_lane(function: &Function, value: ValueId) -> Option<FloatLane> {
    let mut walk = Walk {
        function,
        assumed: SmallVec::new(),
        asked: false,
        open: false,
        left: MAX_VALUES,
    };
    walk.lane(value, 0)
}

struct Walk<'a> {
    function: &'a Function,
    /// The joins whose lane is being worked out, with what is taken for it.
    assumed: SmallVec<[(ValueId, Option<FloatLane>); 16]>,
    /// One of them was asked.
    asked: bool,
    /// One of them was asked of which nothing is known yet.
    open: bool,
    left: usize,
}

impl Walk<'_> {
    fn lane(&mut self, value: ValueId, depth: u8) -> Option<FloatLane> {
        self.left = self.left.checked_sub(1)?;
        let function = self.function;
        if !matches!(function.value(value).op, Op::Phi { .. }) {
            return own_lane(function, value, depth < MAX_DEPTH, &mut |value| {
                self.lane(value, depth + 1)
            });
        }
        if let Some(&(_, lane)) = self.assumed.iter().find(|(join, _)| *join == value) {
            self.asked = true;
            self.open |= lane.is_none();
            return lane;
        }
        if depth >= MAX_DEPTH {
            return None;
        }
        let (joins, entering) = group(function, value)?;
        let before = self.assumed.len();
        self.assumed.extend(joins.iter().map(|&join| (join, None)));
        let lane = self.settled(&entering, before, depth);
        self.assumed.truncate(before);
        lane
    }

    /// The lane that the values `entering` a group give, those made from the
    /// group itself included. The joins of the group stand in
    /// [`Self::assumed`] from `first` on.
    fn settled(&mut self, entering: &[ValueId], first: usize, depth: u8) -> Option<FloatLane> {
        let mut lane = None;
        for _ in 0..MAX_ROUNDS {
            let (mut next, mut mixed) = (None, false);
            let asked = std::mem::take(&mut self.asked);
            for &value in entering {
                let open = std::mem::take(&mut self.open);
                let here = self.lane(value, depth + 1);
                let unknown = std::mem::replace(&mut self.open, open);
                let Some(here) = here else {
                    if unknown && self.left > 0 {
                        continue;
                    }
                    return None;
                };
                next = Some(match next {
                    None | Some(FloatLane::Register) => here,
                    Some(known) if here == FloatLane::Register || here == known => known,
                    Some(known) => {
                        mixed = true;
                        known
                    }
                });
            }
            if mixed {
                next = Some(FloatLane::Register);
            }
            let again = std::mem::replace(&mut self.asked, asked);
            self.asked |= again;
            if !again {
                return next;
            }
            if next == lane {
                // Nothing but the joins themselves, or one further out of
                // which nothing is known yet.
                self.open |= next.is_none();
                return next;
            }
            lane = next;
            for (_, assumed) in &mut self.assumed[first..] {
                *assumed = lane;
            }
        }
        None
    }
}

/// `emit::arm32_d0_lane` of a join: the lane of all values that come into the
/// group, and nothing where they differ or one of them has none.
pub(super) fn joined_d0_lane(
    function: &Function,
    value: ValueId,
    lane: impl Fn(ValueId) -> Option<FloatLane>,
) -> Option<FloatLane> {
    let (_, entering) = group(function, value)?;
    let mut lanes = entering.iter().map(|&value| lane(value));
    let first = lanes.next()??;
    lanes.all(|lane| lane == Some(first)).then_some(first)
}

#[cfg(test)]
#[path = "float_lanes_tests.rs"]
mod tests;
