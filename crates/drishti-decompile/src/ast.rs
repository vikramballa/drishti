//! The C statement tree the structurer builds and the printer prints.

use crate::expr::E;

/// A statement. `at` lists the machine addresses it came from (for the
/// printer's `line_map`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    Assign {
        lhs: E,
        rhs: E,
        at: Vec<u64>,
    },
    Expr {
        e: E,
        at: Vec<u64>,
    },
    If {
        cond: E,
        then: Vec<Stmt>,
        els: Vec<Stmt>,
        at: Vec<u64>,
    },
    /// `while (1) { body }`.
    Loop {
        body: Vec<Stmt>,
        at: Vec<u64>,
    },
    While {
        cond: E,
        body: Vec<Stmt>,
        at: Vec<u64>,
    },
    DoWhile {
        body: Vec<Stmt>,
        cond: E,
        at: Vec<u64>,
    },
    /// `switch (on) { case …: … }` recovered from a jump table. `break`
    /// inside a case leaves the switch; `default` is absent when the
    /// out-of-range path simply continues after the switch.
    Switch {
        on: E,
        cases: Vec<Case>,
        default: Option<Vec<Stmt>>,
        at: Vec<u64>,
    },
    Break,
    Continue,
    /// `goto` the block with this index.
    Goto(usize),
    /// A computed jump (jump table) to one of these blocks.
    GotoTable(Vec<usize>),
    /// The start of a block (printed only when something jumps to it).
    Label(usize),
    Return {
        e: Option<E>,
        at: Vec<u64>,
    },
    Comment(String),
    /// Control never gets here (after a call that does not return). Prints
    /// nothing; lets the cleanup treat the statement before it as a jump.
    Unreachable,
}

/// One arm of a `switch`: every label that reaches the same code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub labels: Vec<i64>,
    pub body: Vec<Stmt>,
}

impl Stmt {
    /// Control never falls through this statement.
    pub fn is_jump(&self) -> bool {
        matches!(
            self,
            Stmt::Break
                | Stmt::Continue
                | Stmt::Goto(_)
                | Stmt::GotoTable(_)
                | Stmt::Return { .. }
                | Stmt::Unreachable
        )
    }
}

/// Does a statement list end in a jump (so control never falls out of it)?
pub fn ends_in_jump(v: &[Stmt]) -> bool {
    match v
        .iter()
        .rev()
        .find(|s| !matches!(s, Stmt::Label(_) | Stmt::Comment(_)))
    {
        Some(Stmt::If { then, els, .. }) => {
            !els.is_empty() && ends_in_jump(then) && ends_in_jump(els)
        }
        Some(s) => s.is_jump(),
        None => false,
    }
}
