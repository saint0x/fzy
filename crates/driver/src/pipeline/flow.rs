use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) enum BackendKind {
    Llvm,
    Cranelift,
}

pub(super) type CfgBlockId = usize;

#[derive(Debug, Clone)]
pub(super) struct ControlFlowCfg {
    pub(super) entry: CfgBlockId,
    pub(super) blocks: Vec<ControlFlowBlock>,
    pub(super) loops: Vec<ControlFlowLoop>,
}

#[derive(Debug, Clone)]
pub(super) struct ControlFlowLoop {
    pub(super) id: usize,
    pub(super) break_target: CfgBlockId,
    pub(super) continue_target: CfgBlockId,
}

#[derive(Debug, Clone)]
pub(super) struct ControlFlowBlock {
    pub(super) stmts: Vec<ast::Stmt>,
    pub(super) terminator: ControlFlowTerminator,
}

#[derive(Debug, Clone)]
pub(super) enum ControlFlowTerminator {
    Return(Option<ast::Expr>),
    Jump {
        target: CfgBlockId,
        edge: ControlFlowEdge,
    },
    Branch {
        condition: ast::Expr,
        then_target: CfgBlockId,
        else_target: CfgBlockId,
    },
    Switch {
        scrutinee: ast::Expr,
        cases: Vec<(i32, CfgBlockId)>,
        default_target: CfgBlockId,
    },
    Unreachable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ControlFlowEdge {
    Normal,
    LoopBack { loop_id: usize },
    Break { loop_id: usize },
    Continue { loop_id: usize },
}

impl ControlFlowCfg {
    /// Compute the local names whose current values must survive each block edge.
    /// This is backend-neutral ownership data: both native emitters use the same
    /// result when checkpointing aggregate frames on branches and loop backedges.
    pub(super) fn live_out_names(&self) -> Vec<HashSet<String>> {
        let mut block_uses = Vec::with_capacity(self.blocks.len());
        let mut block_defs = Vec::with_capacity(self.blocks.len());
        for block in &self.blocks {
            let mut uses = HashSet::new();
            let mut defs = HashSet::new();
            for stmt in &block.stmts {
                for name in stmt_read_names(stmt) {
                    if !defs.contains(&name) {
                        uses.insert(name);
                    }
                }
                stmt_defined_names(stmt, &mut defs);
            }
            for name in terminator_read_names(&block.terminator) {
                if !defs.contains(&name) {
                    uses.insert(name);
                }
            }
            block_uses.push(uses);
            block_defs.push(defs);
        }

        let mut live_in = vec![HashSet::new(); self.blocks.len()];
        let mut live_out = vec![HashSet::new(); self.blocks.len()];
        loop {
            let mut changed = false;
            for block_id in (0..self.blocks.len()).rev() {
                let mut next_out = HashSet::new();
                for successor in self.successors(block_id) {
                    next_out.extend(live_in[successor].iter().cloned());
                }
                let mut next_in = block_uses[block_id].clone();
                next_in.extend(
                    next_out
                        .iter()
                        .filter(|name| !block_defs[block_id].contains(*name))
                        .cloned(),
                );
                if next_out != live_out[block_id] || next_in != live_in[block_id] {
                    live_out[block_id] = next_out;
                    live_in[block_id] = next_in;
                    changed = true;
                }
            }
            if !changed {
                return live_out;
            }
        }
    }

    fn successors(&self, block_id: CfgBlockId) -> Vec<CfgBlockId> {
        match &self.blocks[block_id].terminator {
            ControlFlowTerminator::Return(_) | ControlFlowTerminator::Unreachable => Vec::new(),
            ControlFlowTerminator::Jump { target, .. } => vec![*target],
            ControlFlowTerminator::Branch {
                then_target,
                else_target,
                ..
            } => vec![*then_target, *else_target],
            ControlFlowTerminator::Switch {
                cases,
                default_target,
                ..
            } => cases
                .iter()
                .map(|(_, target)| *target)
                .chain(std::iter::once(*default_target))
                .collect(),
        }
    }
}

#[derive(Default)]
struct IdentifierUseCollector {
    names: HashSet<String>,
}

impl AstVisitor for IdentifierUseCollector {
    fn visit_expr(&mut self, expr: &ast::Expr) {
        match expr {
            ast::Expr::Ident(name) => {
                self.names.insert(name.clone());
            }
            ast::Expr::Closure { params, body, .. } => {
                let mut nested = IdentifierUseCollector::default();
                nested.visit_expr(body);
                for param in params {
                    nested.names.remove(&param.name);
                }
                self.names.extend(nested.names);
            }
            ast::Expr::Match { scrutinee, arms } => {
                self.visit_expr(scrutinee);
                for arm in arms {
                    let mut nested = IdentifierUseCollector::default();
                    if let Some(guard) = &arm.guard {
                        nested.visit_expr(guard);
                    }
                    nested.visit_expr(&arm.value);
                    let mut bindings = Vec::new();
                    arm.pattern.bound_names(&mut bindings);
                    for binding in bindings {
                        nested.names.remove(&binding);
                    }
                    self.names.extend(nested.names);
                }
            }
            ast::Expr::UnsafeBlock { body, .. }
            | ast::Expr::While { body, .. }
            | ast::Expr::Loop { body } => {
                self.names.extend(sequence_free_reads(body));
                if let ast::Expr::While { condition, .. } = expr {
                    self.visit_expr(condition);
                }
            }
            ast::Expr::ForIn {
                binding,
                iterable,
                body,
            } => {
                self.visit_expr(iterable);
                let mut nested = sequence_free_reads(body);
                nested.remove(binding);
                self.names.extend(nested);
            }
            ast::Expr::For {
                init,
                condition,
                step,
                body,
            } => {
                let mut nested_stmts = Vec::new();
                if let Some(init) = init {
                    nested_stmts.push((**init).clone());
                }
                nested_stmts.extend(body.iter().cloned());
                if let Some(step) = step {
                    nested_stmts.push((**step).clone());
                }
                self.names.extend(sequence_free_reads(&nested_stmts));
                if let Some(condition) = condition {
                    self.visit_expr(condition);
                }
            }
            _ => ast::walk_expr(self, expr),
        }
    }
}

fn expr_read_names(expr: &ast::Expr) -> HashSet<String> {
    let mut collector = IdentifierUseCollector::default();
    collector.visit_expr(expr);
    collector.names
}

fn sequence_free_reads(stmts: &[ast::Stmt]) -> HashSet<String> {
    let mut reads = HashSet::new();
    let mut defs = HashSet::new();
    for stmt in stmts {
        reads.extend(
            stmt_read_names(stmt)
                .into_iter()
                .filter(|name| !defs.contains(name)),
        );
        stmt_defined_names(stmt, &mut defs);
    }
    reads
}

fn stmt_read_names(stmt: &ast::Stmt) -> HashSet<String> {
    let mut reads = HashSet::new();
    match stmt {
        ast::Stmt::Let { value, .. }
        | ast::Stmt::LetPattern { value, .. }
        | ast::Stmt::Defer(value)
        | ast::Stmt::Requires(value)
        | ast::Stmt::Ensures(value)
        | ast::Stmt::Expr(value) => reads.extend(expr_read_names(value)),
        ast::Stmt::Assign { target, value } => {
            reads.extend(expr_read_names(value));
            if target.contains('.') || target.contains('[') {
                reads.insert(target_root_name(target).to_string());
            }
        }
        ast::Stmt::CompoundAssign { target, value, .. } => {
            reads.insert(target_root_name(target).to_string());
            reads.extend(expr_read_names(value));
        }
        ast::Stmt::If {
            condition,
            then_body,
            else_body,
        } => {
            reads.extend(expr_read_names(condition));
            reads.extend(sequence_free_reads(then_body));
            reads.extend(sequence_free_reads(else_body));
        }
        ast::Stmt::While { condition, body } => {
            reads.extend(expr_read_names(condition));
            reads.extend(sequence_free_reads(body));
        }
        ast::Stmt::For {
            init,
            condition,
            step,
            body,
        } => {
            let mut nested = Vec::new();
            if let Some(init) = init {
                nested.push((**init).clone());
            }
            nested.extend(body.iter().cloned());
            if let Some(step) = step {
                nested.push((**step).clone());
            }
            reads.extend(sequence_free_reads(&nested));
            if let Some(condition) = condition {
                reads.extend(expr_read_names(condition));
            }
        }
        ast::Stmt::ForIn {
            binding,
            iterable,
            body,
        } => {
            reads.extend(expr_read_names(iterable));
            let mut nested = sequence_free_reads(body);
            nested.remove(binding);
            reads.extend(nested);
        }
        ast::Stmt::Loop { body } => reads.extend(sequence_free_reads(body)),
        ast::Stmt::Break(value) | ast::Stmt::Return(value) => {
            if let Some(value) = value {
                reads.extend(expr_read_names(value));
            }
        }
        ast::Stmt::Match { scrutinee, arms } => {
            reads.extend(expr_read_names(scrutinee));
            for arm in arms {
                let mut nested = HashSet::new();
                if let Some(guard) = &arm.guard {
                    nested.extend(expr_read_names(guard));
                }
                nested.extend(expr_read_names(&arm.value));
                let mut bindings = Vec::new();
                arm.pattern.bound_names(&mut bindings);
                for binding in bindings {
                    nested.remove(&binding);
                }
                reads.extend(nested);
            }
        }
        ast::Stmt::Continue => {}
    }
    reads
}

fn stmt_defined_names(stmt: &ast::Stmt, defs: &mut HashSet<String>) {
    match stmt {
        ast::Stmt::Let { name, .. } => {
            defs.insert(name.clone());
        }
        ast::Stmt::LetPattern { pattern, .. } => {
            let mut bindings = Vec::new();
            pattern.bound_names(&mut bindings);
            defs.extend(bindings);
        }
        ast::Stmt::Assign { target, .. } | ast::Stmt::CompoundAssign { target, .. } => {
            defs.insert(target_root_name(target).to_string());
        }
        _ => {}
    }
}

fn target_root_name(target: &str) -> &str {
    target.split(['.', '[']).next().unwrap_or(target)
}

fn terminator_read_names(terminator: &ControlFlowTerminator) -> HashSet<String> {
    match terminator {
        ControlFlowTerminator::Return(Some(expr))
        | ControlFlowTerminator::Branch {
            condition: expr, ..
        }
        | ControlFlowTerminator::Switch {
            scrutinee: expr, ..
        } => expr_read_names(expr),
        ControlFlowTerminator::Return(None)
        | ControlFlowTerminator::Jump { .. }
        | ControlFlowTerminator::Unreachable => HashSet::new(),
    }
}

#[derive(Clone, Copy)]
pub(super) struct ActiveLoop {
    pub(super) id: usize,
    pub(super) break_target: CfgBlockId,
    pub(super) continue_target: CfgBlockId,
    pub(super) defer_base: usize,
}

#[derive(Clone)]
pub(super) struct CfgBuildBlock {
    pub(super) stmts: Vec<ast::Stmt>,
    pub(super) terminator: Option<ControlFlowTerminator>,
}

pub(super) struct ControlFlowBuilder {
    blocks: Vec<CfgBuildBlock>,
    loops: Vec<ControlFlowLoop>,
    active_loops: Vec<ActiveLoop>,
    active_defers: Vec<ast::Expr>,
    next_loop_id: usize,
    next_temp: usize,
    variant_tags: HashMap<String, i32>,
    pattern_source_functions: HashMap<String, PatternSourceFunction>,
    known_pattern_values: HashMap<String, ast::Expr>,
}

#[path = "flow/build.rs"]
mod build;
#[path = "flow/pattern.rs"]
mod pattern;
#[path = "flow/verify.rs"]
mod verify;

pub(super) use self::build::*;
pub(super) use self::pattern::*;
pub(super) use self::verify::*;
