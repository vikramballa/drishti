//! `drishti-decompile` — Drishti's own decompiler (spec §7.6, milestone B7).
//!
//! Machine code → C, in-process, with no Java or Python:
//!
//! ```text
//!   Cfg::build            basic blocks lifted to IR      (drishti-analysis)
//!   prep::prepare         calls / returns / sub-registers made explicit
//!   SsaFn::build          SSA (Cytron), copy + constant propagation, DCE
//!   build::Builder        expressions inlined, flags folded into comparisons,
//!                         terminators, out of SSA (φ webs → variables)
//!   types::infer          type recovery v1 (B6): prototypes, memory use, signs
//!   switch::recover       jump tables → case tables (bounds check = default)
//!   structure::structure  if / while / do-while / switch / break / continue / goto
//!   print::Printer        C text + line_map (line → machine addresses)
//! ```
//!
//! Works on AArch64 (AAPCS64) and x86-64 (System V, Windows x64), on Mach-O,
//! ELF and PE. Every function produces output: control flow the structurer
//! cannot express becomes `goto`, unknown operations become `__name(…)`.
#![forbid(unsafe_code)]

pub mod ast;
pub mod build;
pub mod expr;
pub mod prep;
pub mod print;
pub mod structure;
pub mod switch;
pub mod types;

use drishti_analysis::abi::AbiCtx;
use drishti_analysis::{Cfg, Dom, passes, ssa};
use drishti_disasm::analyze::Analysis;
use drishti_loader::Image;
use serde::Serialize;

/// One decompiled function.
#[derive(Debug, Clone, Serialize)]
pub struct Output {
    pub name: String,
    pub entry: u64,
    /// The C prototype (`int dense(int a1)`).
    pub signature: String,
    pub code: String,
    /// `(line, addresses)`: 1-based output line → machine addresses.
    pub line_map: Vec<(u32, Vec<u64>)>,
    pub variables: Vec<Variable>,
    pub warnings: Vec<String>,
    pub metrics: Metrics,
}

#[derive(Debug, Clone, Serialize)]
pub struct Variable {
    pub name: String,
    pub ty: String,
    pub storage: String,
}

/// Readability metrics (spec §7.6).
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Metrics {
    pub lines: usize,
    pub gotos: usize,
    pub casts: usize,
    pub variables: usize,
    pub blocks: usize,
}

/// Decompiles functions of one image (shares the signature memo).
pub struct Decompiler<'a> {
    img: &'a Image,
    analysis: &'a Analysis,
    ctx: AbiCtx<'a>,
    ret_widths: std::collections::HashMap<u64, u16>,
    arities: std::collections::HashMap<u64, Option<usize>>,
}

/// Functions larger than this are refused (time and memory bound).
pub const MAX_INSNS: u32 = 20_000;

impl<'a> Decompiler<'a> {
    /// `None` when the architecture has no lifter / calling convention.
    pub fn new(img: &'a Image, analysis: &'a Analysis) -> Option<Self> {
        Some(Decompiler {
            img,
            analysis,
            ctx: AbiCtx::new(img, analysis)?,
            ret_widths: std::collections::HashMap::new(),
            arities: std::collections::HashMap::new(),
        })
    }

    /// Decompile the function at `entry`.
    pub fn function(&mut self, entry: u64) -> Result<Output, String> {
        let func = self
            .analysis
            .function_at(entry)
            .ok_or_else(|| format!("no function starts at {entry:#x}"))?;
        if func.insns > MAX_INSNS {
            return Err(format!(
                "function at {entry:#x} has {} instructions (limit {MAX_INSNS})",
                func.insns
            ));
        }
        let timing = std::env::var("DRISHTI_DECOMPILE_DEBUG").is_ok_and(|v| v == "time");
        let mut t0 = std::time::Instant::now();
        let mut mark = |what: &str| {
            if timing {
                eprintln!(
                    "  {what:<10} {:>8.2} ms",
                    t0.elapsed().as_secs_f64() * 1000.0
                );
                t0 = std::time::Instant::now();
            }
        };
        let (abi, _frame, sig) = self
            .ctx
            .analyze(entry)
            .ok_or_else(|| format!("cannot lift the function at {entry:#x}"))?;
        mark("abi");
        let mut cfg = Cfg::build(self.img, self.analysis, entry)
            .ok_or_else(|| format!("cannot build the CFG at {entry:#x}"))?;
        mark("cfg");
        let mut env = prep::Env {
            img: self.img,
            analysis: self.analysis,
            abi,
            ctx: &mut self.ctx,
            returns: prep::callers_use_result(self.img, self.analysis, abi, entry)
                .unwrap_or(sig.returns),
            ret_widths: &mut self.ret_widths,
            arities: &mut self.arities,
        };
        let calls = prep::prepare(&mut cfg, &mut env);
        mark("prep");
        let dom = Dom::compute(&cfg);
        let name = prep::callee_name(self.img, self.analysis, entry);
        let mut f = ssa::SsaFn::build(&name, &cfg, &dom);
        mark("ssa");
        passes::copy_prop(&mut f);
        passes::const_prop(&mut f);
        passes::dce(&mut f);
        mark("passes");
        if std::env::var("DRISHTI_DECOMPILE_DEBUG").is_ok_and(|v| v != "time") {
            eprintln!("{}", f.text());
        }
        let mut warnings: Vec<String> = ssa::verify(&f).into_iter().take(5).collect();
        let mut body = build::Builder {
            f: &f,
            dom: &dom,
            abi,
            calls: &calls,
            params: sig.params,
        }
        .run();
        switch::recover(&mut body, &f, self.img);
        mark("build");
        let img = self.img;
        let types = types::infer(&body, &calls, &|va| print::c_string(img, va).is_some());
        mark("types");
        let call_targets: Vec<Option<u64>> = calls.iter().map(|c| c.target).collect();
        let ast = structure::structure(&mut body, &f, &dom, &call_targets);
        mark("structure");
        let printed = print::Printer::new(
            self.img,
            self.analysis,
            &body,
            &types,
            &calls,
            name.clone(),
            entry,
        )
        .function(&ast);
        mark("print");
        let signature = printed.code.lines().nth(1).unwrap_or_default().to_string();
        let mut variables = Vec::new();
        for (i, v) in body.vars.iter().enumerate() {
            let storage = match v.kind {
                build::VarKind::Param(k) => abi
                    .arg_names()
                    .get(k)
                    .map_or("stack".to_string(), |r| r.to_string()),
                build::VarKind::Unaff => "register".into(),
                build::VarKind::Local => "register".into(),
            };
            variables.push(Variable {
                name: v.name.clone(),
                ty: types.var.get(i).cloned().unwrap_or_default(),
                storage,
            });
        }
        for (o, s) in &types.slots {
            variables.push(Variable {
                name: if *o < 0 {
                    format!("local_{:x}", -o)
                } else {
                    format!("stack_{o:x}")
                },
                ty: if s.addr_taken {
                    format!("char[{}]", s.size)
                } else {
                    s.ty.clone()
                },
                storage: format!("stack {o:+}"),
            });
        }
        if printed.gotos > 0 {
            warnings.push(format!(
                "{} goto(s): control flow not fully structured",
                printed.gotos
            ));
        }
        Ok(Output {
            name,
            entry,
            signature,
            line_map: printed.line_map,
            metrics: Metrics {
                lines: printed.lines,
                gotos: printed.gotos,
                casts: printed.casts,
                variables: variables.len(),
                blocks: f.blocks.len(),
            },
            code: printed.code,
            variables,
            warnings,
        })
    }
}

/// Decompile one function (convenience wrapper).
pub fn decompile(img: &Image, analysis: &Analysis, entry: u64) -> Result<Output, String> {
    Decompiler::new(img, analysis)
        .ok_or_else(|| "no lifter for this architecture (AArch64 and x86-64 only)".to_string())?
        .function(entry)
}

/// The schema form (`drishti_model::Decompilation`, engine `core`).
pub fn to_model(o: &Output) -> drishti_model::Decompilation {
    drishti_model::Decompilation {
        engine: drishti_model::EngineId::Core,
        language: drishti_model::Language::C,
        code: o.code.clone(),
        line_map: o
            .line_map
            .iter()
            .map(|(l, a)| drishti_model::LineMap {
                line: *l,
                addrs: a.iter().map(|x| drishti_model::Addr(*x)).collect(),
            })
            .collect(),
        variables: o
            .variables
            .iter()
            .map(|v| drishti_model::Variable {
                name: v.name.clone(),
                r#type: Some(v.ty.clone()),
                storage: Some(v.storage.clone()),
            })
            .collect(),
        warnings: o.warnings.clone(),
    }
}
