mod core_modules;
pub use core_modules::{core_module_binding, CoreModuleBinding, CORE_MODULE_BINDINGS};

#[derive(Debug, Clone, Default)]
pub struct Module {
    pub name: String,
    pub items: Vec<Item>,
    pub modules: Vec<String>,
    pub imports: Vec<Import>,
    pub capabilities: Vec<String>,
    pub host_syscall_sites: usize,
    pub unsafe_sites: usize,
    pub unsafe_reasoned_sites: usize,
    pub reference_sites: usize,
    pub alloc_sites: usize,
    pub free_sites: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    pub path: Vec<String>,
    pub alias: Option<String>,
    pub is_pub: bool,
    pub wildcard: bool,
}

#[derive(Debug, Clone)]
pub enum Item {
    Function(Function),
    Const(ConstItem),
    Static(StaticItem),
    TypeAlias(TypeAlias),
    NewType(NewType),
    Struct(Struct),
    Enum(Enum),
    Trait(Trait),
    Impl(Impl),
    Test(TestBlock),
}

pub fn is_repr_c(repr: Option<&str>) -> bool {
    let Some(repr) = repr else {
        return false;
    };
    let mut components = repr
        .split(',')
        .map(str::trim)
        .filter(|component| !component.is_empty());
    components
        .next()
        .is_some_and(|component| component.eq_ignore_ascii_case("c"))
        && components.next().is_none()
}

pub fn is_repr_c_field_type(ty: &Type) -> bool {
    match ty {
        Type::Bool | Type::Char | Type::ISize | Type::USize | Type::Ptr { .. } => true,
        Type::Int { bits, .. } => matches!(bits, 8 | 16 | 32 | 64 | 128),
        Type::Float { bits } => matches!(bits, 32 | 64),
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub struct TypeAlias {
    pub name: String,
    pub ty: Type,
    pub is_pub: bool,
}

#[derive(Debug, Clone)]
pub struct NewType {
    pub name: String,
    pub inner: Type,
    pub transparent: bool,
    pub is_pub: bool,
}

#[derive(Debug, Clone)]
pub struct ConstItem {
    pub name: String,
    pub ty: Type,
    pub value: Expr,
    pub is_pub: bool,
}

#[derive(Debug, Clone)]
pub struct StaticItem {
    pub name: String,
    pub ty: Type,
    pub value: Expr,
    pub is_pub: bool,
    pub mutable: bool,
}

#[derive(Debug, Clone)]
pub struct Function {
    pub name: String,
    pub link_name: Option<String>,
    pub generics: Vec<GenericParam>,
    pub params: Vec<Param>,
    pub return_type: Type,
    pub body: Vec<Stmt>,
    pub is_unsafe: bool,
    pub unsafe_meta: Option<UnsafeMeta>,
    pub is_async: bool,
    pub is_pub: bool,
    pub is_pubext: bool,
    pub is_extern: bool,
    pub execution_space: ExecutionSpace,
    pub abi: Option<String>,
    pub ffi_panic: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ExecutionSpace {
    #[default]
    Host,
    Pure,
    Device,
    Kernel,
}

impl ExecutionSpace {
    pub fn as_str(self) -> &'static str {
        match self {
            ExecutionSpace::Host => "host",
            ExecutionSpace::Pure => "pure",
            ExecutionSpace::Device => "device",
            ExecutionSpace::Kernel => "kernel",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub ty: Type,
}

#[derive(Debug, Clone)]
pub struct GenericParam {
    pub name: String,
    pub bounds: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Struct {
    pub name: String,
    pub generics: Vec<GenericParam>,
    pub fields: Vec<Field>,
    pub repr: Option<String>,
    pub is_pub: bool,
}

#[derive(Debug, Clone)]
pub struct Enum {
    pub name: String,
    pub generics: Vec<GenericParam>,
    pub variants: Vec<Variant>,
    pub repr: Option<String>,
    pub is_pub: bool,
}

#[derive(Debug, Clone)]
pub struct Field {
    pub name: String,
    pub ty: Type,
}

#[derive(Debug, Clone)]
pub struct Variant {
    pub name: String,
    pub payload: Vec<Type>,
    pub named_payload: Vec<Field>,
}

#[derive(Debug, Clone)]
pub struct Trait {
    pub name: String,
    pub generics: Vec<GenericParam>,
    pub associated_types: Vec<String>,
    pub associated_consts: Vec<TraitConst>,
    pub methods: Vec<TraitMethod>,
    pub is_pub: bool,
}

#[derive(Debug, Clone)]
pub struct TraitConst {
    pub name: String,
    pub ty: Type,
}

#[derive(Debug, Clone)]
pub struct TraitMethod {
    pub name: String,
    pub generics: Vec<GenericParam>,
    pub params: Vec<Param>,
    pub return_type: Type,
    pub body: Option<Vec<Stmt>>,
    pub is_async: bool,
    pub is_unsafe: bool,
}

impl TraitMethod {
    pub fn as_function(&self) -> Function {
        Function {
            name: self.name.clone(),
            link_name: None,
            generics: self.generics.clone(),
            params: self.params.clone(),
            return_type: self.return_type.clone(),
            body: self.body.clone().unwrap_or_default(),
            is_async: self.is_async,
            is_unsafe: self.is_unsafe,
            unsafe_meta: None,
            is_pub: false,
            is_pubext: false,
            is_extern: false,
            execution_space: ExecutionSpace::Host,
            abi: None,
            ffi_panic: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Impl {
    pub trait_name: Option<String>,
    pub generics: Vec<GenericParam>,
    pub for_type: Type,
    pub associated_types: Vec<(String, Type)>,
    pub associated_consts: Vec<ConstItem>,
    pub methods: Vec<Function>,
    pub is_pub: bool,
}

#[derive(Debug, Clone)]
pub struct TestBlock {
    pub name: String,
    pub deterministic: bool,
    pub body: Vec<Stmt>,
}

/// The language memory contract is independent of the host C allocator ABI.
pub const PORTABLE_SIMD_ALIGNMENT: u16 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimdMemoryLayout {
    pub bytes: u16,
    pub alignment: u16,
    pub lane_bytes: u16,
    pub lanes: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimdElement {
    I32,
    U32,
    F32,
}

impl SimdElement {
    pub fn alias_name(self) -> &'static str {
        match self {
            SimdElement::I32 => "i32",
            SimdElement::U32 => "u32",
            SimdElement::F32 => "f32",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimdVectorType {
    pub element: SimdElement,
    pub lanes: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SimdMaskType {
    pub lane_bits: u16,
    pub lanes: u16,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Let {
        name: String,
        mutable: bool,
        ty: Option<Type>,
        value: Expr,
    },
    LetPattern {
        pattern: Pattern,
        mutable: bool,
        ty: Option<Type>,
        value: Expr,
    },
    Assign {
        target: String,
        value: Expr,
    },
    CompoundAssign {
        target: String,
        op: BinaryOp,
        value: Expr,
    },
    If {
        condition: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
    },
    While {
        condition: Expr,
        body: Vec<Stmt>,
    },
    For {
        init: Option<Box<Stmt>>,
        condition: Option<Expr>,
        step: Option<Box<Stmt>>,
        body: Vec<Stmt>,
    },
    ForIn {
        binding: String,
        iterable: Expr,
        body: Vec<Stmt>,
    },
    Loop {
        body: Vec<Stmt>,
    },
    Break(Option<Expr>),
    Continue,
    Return(Option<Expr>),
    Defer(Expr),
    Requires(Expr),
    Ensures(Expr),
    Match {
        scrutinee: Expr,
        arms: Vec<MatchArm>,
    },
    Expr(Expr),
}

#[derive(Debug, Clone)]
pub enum Expr {
    Int(i128),
    Float {
        value: f64,
        bits: Option<u16>,
    },
    Char(char),
    Bool(bool),
    Str(String),
    Ident(String),
    Call {
        callee: String,
        args: Vec<Expr>,
    },
    UnsafeBlock {
        body: Vec<Stmt>,
        meta: Option<UnsafeMeta>,
    },
    FieldAccess {
        base: Box<Expr>,
        field: String,
    },
    StructInit {
        name: String,
        fields: Vec<(String, Expr)>,
    },
    EnumInit {
        enum_name: String,
        variant: String,
        payload: Vec<Expr>,
        named_payload: Vec<(String, Expr)>,
    },
    Closure {
        params: Vec<Param>,
        return_type: Option<Type>,
        body: Box<Expr>,
    },
    Group(Box<Expr>),
    Tuple(Vec<Expr>),
    Await(Box<Expr>),
    Discard(Box<Expr>),
    TryCatch {
        try_expr: Box<Expr>,
        catch_expr: Box<Expr>,
    },
    If {
        condition: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: Vec<MatchArm>,
    },
    While {
        condition: Box<Expr>,
        body: Vec<Stmt>,
    },
    For {
        init: Option<Box<Stmt>>,
        condition: Option<Box<Expr>>,
        step: Option<Box<Stmt>>,
        body: Vec<Stmt>,
    },
    ForIn {
        binding: String,
        iterable: Box<Expr>,
        body: Vec<Stmt>,
    },
    Loop {
        body: Vec<Stmt>,
    },
    Break(Option<Box<Expr>>),
    Continue,
    Return(Option<Box<Expr>>),
    Range {
        start: Box<Expr>,
        end: Box<Expr>,
        inclusive: bool,
    },
    ArrayLiteral(Vec<Expr>),
    ObjectLiteral(Vec<(String, Expr)>),
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeMeta {
    pub reason: String,
    pub invariant: String,
    pub owner: String,
    pub scope: String,
    pub risk_class: String,
    pub proof_ref: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
    Plus,
    Neg,
    BitNot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    And,
    Or,
    Lt,
    Lte,
    Gt,
    Gte,
    Eq,
    Neq,
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pattern: Pattern,
    pub guard: Option<Expr>,
    pub returns: bool,
    pub value: Expr,
}

#[derive(Debug, Clone)]
pub enum Pattern {
    Wildcard,
    Int(i128),
    Bool(bool),
    Ident(String),
    Tuple(Vec<Pattern>),
    Struct {
        name: String,
        fields: Vec<(String, String)>,
    },
    Variant {
        enum_name: String,
        variant: String,
        bindings: Vec<String>,
        named_bindings: Vec<(String, String)>,
    },
    Or(Vec<Pattern>),
}

impl Pattern {
    pub fn bound_names(&self, out: &mut Vec<String>) {
        match self {
            Pattern::Ident(name) => out.push(name.clone()),
            Pattern::Tuple(items) => {
                for item in items {
                    item.bound_names(out);
                }
            }
            Pattern::Struct { fields, .. } => out.extend(
                fields
                    .iter()
                    .filter_map(|(_, binding)| (binding != "_").then_some(binding.clone())),
            ),
            Pattern::Variant {
                bindings,
                named_bindings,
                ..
            } => {
                out.extend(bindings.iter().cloned());
                out.extend(
                    named_bindings
                        .iter()
                        .filter_map(|(_, binding)| (binding != "_").then_some(binding.clone())),
                );
            }
            Pattern::Or(patterns) => {
                for pattern in patterns {
                    pattern.bound_names(out);
                }
            }
            Pattern::Wildcard | Pattern::Int(_) | Pattern::Bool(_) => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Never,
    Void,
    Bool,
    ISize,
    USize,
    Int {
        signed: bool,
        bits: u16,
    },
    BigInt,
    BigUint,
    Float {
        bits: u16,
    },
    Decimal128,
    Char,
    Str,
    Bytes,
    Uuid,
    Ptr {
        mutable: bool,
        to: Box<Type>,
    },
    Ref {
        mutable: bool,
        lifetime: Option<String>,
        to: Box<Type>,
    },
    Slice(Box<Type>),
    Array {
        elem: Box<Type>,
        len: usize,
    },
    Result {
        ok: Box<Type>,
        err: Box<Type>,
    },
    Map {
        key: Box<Type>,
        value: Box<Type>,
    },
    Set(Box<Type>),
    Deque(Box<Type>),
    Ring(Box<Type>),
    Option(Box<Type>),
    Vec(Box<Type>),
    Future(Box<Type>),
    Path,
    PathBuf,
    Url,
    SocketAddr,
    Duration,
    Instant,
    Decimal,
    DateTimeTz,
    ExitStatus,
    SimdVector(SimdVectorType),
    SimdMask(SimdMaskType),
    Function {
        params: Vec<Type>,
        ret: Box<Type>,
    },
    DynTrait(String),
    Tuple(Vec<Type>),
    Named {
        name: String,
        args: Vec<Type>,
    },
    TypeVar(String),
}

impl Type {
    pub fn is_pointer_like(&self) -> bool {
        matches!(self, Type::Ptr { .. } | Type::Ref { .. } | Type::Slice(_))
    }

    pub fn rpc_boundary_ownership(&self) -> &'static str {
        match self {
            Type::Void => "status",
            Type::Bool
            | Type::Char
            | Type::ISize
            | Type::USize
            | Type::Int { .. }
            | Type::Float { .. } => "value",
            Type::Ptr { .. } | Type::Ref { .. } | Type::Slice(_) => "borrowed_forbidden",
            Type::Function { .. } | Type::Future(_) | Type::DynTrait(_) => "opaque_forbidden",
            Type::Never | Type::SimdVector(_) | Type::SimdMask(_) => "unsupported",
            _ => "owned",
        }
    }

    pub fn is_rpc_payload_supported(&self) -> bool {
        match self {
            Type::Never
            | Type::Ptr { .. }
            | Type::Ref { .. }
            | Type::Slice(_)
            | Type::Function { .. }
            | Type::Future(_)
            | Type::DynTrait(_)
            | Type::SimdVector(_)
            | Type::SimdMask(_) => false,
            Type::Array { elem, .. }
            | Type::Option(elem)
            | Type::Vec(elem)
            | Type::Set(elem)
            | Type::Deque(elem)
            | Type::Ring(elem) => elem.is_rpc_payload_supported(),
            Type::Result { ok, err } => {
                ok.is_rpc_payload_supported() && err.is_rpc_payload_supported()
            }
            Type::Map { key, value } => {
                key.is_rpc_payload_supported() && value.is_rpc_payload_supported()
            }
            Type::Tuple(items) => items.iter().all(Type::is_rpc_payload_supported),
            Type::Named { args, .. } => args.iter().all(Type::is_rpc_payload_supported),
            Type::Void
            | Type::Bool
            | Type::ISize
            | Type::USize
            | Type::Int { .. }
            | Type::BigInt
            | Type::BigUint
            | Type::Float { .. }
            | Type::Decimal128
            | Type::Char
            | Type::Str
            | Type::Bytes
            | Type::Uuid
            | Type::Path
            | Type::PathBuf
            | Type::Url
            | Type::SocketAddr
            | Type::Duration
            | Type::Instant
            | Type::Decimal
            | Type::DateTimeTz
            | Type::ExitStatus
            | Type::TypeVar(_) => true,
        }
    }

    pub fn parse_builtin_simd_alias(name: &str) -> Option<Self> {
        match name {
            "i32x4" => Some(Type::SimdVector(SimdVectorType {
                element: SimdElement::I32,
                lanes: 4,
            })),
            "u32x4" => Some(Type::SimdVector(SimdVectorType {
                element: SimdElement::U32,
                lanes: 4,
            })),
            "f32x4" => Some(Type::SimdVector(SimdVectorType {
                element: SimdElement::F32,
                lanes: 4,
            })),
            "mask32x4" => Some(Type::SimdMask(SimdMaskType {
                lane_bits: 32,
                lanes: 4,
            })),
            _ => None,
        }
    }

    pub fn simd_memory_layout(&self) -> Option<SimdMemoryLayout> {
        match self {
            Type::SimdVector(vector) if vector.lanes == 4 => Some(SimdMemoryLayout {
                bytes: 16,
                alignment: PORTABLE_SIMD_ALIGNMENT,
                lane_bytes: 4,
                lanes: 4,
            }),
            Type::SimdMask(mask) if mask.lanes == 4 && mask.lane_bits == 32 => {
                Some(SimdMemoryLayout {
                    bytes: 4,
                    alignment: 4,
                    lane_bytes: 1,
                    lanes: 4,
                })
            }
            _ => None,
        }
    }

    pub fn is_simd(&self) -> bool {
        matches!(self, Type::SimdVector(_) | Type::SimdMask(_))
    }
}

impl std::fmt::Display for Type {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Type::Never => write!(f, "never"),
            Type::Void => write!(f, "void"),
            Type::Bool => write!(f, "bool"),
            Type::ISize => write!(f, "isize"),
            Type::USize => write!(f, "usize"),
            Type::Int { signed: true, bits } => write!(f, "i{bits}"),
            Type::Int {
                signed: false,
                bits,
            } => write!(f, "u{bits}"),
            Type::BigInt => write!(f, "BigInt"),
            Type::BigUint => write!(f, "BigUint"),
            Type::Float { bits } => write!(f, "f{bits}"),
            Type::Decimal128 => write!(f, "Decimal128"),
            Type::Char => write!(f, "char"),
            Type::Str => write!(f, "str"),
            Type::Bytes => write!(f, "bytes"),
            Type::Uuid => write!(f, "Uuid"),
            Type::Ptr { mutable, to } => {
                if *mutable {
                    write!(f, "*mut {to}")
                } else {
                    write!(f, "*{to}")
                }
            }
            Type::Ref {
                mutable,
                lifetime,
                to,
            } => {
                if *mutable {
                    if let Some(lifetime) = lifetime {
                        write!(f, "&'{lifetime} mut {to}")
                    } else {
                        write!(f, "&mut {to}")
                    }
                } else if let Some(lifetime) = lifetime {
                    write!(f, "&'{lifetime} {to}")
                } else {
                    write!(f, "&{to}")
                }
            }
            Type::Slice(elem) => write!(f, "[]{elem}"),
            Type::Array { elem, len } => write!(f, "[{elem}; {len}]"),
            Type::Result { ok, err } => write!(f, "Result<{ok}, {err}>"),
            Type::Map { key, value } => write!(f, "Map<{key}, {value}>"),
            Type::Set(inner) => write!(f, "Set<{inner}>"),
            Type::Deque(inner) => write!(f, "Deque<{inner}>"),
            Type::Ring(inner) => write!(f, "Ring<{inner}>"),
            Type::Option(inner) => write!(f, "Option<{inner}>"),
            Type::Vec(inner) => write!(f, "Vec<{inner}>"),
            Type::Future(inner) => write!(f, "Future<{inner}>"),
            Type::Path => write!(f, "Path"),
            Type::PathBuf => write!(f, "PathBuf"),
            Type::Url => write!(f, "Url"),
            Type::SocketAddr => write!(f, "SocketAddr"),
            Type::Duration => write!(f, "Duration"),
            Type::Instant => write!(f, "Instant"),
            Type::Decimal => write!(f, "Decimal"),
            Type::DateTimeTz => write!(f, "DateTimeTz"),
            Type::ExitStatus => write!(f, "ExitStatus"),
            Type::SimdVector(shape) => write!(f, "{}x{}", shape.element.alias_name(), shape.lanes),
            Type::SimdMask(shape) => write!(f, "mask{}x{}", shape.lane_bits, shape.lanes),
            Type::Function { params, ret } => {
                write!(
                    f,
                    "fn({}) -> {}",
                    params
                        .iter()
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                    ret
                )
            }
            Type::DynTrait(name) => write!(f, "dyn {name}"),
            Type::Tuple(items) => {
                if items.len() == 1 {
                    write!(f, "({},)", items[0])
                } else {
                    write!(
                        f,
                        "({})",
                        items
                            .iter()
                            .map(|t| t.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Type::Named { name, args } => {
                if args.is_empty() {
                    write!(f, "{name}")
                } else {
                    write!(
                        f,
                        "{}<{}>",
                        name,
                        args.iter()
                            .map(|t| t.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Type::TypeVar(name) => write!(f, "{name}"),
        }
    }
}

pub trait AstVisitor {
    fn visit_stmt(&mut self, stmt: &Stmt) {
        walk_stmt(self, stmt);
    }
    fn visit_expr(&mut self, expr: &Expr) {
        walk_expr(self, expr);
    }
}

pub fn walk_stmt<V: AstVisitor + ?Sized>(visitor: &mut V, stmt: &Stmt) {
    match stmt {
        Stmt::Let { value, .. }
        | Stmt::LetPattern { value, .. }
        | Stmt::Defer(value)
        | Stmt::Requires(value)
        | Stmt::Ensures(value)
        | Stmt::Expr(value) => visitor.visit_expr(value),
        Stmt::Assign { value, .. } | Stmt::CompoundAssign { value, .. } => {
            visitor.visit_expr(value)
        }
        Stmt::Break(value) | Stmt::Return(value) => {
            if let Some(value) = value {
                visitor.visit_expr(value);
            }
        }
        Stmt::If {
            condition,
            then_body,
            else_body,
        } => {
            visitor.visit_expr(condition);
            for nested in then_body {
                visitor.visit_stmt(nested);
            }
            for nested in else_body {
                visitor.visit_stmt(nested);
            }
        }
        Stmt::While { condition, body } => {
            visitor.visit_expr(condition);
            for nested in body {
                visitor.visit_stmt(nested);
            }
        }
        Stmt::For {
            init,
            condition,
            step,
            body,
        } => {
            if let Some(init) = init {
                visitor.visit_stmt(init);
            }
            if let Some(condition) = condition {
                visitor.visit_expr(condition);
            }
            if let Some(step) = step {
                visitor.visit_stmt(step);
            }
            for nested in body {
                visitor.visit_stmt(nested);
            }
        }
        Stmt::ForIn { iterable, body, .. } => {
            visitor.visit_expr(iterable);
            for nested in body {
                visitor.visit_stmt(nested);
            }
        }
        Stmt::Loop { body } => {
            for nested in body {
                visitor.visit_stmt(nested);
            }
        }
        Stmt::Continue => {}
        Stmt::Match { scrutinee, arms } => {
            visitor.visit_expr(scrutinee);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    visitor.visit_expr(guard);
                }
                visitor.visit_expr(&arm.value);
            }
        }
    }
}

pub fn walk_expr<V: AstVisitor + ?Sized>(visitor: &mut V, expr: &Expr) {
    match expr {
        Expr::Call { args, .. } => {
            for arg in args {
                visitor.visit_expr(arg);
            }
        }
        Expr::UnsafeBlock { body, .. } => {
            for stmt in body {
                visitor.visit_stmt(stmt);
            }
        }
        Expr::FieldAccess { base, .. } => visitor.visit_expr(base),
        Expr::StructInit { fields, .. } => {
            for (_, value) in fields {
                visitor.visit_expr(value);
            }
        }
        Expr::EnumInit {
            payload,
            named_payload,
            ..
        } => {
            for value in payload {
                visitor.visit_expr(value);
            }
            for (_, value) in named_payload {
                visitor.visit_expr(value);
            }
        }
        Expr::Closure { body, .. } => visitor.visit_expr(body),
        Expr::TryCatch {
            try_expr,
            catch_expr,
        } => {
            visitor.visit_expr(try_expr);
            visitor.visit_expr(catch_expr);
        }
        Expr::If {
            condition,
            then_expr,
            else_expr,
        } => {
            visitor.visit_expr(condition);
            visitor.visit_expr(then_expr);
            visitor.visit_expr(else_expr);
        }
        Expr::Match { scrutinee, arms } => {
            visitor.visit_expr(scrutinee);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    visitor.visit_expr(guard);
                }
                visitor.visit_expr(&arm.value);
            }
        }
        Expr::While { condition, body } => {
            visitor.visit_expr(condition);
            for stmt in body {
                visitor.visit_stmt(stmt);
            }
        }
        Expr::For {
            init,
            condition,
            step,
            body,
        } => {
            if let Some(init) = init {
                visitor.visit_stmt(init);
            }
            if let Some(condition) = condition {
                visitor.visit_expr(condition);
            }
            if let Some(step) = step {
                visitor.visit_stmt(step);
            }
            for stmt in body {
                visitor.visit_stmt(stmt);
            }
        }
        Expr::ForIn { iterable, body, .. } => {
            visitor.visit_expr(iterable);
            for stmt in body {
                visitor.visit_stmt(stmt);
            }
        }
        Expr::Loop { body } => {
            for stmt in body {
                visitor.visit_stmt(stmt);
            }
        }
        Expr::Break(value) | Expr::Return(value) => {
            if let Some(value) = value {
                visitor.visit_expr(value);
            }
        }
        Expr::Continue => {}
        Expr::Range {
            start,
            end,
            inclusive: _,
        } => {
            visitor.visit_expr(start);
            visitor.visit_expr(end);
        }
        Expr::Tuple(items) | Expr::ArrayLiteral(items) => {
            for item in items {
                visitor.visit_expr(item);
            }
        }
        Expr::ObjectLiteral(fields) => {
            for (_, value) in fields {
                visitor.visit_expr(value);
            }
        }
        Expr::Index { base, index } => {
            visitor.visit_expr(base);
            visitor.visit_expr(index);
        }
        Expr::Await(inner) => visitor.visit_expr(inner),
        Expr::Discard(inner) => visitor.visit_expr(inner),
        Expr::Unary { expr, .. } => visitor.visit_expr(expr),
        Expr::Binary { left, right, .. } => {
            visitor.visit_expr(left);
            visitor.visit_expr(right);
        }
        Expr::Group(inner) => visitor.visit_expr(inner),
        Expr::Int(_)
        | Expr::Float { .. }
        | Expr::Char(_)
        | Expr::Bool(_)
        | Expr::Str(_)
        | Expr::Ident(_) => {}
    }
}
