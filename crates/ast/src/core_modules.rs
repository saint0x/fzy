/// Canonical binding between a public core module and its runtime capability.
#[derive(Debug, Clone, Copy)]
pub struct CoreModuleBinding {
    pub name: &'static str,
    pub module_name: Option<&'static str>,
    pub capability: Option<&'static str>,
}

pub const CORE_MODULE_BINDINGS: &[CoreModuleBinding] = &[
    CoreModuleBinding {
        name: "bytes",
        module_name: Some("bytes"),
        capability: None,
    },
    CoreModuleBinding {
        name: "collections",
        module_name: Some("collections"),
        capability: None,
    },
    CoreModuleBinding {
        name: "crypto",
        module_name: Some("crypto"),
        capability: Some("rng"),
    },
    CoreModuleBinding {
        name: "duration",
        module_name: Some("duration"),
        capability: None,
    },
    CoreModuleBinding {
        name: "encoding",
        module_name: Some("encoding"),
        capability: None,
    },
    CoreModuleBinding {
        name: "error",
        module_name: Some("error"),
        capability: Some("error"),
    },
    CoreModuleBinding {
        name: "fs",
        module_name: Some("fs"),
        capability: Some("fs"),
    },
    CoreModuleBinding {
        name: "gpu",
        module_name: Some("gpu"),
        capability: Some("gpu"),
    },
    CoreModuleBinding {
        name: "http",
        module_name: Some("http"),
        capability: Some("http"),
    },
    CoreModuleBinding {
        name: "io",
        module_name: Some("io"),
        capability: None,
    },
    CoreModuleBinding {
        name: "log",
        module_name: Some("log"),
        capability: Some("log"),
    },
    CoreModuleBinding {
        name: "mem",
        module_name: Some("mem"),
        capability: Some("mem"),
    },
    CoreModuleBinding {
        name: "network",
        module_name: Some("network"),
        capability: None,
    },
    CoreModuleBinding {
        name: "path",
        module_name: Some("path"),
        capability: None,
    },
    CoreModuleBinding {
        name: "proc",
        module_name: Some("proc"),
        capability: Some("proc"),
    },
    CoreModuleBinding {
        name: "process",
        module_name: Some("process"),
        capability: None,
    },
    CoreModuleBinding {
        name: "result",
        module_name: Some("result"),
        capability: None,
    },
    CoreModuleBinding {
        name: "security",
        module_name: Some("security"),
        capability: Some("rng"),
    },
    CoreModuleBinding {
        name: "simd",
        module_name: Some("simd"),
        capability: None,
    },
    CoreModuleBinding {
        name: "storage",
        module_name: Some("storage"),
        capability: Some("storage"),
    },
    CoreModuleBinding {
        name: "term",
        module_name: Some("term"),
        capability: None,
    },
    CoreModuleBinding {
        name: "text",
        module_name: Some("text"),
        capability: None,
    },
    CoreModuleBinding {
        name: "thread",
        module_name: Some("thread"),
        capability: Some("thread"),
    },
    CoreModuleBinding {
        name: "time",
        module_name: Some("time"),
        capability: Some("time"),
    },
    CoreModuleBinding {
        name: "concurrency",
        module_name: Some("thread"),
        capability: Some("thread"),
    },
    CoreModuleBinding {
        name: "env",
        module_name: None,
        capability: None,
    },
    CoreModuleBinding {
        name: "str",
        module_name: None,
        capability: None,
    },
];

pub fn core_module_binding(name: &str) -> Option<&'static CoreModuleBinding> {
    CORE_MODULE_BINDINGS
        .iter()
        .find(|binding| binding.name == name)
}
