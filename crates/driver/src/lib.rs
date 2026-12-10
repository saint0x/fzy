pub mod cli_output;
pub mod command;
pub mod lsp;
pub mod pipeline;

pub use command::{run, run_with_metadata, Command, CommandFailure, CommandResult, Format};
pub use pipeline::{CompilerCacheLimits, CompilerCacheRetention, NamedCompilerCacheRetention};

pub fn compiler_cache_retention() -> Vec<NamedCompilerCacheRetention> {
    let mut snapshots = pipeline::pipeline_cache_retention();
    snapshots.extend(command::command_cache_retention());
    snapshots
}
