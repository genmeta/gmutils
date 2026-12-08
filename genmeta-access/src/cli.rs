use std::str::FromStr;

use clap::{Args, Parser, Subcommand, ValueEnum, error::ErrorKind};
use dhttp_identity::name::DhttpName as Name;
use snafu::{IntoError, Snafu};

use crate::api::{Effect, Method};

#[derive(Debug, Clone, Copy)]
pub struct ReportFromStr<T>(pub T);

#[derive(Debug, Snafu)]
#[snafu(display("{}", snafu::Report::from_error(source)))]
pub struct ReportError<E: std::error::Error + 'static> {
    #[snafu(source(false))]
    source: E,
}

impl<T> FromStr for ReportFromStr<T>
where
    T: FromStr<Err: std::error::Error + 'static>,
{
    type Err = ReportError<T::Err>;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        T::from_str(s)
            .map(Self)
            .map_err(|source| ReportError { source })
    }
}

#[derive(Parser, Debug, Clone)]
#[command(
    version,
    about = "Manage Pishoo access through authenticated DHTTP APIs",
    override_usage = "genmeta access [OPTIONS] <path> <operation> ...\n       genmeta access [OPTIONS] list [--wide] [--grantee GRANTEE]\n       genmeta access [OPTIONS] remove <path>...\n       genmeta access [OPTIONS] permission list\n       genmeta access [OPTIONS] review <COMMAND>",
    after_help = "Path operations:\n  <path> allow <GRANTEE>    Allow a grantee\n  <path> deny <GRANTEE>     Deny a grantee\n  <path> review <GRANTEE>   Require approval\n  <path> list               List policies at this exact prefix\n  <path> remove <GRANTEE>... | --all\n  <path> clear              Delete all policies at this exact prefix\n\nUse genmeta access <path> <operation> --help for operation options.\n\nExamples:\n  genmeta access /api allow '*?' --method GET\n  genmeta access /api review '**'\n  genmeta access /api list\n  genmeta access /api remove '*?' --method GET\n  genmeta access list --wide\n\nGrantees: a registered contact name, ** (named), ? (anonymous), *? (all).\nPaths are literal API prefixes without queries or wildcards."
)]
pub struct Options {
    /// Enable debug logs
    #[arg(long, global = true)]
    pub(crate) verb: bool,

    #[arg(
        long,
        global = true,
        help = "use the global dhttp home instead of the default user home"
    )]
    global: bool,
    #[arg(
        long,
        visible_alias = "id",
        value_name = "NAME",
        help = "identity to manage and authenticate with; defaults to `genmeta identity default`"
    )]
    identity: Option<ReportFromStr<Name<'static>>>,
    #[arg(
        long,
        value_name = "METHOD",
        help = "HTTP method (uppercase or *); defaults to * for writes/grantee removal, all methods for lists/clear"
    )]
    method: Option<ReportFromStr<Method>>,
    /// Timeout in seconds for each management request
    #[arg(long, default_value = "30", value_parser = clap::value_parser!(u64).range(1..))]
    pub(crate) timeout: u64,
    #[command(subcommand)]
    command: CliCommand,
}

impl Options {
    pub(crate) fn home_scope(&self) -> genmeta_identity::home::HomeScope {
        if self.global {
            genmeta_identity::home::HomeScope::Global
        } else {
            genmeta_identity::home::HomeScope::User
        }
    }
    pub(crate) fn into_parts(self) -> Result<(Option<Name<'static>>, Command), ParseCommandError> {
        let method = self.method.map(|ReportFromStr(value)| value);
        let command = match self.command {
            CliCommand::List(args) => Command::List {
                wide: args.wide,
                grantee: args.grantee,
                method,
            },
            CliCommand::Remove(args) => Command::RemovePaths {
                paths: args.paths,
                method,
            },
            CliCommand::Permission {
                command: PermissionCommand::List,
            } => Command::PermissionList,
            CliCommand::Review { command } => Command::Review(command),
            CliCommand::Path(arguments) => parse_path_command(arguments, method)?,
        };
        Ok((self.identity.map(|ReportFromStr(value)| value), command))
    }
}

#[derive(Subcommand, Debug, Clone)]
enum CliCommand {
    #[command(visible_alias = "ls")]
    /// List API prefixes with policies; --wide includes policy details
    List(GlobalList),
    #[command(visible_alias = "rm")]
    /// Delete policies at one or more exact API prefixes
    Remove(GlobalRemove),
    /// Read the host permission catalog
    Permission {
        #[command(subcommand)]
        command: PermissionCommand,
    },
    /// Read or decide access review requests
    Review {
        #[command(subcommand)]
        command: ReviewCommand,
    },
    #[command(external_subcommand)]
    Path(Vec<String>),
}
#[derive(Args, Debug, Clone)]
struct GlobalList {
    /// Show path, method, effect and grantee for every policy
    #[arg(short, long)]
    wide: bool,
    /// Read only the rules for this grantee
    #[arg(long, value_parser = parse_grantee)]
    grantee: Option<String>,
}
#[derive(Args, Debug, Clone)]
struct GlobalRemove {
    /// Literal API prefixes to clear; child prefixes are not removed
    #[arg(required = true, value_parser = parse_api)]
    paths: Vec<String>,
}

#[derive(Subcommand, Debug, Clone)]
enum PermissionCommand {
    /// List the permissions declared by installed packages
    List,
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ReviewCommand {
    /// List review requests
    List,
    /// Read a review receipt
    Get { id: u64 },
    /// Allow or deny the request
    Decide {
        id: u64,
        #[arg(value_enum)]
        decision: ReviewDecision,
        /// Save the decision as an access rule
        #[arg(long)]
        remember: bool,
    },
    /// Remove an expired review request
    Remove { id: u64 },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ReviewDecision {
    Allow,
    Deny,
}
impl ReviewDecision {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Command {
    Print {
        output: String,
    },
    List {
        wide: bool,
        grantee: Option<String>,
        method: Option<Method>,
    },
    PermissionList,
    Review(ReviewCommand),
    RemovePaths {
        paths: Vec<String>,
        method: Option<Method>,
    },
    Path {
        path: String,
        method: Option<Method>,
        operation: PathOperation,
    },
}
#[derive(Debug, Clone)]
pub(crate) enum PathOperation {
    List,
    Remove { all: bool, grantees: Vec<String> },
    Clear,
    Set { effect: Effect, grantee: String },
}
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ParseCommandError {
    #[snafu(display("failed to parse access path command"))]
    ParsePathCommand { source: clap::Error },
}

#[derive(Parser, Debug, Clone)]
#[command(name = "genmeta access", version, propagate_version = true)]
struct PathCommand {
    /// Literal API prefix; operates on this exact prefix, not its child prefixes
    #[arg(value_parser = parse_api)]
    path: String,
    /// HTTP method (uppercase or *); defaults to * for writes/grantee removal, all methods for list/clear/remove --all
    #[arg(long, global = true, value_name = "METHOD")]
    method: Option<ReportFromStr<Method>>,
    #[command(subcommand)]
    operation: PathOperationCommand,
}
#[derive(Subcommand, Debug, Clone)]
enum PathOperationCommand {
    #[command(visible_alias = "ls")]
    /// List policies at this prefix across all methods, unless --method is supplied
    List,
    #[command(visible_alias = "rm")]
    /// Remove one or more grantees for method *, or use --all to clear the prefix
    Remove(PathRemove),
    /// Delete all policies at this prefix; --method limits deletion to that method
    Clear,
    /// Allow this grantee; replaces its existing effect for the same prefix and method
    Allow(GranteeArgs),
    /// Deny this grantee; replaces its existing effect for the same prefix and method
    Deny(GranteeArgs),
    /// Require approval for this grantee; replaces its existing effect for the same prefix and method
    Review(GranteeArgs),
}
#[derive(Args, Debug, Clone)]
struct PathRemove {
    /// Delete every grantee across all methods; --method limits the selection
    #[arg(long, conflicts_with = "grantees")]
    all: bool,
    /// Grantees to delete for method * by default; multiple grantees are deleted individually, not atomically
    #[arg(value_name = "GRANTEE", required_unless_present = "all", value_parser = parse_grantee)]
    grantees: Vec<String>,
}
#[derive(Args, Debug, Clone)]
struct GranteeArgs {
    /// Registered contact name, group@issuer, ** (named), ? (anonymous), or *? (all); quote wildcards in the shell
    #[arg(value_name = "GRANTEE", value_parser = parse_grantee)]
    grantee: String,
}

fn parse_api(input: &str) -> Result<String, String> {
    let uri: http::uri::PathAndQuery = input
        .parse()
        .map_err(|_| "expected a literal API path beginning with /".to_owned())?;
    if !input.starts_with('/') || uri.query().is_some() || input.contains(['#', '*', ' ']) {
        return Err(
            "expected a literal API path beginning with /, without query, wildcard or regex".into(),
        );
    }
    let path = input.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    if let Some(rest) = path.strip_prefix("/std/forward/") {
        let (host, tail) = rest
            .split_once('/')
            .map_or((rest, ""), |(host, _)| (host, &rest[host.len()..]));
        if host.ends_with('~') {
            let host = genmeta_identity::home::normalize_dns_name(host)
                .ok_or("invalid forwarding identity")?;
            return Ok(format!("/std/forward/{host}{tail}"));
        }
    }
    Ok(path.to_owned())
}

fn parse_grantee(input: &str) -> Result<String, String> {
    if matches!(input, "**" | "?" | "*?") {
        return Ok(input.to_owned());
    }
    if let Some((title, issuer)) = input.split_once('@') {
        if title.is_empty() || title.contains([' ', '*', '?', '~', '@']) {
            return Err("invalid group title".into());
        }
        let issuer = genmeta_identity::home::normalize_dns_name(issuer)
            .ok_or("invalid group issuer name")?;
        return Ok(format!("{title}@{issuer}"));
    }
    genmeta_identity::home::normalize_dns_name(input)
        .ok_or_else(|| "invalid contact name; use **, ?, *? or an exact DNS name".into())
}

fn parse_path_command(
    arguments: Vec<String>,
    method: Option<Method>,
) -> Result<Command, ParseCommandError> {
    let command = match PathCommand::try_parse_from(
        std::iter::once("genmeta access").chain(arguments.iter().map(String::as_str)),
    ) {
        Ok(command) => command,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            return Ok(Command::Print {
                output: error.to_string(),
            });
        }
        Err(source) => return Err(parse_command_error::ParsePathCommandSnafu.into_error(source)),
    };
    let operation = match command.operation {
        PathOperationCommand::List => PathOperation::List,
        PathOperationCommand::Remove(args) => PathOperation::Remove {
            all: args.all,
            grantees: args.grantees,
        },
        PathOperationCommand::Clear => PathOperation::Clear,
        PathOperationCommand::Allow(args) => PathOperation::Set {
            effect: Effect::Allow,
            grantee: args.grantee,
        },
        PathOperationCommand::Deny(args) => PathOperation::Set {
            effect: Effect::Deny,
            grantee: args.grantee,
        },
        PathOperationCommand::Review(args) => PathOperation::Set {
            effect: Effect::Review,
            grantee: args.grantee,
        },
    };
    Ok(Command::Path {
        path: command.path,
        method: command.method.map(|ReportFromStr(value)| value).or(method),
        operation,
    })
}
