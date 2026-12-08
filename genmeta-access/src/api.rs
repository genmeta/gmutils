use std::{collections::BTreeSet, str::FromStr};

use http::{Request, Response, StatusCode, Uri, uri::Authority};
use serde::Deserialize;
use serde_json::{Value, json};
use snafu::ResultExt;

use crate::{
    Error,
    cli::{Command, PathOperation, ReviewCommand},
    error,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Method {
    Unspecified,
    Specified(http::Method),
}
impl FromStr for Method {
    type Err = std::io::Error;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "*" {
            return Ok(Self::Unspecified);
        }
        if value.bytes().any(|byte| byte.is_ascii_lowercase()) {
            return Err(std::io::Error::other("HTTP method must be uppercase or *"));
        }
        http::Method::from_bytes(value.as_bytes())
            .map(Self::Specified)
            .map_err(std::io::Error::other)
    }
}
impl Method {
    fn as_str(&self) -> &str {
        match self {
            Self::Unspecified => "*",
            Self::Specified(method) => method.as_str(),
        }
    }
}
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Effect {
    Allow,
    Deny,
    Review,
}
impl Effect {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Review => "review",
        }
    }
}

#[derive(Debug, Deserialize)]
struct Rule {
    grantee: String,
    method: String,
    path: String,
    effect: Effect,
}

const RULES: &str = "/std/acl/rule";

pub(crate) trait Transport {
    async fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Error>;
}

struct Api<'a, T> {
    transport: &'a T,
    server: &'a Authority,
}
impl<T: Transport> Api<'_, T> {
    async fn request(
        &self,
        method: http::Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Vec<u8>, Error> {
        let uri = Uri::builder()
            .scheme("https")
            .authority(self.server.clone())
            .path_and_query(path)
            .build()
            .context(error::RequestUriSnafu)?;
        let mut request = Request::new(match body {
            Some(body) => serde_json::to_vec(&body).context(error::JsonSnafu)?,
            None => Vec::new(),
        });
        *request.method_mut() = method;
        *request.uri_mut() = uri;
        request.headers_mut().insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static("application/json"),
        );
        if !request.body().is_empty() {
            request.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
        }
        let response = self.transport.send(request).await?;
        let status = response.status();
        let body = response.into_body();
        if status != expected {
            let detail = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|value| {
                    Some(format!(
                        "{}: {}",
                        value["error"].as_str()?,
                        value["message"].as_str()?
                    ))
                })
                .unwrap_or_else(|| String::from_utf8_lossy(&body).into_owned());
            return Err(Error::Api {
                status,
                path: path.to_owned(),
                message: if status == StatusCode::ACCEPTED {
                    format!(
                        "request is pending approval; the operation has not completed: {}",
                        detail
                    )
                } else {
                    detail
                },
            });
        }
        Ok(body)
    }
    async fn rules(&self, grantee: Option<&str>) -> Result<Vec<Rule>, Error> {
        #[derive(serde::Deserialize)]
        struct Rules {
            items: Vec<Rule>,
        }

        let path = match grantee {
            Some(grantee) => format!("{RULES}/{}", urlencoding::encode(grantee)),
            None => format!("{RULES}/list"),
        };
        let body = self
            .request(http::Method::GET, &path, None, StatusCode::OK)
            .await?;
        let Rules { items } = serde_json::from_slice(&body).context(error::JsonSnafu)?;
        Ok(items)
    }

    async fn remove(&self, path: &str, method: &str, grantee: &str) -> Result<(), Error> {
        self.request(
            http::Method::DELETE,
            &rule_path(path, method, grantee),
            None,
            StatusCode::NO_CONTENT,
        )
        .await?;
        Ok(())
    }

    async fn clear(&self, paths: &[String], method: Option<&Method>) -> Result<usize, Error> {
        let rules = self.rules(None).await?;
        let mut removed = 0;
        for rule in rules {
            if paths.contains(&rule.path) && matches_method(&rule, method) {
                self.remove(&rule.path, &rule.method, &rule.grantee).await?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    async fn json(&self, path: &str) -> Result<String, Error> {
        let body = self
            .request(http::Method::GET, path, None, StatusCode::OK)
            .await?;
        let value: Value = serde_json::from_slice(&body).context(error::JsonSnafu)?;
        serde_json::to_string_pretty(&value).context(error::JsonSnafu)
    }

    async fn review(&self, command: ReviewCommand) -> Result<String, Error> {
        const REVIEWS: &str = "/std/acl/review";
        let (method, id, body) = match command {
            ReviewCommand::List => return self.json(&format!("{REVIEWS}/list")).await,
            ReviewCommand::Get { id } => return self.json(&format!("{REVIEWS}/{id}")).await,
            ReviewCommand::Decide {
                id,
                decision,
                remember,
            } => (
                http::Method::PATCH,
                id,
                Some(json!({"action":decision.as_str(),"remember":remember})),
            ),
            ReviewCommand::Remove { id } => (http::Method::DELETE, id, None),
        };
        self.request(
            method,
            &format!("{REVIEWS}/{id}"),
            body,
            StatusCode::NO_CONTENT,
        )
        .await?;
        Ok(String::new())
    }
}

fn display_identity(name: &str) -> std::borrow::Cow<'_, str> {
    let mut rendered = String::new();
    let mut copied = 0;
    let lowercase = name.to_ascii_lowercase();
    for (start, _) in lowercase.match_indices("dhttp.net") {
        let end = start + "dhttp.net".len();
        if name
            .as_bytes()
            .get(end)
            .is_some_and(|next| next.is_ascii_alphanumeric() || matches!(next, b'.' | b'_' | b'-'))
        {
            continue;
        }
        let begin = match start.checked_sub(1).map(|index| name.as_bytes()[index]) {
            Some(b'.') => start - 1,
            Some(previous)
                if previous.is_ascii_alphanumeric() || matches!(previous, b'_' | b'-') =>
            {
                continue;
            }
            _ => start,
        };
        rendered.push_str(&name[copied..begin]);
        rendered.push('~');
        copied = end;
    }
    if copied == 0 {
        std::borrow::Cow::Borrowed(name)
    } else {
        rendered.push_str(&name[copied..]);
        std::borrow::Cow::Owned(rendered)
    }
}

fn rule_path(path: &str, method: &str, grantee: &str) -> String {
    let mut target = format!(
        "{RULES}/{}/{}",
        urlencoding::encode(grantee),
        urlencoding::encode(method)
    );
    if path != "/" {
        for segment in path[1..].split('/') {
            target.push('/');
            target.push_str(&urlencoding::encode(segment));
        }
    }
    target
}

fn matches_method(rule: &Rule, method: Option<&Method>) -> bool {
    method.is_none_or(|method| method.as_str() == rule.method)
}

fn render(mut rules: Vec<Rule>, method: Option<&Method>, wide: bool) -> String {
    rules.retain(|rule| matches_method(rule, method));
    if !wide {
        return rules
            .into_iter()
            .map(|rule| rule.path)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|path| format!("{path}\n"))
            .collect();
    }
    rules.sort_by(|a, b| {
        (&a.path, &a.method, a.effect.as_str(), &a.grantee).cmp(&(
            &b.path,
            &b.method,
            b.effect.as_str(),
            &b.grantee,
        ))
    });
    if rules.is_empty() {
        return String::new();
    }
    let mut output = String::from("PATH\tMETHOD\tEFFECT\tGRANTEE\n");
    for rule in rules {
        output.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            rule.path,
            rule.method,
            rule.effect.as_str(),
            rule.grantee
        ));
    }
    output
}

pub(crate) async fn execute<T: Transport>(
    transport: &T,
    server: &Authority,
    command: Command,
) -> Result<String, Error> {
    let api = Api { transport, server };
    match command {
        Command::Print { output } => Ok(output),
        Command::List {
            wide,
            method,
            grantee,
        } => Ok(render(
            api.rules(grantee.as_deref()).await?,
            method.as_ref(),
            wide,
        )),
        Command::PermissionList => return api.json("/std/acl/permission/list").await,
        Command::Review(command) => return api.review(command).await,
        Command::RemovePaths { paths, method } => {
            let removed = api.clear(&paths, method.as_ref()).await?;
            Ok(format!(
                "Removed {removed} policies across {} API prefixes.\n",
                paths.len()
            ))
        }
        Command::Path {
            path,
            method,
            operation,
        } => match operation {
            PathOperation::List => Ok(render(
                api.rules(None)
                    .await?
                    .into_iter()
                    .filter(|rule| rule.path == path)
                    .collect(),
                method.as_ref(),
                true,
            )),
            PathOperation::Set { effect, grantee } => {
                let method = method.unwrap_or(Method::Unspecified);
                api.request(
                    http::Method::PUT,
                    &rule_path(&path, method.as_str(), &grantee),
                    Some(json!({"effect": effect.as_str()})),
                    StatusCode::NO_CONTENT,
                )
                .await?;
                Ok(format!(
                    "Set {} policy: {path} {} {grantee}\n",
                    effect.as_str(),
                    method.as_str()
                ))
            }
            PathOperation::Clear | PathOperation::Remove { all: true, .. } => {
                let removed = api
                    .clear(std::slice::from_ref(&path), method.as_ref())
                    .await?;
                Ok(format!("Removed {removed} policies at {path}.\n"))
            }
            PathOperation::Remove { grantees, .. } => {
                let method = method.unwrap_or(Method::Unspecified);
                for grantee in &grantees {
                    api.remove(&path, method.as_str(), grantee).await?;
                }
                Ok(format!(
                    "Removed policies for {} grantees at {path} (method {}).\n",
                    grantees.len(),
                    method.as_str()
                ))
            }
        },
    }
    .map(|output| display_identity(&output).into_owned())
}

#[cfg(test)]
#[path = "../tests/unit/api.rs"]
mod tests;
