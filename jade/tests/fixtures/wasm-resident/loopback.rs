// Compiled only in the private staging copy. Resolve only this store.
use dhttp::resolve::{EndpointAddr, Family, Resolve, ResolveFuture, Source};
use futures::{FutureExt, StreamExt};
#[derive(Debug)]
struct Registry(EndpointAddr);
impl std::fmt::Display for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("isolated Registry")
    }
}
impl qdns::Publish for Registry {
    fn publish(&self, _: &mut dyn Iterator<Item = EndpointAddr>) -> qdns::PublishFuture<'_> {
        Box::pin(std::future::ready(Ok(())))
    }
}
impl Resolve for Registry {
    fn lookup<'a>(&'a self, name: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        async move {
            Ok(futures::stream::iter(
                (name == "store.dhttp.net").then_some((Source::System, self.0)),
            )
            .boxed())
        }
        .boxed()
    }
}
