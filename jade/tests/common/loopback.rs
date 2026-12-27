use std::path::Path;

#[derive(Debug)]
pub(crate) struct PeerResolver(
    pub(crate) dhttp::resolve::EndpointAddr,
    pub(crate) &'static str,
);
impl std::fmt::Display for PeerResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("upload loopback test peer")
    }
}
impl dhttp::resolve::Publish for PeerResolver {
    fn publish<'a>(
        &'a self,
        _: &mut dyn Iterator<Item = dhttp::resolve::EndpointAddr>,
    ) -> dhttp::resolve::PublishFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

impl dhttp::resolve::Resolve for PeerResolver {
    fn lookup<'a>(
        &'a self,
        name: &'a str,
        _: &'a str,
        _: Option<dhttp::resolve::Family>,
    ) -> dhttp::resolve::ResolveFuture<'a> {
        use futures::{FutureExt, StreamExt};
        async move {
            assert_eq!(name, self.1);
            Ok(futures::stream::iter([(dhttp::resolve::Source::System, self.0)]).boxed())
        }
        .boxed()
    }
}

pub(crate) async fn endpoint(root: &Path, directory: &str, name: &str) -> dhttp::Endpoint {
    let profile = genmeta_identity::home::IdentityProfile::try_from(root.join(directory)).unwrap();
    dhttp::Endpoint::from(
        qbase::endpoint::Endpoint::new(
            name,
            profile.load_certificates().await.unwrap(),
            profile.load_private_key().await.unwrap(),
            profile.load_ocsp().await.unwrap(),
        )
        .unwrap(),
    )
}
