# jade-waz

The shared Rust implementation of WAZ v1/v2 decoding, v2 packaging, manifest validation, version matching and offline publisher verification. Jade produces v2 archives. The host and Registry can also read historical v1 packages.

Use the version module alone with default features disabled. The certificates feature validates a developer chain against a caller-supplied trust anchor, canonical author and trusted time. The default archive feature adds package handling and content verification.

A valid content signature alone does not establish trust. Each consumer must authenticate the chain, bind the expected publisher and owner, and enforce its own publication or installation policy. This library does not select credentials, contact services or write to the filesystem.
