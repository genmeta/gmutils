use super::*;

#[test]
fn only_installation_review_excludes_development_and_picks_the_highest_store_match() {
    let id = "alice.dhttp.net/std/demo";
    let rows = [
        json!({"id":id, "version":"1.9.0"}),
        json!({"id":id, "version":"1.11.0","development":true}),
        json!({"id":id, "version":"2.0.0"}),
        json!({"id":id, "version":"1.10.0"}),
    ];
    let receipt = json!({"id":"alice.dhttp.net/agent","version":"1.0.0"});
    let installed = Lookup::Installed(&receipt);
    let author = Some("alice.dhttp.net");
    let name = "std/demo";
    let req = Some("^1.0.0");
    assert_eq!(
        installed.matching(&rows, name, author, req).unwrap(),
        [&rows[3]]
    );
    assert!(
        installed
            .matching(&rows, name, author, Some("=1.11.0"))
            .is_err()
    );
    assert!(
        installed
            .matching(&rows, name, Some("bob.dhttp.net"), req)
            .is_err()
    );
    let show = Lookup::Show(name, None);
    assert_eq!(
        show.matching(&rows, name, author, req).unwrap(),
        [&rows[0], &rows[1], &rows[3]]
    );
}
