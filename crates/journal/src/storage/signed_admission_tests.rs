use super::{SCHEMA, SIGNED_ADMISSIONS};

/// W708: the signed-admission list names exactly the schema tables that
/// bind a nonce, so a new signed table cannot miss the replay check or
/// the admission mark.
#[test]
fn the_signed_admission_list_is_every_table_with_a_nonce() {
    let mut with_nonce: Vec<&str> = SCHEMA
        .iter()
        .filter(|(_, sql)| sql.starts_with("CREATE TABLE") && sql.contains(" nonce TEXT"))
        .map(|(name, _)| *name)
        .collect();
    let mut listed: Vec<&str> = SIGNED_ADMISSIONS.iter().map(|(name, _)| *name).collect();
    with_nonce.sort_unstable();
    listed.sort_unstable();
    assert_eq!(listed, with_nonce);
}
