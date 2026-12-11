use super::*;

// Finding rust-client-16: every field name of every generated record layout has an arm in
// `field`, so the `unreachable!` there cannot be reached by a regenerated table either.
#[test]
fn every_generated_field_has_an_arm() {
    let r = Record::default();
    let mut n = 0;
    for (_, layout) in RECORD_FIELDS {
        for name in layout {
            let _ = field(&r, name).set();
            n += 1;
        }
    }
    assert!(n > 0, "no generated record fields");
}
