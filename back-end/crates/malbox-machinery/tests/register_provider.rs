//! Compile-time checks of `register_provider!`.

#[test]
fn invalid_capability_lists_fail_to_compile() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}
