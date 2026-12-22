#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let first = ordonnanz_config::check_str(&text);
    let second = ordonnanz_config::check_str(&text);

    // The checker must never panic and must be a pure function of its input.
    assert_eq!(first.diagnostics.len(), second.diagnostics.len());
    for (left, right) in first.diagnostics.iter().zip(second.diagnostics.iter()) {
        assert_eq!(left.code, right.code);
        assert_eq!(left.pointer, right.pointer);
    }
});