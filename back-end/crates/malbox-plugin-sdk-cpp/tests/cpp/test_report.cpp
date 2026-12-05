// Parity test: the JSON emitted by the C++ ReportBuilder for a fixed input
// must match the golden string embedded below (and the same golden is
// asserted against from the Rust side — see the
// `parity_golden_matches_cpp_output` test in
// `crates/malbox-plugin-sdk/src/types/report/mod.rs`).
//
// Any divergence between the two SDKs will break exactly one of these two
// tests, making drift immediately visible.

#include <malbox/report.hpp>
#include <cassert>
#include <cstdio>
#include <stdexcept>
#include <string>

using namespace malbox::report;

// Keep in exact sync with the Rust golden in
// `crates/malbox-plugin-sdk/src/report.rs::PARITY_GOLDEN`.
static constexpr const char* GOLDEN_JSON =
    "{"
    "\"schema_version\":3,"
    "\"plugin\":{\"id\":\"yara\",\"version\":\"1.0.0\",\"display_name\":\"YARA Scanner\"},"
    "\"verdict\":{\"classification\":\"malicious\",\"score\":87,\"confidence\":\"high\",\"labels\":[\"trojan\"]},"
    "\"indicators\":[{\"kind\":\"hash.sha256\",\"value\":\"abc\",\"context\":\"sample\"}],"
    "\"ttps\":[{\"id\":\"T1055\",\"name\":\"Process Injection\"}],"
    "\"artifacts\":[{\"result_name\":\"details.json\",\"kind\":\"other\"}],"
    "\"summary\":\"Matched 1 rule\","
    "\"sections\":[{\"id\":\"overview\",\"title\":\"Overview\",\"blocks\":["
        "{\"type\":\"heading\",\"level\":2,\"text\":\"Rules\"},"
        "{\"type\":\"markdown\",\"text\":\"1 match\"},"
        "{\"type\":\"divider\"}"
    "],\"children\":[{\"id\":\"overview-rules\",\"title\":\"Rules\",\"blocks\":["
        "{\"type\":\"markdown\",\"text\":\"r1\"}"
    "]}]},{\"id\":\"capa\",\"title\":\"Capabilities\",\"blocks\":["
        "{\"type\":\"callout\",\"level\":\"note\",\"text\":\"output truncated\"},"
        "{\"type\":\"tree\",\"nodes\":[{\"label\":\"root\",\"children\":[{\"label\":\"leaf\"}]}],\"style\":\"plain\"}"
    "],\"source\":\"capa\",\"collapsed\":true,\"view\":\"behavior\",\"topic\":\"capabilities\"}],"
    "\"sources\":[{\"id\":\"capa\",\"display_name\":\"capa\",\"version\":\"7.0\","
        "\"verdict\":{\"classification\":\"suspicious\"},\"failed\":true}],"
    "\"views\":[{\"id\":\"behavior\",\"title\":\"Behavior\",\"icon\":\"activity\"}]"
    "}";

int main() {
    Report r = ReportBuilder("yara", "1.0.0")
        .display_name("YARA Scanner")
        .summary("Matched 1 rule")
        .verdict(Classification::Malicious, 87, Confidence::High)
        .labels({"trojan"})
        .indicator(Indicator(IndicatorKind::HashSha256, "abc").with_context("sample"))
        .ttp(Ttp("T1055", "Process Injection"))
        .artifact(ArtifactRef("details.json", "other"))
        .section("overview", "Overview", [](SectionBuilder& s) {
            s.heading(2, "Rules").markdown("1 match").divider()
                .subsection("overview-rules", "Rules", [](SectionBuilder& c) { c.markdown("r1"); });
        })
        .section("capa", "Capabilities", [](SectionBuilder& s) {
            s.source("capa")
                .collapsed()
                .view("behavior")
                .topic("capabilities")
                .callout(CalloutLevel::Note, "output truncated")
                .tree({TreeNode{"root", {TreeNode{"leaf", {}, ""}}, ""}}, TreeStyle::Plain);
        })
        .source(ReportSource("capa")
                    .with_display_name("capa")
                    .with_version("7.0")
                    .with_verdict(Classification::Suspicious)
                    .with_failed())
        .view(ReportView("behavior", "Behavior").with_icon("activity"))
        .build();

    std::string json = to_json(r);

    if (json != GOLDEN_JSON) {
        std::fprintf(stderr, "C++ report JSON does not match golden.\n");
        std::fprintf(stderr, "expected: %s\n", GOLDEN_JSON);
        std::fprintf(stderr, "actual:   %s\n", json.c_str());
        return 1;
    }

    // Also verify the helper that packages the JSON into a PluginResult.
    malbox::PluginResult pr = into_plugin_result(r);
    assert(pr.tag() == malbox::PluginResult::Tag::Json);
    assert(pr.name() == "report");
    // Data size matches the serialized JSON length.
    assert(pr.data().size() == json.size());

    bool threw = false;
    try {
        (void)Indicator::custom("Bad", "x");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    if (!threw) {
        std::fprintf(stderr, "Indicator::custom(\"Bad\") did not throw.\n");
        return 1;
    }
    if (Indicator::custom("my_tag", "x").kind != "custom.my_tag") {
        std::fprintf(stderr, "Indicator::custom kind mismatch.\n");
        return 1;
    }

    bool kind_threw = false;
    try {
        (void)Indicator(static_cast<IndicatorKind>(9999), "x");
    } catch (const std::invalid_argument&) {
        kind_threw = true;
    }
    if (!kind_threw) {
        std::fprintf(stderr, "Out-of-range IndicatorKind did not throw.\n");
        return 1;
    }

    std::printf("test_report: parity with Rust golden OK\n");
    return 0;
}
