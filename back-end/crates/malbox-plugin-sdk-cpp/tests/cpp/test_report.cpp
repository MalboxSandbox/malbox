// Parity test: the JSON the C++ ReportBuilder emits for fixed inputs must
// match the fixtures in `crates/malbox-plugin-core/tests/fixtures`, which the
// Rust (and, for `report-labels.json`, the Python) builder tests check too.
// Any divergence between the SDKs breaks one of these tests.
//
// Usage: test_report <fixture-dir>

#include <malbox/report.hpp>
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

using namespace malbox::report;

/// The fixture `name` without its single trailing LF; throws when unreadable.
static std::string read_fixture(const std::string& dir, const char* name) {
    std::string path = dir + "/" + name;
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open fixture " + path);
    std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    if (in.bad()) throw std::runtime_error("cannot read fixture " + path);
    if (text.empty() || text.back() != '\n') {
        throw std::runtime_error("fixture " + path + " must end in one LF");
    }
    text.pop_back();
    return text;
}

static bool expect_json(const char* what, const std::string& actual, const std::string& expected) {
    if (actual == expected) return true;
    std::fprintf(stderr, "%s: C++ report JSON does not match.\n", what);
    std::fprintf(stderr, "expected: %s\n", expected.c_str());
    std::fprintf(stderr, "actual:   %s\n", actual.c_str());
    return false;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: test_report <fixture-dir>\n");
        return 2;
    }
    std::string golden;
    std::string labels_golden;
    try {
        golden = read_fixture(argv[1], "report.json");
        labels_golden = read_fixture(argv[1], "report-labels.json");
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 2;
    }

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

    if (!expect_json("report.json", json, golden)) return 1;

    Report labelled = ReportBuilder("p", "1")
        .labels({"first"})
        .verdict(Classification::Suspicious, 150)
        .labels({"second", "first"})
        .build();
    if (!expect_json("report-labels.json", to_json(labelled), labels_golden)) return 1;

    if (ReportBuilder("p", "1").labels({}).build().verdict) {
        std::fprintf(stderr, "Empty labels created a verdict.\n");
        return 1;
    }
    Report unknown = ReportBuilder("p", "1").labels({"x"}).build();
    if (!unknown.verdict || unknown.verdict->classification != Classification::Unknown) {
        std::fprintf(stderr, "Labels alone did not make an unknown verdict.\n");
        return 1;
    }
    Report zero = ReportBuilder("p", "1").verdict(Classification::Clean, 0).build();
    if (!expect_json("zero score", to_json(zero),
                     "{\"schema_version\":3,\"plugin\":{\"id\":\"p\",\"version\":\"1\"},"
                     "\"verdict\":{\"classification\":\"clean\",\"score\":0}}")) {
        return 1;
    }

    Report incomplete = ReportBuilder("p", "1")
        .gap(Gap(GapCode::EventLimit, "4 events were not evaluated")
                 .with_count(4)
                 .with_setting("max_events")
                 .with_source("sigma")
                 .with_section("events"))
        .gap(Gap(GapCode::StoppedEarly, "emulation stopped"))
        .build();
    if (!expect_json("gaps", to_json(incomplete),
                     "{\"schema_version\":3,\"plugin\":{\"id\":\"p\",\"version\":\"1\"},"
                     "\"gaps\":[{\"code\":\"event_limit\","
                     "\"message\":\"4 events were not evaluated\",\"count\":4,"
                     "\"setting\":\"max_events\",\"source\":\"sigma\","
                     "\"section\":\"events\"},"
                     "{\"code\":\"stopped_early\",\"message\":\"emulation stopped\"}]}")) {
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

    std::printf("test_report: parity with shared fixtures OK\n");
    return 0;
}
