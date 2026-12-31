#!/usr/bin/env python3

"""Host plugin that extracts malware configurations with configextractor-py.

Runs MACO, MWCP and CAPE parsers from the directories in
``MALBOX_CX_PARSER_DIRS`` over every routed artifact and reports the
configurations they extract as report sections, indicators and child
artifacts.
"""

import logging
import os

import malbox_plugin_sdk as malbox

from configextractor_host import (
    ChildArtifact,
    Conversion,
    ParserLoadError,
    convert,
    load_extractor,
    parser_dirs_from_env,
    skip_install_from_env,
)

PLUGIN_NAME = "host-config-extractor"
PLUGIN_VERSION = "0.1.0"

PARSER_TIMEOUT = 90
"""Seconds each parser may run; keep below ``[routing] timeout`` in plugin.toml."""


class ConfigExtractorPlugin(malbox.HostPlugin):
    def __init__(self):
        super().__init__()
        self.cx = None
        self.load_error = "parsers not loaded yet"
        self.load_problems: list[str] = []

    def on_start(self, config: dict[str, str]):
        dirs = parser_dirs_from_env(os.environ)
        try:
            self.cx, self.load_problems = load_extractor(
                dirs,
                skip_install=skip_install_from_env(os.environ),
                logger=logging.getLogger(PLUGIN_NAME),
            )
        except ParserLoadError as exc:
            self.load_error = str(exc)
            malbox.error(f"{PLUGIN_NAME}: {exc}")
            return
        for problem in self.load_problems:
            malbox.warn(f"{PLUGIN_NAME}: skipped parser directory {problem}")
        malbox.info(
            f"{PLUGIN_NAME}: loaded {len(self.cx.parsers)} parsers from {len(dirs)} directories"
        )

    def health_check(self) -> malbox.HealthStatus:
        if self.cx is None:
            return malbox.HealthStatus.Unhealthy(self.load_error)
        if self.load_problems:
            return malbox.HealthStatus.Degraded(
                "skipped parser directories: " + "; ".join(self.load_problems)
            )
        return malbox.HealthStatus.Healthy()

    def analyze_artifact(self, ctx: malbox.Context):
        if self.cx is None:
            raise malbox.TaskError(
                "configuration", f"no parsers loaded: {self.load_error}"
            )

        ctx.progress(0.0, "running parsers")
        results = self.cx.run_parsers(
            str(ctx.task().sample_path), timeout=PARSER_TIMEOUT
        )
        conversion = convert(results, self.describe)

        ctx.progress(0.8, "pushing extracted binaries")
        pushed = push_artifacts(ctx, conversion.artifacts)
        if len(pushed) < len(conversion.artifacts):
            ctx.warn(
                f"artifact limit reached: pushed {len(pushed)} of "
                f"{len(conversion.artifacts)} extracted binaries"
            )

        ctx.results().push(
            build_report(conversion, pushed, len(self.cx.parsers)).build()
        )
        ctx.progress(1.0, "done")

    def describe(self, parser_id: str) -> dict:
        extractor = self.cx.parsers.get(parser_id)
        return self.cx.get_details(extractor) if extractor else {}


def push_artifacts(ctx: malbox.Context, artifacts: list[ChildArtifact]) -> set[str]:
    """Push parser binaries until the job's artifact budget runs out; return the pushed SHA-256s."""
    pushed: set[str] = set()
    for artifact in artifacts:
        try:
            ctx.results().push_artifact(
                artifact.name, data=artifact.data, relation=artifact.relation
            )
        except malbox.ArtifactLimitError:
            break
        pushed.add(artifact.sha256)
    return pushed


def build_report(
    conversion: Conversion, pushed: set[str], parser_count: int
) -> malbox.ReportBuilder:
    """Build the plugin report for one sample."""
    report = malbox.ReportBuilder(PLUGIN_NAME, PLUGIN_VERSION)
    report.display_name("Config Extractor")
    report.raw(conversion.raw)

    families = conversion.families
    if conversion.hits:
        report.summary(
            f"Extracted {len(conversion.hits)} malware configuration(s): {', '.join(families) or 'unknown family'}"
        )
        report.verdict(
            malbox.Classification.Malicious,
            score=100,
            confidence=malbox.Confidence.High,
        )
        report.labels(families)
    else:
        report.summary(
            f"No malware configuration extracted ({parser_count} parsers loaded)"
        )
        report.verdict(malbox.Classification.Unknown)

    for ioc in conversion.indicators:
        report.indicator(malbox.Indicator(ioc.kind, ioc.value, context=ioc.context))
    for ttp in conversion.ttps:
        report.ttp(
            malbox.Ttp(
                ttp, ttp, evidence="listed in an extracted malware configuration"
            )
        )

    for index, hit in enumerate(conversion.hits):
        blocks = [
            malbox.Block.kv(
                [malbox.KvPair(k, v, mono=(k == "Parser")) for k, v in hit.details]
            )
        ]
        for protocol, connections in hit.network.items():
            blocks.append(malbox.Block.heading(3, protocol.upper()))
            blocks.append(table(connections))
        if hit.indicators:
            blocks.append(malbox.Block.heading(3, "Indicators"))
            blocks.append(
                malbox.Block.iocs(
                    [
                        malbox.Indicator(i.kind, i.value, context=i.context)
                        for i in hit.indicators
                    ]
                )
            )
        if hit.artifacts:
            blocks.append(malbox.Block.heading(3, "Binaries"))
            blocks.append(
                table(
                    [
                        {
                            "name": a.name,
                            "type": a.datatype,
                            "size": len(a.data),
                            "sha256": a.sha256,
                            "pushed": "yes"
                            if a.sha256 in pushed
                            else "no (artifact limit)",
                        }
                        for a in hit.artifacts
                    ]
                )
            )
        if hit.other:
            blocks.append(malbox.Block.heading(3, "Other data"))
            blocks.append(malbox.Block.json(hit.other, collapsed=False))
        report.section(f"parser-{index}", f"{hit.name} ({hit.framework})", blocks)

    if conversion.errors:
        report.section(
            "errors",
            "Parser errors",
            [
                malbox.Block.callout(
                    "warn", f"{len(conversion.errors)} parser(s) raised an exception."
                ),
                table(
                    [
                        {
                            "parser": e.parser_id,
                            "framework": e.framework,
                            "exception": e.exception,
                        }
                        for e in conversion.errors
                    ]
                ),
            ],
        )

    no_config = [m for m in conversion.misses if not m.exception]
    if no_config:
        report.section(
            "no-config",
            "Matched without a configuration",
            [
                table(
                    [
                        {
                            "parser": m.parser_id,
                            "framework": m.framework,
                            "yara_hits": ", ".join(m.yara_hits),
                        }
                        for m in no_config
                    ]
                )
            ],
        )
    return report


def table(rows: list[dict]) -> malbox.Block:
    """A table whose columns are the keys of ``rows``, in first-seen order."""
    keys = list(dict.fromkeys(k for row in rows for k in row))
    columns = [malbox.Column(k, k.replace("_", " ").capitalize()) for k in keys]
    return malbox.Block.table(columns, rows)


if __name__ == "__main__":
    malbox.run(ConfigExtractorPlugin())
