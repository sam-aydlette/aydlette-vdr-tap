"""TAP Aydlette VDR plugin AppConfig."""

from tap_plugins.base import TapPluginConfig


class AydletteVdrConfig(TapPluginConfig):
    """Eight models, seven edges, three seeds (the declaration dimensions among them), four Search runners and three
    collectors: declarations from dimensions, check records, and the evaluations, written as fedramp_20x_vdr evaluations of
    scheme `aydlette`."""

    def ready(self) -> None:
        super().ready()
        from tap_cares.registry import register_collector
        from tap_plugin.fedramp_20x_vdr.methods import register_method

        from tap_plugin.aydlette_vdr.collectors.check_records.collector import CheckRecordsCollector
        from tap_plugin.aydlette_vdr.collectors.declarations.collector import DeclarationsCollector
        from tap_plugin.aydlette_vdr.collectors.vdr_evaluations.collector import VdrEvaluationsCollector

        register_collector(
            key="vdr_evaluations",
            scope="aydlette_vdr",
            cls=VdrEvaluationsCollector,
            name="Aydlette VDR Evaluations",
            description=(
                "Writes the vulnerability-evidence method's IRV and LEV for every open exposure as fedramp_20x_vdr "
                "evaluations of scheme aydlette, so other methods on the grid can read them. Internet unreachability is "
                "backed only when reconciliation supports it. Run after fedramp_20x_vdr:vdr_exposures. Reads the grid; "
                "no network."
            ),
        )
        register_collector(
            key="declarations",
            scope="aydlette_vdr",
            cls=DeclarationsCollector,
            name="Aydlette VDR Declarations",
            description=(
                "Reads each component's exposure intent, data classification, criticality and agency scope from the "
                "dimensions on its node, and each declared flow from computing_core's application flows. Settings map "
                "a provider's own dimensions and values onto the method's. Reads the grid; no network. Run before "
                "vdr_evaluations."
            ),
        )
        register_collector(
            key="check_records",
            scope="aydlette_vdr",
            cls=CheckRecordsCollector,
            name="Aydlette VDR Check Records",
            description=(
                "Reads a provider's register of decided check records (one JSON document over HTTPS) and writes one "
                "for each check on the grid it reaches. A record the register drops goes back to a proposal. Settings "
                "map the register's field names and check ids to the grid's. No credentials. Run before vdr_evaluations."
            ),
        )
        # One method writes one scheme. Only this collector's cited inputs back a factor: a person's evidence does not
        # count on this method's evaluations, and the method rests on no documented default.
        register_method(
            scheme="aydlette",
            evaluator="aydlette_vdr",
            collector=("aydlette_vdr", "vdr_evaluations"),
            accepts_evidence=False,
            documented_defaults=(),
        )
