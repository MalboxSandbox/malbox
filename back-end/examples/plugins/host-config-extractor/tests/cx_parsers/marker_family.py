"""Extracts a fixed configuration from samples containing MALBOX_CX_MARKER."""

from maco import extractor, model


class MarkerFamily(extractor.Extractor):
    """Extracts a fixed configuration from samples containing MALBOX_CX_MARKER."""

    family = "markerfam"
    author = "malbox@tests"
    last_modified = "2026-11-30"
    sharing = "TLP:CLEAR"
    yara_rule = """
rule MarkerFamily
{
    strings:
        $marker = "MALBOX_CX_MARKER"
    condition:
        $marker
}
"""

    def run(self, stream, matches=None):
        ret = model.ExtractorModel(family=self.family)
        ret.version = "1.0"
        ret.attack.append("T1071")
        ret.http.append(
            ret.Http(uri="http://evil.example.com:8080/gate.php", usage="c2")
        )
        ret.tcp.append(
            ret.Connection(server_ip="10.1.2.3", server_port=4444, usage="c2")
        )
        ret.mutex.append("Global\\markerfam")
        ret.binaries.append(ret.Binary(datatype="payload", data=b"MZ-payload"))
        return ret
