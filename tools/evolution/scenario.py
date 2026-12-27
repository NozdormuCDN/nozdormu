"""E05 offline scenario catalog and golden summaries."""
import re
import sys

from adapters import baselines, http1, summaries
from collect import ROOT, cli, count, encode, read, require

ADAPTERS = {1: baselines.iperf, 2: http1.parse, 3: baselines.protocols,
            **dict.fromkeys(range(4, 10), summaries.parse)}


def parse(doc, manifest):
    require(count(doc['version']) == 1 and count(doc['sop']) in ADAPTERS)
    require(doc['config_sha256'] is None or re.fullmatch('[0-9a-f]{64}', doc['config_sha256']))
    result = ADAPTERS[doc['sop']](doc, manifest)
    result.update(mode='fixture', sop=doc['sop'], release_lock=False)
    return result


if __name__ == '__main__':
    if sys.argv[1:] == ['--catalog']:
        print(encode(read(ROOT / 'scenarios/catalog.json')), end='')
    else:
        raise SystemExit(cli(parse))
