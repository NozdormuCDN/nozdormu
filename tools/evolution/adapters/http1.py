"""SOP 2: one independent ordered experiment per constant rate."""
from collect import count, digest, evidence, fields, require, validate
from compare import compare

RATES = (20000, 50000, 100000, 130000)
COLUMNS = ('requests', 'responses', 'p99_us', 'errors', 'timeouts', 'wrong_content',
           'revision_regressions', 'residuals', 'origin_delta', 'saturated', 'contention')


def parse(doc, manifest):
    fields(doc, 'version sop config_sha256 peak wrk2 columns rates')
    peak = doc['peak']
    fields(peak, 'version warmup_ms window_ms requests responses errors timeouts origin_delta')
    require(count(peak['window_ms']) > 0 and count(peak['requests']) > 0)
    records = []
    row = evidence(doc, manifest, task='E05', sop=2, scenario='peak', tool='wrk',
                   tool_version=peak['version'], unit='req/s', config_sha256=doc['config_sha256'],
                   **{k: v for k, v in peak.items() if k != 'version'})
    if row['responses'] is not None:
        row['actual'] = row['responses'] * 1000 / row['window_ms']
    failed = any(row[k] for k in ('origin_delta', 'errors', 'timeouts'))
    missing = None in peak.values() or doc['config_sha256'] is None
    failed |= row['responses'] is not None and row['responses'] != row['requests']
    records.append(dict(record=validate(row), status='failed' if failed else 'blocked' if missing else 'parsed'))
    meta = doc['wrk2']
    fields(meta, 'version duration_ms calibration_ms co_corrected')
    require(doc['columns'] == list(COLUMNS) and isinstance(doc['rates'], list))
    ms = count(meta['duration_ms']) - count(meta['calibration_ms'])
    require(meta['duration_ms'] >= 15000 and meta['calibration_ms'] == 10000 and ms > 0)
    require(type(meta['co_corrected']) is bool)
    validate(dict(row, tool_version=meta['version']))
    comparisons = {}
    for rate in doc['rates']:
        fields(rate, 'target pairs')
        target = count(rate['target'])
        require(target in RATES and str(target) not in comparisons and isinstance(rate['pairs'], list))
        pairs = []
        for i, pair in enumerate(rate['pairs']):
            fields(pair, 'phase order a b')
            parsed = dict(phase=pair['phase'], order=pair['order'])
            for side in ('a', 'b'):
                require(isinstance(pair[side], list))
                data = dict(zip(COLUMNS, pair[side], strict=True))
                req, res = data['requests'], data['responses']
                require(req is None or count(req) > 0)
                origin = data.pop('origin_delta')
                residuals = data['residuals']
                sent = count(req) * 1000 / ms if req is not None else None
                actual = count(res) * 1000 / ms if res is not None else None
                row = evidence(doc, manifest, task='E05', sop=2, scenario='steady', tool='wrk2',
                               tool_version=meta['version'], config_sha256=doc['config_sha256'],
                               unit='req/s', target=target, actual=actual, requests=req,
                               responses=res, p99_us=data['p99_us'], errors=data['errors'],
                               timeouts=data['timeouts'], origin_delta=origin, window_ms=ms,
                               warmup_ms=meta['calibration_ms'], cleanup=None if residuals is None
                               else 'residual' if residuals else 'clean')
                records.append(dict(record=row, pair=i, side=side,
                                    status='parsed' if meta['version'] and meta['co_corrected'] else 'blocked'))
                # Origin misses are correctness failures, even on excluded rounds.
                parsed[side] = dict(**data, window_ms=ms, sent_rps=sent, expected_negative=0,
                                    origin_delta=origin)
            pairs.append(parsed)
        config = doc['config_sha256']
        spec = dict(version=1, selected=True, authorized=True, recoverable=True,
                    corpus=meta['version'] is not None and meta['co_corrected'] and config is not None,
                    fixed=digest([config, meta, 'hot', 'h1', target]), factor='implementation',
                    target=target, pairs=pairs)
        comparisons[str(target)] = compare(spec, manifest)['comparison']
    statuses = {value['status'] for value in comparisons.values()}
    if failed or 'failed' in statuses:
        status = 'failed'
    elif missing or len(comparisons) != len(RATES) or 'blocked' in statuses:
        status = 'blocked'
    elif 'uncertain' in statuses:
        status = 'uncertain'
    else:
        status = 'passed'
    return dict(records=records, comparison=comparisons, status=status,
                missing_rates=[r for r in RATES if str(r) not in comparisons])
