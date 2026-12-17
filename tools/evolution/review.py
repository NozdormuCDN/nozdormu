"""E14/E15: closed, offline review of declarations. Never authorize a release."""
from pathlib import Path
import re

from collect import ROOT, digest, read, require
from runner import Parser, REPOSITORIES, encode, repositories
from scenario import parse
from soak import simulate

SCHEMA = read(ROOT / 'release/manifest.schema.json')


def validate(value, rule):
    # Closed subset used only by this bundled schema; refs never leave this file.
    if '$ref' in rule:
        return validate(value, SCHEMA['$defs'][rule['$ref'].split('/')[-1]])
    if 'enum' in rule:
        require(any(type(v) is type(value) and v == value for v in rule['enum']))
        return
    kinds = rule['type']
    if isinstance(kinds, list):
        if value is None and 'null' in kinds:
            return
        kinds = kinds[0]
    require(type(value) is {'object': dict, 'boolean': bool, 'integer': int, 'string': str}[kinds])
    if kinds == 'object':
        require(set(value) == set(rule['required']) == set(rule['properties']))
        for name, child in rule['properties'].items():
            validate(value[name], child)
    elif kinds == 'string':
        require(re.fullmatch(rule['pattern'], value))
    elif kinds == 'integer':
        require(rule['minimum'] <= value < 2**63)


def review(doc):
    validate(doc, SCHEMA)
    pair = digest([doc['A'], doc['B']])
    blockers = ['offline_only', 'raw_evidence_unverified']
    versions = {}
    for repo in REPOSITORIES:
        a, b = (doc[v]['repositories'][repo] for v in ('A', 'B'))
        versions[repo] = dict(A=a['head'], B=b['head'], changed=a != b)
        if not a['clean'] or not b['clean']:
            blockers.append('dirty:' + repo)
    if doc['A'] == doc['B']:
        blockers.append('identical_builds')
    for key, matrix in doc['compatibility'].items():
        blockers.extend(key + ':' + name for name, ok in matrix.items() if not ok)
    rollback = doc['rollback']
    blockers.extend('rollback:' + key for key, value in rollback.items() if not value)
    if rollback['restore_A_sha256'] != digest(doc['A']):
        blockers.append('rollback:target_mismatch')
    gates = {}
    for key, entry in doc['gates'].items():
        # A bound digest is still only a declaration until the evidence is verified.
        gates[key] = dict(entry, declared_status=entry['status'],
                          status='failed' if entry['status'] == 'failed' else 'blocked')
        if (entry['status'] != 'passed' or entry['skipped'] != 0 or
                entry['pair_sha256'] != pair or entry['evidence_sha256'] is None):
            blockers.append('gate:' + key)
    return dict(mode='offline_review', status='blocked', release_lock=False, recommend_release=False,
                pair_sha256=pair, manifest_sha256=digest(doc), versions=versions, blockers=blockers,
                gates=gates, rollback=rollback, h3=doc['h3'])


def package(doc):
    result = review(doc)
    repos, blockers = repositories()
    result['workspace_blockers'] = blockers
    result['workspace_sha256'] = digest(repos)
    summaries = []
    for n in range(4, 10):
        sample = read(ROOT / f'fixtures/sop{n}.json')
        parsed = parse(sample, digest(repos))
        summaries.append(dict(sop=n, status=parsed['status'], rows=len(parsed['records']),
                              measurement=parsed['measurement'], missing=parsed['missing_evidence'], sha256=digest(sample)))
    result['synthetic'] = summaries
    config = read(ROOT / 'scenarios/soak.json')
    run = simulate(config, digest(repos))
    result['soak'] = dict(status=run['status'], measurement=run['measurement'], samples=len(run['samples']), events=run['events'],
                          target_req_s=run['target_req_s'], rss_growth_pct=run['rss_growth_pct'],
                          sha256=digest(config))
    return result


def markdown(result):
    lines = ['# 离线评审包 · E13–E15', '',
             f"判定 **{result['status']}**，推荐发布：`false`。仅合成夹具；A/B 是示例锁，真实版本和制品未知。",
             f"清单 `{result['manifest_sha256']}`，工作区元数据 `{result['workspace_sha256']}`。",
             '工作区阻塞：' + ('、'.join(f"{name}（{', '.join(issues)}）" for name, issues in
                                   sorted(result['workspace_blockers'].items())) or '无') + '。', '',
             '|示例仓|A|B|锁差异|', '|---|---|---|---|']
    for name, v in result['versions'].items():
        lines.append(f"|{name}|{v['A'][:12]}|{v['B'][:12]}|{'有' if v['changed'] else '无'}|")
    lines += ['', '## 合成摘要（与版本证据分离）', '', '|SOP|解析|记录数|真实阻塞|样本 SHA-256|', '|---|---|---:|---|---|']
    for row in result['synthetic']:
        lines.append(f"|{row['sop']}|{row['status']}|{row['rows']}|{', '.join(row['missing'])}|{row['sha256']}|")
    run = result['soak']
    lines += ['', f"E13 `{run['status']}`，虚拟 {run['target_req_s']} req/s，{run['samples']} 个采样点，RSS 增长 {run['rss_growth_pct']}%。",
              f"配置 `{run['sha256']}`。无实际长稳窗口。", '', '|故障|中断窗口 s|恢复 s|丢失修订|隔离|', '|---|---|---:|---:|---|']
    for event in run['events']:
        lines.append(f"|{event['kind']}|{event['interruption_s']}|{event['recovery_s']}|{event['lost_revisions']}|{event['isolated']}|")
    lines += ['', '## 申报状态与缺证', '', '|门槛|申报|离线判定|跳过|证据 SHA-256|', '|---|---|---|---|---|']
    for key, gate in sorted(result['gates'].items()):
        skipped = gate['skipped'] if gate['skipped'] is not None else '未知'
        lines.append(f"|{key}|{gate['declared_status']}|{gate['status']}|{skipped}|{gate['evidence_sha256'] or '未知'}|")
    lines += ['', '阻塞：' + '、'.join(result['blockers']) + '。', '',
              f"H3 声明 `{result['h3']}`；保留 TCP 排空和可选重连/H2 回退，不承诺无损。",
              '回退入口（受控说明摘要）：' + (result['rollback']['procedure_sha256'] or '未知') + '。',
              '停止扩展，关闭新路径；核验前像及兼容矩阵后恢复 A，复检业务、修订、证书、解析和残留。未执行回退。']
    return '\n'.join(lines) + '\n'


def main():
    parser = Parser(allow_abbrev=False)
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--markdown', action='store_true')
    args = parser.parse_args()
    try:
        result = package(read(args.fixture))
        print(markdown(result) if args.markdown else encode(result), end='')
        return 3
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        print('{"error":"invalid_review","recommend_release":false}')
        return 2
    except OSError:
        print('{"error":"unavailable","recommend_release":false}')
        return 3


if __name__ == '__main__':
    raise SystemExit(main())
