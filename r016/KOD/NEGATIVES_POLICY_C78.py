"""Mutate real ACTIVE evidence and require independent semantic rejection."""
import argparse
import json
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from AUDIT_POLICY_C78 import audit_case, js, dg, read
from NEGATIVES_CHECKPOINTS_C77 import rechain, forge_refusal


def execute(root, sql, args=(), filename='MACHINE.sqlite'):
    c = sqlite3.connect(Path(root) / filename)
    try:
        c.execute(sql, args)
        c.commit()
    finally:
        c.close()


def forge(root, table, change):
    c = sqlite3.connect(Path(root) / 'MACHINE.sqlite')
    c.row_factory = sqlite3.Row
    try:
        trigger = c.execute("SELECT sql FROM sqlite_master WHERE name=?", (table + '_no_UPDATE',)).fetchone()[0]
        c.execute('DROP TRIGGER ' + table + '_no_UPDATE')
        row = c.execute('SELECT * FROM ' + table + ' ORDER BY rowid LIMIT 1').fetchone()
        body = json.loads(row['body'])
        change(body)
        key = 'job' if table == 'c78_budget_stops' else 'id'
        c.execute('UPDATE ' + table + ' SET body=?,digest=? WHERE ' + key + '=?', (js(body), dg(body), row[key]))
        event = c.execute('SELECT payload FROM events WHERE seq=?', (row['event_seq'],)).fetchone()
        payload = json.loads(event[0])
        field = {'c78_active_plans': 'plan_sha', 'c78_active_answers': 'answer_sha', 'c78_budget_stops': 'record_sha'}[table]
        payload[field] = dg(body)
        c.execute('UPDATE events SET payload=? WHERE seq=?', (js(payload), row['event_seq']))
        rechain(c)
        c.execute(trigger)
        c.commit()
    finally:
        c.close()


def delete_answer(root):
    c = sqlite3.connect(Path(root) / 'MACHINE.sqlite')
    try:
        trigger = c.execute("SELECT sql FROM sqlite_master WHERE name='c78_active_answers_no_DELETE'").fetchone()[0]
        c.execute('DROP TRIGGER c78_active_answers_no_DELETE')
        c.execute('DELETE FROM c78_active_answers WHERE rowid=(SELECT min(rowid) FROM c78_active_answers)')
        c.execute(trigger)
        c.commit()
    finally:
        c.close()


def false_empty(body):
    body['models'] = []
    body['models_sha'] = dg([])
    body['hypotheses_exhausted'] = True


def run(work, code):
    work, code = Path(work), Path(code)
    plan = lambda change: lambda root: forge(root, 'c78_active_plans', change)
    answer = lambda change: lambda root: forge(root, 'c78_active_answers', change)
    cases = [
        ('PLAN_MODE_FORGED', 'ACTIVE_BASIC', True, plan(lambda b: b.update(mode='CONSENSUS'))),
        ('PLAN_H_RESEALED', 'ACTIVE_BASIC', True, plan(lambda b: b.update(before_h=b['before_h'][:1], before_h_sha=dg(b['before_h'][:1])))),
        ('PLAN_OMITS_EVIDENCE', 'ACTIVE_BASIC', True, plan(lambda b: b.update(evidence_before=b['evidence_before'][1:]))),
        ('PLAN_SOURCE_RESEALED', 'ACTIVE_BASIC', True, plan(lambda b: b.update(source_sha='0' * 64))),
        ('PLAN_FALSE_VOTES', 'ACTIVE_BASIC', True, plan(lambda b: b.update(allow_votes=b['allow_votes'] + 1))),
        ('PLAN_FALSE_SCORE', 'ACTIVE_BASIC', True, plan(lambda b: b.update(score=0))),
        ('PLAN_REUSES_OBSERVED_E1', 'ACTIVE_BASIC', True, lambda root: forge(root, 'c78_active_plans', lambda b: b.update(coord=read(root / 'PUBLIC_CONTRACT.json')['e1']))),
        ('PLAN_FALSE_PROBE_INDEX', 'ACTIVE_BASIC', True, plan(lambda b: b.update(probe=7))),
        ('ANSWER_FALSE_PHYSICAL_LABEL', 'ACTIVE_BASIC', True, answer(lambda b: b.update(label='DENY' if b['label'] == 'ALLOW' else 'ALLOW'))),
        ('ANSWER_FALSE_RECEIPT', 'ACTIVE_BASIC', True, answer(lambda b: b.update(receipt_sha='1' * 64))),
        ('ANSWER_ERASES_H', 'ACTIVE_BASIC', True, answer(lambda b: b.update(after_h=[], after_h_sha=dg([])))),
        ('ANSWER_FALSE_PARENT_H', 'ACTIVE_BASIC', True, answer(lambda b: b.update(before_h_sha='2' * 64))),
        ('ANSWER_MISSING', 'ACTIVE_BASIC', False, delete_answer),
        ('PHYSICAL_ORIGIN_MISSING', 'ACTIVE_BASIC', False, lambda root: execute(root, "DELETE FROM origins WHERE id LIKE '%/ACTIVE/0'", filename='LIVE_TARGET/PHYSICAL.sqlite')),
        ('POLICY_BOUND_TO_WRONG_MODE', 'ACTIVE_BASIC', False, lambda root: execute(root, "UPDATE v_policy SET mode='CONSENSUS'")),
        ('CURRENT_BOOT_WRONG_MODE', 'ACTIVE_BASIC', False, lambda root: execute(root, "UPDATE c78_boots SET mode='CONSENSUS' WHERE pid=(SELECT min(pid) FROM c78_boots)")),
        ('REPAIR_PROBE_COUNT_FORGED', 'ACTIVE_BASIC', False, lambda root: mutate_repair(root)),
        ('BUDGET_FALSE_EMPTY_H', 'ACTIVE_BUDGET', True, lambda root: forge(root, 'c78_budget_stops', false_empty)),
        ('BUDGET_FALSE_QUERY_COUNT', 'ACTIVE_BUDGET', True, lambda root: forge(root, 'c78_budget_stops', lambda b: b.update(probes=1))),
        ('CHECKPOINT_REFUSAL_FALSE_EXHAUSTION', 'ACTIVE_NO_CP', True, lambda root: forge_refusal(root, lambda b: b.update(hypotheses_exhausted=True))),
        ('OBSERVATION_SNAPSHOT_LOST_PAID', 'ACTIVE_RESTART', False, lambda root: execute(root, "DELETE FROM paid WHERE id LIKE '%/ACTIVE/0'", filename='SNAPSHOT_ACTIVE_OBSERVATION_KILLED.sqlite')),
        ('FILTER_SNAPSHOT_ANSWER_LOST', 'ACTIVE_RESTART', False, lambda root: snapshot_answer(root)),
    ]
    rows = []
    for name, case, resealed, mutate in cases:
        with tempfile.TemporaryDirectory(prefix='C78_NEG_', dir=work.parent) as temp:
            target = Path(temp) / case
            shutil.copytree(work / case, target)
            mutate(target)
            try:
                audit_case(target, code)
            except AssertionError as error:
                rows.append({'name': name, 'case': case, 'resealed': resealed, 'rejected': True, 'reason': str(error)})
            else:
                raise AssertionError('C78_FALSE_EVIDENCE_ACCEPTED_' + name)
    result = {'status': 'PASS_C78_ACTIVE_EVIDENCE_FALSIFICATIONS', 'count': len(rows),
              'resealed': sum(r['resealed'] for r in rows), 'cases': rows}
    (work / 'NEGATIVE_RESULT_POLICY_C78.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(js({k: v for k, v in result.items() if k != 'cases'}))


def mutate_repair(root):
    c = sqlite3.connect(root / 'MACHINE.sqlite')
    row = c.execute('SELECT id,data FROM l_repairs ORDER BY rowid LIMIT 1').fetchone()
    body = json.loads(row[1])
    body['probes'] = 0
    c.execute('UPDATE l_repairs SET data=? WHERE id=?', (js(body), row[0]))
    c.commit()
    c.close()


def snapshot_answer(root):
    c = sqlite3.connect(root / 'SNAPSHOT_ACTIVE_FILTER_KILLED.sqlite')
    c.execute('DROP TRIGGER c78_active_answers_no_DELETE')
    c.execute('DELETE FROM c78_active_answers')
    c.commit()
    c.close()


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--work', required=True)
    p.add_argument('--code', required=True)
    a = p.parse_args()
    run(a.work, a.code)
