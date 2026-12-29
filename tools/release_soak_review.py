"""Offline consistency review of externally verified evidence; never starts R5.

Snapshots must be collected after checks, not at power-on. boot_seconds is
whole elapsed time on this boot. prior is the independently verified audit
anchor of the preceding interval; intervening audit events are legitimate.
Neither this module nor release_soak authenticates evidence or authorizes use.
"""
import re
from tools.release_soak import CHECKS, TARGET, count, number, require


def digest(value):
    require(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) and value != '0'*64)
    return value


def snapshot(point, commit, grants):
    require(type(point) is dict and set(point) == {
        'commit','boot','utc','boot_seconds','seq','tail','grants','checks','valid_until'})
    require(point['commit'] == commit and type(commit) is str and
            re.fullmatch('[0-9a-f]{40}', commit) and commit != '0'*40)
    require(digest(point['grants']) == digest(grants))
    require(type(point['checks']) is dict and set(point['checks']) == set(CHECKS))
    require(all(value is True for value in point['checks'].values()))
    require(number(point['utc']) < number(point['valid_until']))
    number(point['boot']); number(point['boot_seconds'])
    return number(point['seq']), digest(point['tail'])


def check_monitor(rows, evidence, grants, monitor, renewed):
    """Cross-check a separately verified monitor export, not its authenticity."""
    require(type(monitor) is dict and set(monitor) == {
        'commit', 'grants', 'windows', 'reboots', 'console_receipt', 'incidents'})
    require(monitor['commit'] == rows[0]['commit'] and digest(monitor['grants']) == grants)
    require(monitor['incidents'] == [])
    windows, reboots = monitor['windows'], monitor['reboots']
    require(type(windows) is list and len(windows) == len(rows))
    require(type(reboots) is list and len(reboots) == len(rows) - 1)
    receipt = monitor['console_receipt']
    if renewed and receipt is not None:
        digest(receipt)
    else:
        require(receipt is None)
    plan = None
    for i, (row, item, window) in enumerate(zip(rows, evidence, windows)):
        require(type(window) is dict and set(window) == {
            'boot', 'start', 'end', 'valid_until', 'continuous', 'audit_tail'})
        require(window['continuous'] is True)
        require(all(number(window[k]) == row[k] for k in ('boot', 'start', 'end')))
        require(number(window['valid_until']) == item['end']['valid_until'])
        require(digest(window['audit_tail']) == item['end']['tail'])
        if not i:
            continue
        event = reboots[i - 1]
        require(type(event) is dict and set(event) == {
            'plan', 'step', 'from_boot', 'to_boot', 'boot_utc', 'planned'})
        require(event['planned'] is True and number(event['step']) == i)
        require(number(event['from_boot']) == rows[i - 1]['boot'])
        require(number(event['to_boot']) == row['boot'])
        require(number(event['boot_utc']) == row['start'] - item['begin']['boot_seconds'])
        if plan is None:
            plan = digest(event['plan'])
        require(digest(event['plan']) == plan)
    if renewed and receipt is not None:
        require(receipt == plan)


def review(record, commit, grants, evidence, *, monitor=None):
    seconds, renewed = count(record, commit)
    require(type(evidence) is list and len(evidence) == len(record['intervals']))
    prior = None
    for row, item in zip(record['intervals'], evidence):
        require(type(item) is dict and set(item) == {'begin','end','prior'})
        start, end = item['begin'], item['end']
        a, b = [snapshot(p, commit, grants) for p in (start, end)]
        if prior is None:
            require(item['prior'] is None)
        else:
            require(start['utc'] - start['boot_seconds'] > previous_end)
            anchor = item['prior']
            require(type(anchor) is list and len(anchor) == 2)
            require((number(anchor[0]), digest(anchor[1])) == prior)
            require(a[0] > prior[0] or a == prior)
        require(a[0] == row['audit_start'] and b[0] == row['audit_end'])
        require(b[0] > a[0] or a == b)
        require(start['boot'] == end['boot'] == row['boot'])
        require(start['utc'] == row['start'] and end['utc'] == row['end'])
        require(start['valid_until'] == end['valid_until'])
        require(end['boot_seconds'] - start['boot_seconds'] == row['runtime'])
        require(end['utc'] - start['utc'] == row['runtime'])
        previous_end = end['utc']
        prior = b
    if monitor is None:
        return 'hold'
    check_monitor(record['intervals'], evidence, grants, monitor, renewed)
    if renewed and monitor['console_receipt'] is None:
        return 'hold'
    return 'duration_only' if seconds >= TARGET and renewed else 'pending'
