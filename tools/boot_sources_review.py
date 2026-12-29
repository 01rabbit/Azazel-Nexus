"""Offline M3 evidence comparison only. Never authorizes boot or changes units."""
import re


# Normalized inventories include effective content, not just filenames. Empty
# lists mean independently surveyed with no entries; missing is never empty.
SCOPES = ('units', 'aliases', 'dropins', 'dependencies', 'triggers',
          'generators', 'transient', 'scheduled', 'recovery_hooks',
          'network_managers', 'ruleset_writers')
PHASES = {'normal', 'recovery'}
LEGACY = 'azazel-edge-enforce.service'


def exact(obj, fields, reason):
    if type(obj) is not dict or set(obj) != set(fields):
        raise ValueError(reason)


def digest(value):
    if type(value) is not str or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('digest')


def inventory(data):
    exact(data, SCOPES, 'coverage')
    for scope, entries in data.items():
        if type(entries) is not dict:
            raise ValueError('entries')
        for name, fingerprint in entries.items():
            if (type(name) is not str or not name.isprintable() or not name.strip()
                    or LEGACY in name):
                raise ValueError('source')
            digest(fingerprint)
    if 'azazel-os-hold.service' not in data['units'] or not data['ruleset_writers']:
        raise ValueError('missing baseline')


def review(candidate, references, observations):
    """Compare separately reviewed non-legacy inventories, not raw systemd data.

    Legacy mask is recorded separately. All conflict lists are normalized
    findings, not an assertion that the underlying machine has no processes.
    """
    digest(candidate)
    exact(references, PHASES, 'references')
    exact(observations, PHASES, 'observations')
    for phase in sorted(PHASES):
        ref, obs = references[phase], observations[phase]
        exact(ref, ('candidate', 'phase', 'sources'), 'reference')
        exact(obs, ('candidate', 'phase', 'sources', 'legacy', 'unaccounted_processes',
                    'pending_jobs', 'outstanding_leases', 'collection_errors'), 'snapshot')
        for row in (ref, obs):
            if row['candidate'] != candidate or row['phase'] != phase:
                raise ValueError('binding')
            inventory(row['sources'])
        if obs['sources'] != ref['sources']:
            raise ValueError('source drift')
        legacy = obs['legacy']
        exact(legacy, ('Id', 'LoadState', 'ActiveState', 'MainPID', 'ControlPID',
                       'NeedDaemonReload'), 'legacy fields')
        if (legacy['Id'] != LEGACY or legacy['LoadState'] not in ('masked', 'not-found')
                or legacy['ActiveState'] != 'inactive' or legacy['NeedDaemonReload'] != 'no'
                or any(legacy[k] != '0' for k in ('MainPID', 'ControlPID'))):
            raise ValueError('legacy state')
        for field in ('unaccounted_processes', 'pending_jobs', 'outstanding_leases',
                      'collection_errors'):
            if obs[field] != []:
                raise ValueError(field)
    return 'INVENTORY_MATCH_ONLY'