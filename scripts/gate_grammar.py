# SPDX-License-Identifier: MIT
"""Inspect the deliberately restricted gate workflow grammar."""
import posixpath
import re

import gate_yaml

DETAILS = (
    'expression-marker', 'root', 'top-key', 'metadata', 'permissions-value',
    'on-trigger', 'on-shape', 'timeout-value', 'jobs', 'too-many-jobs',
    'job-shape', 'job-strategy', 'job-container', 'job-services',
    'job-if', 'job-uses', 'job-with', 'job-secrets', 'job-outputs',
    'job-defaults', 'job-env', 'job-key', 'job-field', 'steps', 'too-many-steps',
    'step-shape', 'step-uses', 'step-with', 'step-env', 'step-working-directory',
    'step-if', 'step-continue-on-error', 'step-key', 'step-field', 'shell',
    'run', 'empty-run', 'quote-single', 'quote-double', 'dollar', 'backtick',
    'backslash', 'semicolon', 'ampersand', 'pipe', 'heredoc-marker',
    'redirect-angle', 'paren', 'brace', 'asterisk', 'question', 'exclamation',
    'tilde', 'hash-inside', 'double-space-or-tab', 'leading-trailing-space',
    'nonascii', 'first-token', 'flag', 'script-path', 'script-unprotected',
    'script-dir-unprotected', 'script-is-directory', 'arg-chars', 'too-many-args', 'too-many-scripts',
)


class GateRefusal(Exception):
    """A refusal containing only fixed classification words."""

    def __init__(self, klass, detail):
        self.klass = klass
        self.detail = detail
        super().__init__(klass, detail)


def _metadata(value):
    if isinstance(value, str):
        return True
    if isinstance(value, list):
        return all(isinstance(x, str) for x in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and (isinstance(v, str) or
                   (isinstance(v, dict) and all(isinstance(a, str) and isinstance(b, str)
                                                 for a, b in v.items())))
                   for k, v in value.items())
    return False



_TRIGGERS = {'pull_request', 'push', 'workflow_dispatch', 'merge_group'}
_FILTERS = {'branches', 'branches-ignore', 'paths', 'paths-ignore', 'types'}


def _permissions(value):
    if not (value == 'read-all' or (isinstance(value, dict) and all(
        re.fullmatch(r'[a-z-]+', key) and val in ('read', 'none')
        for key, val in value.items()))):
        raise GateRefusal('workflow shape', 'permissions-value')


def _on(value):
    if isinstance(value, str):
        triggers = [value]
    elif isinstance(value, list):
        if not value or any(not isinstance(item, str) for item in value) or len(set(value)) != len(value):
            return 'on-shape'
        triggers = value
    elif isinstance(value, dict):
        if not value:
            return 'on-shape'
        triggers = value.keys()
        for options in value.values():
            if options in ('', 'null', 'Null', 'NULL', '~'):
                continue
            if not isinstance(options, dict) or any(
                key not in _FILTERS or not isinstance(items, list) or not items
                or any(not isinstance(item, str) or not item for item in items)
                for key, items in options.items()
            ):
                return 'on-shape'
    else:
        return 'on-shape'
    return 'on-trigger' if any(trigger not in _TRIGGERS for trigger in triggers) else None


def _timeout(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,6}', value):
        raise GateRefusal('workflow shape', 'timeout-value')

def _line(line, interpreters, flags, is_protected, is_dir_protected, is_dir_entry):
    for chars, detail in (("'", 'quote-single'), ('"', 'quote-double'), ('$', 'dollar'),
                          ('`', 'backtick'), ('\\', 'backslash'), (';', 'semicolon'),
                          ('&', 'ampersand'), ('|', 'pipe'), ('<<', 'heredoc-marker'),
                          ('<>', 'redirect-angle'), ('()', 'paren'), ('{}', 'brace'),
                          ('*', 'asterisk'), ('?', 'question'), ('!', 'exclamation'),
                          ('~', 'tilde'), ('#', 'hash-inside')):
        if (chars in line if detail == 'heredoc-marker' else any(c in line for c in chars)):
            raise GateRefusal('shell syntax', detail)
    if '  ' in line or '\t' in line:
        raise GateRefusal('shell syntax', 'double-space-or-tab')
    if line != line.strip():
        raise GateRefusal('shell syntax', 'leading-trailing-space')
    if not line.isascii():
        raise GateRefusal('shell syntax', 'nonascii')
    tokens = line.split(' ')
    if tokens[0] not in interpreters:
        raise GateRefusal('unsupported command', 'first-token')
    i = 1
    while i < len(tokens) and tokens[i].startswith('-'):
        if tokens[i] not in flags:
            raise GateRefusal('unsupported command', 'flag')
        i += 1
    path = tokens[i] if i < len(tokens) else ''
    normalized = path.removeprefix('./')
    if (len(path) > 200 or not re.fullmatch(r'[A-Za-z0-9._/-]+', normalized)
            or any(part in ('', '..') for part in normalized.split('/'))
            or normalized.startswith('/') or normalized.endswith('/')):
        raise GateRefusal('shell syntax', 'script-path')
    normalized = posixpath.normpath(normalized)
    if is_dir_entry(normalized):
        raise GateRefusal('unprotected script', 'script-is-directory')
    if not is_protected(normalized):
        raise GateRefusal('unprotected script', 'script-unprotected')
    if not is_dir_protected(posixpath.dirname(normalized) or '.'):
        raise GateRefusal('unprotected script', 'script-dir-unprotected')
    args = tokens[i + 1:]
    if len(args) > 16:
        raise GateRefusal('unsupported command', 'too-many-args')
    if any(not re.fullmatch(r'[A-Za-z0-9._/=:+@%,\-]{1,100}', arg) for arg in args):
        raise GateRefusal('shell syntax', 'arg-chars')
    return normalized


def _inspect(text, interpreters, flags, is_protected, is_dir_protected, is_dir_entry, max_lines, max_bytes):
    if isinstance(text, str) and '${{' in text:
        raise GateRefusal('expression', 'expression-marker')
    root = gate_yaml.parse(text, max_lines, max_bytes)
    if not isinstance(root, dict):
        raise GateRefusal('workflow shape', 'root')
    if any(k not in ('name', 'on', 'permissions', 'jobs') for k in root):
        raise GateRefusal('workflow shape', 'top-key')
    if 'name' in root and not _metadata(root['name']):
        raise GateRefusal('workflow shape', 'metadata')
    if 'permissions' in root:
        _permissions(root['permissions'])
    if 'on' in root:
        detail = _on(root['on'])
        if detail == 'on-trigger':
            raise GateRefusal('workflow shape', 'on-trigger')
        if detail == 'on-shape':
            raise GateRefusal('workflow shape', 'on-shape')
    jobs = root.get('jobs')
    if not isinstance(jobs, dict) or not jobs:
        raise GateRefusal('workflow shape', 'jobs')
    if len(jobs) > 200:
        raise GateRefusal('workflow shape', 'too-many-jobs')
    count = 0
    scripts = []
    for job in jobs.values():
        if not isinstance(job, dict):
            raise GateRefusal('workflow shape', 'job-shape')
        for key in job:
            if key in ('strategy', 'container', 'services', 'if', 'uses', 'with',
                       'secrets', 'outputs', 'defaults', 'env'):
                raise GateRefusal('workflow shape', 'job-' + key)
            if key not in ('name', 'runs-on', 'needs', 'permissions', 'timeout-minutes', 'steps'):
                raise GateRefusal('workflow shape', 'job-key')
        if any(not isinstance(job[k], str) for k in ('name', 'runs-on') if k in job) or any(not _metadata(job[k]) for k in ('needs',) if k in job):
            raise GateRefusal('workflow shape', 'job-field')
        if 'permissions' in job:
            _permissions(job['permissions'])
        if 'timeout-minutes' in job:
            _timeout(job['timeout-minutes'])
        steps = job.get('steps')
        if not isinstance(steps, list) or not steps:
            raise GateRefusal('workflow shape', 'steps')
        count += len(steps)
        if count > 500:
            raise GateRefusal('workflow shape', 'too-many-steps')
        for step in steps:
            if not isinstance(step, dict):
                raise GateRefusal('workflow shape', 'step-shape')
            for key in step:
                if key in ('uses', 'with', 'env', 'working-directory', 'if', 'continue-on-error'):
                    raise GateRefusal('workflow shape', 'step-' + key)
                if key not in ('name', 'id', 'run', 'shell', 'timeout-minutes'):
                    raise GateRefusal('workflow shape', 'step-key')
            if any(not isinstance(step[k], str) for k in ('name', 'id') if k in step):
                raise GateRefusal('workflow shape', 'step-field')
            if 'timeout-minutes' in step:
                _timeout(step['timeout-minutes'])
            if 'shell' in step and step['shell'] not in ('bash', 'sh'):
                raise GateRefusal('workflow shape', 'shell')
            run = step.get('run')
            if not isinstance(run, str):
                raise GateRefusal('workflow shape', 'run')
            lines = [line for line in run.split('\n') if line.strip(' ') and not line.lstrip(' ').startswith('#')]
            if not lines:
                raise GateRefusal('workflow shape', 'empty-run')
            for line in lines:
                path = _line(line, interpreters, flags, is_protected, is_dir_protected, is_dir_entry)
                if path not in scripts:
                    scripts.append(path)
                    if len(scripts) > 16:
                        raise GateRefusal('unsupported command', 'too-many-scripts')
    return scripts


def scan_workflow(text, interpreters, flags, is_protected, is_dir_protected, is_dir_entry, max_lines, max_bytes):
    """Return a content-free refusal and the accepted unique script paths."""
    try:
        scripts = _inspect(text, interpreters, flags, is_protected, is_dir_protected, is_dir_entry, max_lines, max_bytes)
    except gate_yaml.ParseError as exc:
        return ('workflow shape', 'parse-' + exc.reason), []
    except GateRefusal as exc:
        return (exc.klass, exc.detail), []
    except Exception:  # noqa: BLE001 - fail closed on unexpected errors
        return ('workflow shape', 'internal'), []
    return None, scripts


def inspect_workflow(text, interpreters, flags, is_protected, is_dir_protected, is_dir_entry, max_lines, max_bytes):
    """Return a content-free refusal, or None on acceptance."""
    return scan_workflow(text, interpreters, flags, is_protected, is_dir_protected, is_dir_entry, max_lines, max_bytes)[0]


def check_workflow(text, interpreters, flags, is_protected, is_dir_protected, is_dir_entry, max_lines, max_bytes):
    result = inspect_workflow(text, interpreters, flags, is_protected, is_dir_protected, is_dir_entry, max_lines, max_bytes)
    return result[0] if result else None
