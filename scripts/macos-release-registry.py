"""Local coordinator ledger, never a signing or remote-version authority.

The trusted coordinator retains a private directory descriptor. This directory
must never be mounted in, or its descriptor passed to, a build or signing worker.
An intention is committed before the external operation. An existing intention
does not authorize another execution; only observation/reconciliation may follow.
"""
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import sys

LIMIT = 16384
TARGETS = ('aarch64-apple-darwin', 'x86_64-apple-darwin')
ROLES = ('agent', 'code-verifier', 'review', 'network-provider', 'containing-app', 'safari-extension')
CLAIM_KEYS = ('schema', 'kind', 'edition', 'release', 'coordinator_nonce', 'team_id',
              'source_sha256', 'resource_reservation_sha256', 'resource_freeze_sha256', 'recipe_sha256')
OPERATION_STAGES = ('build', 'verify', 'reverify')
OPERATION_DOCUMENTS = ('native_freeze', 'resource_freeze', 'reservation', 'plan', 'factory_recipe')
OPERATION_INPUTS = (*OPERATION_DOCUMENTS, 'safari_input', 'application_input')


class Refused(ValueError):
    pass


class Conflict(Refused):
    """This version or operation already belongs to an existing record."""


class WriteUncertain(Refused):
    """A record may exist; no external operation may start after this error."""


def require(value):
    if not value:
        raise Refused('local macOS release record refused')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf8')


def digest(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None and value != '0' * 64)
    return value


def fingerprint(record):
    return hashlib.sha256(canonical(record)).hexdigest()


def _exact(value, keys):
    require(type(value) is dict and set(value) == set(keys))


def _version(value):
    require(type(value) is str and re.fullmatch(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})', value) is not None)
    require(all(int(part) <= 65535 for part in value.split('.')))


def validate_claim(value):
    _exact(value, CLAIM_KEYS)
    require(type(value['schema']) is int and value['schema'] == 1 and value['kind'] == 'local-macos-release-claim')
    require(type(value['edition']) is str and value['edition'] in ('community', 'commercial'))
    _version(value['release'])
    require(type(value['coordinator_nonce']) is str and re.fullmatch('[0-9a-f]{32}', value['coordinator_nonce']) is not None and value['coordinator_nonce'] != '0' * 32)
    require(type(value['team_id']) is str and re.fullmatch('[A-Z0-9]{10}', value['team_id']) is not None)
    for key in ('source_sha256', 'resource_reservation_sha256', 'resource_freeze_sha256', 'recipe_sha256'):
        digest(value[key])
    return value


def _acl_safe(fd):
    if sys.platform.startswith('linux'):
        try:
            return not any(key in ('system.posix_acl_access', 'system.posix_acl_default') for key in os.listxattr(fd))
        except OSError as error:
            return error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP)
    if sys.platform != 'darwin':
        return False
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    libc.acl_get_fd_np.restype = ctypes.c_void_p
    libc.acl_valid.argtypes = [ctypes.c_void_p]
    libc.acl_valid.restype = ctypes.c_int
    libc.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
    libc.acl_get_entry.restype = ctypes.c_int
    libc.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    libc.acl_get_tag_type.restype = ctypes.c_int
    libc.acl_free.argtypes = [ctypes.c_void_p]
    libc.acl_free.restype = ctypes.c_int
    ctypes.set_errno(0)
    acl = libc.acl_get_fd_np(fd, 0x100)
    if not acl:
        return ctypes.get_errno() == errno.ENOENT
    valid = False
    try:
        if libc.acl_valid(acl) == 0:
            for index in range(170):
                entry, tag = ctypes.c_void_p(), ctypes.c_int()
                ctypes.set_errno(0)
                result = libc.acl_get_entry(acl, 0 if index == 0 else -1, ctypes.byref(entry))
                if result == -1:
                    valid = ctypes.get_errno() == errno.EINVAL
                    break
                if result != 0 or index == 169 or not entry.value or libc.acl_get_tag_type(entry, ctypes.byref(tag)) != 0 or tag.value != 2:
                    break
    finally:
        valid = libc.acl_free(acl) == 0 and valid
    return valid


def _metadata(info):
    return tuple(getattr(info, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def _private(root):
    require(type(root) is int and root >= 0 and not os.get_inheritable(root))
    before = os.fstat(root)
    require(stat.S_ISDIR(before.st_mode) and before.st_nlink > 0 and before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o700 and _acl_safe(root))
    require(_metadata(before) == _metadata(os.fstat(root)))
    return before


def _same_root(root, before):
    after = _private(root)
    # Publishing a regular entry can change a directory's link count. Its stable
    # identity excludes that mutable count; _private still refuses an unlinked FD.
    require((before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid)
            == (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid))


def _pairs(items):
    value = {}
    for key, child in items:
        require(key not in value)
        value[key] = child
    return value


def _sync(root, fd):
    # The file and directory share a filesystem. Flush the published name before
    # Darwin's final device-cache barrier; fsync alone does not provide it.
    os.fsync(fd)
    os.fsync(root)
    if sys.platform == 'darwin':
        command = getattr(fcntl, 'F_FULLFSYNC', 51)
        require(command == 51)
        result = fcntl.fcntl(fd, command)
        require(type(result) is int and result == 0)


def _read(root, leaf, durable=False):
    before_root = _private(root)
    fd = os.open(leaf, (os.O_RDWR if durable else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o600
                and before.st_dev == before_root.st_dev and before.st_nlink == 1 and 0 < before.st_size <= LIMIT and _acl_safe(fd))
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, min(4096, LIMIT - size + 1))
            if not chunk:
                break
            size += len(chunk)
            require(size <= LIMIT)
            chunks.append(chunk)
        require(size == before.st_size and _metadata(before) == _metadata(os.fstat(fd)))
        require(_metadata(before) == _metadata(os.stat(leaf, dir_fd=root, follow_symlinks=False)))
        raw = b''.join(chunks)
        try:
            value = json.loads(raw.decode('utf8'), object_pairs_hook=_pairs, parse_constant=lambda _: require(False))
            require(raw == canonical(value) + b'\n')
        except (UnicodeError, ValueError, RecursionError) as error:
            raise Refused('invalid local release JSON') from error
        if durable:
            _sync(root, fd)
            require(_metadata(before) == _metadata(os.fstat(fd)))
            require(_metadata(before) == _metadata(os.stat(leaf, dir_fd=root, follow_symlinks=False)))
        _same_root(root, before_root)
    finally:
        # Transfer before close: a failed close may already release its number.
        owned, fd = fd, None
        try:
            os.close(owned)
        except BaseException as error:
            raise WriteUncertain('record close is unresolved') from error
    if durable:
        require(_metadata(before) == _metadata(os.stat(leaf, dir_fd=root, follow_symlinks=False)))
        _same_root(root, before_root)
    return value


def _store(root, leaf, value, idempotent):
    raw = canonical(value) + b'\n'
    require(len(raw) <= LIMIT)
    before_root = _private(root)
    fd = None
    try:
        try:
            fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=root)
        except FileExistsError:
            if not idempotent:
                raise Conflict('operation already has an intention; reconcile without restarting it')
            previous = _read(root, leaf, durable=True)
            if previous != value or canonical(previous) != canonical(value):
                raise Conflict('version or slot already has different contents')
            return previous
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_dev == before_root.st_dev and before.st_nlink == 1
                and stat.S_IMODE(before.st_mode) == 0o600 and before.st_size == 0 and _acl_safe(fd))
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            require(count > 0)
            view = view[count:]
        after = os.fstat(fd)
        require(after.st_size == len(raw) and _metadata(before)[:6] == _metadata(after)[:6] and _acl_safe(fd))
        require(_metadata(after) == _metadata(os.stat(leaf, dir_fd=root, follow_symlinks=False)))
        _same_root(root, before_root)
        _sync(root, fd)
        require(_metadata(after) == _metadata(os.fstat(fd)))
        require(_metadata(after) == _metadata(os.stat(leaf, dir_fd=root, follow_symlinks=False)))
        owned, fd = fd, None
        os.close(owned)
        require(_metadata(after) == _metadata(os.stat(leaf, dir_fd=root, follow_symlinks=False)))
        _same_root(root, before_root)
        return value
    except Conflict:
        raise
    except BaseException as error:
        raise WriteUncertain('record may exist; external action is not authorized') from error
    finally:
        if fd is not None:
            owned, fd = fd, None
            try:
                os.close(owned)
            except BaseException as error:
                raise WriteUncertain('record close is unresolved') from error


def _prefix(claim):
    validate_claim(claim)
    return claim['edition'] + '-' + claim['release']


def claim(root, value):
    """Return only after local synchronization. Same nonce/input may recover.

    This does not test remote tags, Team membership, installed versions, or any
    ledger outside the supplied root; the coordinator must check those first.
    """
    return _store(root, _prefix(value) + '--claim.json', value, True)


def _check_claim(root, value):
    previous = _read(root, _prefix(value) + '--claim.json', durable=True)
    require(previous == value and canonical(previous) == canonical(value))


def _slot(phase, role, target):
    if phase == 'request':
        require(role == 'runtime-release' and target in TARGETS)
        return phase + '/' + role + '/' + target
    require(phase in ('unsigned', 'signed', 'inputs') and role in ROLES)
    if phase == 'inputs':
        require((role == 'safari-extension' and target == 'all')
                or (role == 'containing-app' and target in TARGETS))
    else:
        require(target in TARGETS)
    return phase + '/' + role + '/' + target


def _leaf(claim, slot, suffix):
    return _prefix(claim) + '--' + slot.replace('/', '--') + '--' + suffix + '.json'


def _dependencies(phase, role, target):
    if phase == 'request':
        return ({'signed/agent/' + value for value in TARGETS}
                | {'signed/' + item + '/' + target for item in ('code-verifier', 'review', 'network-provider')}
                | {'inputs/safari-extension/all'})
    if phase == 'inputs':
        return {'signed/agent/' + target} if role == 'containing-app' else {'signed/agent/' + value for value in TARGETS}
    if phase == 'unsigned':
        if role == 'containing-app': return {'inputs/containing-app/' + target}
        return {'inputs/safari-extension/all'} if role == 'safari-extension' else set()
    values = {'unsigned/' + role + '/' + target}
    if role == 'network-provider':
        values.add('inputs/safari-extension/all')
    elif role == 'containing-app':
        values.update('signed/' + child + '/' + target for child in ('safari-extension', 'network-provider'))
    elif role == 'review':
        values.add('signed/code-verifier/' + target)
    return values


def _parents(root, value, slots):
    result = {}
    for slot in sorted(slots):
        phase, role, target = slot.split('/')
        row = observe(root, value, phase, role, target)
        require(row['result'] is not None)
        result[slot] = fingerprint(row['result'])
    return result


def start(root, value, phase, role, target):
    """Commit one intention before a worker is launched; never auto-retry it."""
    _check_claim(root, value)
    slot = _slot(phase, role, target)
    parents = _parents(root, value, _dependencies(phase, role, target))
    record = {'schema': 1, 'kind': 'local-macos-release-intention', 'claim_sha256': fingerprint(value),
              'slot': slot, 'parents': parents}
    return _store(root, _leaf(value, slot, 'intention'), record, False)


def _validate_intention(root, value, record):
    _exact(record, ('schema', 'kind', 'claim_sha256', 'slot', 'parents'))
    require(type(record['schema']) is int and record['schema'] == 1 and record['kind'] == 'local-macos-release-intention'
            and record['claim_sha256'] == fingerprint(value) and type(record['slot']) is str)
    parts = record['slot'].split('/')
    require(len(parts) == 3 and _slot(*parts) == record['slot'])
    require(record['parents'] == _parents(root, value, _dependencies(*parts)))
    return parts


def finish(root, value, intention, artifact_sha256, artifact_bytes):
    """Bind a verified whole-object digest after independent post-stop capture.

    For unsigned roles the object is the canonical closed phase manifest, not a
    bare executable. Signed roles bind the complete verified role observation.
    An inputs slot binds the canonical role-specific pin-input envelope. A request slot
    records the canonical runtime signing request produced from opaque native
    observations; it never authorizes signing. Before calling, the coordinator
    must compare actual captured/reverified objects with the dependent slots.
    This function
    verifies none of those external facts; only the trusted coordinator calls it.
    """
    _check_claim(root, value)
    parts = _validate_intention(root, value, intention)
    persisted = _read(root, _leaf(value, intention['slot'], 'intention'), durable=True)
    require(persisted == intention and canonical(persisted) == canonical(intention))
    digest(artifact_sha256)
    require(type(artifact_bytes) is int and 0 < artifact_bytes <= (16384 if parts[0] in ('inputs', 'request') else 1024 * 1024))
    kind = {'unsigned': 'closed-unsigned-phase-manifest', 'signed': 'verified-signed-role-observation', 'inputs': ('containing-app-agent-pin-input' if parts[1] == 'containing-app' else 'safari-agent-pin-input'), 'request': 'runtime-release-signing-request'}[parts[0]]
    record = {'schema': 1, 'kind': 'local-macos-release-result', 'claim_sha256': fingerprint(value),
              'intention_sha256': fingerprint(intention), 'slot': intention['slot'], 'object_kind': kind,
              'artifact_sha256': artifact_sha256, 'artifact_bytes': artifact_bytes}
    return _store(root, _leaf(value, intention['slot'], 'result'), record, True)


def observe(root, value, phase, role, target):
    """Read for reconciliation; even an unfinished intention never permits rerun."""
    _check_claim(root, value)
    slot = _slot(phase, role, target)
    try:
        intention = _read(root, _leaf(value, slot, 'intention'), durable=True)
    except FileNotFoundError:
        return {'intention': None, 'result': None}
    require(type(intention) is dict and intention.get('slot') == slot)
    _validate_intention(root, value, intention)
    try:
        result = _read(root, _leaf(value, slot, 'result'), durable=True)
    except FileNotFoundError:
        return {'intention': intention, 'result': None}
    _exact(result, ('schema', 'kind', 'claim_sha256', 'intention_sha256', 'slot', 'object_kind', 'artifact_sha256', 'artifact_bytes'))
    kind = {'unsigned': 'closed-unsigned-phase-manifest', 'signed': 'verified-signed-role-observation', 'inputs': ('containing-app-agent-pin-input' if role == 'containing-app' else 'safari-agent-pin-input'), 'request': 'runtime-release-signing-request'}[phase]
    require(type(result['schema']) is int and result['schema'] == 1 and result['kind'] == 'local-macos-release-result'
            and result['claim_sha256'] == fingerprint(value) and result['intention_sha256'] == fingerprint(intention)
            and result['slot'] == slot and result['object_kind'] == kind)
    digest(result['artifact_sha256'])
    require(type(result['artifact_bytes']) is int and 0 < result['artifact_bytes'] <= (16384 if phase in ('inputs', 'request') else 1024 * 1024))
    return {'intention': intention, 'result': result}


def _operation_json(value, limit=LIMIT):
    """Own bounded JSON declarations without converting tuples or key types."""
    require(type(limit) is int and limit in (LIMIT, 3 * LIMIT))
    remaining = [8192]
    available = [limit - 1]
    def spend(count):
        available[0] -= count
        require(available[0] >= 0)
    def text_size(text):
        try: return len(canonical(text))
        except UnicodeError as error: raise Refused('invalid operation text') from error
    def visit(item, depth):
        remaining[0] -= 1
        require(remaining[0] >= 0 and depth <= 32)
        if type(item) is dict:
            require(len(item) <= remaining[0])
            spend(2 + max(0, len(item) - 1))
            for key, child in item.items():
                require(type(key) is str and 0 < len(key) <= 255 and '\x00' not in key)
                spend(text_size(key) + 1)
                visit(child, depth + 1)
        elif type(item) is list:
            require(len(item) <= remaining[0])
            spend(2 + max(0, len(item) - 1))
            for child in item: visit(child, depth + 1)
        else:
            require(item is None or type(item) in (bool, int, str))
            if type(item) is str:
                require(len(item) <= LIMIT and '\x00' not in item)
                spend(text_size(item))
            if type(item) is int: require(-(2 ** 63) <= item <= 2 ** 64 - 1)
            if type(item) is not str: spend(len(canonical(item)))
    visit(value, 0)
    raw = canonical(value)
    require(len(raw) + 1 <= limit)
    return json.loads(raw)


def _unsigned_operation_intention(root, value, intention):
    _check_claim(root, value)
    parts = _validate_intention(root, value, intention)
    require(parts[0] == 'unsigned')
    stored = _read(root, _leaf(value, intention['slot'], 'intention'), durable=True)
    require(canonical(stored) == canonical(intention))
    return parts


def _operation_context(root, value, role, target, context):
    _exact(context, OPERATION_INPUTS)
    for key in OPERATION_DOCUMENTS: digest(context[key])
    require(context['resource_freeze'] == value['resource_freeze_sha256']
            and context['reservation'] == value['resource_reservation_sha256']
            and context['factory_recipe'] == value['recipe_sha256'])
    if role == 'safari-extension':
        digest(context['safari_input'])
        pins = observe(root, value, 'inputs', 'safari-extension', 'all')['result']
        require(pins is not None and context['safari_input'] == pins['artifact_sha256'])
    else: require(context['safari_input'] is None)
    if role == 'containing-app':
        digest(context['application_input'])
        pins = observe(root, value, 'inputs', 'containing-app', target)['result']
        require(pins is not None and context['application_input'] == pins['artifact_sha256'])
    else: require(context['application_input'] is None)


def _operation_plan(value, intention, nonce, stage, launch):
    _exact(launch, ('schema', 'kind', 'request'))
    require(type(launch['schema']) is int and launch['schema'] == 1
            and launch['kind'] == 'factory-sandbox-launch-declaration'
            and type(launch['request']) is dict and launch['request'])
    plan = {'schema': 1, 'kind': 'local-macos-factory-step-plan',
            'claim_sha256': fingerprint(value), 'intention_sha256': fingerprint(intention),
            'operation_nonce': nonce, 'stage': stage, 'launch': launch}
    require(len(canonical(plan)) + 1 <= LIMIT)
    return plan


def begin_unsigned_operation(root, value, intention, nonce, context, launches):
    """Durably fix all three declarations before a supervisor may create anything.

    This journals parent choices, not their approval or effective enforcement.
    No container is created here. Only the future real supervisor can supply an
    owned execution handle; these dictionaries never constitute such a handle.
    Every existing or partial operation refuses a second begin, even after a
    write/close/ACK error. Observation is the only recovery path offered here.
    """
    value, intention = _operation_json(value), _operation_json(intention)
    context, launches = _operation_json(context), _operation_json(launches, 3 * LIMIT)
    parts = _unsigned_operation_intention(root, value, intention)
    require(type(nonce) is str and re.fullmatch('[0-9a-f]{32}', nonce) is not None and nonce != '0' * 32)
    _operation_context(root, value, parts[1], parts[2], context)
    _exact(launches, OPERATION_STAGES)
    require(observe(root, value, *parts)['result'] is None)
    plans = {stage: _operation_plan(value, intention, nonce, stage, launches[stage]) for stage in OPERATION_STAGES}
    operation = {'schema': 1, 'kind': 'local-macos-factory-operation-intention',
                 'claim_sha256': fingerprint(value), 'intention_sha256': fingerprint(intention),
                 'slot': intention['slot'], 'operation_nonce': nonce, 'inputs': context,
                 'plans': {stage: fingerprint(plan) for stage, plan in plans.items()}}
    require(len(canonical(operation)) + 1 <= LIMIT)
    # Commit all plan hashes first. A failed later store leaves an observable
    # partial operation and can never make a second begin permissible.
    _store(root, _leaf(value, intention['slot'], 'operation'), operation, False)
    for stage, plan in plans.items():
        _store(root, _leaf(value, intention['slot'], 'operation-' + stage), plan, False)
    observed = observe_unsigned_operation(root, value, intention)
    require(observed['plans_complete'] and canonical(observed['operation']) == canonical(operation))
    return operation


def observe_unsigned_operation(root, value, intention):
    """Reconcile immutable declarations; completeness grants no launch authority."""
    value, intention = _operation_json(value), _operation_json(intention)
    parts = _unsigned_operation_intention(root, value, intention)
    try: operation = _read(root, _leaf(value, intention['slot'], 'operation'), durable=True)
    except FileNotFoundError: return {'operation': None, 'plans': {}, 'plans_complete': False}
    _exact(operation, ('schema', 'kind', 'claim_sha256', 'intention_sha256', 'slot', 'operation_nonce', 'inputs', 'plans'))
    require(type(operation['schema']) is int and operation['schema'] == 1
            and operation['kind'] == 'local-macos-factory-operation-intention'
            and operation['claim_sha256'] == fingerprint(value) and operation['intention_sha256'] == fingerprint(intention)
            and operation['slot'] == intention['slot'])
    nonce = operation['operation_nonce']
    require(type(nonce) is str and re.fullmatch('[0-9a-f]{32}', nonce) is not None and nonce != '0' * 32)
    _operation_context(root, value, parts[1], parts[2], operation['inputs'])
    _exact(operation['plans'], OPERATION_STAGES)
    plans = {}
    for stage in OPERATION_STAGES:
        digest(operation['plans'][stage])
        try: plan = _read(root, _leaf(value, intention['slot'], 'operation-' + stage), durable=True)
        except FileNotFoundError: plans[stage] = None; continue
        _exact(plan, ('schema', 'kind', 'claim_sha256', 'intention_sha256', 'operation_nonce', 'stage', 'launch'))
        expected = _operation_plan(value, intention, nonce, stage, _operation_json(plan['launch']))
        require(canonical(plan) == canonical(expected) and fingerprint(plan) == operation['plans'][stage])
        plans[stage] = plan
    return {'operation': operation, 'plans': plans, 'plans_complete': all(plan is not None for plan in plans.values())}
