"""Prepare UNAPPROVED test expectations before any unsigned build is created."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):
    raise SystemExit('isolated Linux OS sandbox required')
import importlib.util
import json
import os
from pathlib import Path

HERE = Path(__file__).parent
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value); return value

fixture = module('context_preparation_fixture', HERE / 'test-build-macos-native.py')
context = module('context_preparation', HERE / 'macos-qualification-context.py')
root, native, freeze, plan, reserve = fixture.settings()
worker = context.worker; b = context.b
role = os.environ['NATIVE_FIXTURE_ROLE']
b.require(role in worker.ROLES)
source, profile, _ = worker.source_context(root, native, freeze)
recipe = worker.factory_recipe.describe(native, freeze, plan, reserve, profile, worker.factory_recipe.measure_tools())
safari = None if role != 'safari-extension' else module('context_preparation_pins', HERE / 'test-build-macos-safari.py').pin_input(native, reserve)
application = fixture.application_input_args()['application_input'] if role == 'containing-app' else None
value = context.describe(native, freeze, plan, reserve, recipe, role, fixture.TARGET, safari, application)
raw = context.encode(value)
b.require(worker.capture_source(root, native) == source)
result = worker._export_encoded(os.environ['RECIPE_EXPORT_ROOT'], context.SENTINEL, raw)
print('PREPARED_CONTEXT:' + json.dumps({'role': role, 'target': fixture.TARGET, 'source_sha256': native['source_sha256'],
    'context_bytes': len(raw), 'context_sha256': b.sha(raw), 'inputs': context.commitments(value),
    'files': result['files'], **{key: False for key in context.FLAGS}}))
