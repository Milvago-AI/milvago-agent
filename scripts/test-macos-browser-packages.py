"""The frozen Mac build accepts the complete, edition-bound Windows browser payload."""
import base64
import hashlib
import struct
import subprocess
import tempfile
import runpy
import sys
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest import mock
import zipfile

loader = importlib.util.spec_from_file_location('builder', Path(__file__).with_name('build-macos-native.py'))
builder = importlib.util.module_from_spec(loader)
loader.loader.exec_module(builder)


def archive(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as value:
        for name, data in files.items():
            value.writestr(name, data)
    return output.getvalue()


def signed_firefox(files, addon, work, damage_cose=False):
    # Use ephemeral test certificates. The production worker has no trust override.
    def run(*args, raw=b''):
        return subprocess.run(['/usr/bin/openssl', *args], input=raw, cwd=work, timeout=10,
                              check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

    run('req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-days', '1', '-subj', '/CN=Fixture Root', '-keyout', 'root.key',
        '-out', 'root.pem', '-addext', 'basicConstraints=critical,CA:TRUE')
    for cert, issuer, subject, usage in [
            ('ca', 'root', '/CN=Fixture Intermediate', 'basicConstraints=critical,CA:TRUE'),
            ('signer', 'ca', '/C=US/ST=CA/L=Mountain View/O=Addons/OU=Production/CN=' + addon,
             'basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=codeSigning')]:
        run('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-keyout', cert + '.key', '-subj', subject, '-out', cert + '.csr')
        (work / 'extensions').write_text(usage + '\n')
        run('x509', '-req', '-in', cert + '.csr', '-CA', issuer + '.pem', '-CAkey', issuer + '.key',
            '-CAcreateserial', '-days', '1', '-extfile', 'extensions', '-out', cert + '.pem')

    def digests(raw, suffix=b''):
        return b''.join(label + b'-Digest' + suffix + b': ' + base64.b64encode(fn(raw).digest()) + b'\n'
                        for label, fn in [(b'SHA1', hashlib.sha1), (b'SHA256', hashlib.sha256)])

    def manifest(content):
        return b'Manifest-Version: 1.0\n\n' + b''.join(
            b'Name: ' + name.encode() + b'\nDigest-Algorithms: SHA1 SHA256\n' + digests(raw) + b'\n'
            for name, raw in content.items())

    def field(raw):
        return b'\x59' + struct.pack('>H', len(raw)) + raw

    mf = manifest(files)
    body = bytes.fromhex('a10481') + field(run('x509', '-in', 'ca.pem', '-outform', 'DER'))
    header = bytes.fromhex('a2012604') + field(run('x509', '-in', 'signer.pem', '-outform', 'DER'))
    signed = b'\x85\x69Signature' + field(body) + field(header) + b'\xf6' + field(mf)
    der = run('dgst', '-sha256', '-sign', 'signer.key', raw=signed)
    n = der[3]
    pair = b''.join(int.from_bytes(part, 'big').to_bytes(32, 'big') for part in (der[4:n+4], der[n+6:]))
    if damage_cose:
        pair = pair[:-1] + bytes([pair[-1] ^ 1])
    cose = (bytes.fromhex('d86284') + field(body) + bytes.fromhex('a0f68183') + field(header)
            + bytes.fromhex('a05840') + pair)
    signed_files = {**files, 'META-INF/cose.manifest': mf, 'META-INF/cose.sig': cose}
    pkcs_manifest = manifest(signed_files)
    sf = b'Signature-Version: 1.0\n' + digests(pkcs_manifest, b'-Manifest') + b'\n'
    cms = run('cms', '-sign', '-binary', '-signer', 'signer.pem', '-inkey', 'signer.key',
              '-certfile', 'ca.pem', '-outform', 'DER', '-md', 'sha256', raw=sf)
    return (work / 'root.pem').read_bytes(), {**signed_files, 'META-INF/mozilla.sf': sf,
            'META-INF/manifest.mf': pkcs_manifest, 'META-INF/mozilla.rsa': cms}


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux application assembly sandbox')
class ApplicationLayout(unittest.TestCase):
    def test_composite_includes_every_safari_file_and_a_separate_receipt(self):
        assembly = runpy.run_path(str(Path(__file__).with_name('assemble-macos-application.py')))
        for edition in ('community', 'commercial'):
            with self.subTest(edition=edition):
                limits = assembly['transport_files'](edition)
                app, safari, provider = assembly['roots'](edition)
                self.assertEqual(len(limits), 56)
                names = ['manifest.json', *builder.resources.ASSETS]
                self.assertEqual({name for name in limits if name.startswith(safari + 'Resources/')},
                                 {safari + 'Resources/' + name for name in names})
                sources = ('Application/' + app, 'Safari/Milvago Safari.appex/Contents/',
                           'Provider/ai.milvago.' + edition + '.network-proxy.systemextension/Contents/')
                phases = {role: {'Signing/' + role + '.entitlements': b'test'} for role in assembly['ROLES']}
                for name in [assembly['primary'](edition), *limits]:
                    if name.startswith('Signing/') or name in (assembly['RECEIPT'], provider + 'Resources/milvago-agent-pins.json'):
                        continue
                    for role, src, dest in reversed(list(zip(assembly['ROLES'], sources, (app, safari, provider)))):
                        if name.startswith(dest):
                            phases[role][src + name[len(dest):]] = b'test'
                            break
                freeze = dict(edition=edition, release='9.99.1', source_sha256='1' * 64)
                reservation = dict(resources_sha256='2' * 64, reservation_id='test')
                summaries = {role: {key: {}} for role, key in zip(assembly['ROLES'], ('application', 'safari', 'provider'))}
                frame = b'X' * 128
                pins = dict(edition=edition, release=freeze['release'], team_id='AAAAAAAAAA',
                            agent_cdhashes=[frame[92:112].hex()])
                context = dict(binding_sha256='3' * 64, pins_sha256='4' * 64)
                args = (freeze, reservation, 'aarch64-apple-darwin', phases, summaries, {},
                        dict(context, bytes=builder.resources.canonical(pins)), dict(context, bytes=frame))
                output, receipt = assembly['compose'](*args)
                self.assertEqual(set(output), set(receipt['files']))
                self.assertEqual(len(output) + 1, 57)
                scripts = phases['safari-extension']
                del scripts[sources[1] + 'Resources/safari-page-guard.js']
                with self.assertRaises(assembly['resources'].Refused):
                    assembly['compose'](*args)


class BrowserPackages(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        self.profile = json.loads((root / 'packaging/macos/native-build-profile.json').read_bytes())
        edition = self.profile['edition']
        prefix = self.profile['resource_root']
        self.base = prefix + '/' if prefix else ''
        self.area = self.base + 'packaging/macos/browser-updates/' + edition + '/'
        self.tree = 'community' if edition == 'community' else 'enterprise'
        id_file = 'extension-id.txt' if edition == 'community' else 'extension-id-enterprise.txt'
        key_file = 'extension-key.txt' if edition == 'community' else 'extension-key-enterprise.txt'
        # The fixture signs its own test CRX and never opens a release signing key.
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.key_path = Path(self.work.name) / 'test-key.pem'
        subprocess.run(['/usr/bin/openssl','genrsa','-out',str(self.key_path),'2048'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.spki = subprocess.check_output(['/usr/bin/openssl','pkey','-in',str(self.key_path),'-pubout','-outform','DER'])
        key = base64.b64encode(self.spki)
        id_bytes = hashlib.sha256(self.spki).hexdigest()[:32].translate(str.maketrans('0123456789abcdef','abcdefghijklmnop')).encode()
        ports = json.loads((root/'extension-ports.json').read_bytes())
        self.freeze = {'release': '9.99.1', 'edition': edition}
        firefox_id = 'browser-' + self.tree + '@milvago.app'
        chromium = {'version': '9.99.1', 'key': key.decode().strip(), 'update_url': f'http://127.0.0.1:{ports[edition]}/ext/update.xml'}
        firefox = {'version': '9.99.0', 'browser_specific_settings': {'gecko': {'id': firefox_id, 'update_url': f'https://127.0.0.1:{ports["firefox_"+edition]}/ext/updates.json'}}}
        self.chromium = {'manifest.json': json.dumps(chromium).encode(), 'background.js': b'// synthetic'}
        self.firefox = {'manifest.json': json.dumps(firefox).encode(), 'background.js': b'// synthetic'}
        self.inputs = {self.base + id_file:id_bytes, self.base + key_file:key, self.base + 'extension/firefox-version.txt': b'9.99.0',
                       self.base+'extension/manifest.json': b'{"version":"9.99.1"}', self.base+'extension-ports.json':json.dumps(ports).encode()}
        for prefix, files in [('extension-', self.chromium), ('extension-firefox-', self.firefox)]:
            self.inputs.update({self.base + prefix + self.tree + '/' + k:v for k,v in files.items()})
        self.production_root = builder.firefox_signature.ROOT
        self.addon = firefox_id
        root, self.signed_files = signed_firefox(self.firefox, firefox_id, Path(self.work.name))
        trust = mock.patch.object(builder.firefox_signature, 'ROOT', root)
        trust.start()
        self.addCleanup(trust.stop)
        crx = self.sign(self.chromium)
        self.crx_header = crx[:12+int.from_bytes(crx[8:12],"little")]
        self.inputs.update({self.area+k:v for k,v in {
            'extension-id.txt':id_bytes, 'firefox-id.txt':firefox_id.encode(), 'version.txt':b'9.99.1', 'firefox-version.txt':b'9.99.0',
            'milvago.crx':crx,
            'milvago.xpi':archive(self.signed_files)
        }.items()})

    def sign(self, files):
        def number(n):
            value = bytearray()
            while n >= 128:
                value.append((n & 127) | 128)
                n >>= 7
            value.append(n)
            return bytes(value)
        def field(n, data):
            return number(n*8+2) + number(len(data)) + data
        package = archive(files)
        signed = field(1, hashlib.sha256(self.spki).digest()[:16])
        message = b'CRX3 SignedData\0' + struct.pack('<I',len(signed)) + signed + package
        signature = subprocess.check_output(['/usr/bin/openssl','dgst','-sha256','-sign',str(self.key_path)],input=message)
        header = field(2,field(1,self.spki)+field(2,signature))+field(10000,signed)
        return b'Cr24' + struct.pack('<II',3,len(header)) + header + package

    def verify(self, inputs):
        return builder.browser_update_bundle(inputs, self.profile, self.freeze)

    def channel(self):
        encode = lambda data: base64.b64encode(data).decode('ascii')
        public = 'test:1:' + encode(b'c' * 32) + ':' + encode(b'p' * 64)
        return {**self.profile, 'schema':2, 'channel':{'mode':'migration', 'publisher':public}}

    def test_features_and_public_inputs_are_bound_to_the_source(self):
        profile = self.channel()
        features, _ = builder.channel_build(profile, 'agent')
        self.assertEqual(features, ['portable-proxy', 'safari-browser', 'safari-page-control', 'hybrid-channel'])
        for role in builder.ROLES:
            features, environment = builder.channel_build(profile, role)
            expected = role not in ('safari-extension', 'containing-app')
            self.assertEqual('hybrid-channel' in features, expected)
            self.assertEqual(environment, {'MILVAGO_PUBLISHER_V2':profile['channel']['publisher']} if expected else {})
            self.assertEqual(builder.channel_build(self.profile, role), (self.profile['agent_features'], {}))
        self.assertNotIn('hybrid-channel', self.profile['agent_features'])
        # X.509 decoding at capture is a format check. The host Rust test
        # must reject this synthetic RSA certificate before cross compilation.
        der = subprocess.check_output(['/usr/bin/openssl','req','-new','-x509','-key',str(self.key_path),
                                        '-subj','/CN=synthetic','-days','1','-outform','der'])
        bootstrap = dict(origin='https://legacy.invalid', enrollment='https://enroll.invalid',
                         operational='https://ops.invalid', anchor=base64.b64encode(der).decode('ascii'))
        profile['channel'].update(mode='strict', bootstrap=bootstrap)
        environment = builder.channel_environment(profile)
        self.assertEqual(json.loads(environment['MILVAGO_HYBRID_BOOTSTRAP']), bootstrap)
        # Hold the test source ID constant to check the bootstrap measurement itself.
        env = dict(environment, MILVAGO_MACOS_SOURCE_FREEZE_SHA256='a'*64, MILVAGO_EMBED_EXTENSION='0')
        captured = {self.base + 'Cargo.toml':b'[package]\nversion = "9.99.1"\n'}
        receipt = builder.expected_trust_receipt(profile, env, False, captured)
        with mock.patch.object(builder, 'command', return_value=receipt) as run:
            builder.verify_release_trust('/src', '/work', profile, env, False, captured)
            for key in ('origin', 'enrollment', 'operational'):
                alternate = {**profile, 'channel':{**profile['channel'],
                             'bootstrap':{**bootstrap, key:'https://other.invalid'}}}
                child = {**env, **builder.channel_environment(alternate)}
                with self.subTest(stale=key), self.assertRaises(builder.resources.Refused):
                    builder.verify_release_trust('/src', '/work', alternate, child, False, captured)
            self.assertEqual(run.call_count, 4)
        for changes in (dict(credential='forbidden'),dict(origin='https://x@legacy.invalid'),
                        dict(enrollment='https://OPS.invalid:443/'),dict(anchor=base64.b64encode(der+b'x').decode('ascii')),
                        dict(origin='http://legacy.invalid'),dict(operational='https://x.invalid:65536'),
                        dict(anchor='not-a-certificate'),dict(origin=['https://legacy.invalid'])):
            with self.assertRaises(builder.resources.Refused):
                builder.channel_environment({**profile, 'channel':{**profile['channel'], 'bootstrap':{**bootstrap, **changes}}})

    def test_strict_bootstrap_compares_normalized_hosts_and_effective_ports(self):
        profile = self.channel()
        der = subprocess.check_output(['/usr/bin/openssl', 'req', '-new', '-x509', '-key', str(self.key_path),
                                       '-subj', '/CN=synthetic', '-days', '1', '-outform', 'der'])
        bootstrap = dict(origin='https://legacy.invalid', enrollment='https://[2001:db8::1]',
                         operational='https://[2001:db8::1]:8443', anchor=base64.b64encode(der).decode('ascii'))
        profile['channel'].update(mode='strict', bootstrap=bootstrap)

        def capture(**values):
            channel = {**profile['channel'], 'bootstrap':{**bootstrap, **values}}
            return builder.channel_environment({**profile, 'channel':channel})

        self.assertEqual(json.loads(capture()['MILVAGO_HYBRID_BOOTSTRAP']), bootstrap)
        for changes in (dict(operational='https://[2001:0DB8:0:0:0:0:0:1]:443/'),
                        dict(origin='https://[2001:db8::0001]/'),
                        dict(origin='https://192.0.2.1', enrollment='https://[::ffff:c000:201]'),
                        dict(enrollment='https://LEGACY.invalid.:443'),
                        dict(origin='https://[:::]'), dict(origin='https://bad..invalid'),
                        dict(origin='https://-bad.invalid'), dict(origin='https://bad-.invalid'),
                        dict(origin='https://' + 'a' * 64 + '.invalid'), dict(origin='https://.'),
                        dict(origin='https://192.0.2.999'), dict(origin='https://127.1'),
                        dict(origin='https://0x7f000001'), dict(origin='https://0177.0.0.1')):
            with self.subTest(changes=changes), self.assertRaises(builder.resources.Refused):
                capture(**changes)
        for origin in ('https://192.0.2.5', 'https://[2001:db8::2]:443', 'https://Build-1.invalid./'):
            with self.subTest(origin=origin):
                self.assertEqual(json.loads(capture(origin=origin)['MILVAGO_HYBRID_BOOTSTRAP'])['origin'], origin)

    def test_factory_refuses_a_receipt_without_measured_inputs(self):
        profile = self.channel()
        env = dict(builder.channel_environment(profile), MILVAGO_MACOS_SOURCE_FREEZE_SHA256='a'*64,
                   MILVAGO_EMBED_EXTENSION='0')
        marker = f"milvago-safari-only-trust/{profile['edition']}/migration"
        with mock.patch.object(builder, 'command', return_value=marker), self.assertRaises(builder.resources.Refused):
            builder.verify_release_trust('/src', '/work', profile, env, False, {self.base+'Cargo.toml':b'[package]\nversion = "9.99.1"\n'})

    def test_factory_requires_one_exact_cryptographic_receipt(self):
        profile = self.channel()
        edition = profile['edition']
        env = dict(builder.channel_environment(profile), MILVAGO_MACOS_SOURCE_FREEZE_SHA256='a'*64)
        with mock.patch.object(builder, 'command') as run:
            builder.verify_release_trust('/src', '/work', self.profile, {}, False, {})
            run.assert_not_called()
            for embedded in (False, True):
                env['MILVAGO_EMBED_EXTENSION'] = str(int(embedded))
                prefix = 'milvago-release-trust' if embedded else 'milvago-safari-only-trust'
                captured = {self.base + 'Cargo.toml':b'[package]\nversion = "9.99.1"\n'}
                if embedded:
                    for name in ('milvago.crx', 'milvago.xpi'):
                        captured[self.area + name] = self.inputs[self.area + name]
                        captured[self.area + name + '.v2.json'] = b'proof-' + name.encode()
                marker = builder.expected_trust_receipt(profile, env, embedded, captured)
                self.assertRegex(marker, f'^{prefix}/{edition}/migration/[0-9a-f]{{64}}$')
                run.return_value = 'running 1 test\n' + marker + '\n'
                for name in captured:
                    changed = dict(captured)
                    changed[name] = (b'[package]\nversion = "9.99.2"\n' if name.endswith('Cargo.toml')
                                     else captured[name] + b'-changed')
                    with self.subTest(stale=name), self.assertRaises(builder.resources.Refused):
                        builder.verify_release_trust('/src', '/work', profile, env, embedded, changed)
                alternate = {**profile, 'channel':{**profile['channel'],
                             'publisher':profile['channel']['publisher'].replace('test:1:', 'test:2:')}}
                with self.assertRaises(builder.resources.Refused):
                    builder.verify_release_trust('/src', '/work', alternate,
                        {**env, **builder.channel_environment(alternate)}, embedded, captured)
                with self.assertRaises(builder.resources.Refused):
                    builder.verify_release_trust('/src', '/work', profile,
                        {**env, 'MILVAGO_MACOS_SOURCE_FREEZE_SHA256':'b'*64}, embedded, captured)
                builder.verify_release_trust('/src', '/work', profile, env, embedded, captured)
                args, child, _ = run.call_args.args
                self.assertEqual(child['MILVAGO_PUBLISHER_V2'], env['MILVAGO_PUBLISHER_V2'])
                manifest = '/src/endpoint/Cargo.toml' if edition == 'commercial' else '/src/Cargo.toml'
                check = 'verify_release_trust' if embedded else 'verify_safari_only_trust'
                for arg in (manifest, '--locked', '--offline', '--lib', '--ignored', '--exact',
                            '--nocapture', 'extension_update::' + check):
                    self.assertIn(arg, args)
                other = 'milvago-safari-only-trust' if embedded else 'milvago-release-trust'
                for bad in ('running 0 tests', marker + '/extra', marker.replace(edition, 'unknown'),
                            marker.replace('migration', 'strict'), marker.replace(prefix, other),
                            marker + '\n' + marker, marker + '\n' + marker.replace(prefix, other)):
                    run.return_value = bad
                    with self.assertRaises(builder.resources.Refused):
                        builder.verify_release_trust('/src', '/work', profile, env, embedded, captured)
                run.reset_mock()
                for changes in (dict(MILVAGO_HYBRID_BOOTSTRAP='foreign'), dict(MILVAGO_PUBLISHER_V2=''),
                                dict(MILVAGO_MACOS_SOURCE_FREEZE_SHA256='wrong'),
                                dict(MILVAGO_EMBED_EXTENSION=str(int(not embedded)))):
                    with self.assertRaises(builder.resources.Refused):
                        builder.verify_release_trust('/src', '/work', profile, {**env, **changes}, embedded, captured)
                run.assert_not_called()

    def test_reject_ambiguous_channel_profiles(self):
        profile = self.channel()
        publisher = profile['channel']['publisher']
        for bad in ({**profile, 'schema':1}, {**self.profile, 'schema':2}, {**profile, 'schema':True},
                    {**self.profile, 'agent_features':['safari-browser', 'hybrid-channel']}):
            with self.assertRaises(builder.resources.Refused):
                builder.channel_environment(bad)
        for changes in (dict(mode='strict'),dict(bootstrap={}),dict(mode='other'),dict(private_key='forbidden'),
                        dict(publisher=publisher.replace(':1:', ':01:')),dict(publisher=publisher[:-1]),
                        dict(publisher=publisher.replace(':1:', ':18446744073709551616:'))):
            with self.assertRaises(builder.resources.Refused):
                builder.channel_environment({**profile, 'channel':{**profile['channel'], **changes}})

    def test_both_companions_are_required_in_source_and_artifact(self):
        profile = self.channel()
        values = self.inputs.copy()
        encode = lambda data: base64.b64encode(data).decode('ascii')
        for name, scope, identity, version in (('milvago.crx', 'chromium', 'extension-id.txt', 'version.txt'),
                                               ('milvago.xpi', 'firefox', 'firefox-id.txt', 'firefox-version.txt')):
            payload = builder.resources.canonical([values[self.area+identity].decode(), values[self.area+version].decode(),
                                                    hashlib.sha384(values[self.area+name]).hexdigest()])
            body = builder.resources.canonical(['milvago/v2', 'extension', profile['edition'], 'publisher',
                                                scope, '1', 'test', encode(payload)])
            values[self.area+name+'.v2.json'] = builder.resources.canonical(
                [encode(body), encode(b'c'*64), encode(b's'*29792)])
        with self.assertRaises(builder.resources.Refused):
            mixed = values.copy()
            mixed[self.area+'milvago.crx.v2.json'] = values[self.area+'milvago.xpi.v2.json']
            builder.browser_update_bundle(mixed, profile, self.freeze)
        with self.assertRaises(builder.resources.Refused):
            self.verify(values)
        names = ('milvago.crx', 'milvago.xpi', 'milvago.crx.v2.json', 'milvago.xpi.v2.json')
        components = [profile['channel']['publisher'].encode(), *(values[self.area+n] for n in names)]
        builder.verify_channel_inputs(b''.join(components), values, profile, self.freeze)
        for omitted in range(len(components)):
            with self.assertRaises(builder.resources.Refused):
                builder.verify_channel_inputs(b''.join(components[:omitted]+components[omitted+1:]), values, profile, self.freeze)
        for name in names[2:]:
            path = self.area + name
            for data in (None, b'', b'x' * 67585):
                malformed = values.copy()
                if data is None:
                    del malformed[path]
                else:
                    malformed[path] = data
                with self.assertRaises(builder.resources.Refused):
                    builder.browser_update_bundle(malformed, profile, self.freeze)

    def test_factory_measures_the_firefox_verifier(self):
        self.assertIn('scripts/macos-firefox-signature.py', builder.factory_recipe.IMPLEMENTATIONS)
        self.assertEqual(hashlib.sha256(self.production_root).hexdigest(),
                         '69a98604f9c424d17ede053f68d8265272351aa35d23099b3a8384284309abf0')

        recipe = builder.factory_recipe
        prefix = self.base
        files = {prefix + name: 'a'*64 for name in recipe.IMPLEMENTATIONS}
        native = {**self.freeze, 'source_sha256':'b'*64, 'files': files}
        tools = {name:dict(files=1, entries=1, bytes=1, sha256='c'*64) for name in recipe.ROOTS}
        def describe():
            return recipe.describe(native, {'team_id':'AAAAAAAAAA'}, {}, {}, self.profile, tools)
        name = 'scripts/macos-firefox-signature.py'
        self.assertEqual(describe()['implementations'][name], 'a'*64)
        files[prefix + name] = 'd'*64
        self.assertEqual(describe()['implementations'][name], 'd'*64)
        del files[prefix + name]
        with self.assertRaises(recipe.Refused):
            describe()

    def test_firefox_requires_exact_manifest_bytes_and_archive_coverage(self):
        # The source comparison permits equivalent JSON. Mozilla signatures
        # must still cover the exact serialization and every runtime file.
        for change in ({'manifest.json': self.firefox['manifest.json'] + b'\n'},
                       {'background.js': b'// injected source'},
                       {'extra.js': b'// extra source'}):
            inputs = self.inputs.copy()
            for name, value in change.items():
                inputs[self.base+'extension-firefox-'+self.tree+'/'+name] = value
            inputs[self.area+'milvago.xpi'] = archive({**self.signed_files, **change})
            with self.assertRaises(builder.resources.Refused):
                self.verify(inputs)

    def test_browser_manifests_preserve_json_types_within_nested_settings(self):
        for firefox in (False, True):
            with self.subTest(firefox=firefox):
                base = self.firefox if firefox else self.chromium
                manifest = json.loads(base['manifest.json'])
                manifest['content_scripts'] = [{'all_frames':False}]
                unsigned = {**base, 'manifest.json':json.dumps(manifest).encode()}
                if firefox:
                    with tempfile.TemporaryDirectory() as work:
                        root, signed = signed_firefox(unsigned, self.addon, Path(work))
                else:
                    root, signed = self.production_root, unsigned
                raw = archive(signed)
                def compare(want):
                    expected = {**base, 'manifest.json':json.dumps(want, indent=2, sort_keys=True).encode()}
                    builder.compare_browser_archive(raw, expected, firefox, self.addon if firefox else None)
                with mock.patch.object(builder.firefox_signature, 'ROOT', root):
                    compare(manifest)
                    for value in (0, 0.0, 'false', None):
                        with self.subTest(value=value), self.assertRaises(builder.resources.Refused):
                            compare({**manifest, 'content_scripts':[{'all_frames':value}]})


    def test_signed_firefox_requires_trust_identity_and_both_signatures(self):
        def reject(files):
            with self.assertRaises(builder.resources.Refused):
                self.verify({**self.inputs, self.area+'milvago.xpi':archive(files)})

        with mock.patch.object(builder.firefox_signature, 'ROOT', self.production_root):
            reject(self.signed_files)
        for name in self.signed_files:
            data = self.signed_files[name]
            changed = data[:-1] + bytes([data[-1] ^ 1])
            with self.subTest(name=name):
                reject({**self.signed_files, name:changed})
                reject({key:value for key,value in self.signed_files.items() if key != name})
        # A valid outer PKCS7 envelope must never mask invalid inner COSE.
        for identity, corrupt in [(self.addon, True), ('unrelated@example.invalid', False)]:
            root, files = signed_firefox(self.firefox, identity, Path(self.work.name), corrupt)
            with mock.patch.object(builder.firefox_signature, 'ROOT', root):
                reject(files)
        reject({**self.signed_files, 'META-INF/mozilla.rsa': b'x'*262145})
        reject({**self.signed_files, 'META-INF/mozilla.rsa': self.signed_files['META-INF/mozilla.rsa'] + b'x'})

    def test_nonempty_signature_placeholder_is_not_mozilla_approval(self):
        fake = archive({**self.firefox, 'META-INF/cose.sig':b'x'})
        with self.assertRaises(builder.resources.Refused):
            self.verify({**self.inputs, self.area+'milvago.xpi':fake})

    def test_complete_input_and_safari_only(self):
        self.assertTrue(self.verify(self.inputs))
        self.assertFalse(self.verify({k:v for k,v in self.inputs.items() if not k.startswith(self.area)}))

    def test_refuse_partial_mixed_or_modified_input(self):
        malformed = [
            ('milvago.xpi', None), ('version.txt', b'0.0.1'), ('extension-id.txt', b'z'*32),
            ('firefox-id.txt', b'foreign@example.invalid'), ('milvago.crx', b'Cr24\x03\0\0\0short'),
            ('milvago.crx', self.crx_header+archive({**self.chromium, 'background.js': b'// changed'})),
            ('milvago.crx', self.sign({**self.chromium,'background.js':b'// signed unexpected code'})),
            ('milvago.xpi', archive(self.firefox)),
            ('milvago.xpi', archive({**self.firefox,'META-INF/cose.sig':b'x', 'extra.js':b''})),
            ('milvago.xpi', archive({**self.firefox,'META-INF/cose.sig':b'x', 'manifest.json':b'{"version":"8.0.0"}'})),
        ]
        for name, value in malformed:
            with self.subTest(name=name), self.assertRaises(builder.resources.Refused):
                inputs = self.inputs.copy()
                if value is None:
                    del inputs[self.area+name]
                else:
                    inputs[self.area+name] = value
                self.verify(inputs)


if __name__ == '__main__':
    unittest.main()
