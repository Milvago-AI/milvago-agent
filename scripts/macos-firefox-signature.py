"""Verify the Mozilla production signatures expected by the offline Mac factory."""
import base64
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

# Public AMO production root from security/manager/ssl/addons-public.pem in
# mozilla-firefox/firefox. Never accept trust anchors from the candidate XPI.
ROOT = b"""-----BEGIN CERTIFICATE-----
MIIGZTCCBE2gAwIBAgIBATANBgkqhkiG9w0BAQwFADB9MQswCQYDVQQGEwJVUzEc
MBoGA1UEChMTTW96aWxsYSBDb3Jwb3JhdGlvbjEvMC0GA1UECxMmTW96aWxsYSBB
TU8gUHJvZHVjdGlvbiBTaWduaW5nIFNlcnZpY2UxHzAdBgNVBAMTFnJvb3QtY2Et
cHJvZHVjdGlvbi1hbW8wIhgPMjAyNDAyMDEwMDAwMDBaGA8yMjAwMTIwMzAwMDAw
MFowfTELMAkGA1UEBhMCVVMxHDAaBgNVBAoTE01vemlsbGEgQ29ycG9yYXRpb24x
LzAtBgNVBAsTJk1vemlsbGEgQU1PIFByb2R1Y3Rpb24gU2lnbmluZyBTZXJ2aWNl
MR8wHQYDVQQDExZyb290LWNhLXByb2R1Y3Rpb24tYW1vMIICIDANBgkqhkiG9w0B
AQEFAAOCAg0AMIICCAKCAgEAtLth11268Mt+vjD3in+Y4KAEjHzDc+5iVgXnCYL5
U3+IRyWy8zD7CFGrsyPRhKS3x3WesM0shTm+ADPg9ZsQFobmSdzAwCTn9wdUbOkK
Kx65fKqpTbTxqnqZ6TSXC6OybEqqhNzVJu9jIKiB0YE0bKlLPuyyDxnu9utlPjf0
9Cz2FS3uK2dkQx6GmYWGO2vfuPZhziP4NmBQfvcmYxPl3aZU9pAYAOD/HW+4uyNL
SIuG9AdDesvTIS/gkWScsXRXtsAcpCV9eC7IXirDNWsx42Tuekija1vFQCUy5KUc
QprIk69PH5z8gypmnmdAbbLoInHYqXGaV64iBprGWyNdqucrsI0hC3ZA1elGo6Np
/tsLObl6z9+Nl+9VoloQv3ReXc9SyrYwXZlJMWkDDj/7obVxCga2aNaLpw0UMdY+
/kpEOARMIwd0hLa+1w1hjnDiJKCWVjwAnwSwtzyQgVo0wMgZbndAuZ9wsva3oAAJ
ziKiNbdehlNpWkYe3pSe4D0TYEIMC13mXBccOsL8ohHJgozhEOjzPFEI7YTrCpbM
zIZSsL48jhg6M7ZKkgcv7/gLMezltkO65VXymqy9JkRGXUjH6Mt804LTFQjNL4TZ
es3L3+RzTaKaBHYOcrl6NnIWdadSfqvOm9BuciUTHk9vojlWNhEN+7R66lFEZ3As
uLsCAQOjge0wgeowDAYDVR0TBAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwFgYDVR0l
AQH/BAwwCgYIKwYBBQUHAwMwHQYDVR0OBBYEFLO86lh0q+FueCqyq5wjHqhjLJe3
MIGSBgNVHSMEgYowgYehgYGkfzB9MQswCQYDVQQGEwJVUzEcMBoGA1UEChMTTW96
aWxsYSBDb3Jwb3JhdGlvbjEvMC0GA1UECxMmTW96aWxsYSBBTU8gUHJvZHVjdGlv
biBTaWduaW5nIFNlcnZpY2UxHzAdBgNVBAMTFnJvb3QtY2EtcHJvZHVjdGlvbi1h
bW+CAQEwDQYJKoZIhvcNAQEMBQADggIBAAAJuN23qDiyAZ8y9DhqTfIfdYBXC7jg
f7p5DNCj6mcfLxCMLuSvLljYWm0IfHYs5W0lnQgm8+N0m3SAjQd18AzWfXNklFjZ
1EcP8MRU/keFEk9SmeHZhP916jQfqQvB45w4QwPcJG0nPkWsYzceqD3uL5g2g4Jg
gk+WYWmtE4eeM2BX6cT0itMErYKWei3SF09TdrCX+XpHMixg4nnDdsGe9wxc8F/o
diQ48f/7AZo06moMyZvIH4PPcVt0osAU18fLO0RrVJkupMraxbM1XXL1UwJlyV+p
kvJutX2xBB1f1BA3xPl3NlQneaLIm3JFsw0r7t0z0n1shC6xCi4+t3Fh6Z38CnbS
WwAe5rA2OCQYMjsehxRK9BhmDCG8U65GVd9t8nV4iEJFTrjntBDEFtVD5s4Qnlyv
OUrWd2du4dLCs+WW2E6+R7jZtrsIqFD6qwCLqcgBgC9CM9UgHeUBOixmZLBKCNDE
N1sRkmcVwXcCl5btdgVVq74Mgsd38xsmYuFoMi6nbDLllm6T2ql8LZExyX2i/vo0
pxhEVRaFwj1J1r3TRNXksjdqFcgpNCMf2FRbjDGtVLXRVG0DCCGRayigKgdH78qM
HpdXrbaTDFsfMLTAMnGFnqOZMuMobNJS5M6/vqdepoC8L7xmI5dQgW8YGyymr8DP
gchMof0tylgn
-----END CERTIFICATE-----
"""
SIGNATURES = frozenset('META-INF/' + name for name in (
    'mozilla.rsa', 'mozilla.sf', 'manifest.mf', 'cose.sig', 'cose.manifest'))


def require(condition):
    if not condition:
        raise ValueError('Firefox signature verification failed')


def openssl(*args, data=b''):
    result = subprocess.run(['/usr/bin/openssl', *args], input=data, timeout=10,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'OPENSSL_CONF': '/dev/null'})
    require(result.returncode == 0 and len(result.stdout) <= 262144)
    return result.stdout


def digest(data):
    return base64.b64encode(hashlib.sha256(data).digest())


def check_manifest(raw, files):
    # SHA1 fields are legacy metadata. A SHA256 binding is mandatory for every file.
    parts = raw.split(b'\n\n', len(files) + 2)
    require(parts[0] == b'Manifest-Version: 1.0' and parts[-1] == b'' and len(parts) == len(files) + 2)
    seen = set()
    for part in parts[1:-1]:
        fields = re.fullmatch(rb'Name: ([a-zA-Z0-9._/-]{1,200})\nDigest-Algorithms: SHA1 SHA256\n'
                              rb'SHA1-Digest: [a-zA-Z0-9+/]{27}=\nSHA256-Digest: ([a-zA-Z0-9+/]{43}=)', part)
        require(fields is not None)
        name = fields[1].decode('ascii')
        require(name in files and name not in seen and fields[2] == digest(files[name]))
        seen.add(name)
    require(seen == set(files))


def signer_key(cert, addon):
    # Use the complete distinguished name so an unrelated CN or an escaped
    # substring in another attribute cannot stand in for the expected signer.
    subject = openssl('x509', '-noout', '-subject', '-nameopt', 'RFC2253',
                      '-ext', 'extendedKeyUsage', data=cert).splitlines()
    require(len(subject) == 3 and subject[0] == b'subject=CN=' + addon +
            b',OU=Production,O=Addons,L=Mountain View,ST=CA,C=US')
    require(subject[1].startswith(b'X509v3 Extended Key Usage:') and subject[2].strip() == b'Code Signing')
    return openssl('x509', '-noout', '-pubkey', data=cert)


def check_pkcs7(work, signatures, files, addon, trust):
    mf = signatures['META-INF/manifest.mf']
    sf = signatures['META-INF/mozilla.sf']
    check_manifest(mf, files)
    require(re.fullmatch(rb'Signature-Version: 1.0\nSHA1-Digest-Manifest: [a-zA-Z0-9+/]{27}=\n'
                         rb'SHA256-Digest-Manifest: [a-zA-Z0-9+/]{43}=\n\n', sf))
    require(sf.splitlines()[2] == b'SHA256-Digest-Manifest: ' + digest(mf))
    content, signer = work / 'mozilla.sf', work / 'signer.pem'
    content.write_bytes(sf)
    cms = signatures['META-INF/mozilla.rsa']
    require(openssl('cms', '-cmsout', '-inform', 'DER', '-outform', 'DER', data=cms) == cms)
    require(openssl('cms', '-verify', '-binary', '-inform', 'DER', '-purpose', 'any',
                    '-content', content, '-signer', signer, *trust, data=cms) == sf)
    pem = signer.read_bytes()
    require(pem.count(b'BEGIN CERTIFICATE') == 1)
    signer_key(pem, addon)


def take_bytes(raw):
    # AMO's headers and certificates are canonical two-byte length CBOR strings.
    require(len(raw) >= 3 and raw[0] == 0x59)
    size = int.from_bytes(raw[1:3], 'big')
    require(256 <= size <= 8192 and len(raw) >= size + 3)
    return raw[3:size+3], raw[size+3:]


def der_integer(raw):
    value = raw.lstrip(b'\0')
    require(value)
    if value[0] & 128:
        value = b'\0' + value
    return b'\x02' + bytes([len(value)]) + value


def check_cose(work, signatures, files, addon, trust):
    mf = signatures['META-INF/cose.manifest']
    check_manifest(mf, files)
    raw = signatures['META-INF/cose.sig']
    # Accept only the measured AMO COSE_Sign profile, one detached ES256
    # signature, empty unprotected maps and one intermediate in the protected kid.
    require(raw.startswith(bytes.fromhex('d86284')))
    body, rest = take_bytes(raw[3:])
    require(rest.startswith(bytes.fromhex('a0f68183')))
    header, rest = take_bytes(rest[4:])
    require(len(rest) == 67 and rest.startswith(bytes.fromhex('a05840')))
    require(body.startswith(bytes.fromhex('a10481')) and header.startswith(bytes.fromhex('a2012604')))
    ca, tail = take_bytes(body[3:])
    require(not tail)
    leaf, tail = take_bytes(header[4:])
    require(not tail)
    for name, cert in [('issuer', ca), ('leaf', leaf)]:
        pem = openssl('x509', '-inform', 'DER', data=cert)
        require(openssl('x509', '-outform', 'DER', data=pem) == cert)
        (work / name).write_bytes(pem)
    openssl('verify', *trust, '-untrusted', work / 'issuer', work / 'leaf')
    key = signer_key((work / 'leaf').read_bytes(), addon)
    require(b'ASN1 OID: prime256v1' in openssl('pkey', '-pubin', '-text', '-noout', data=key))
    (work / 'key').write_bytes(key)
    pair = der_integer(rest[3:35]) + der_integer(rest[35:])
    (work / 'sig').write_bytes(b'\x30' + bytes([len(pair)]) + pair)

    def field(value):
        require(256 <= len(value) <= 65535)
        return b'\x59' + len(value).to_bytes(2, 'big') + value

    # Mozilla signs a null external AAD in its COSE Sig_structure.
    payload = b'\x85\x69Signature' + field(body) + field(header) + b'\xf6' + field(mf)
    openssl('dgst', '-sha256', '-verify', work / 'key', '-signature', work / 'sig', data=payload)


def verify(files, signatures, addon_id):
    require(all(0 < len(value) <= 262144 for value in signatures.values()))
    require(set(signatures) == SIGNATURES and not SIGNATURES.intersection(files))
    require(addon_id in ('browser-community@milvago.app', 'browser-enterprise@milvago.app'))
    addon = addon_id.encode('ascii')
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        (work / 'root.pem').write_bytes(ROOT)
        trust = ['-CAfile', work / 'root.pem', '-no-CApath', '-no-CAstore']
        check_pkcs7(work, signatures, {**files, **{k: signatures[k] for k in (
            'META-INF/cose.manifest', 'META-INF/cose.sig')}}, addon, trust)
        check_cose(work, signatures, files, addon, trust)
