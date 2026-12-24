# Safari network trial

A standalone experiment, linked into no product binary. It answers three questions on a
test Mac, for Safari and `claude.ai` only:

1. Does a transparent proxy receive Safari's connections, and under which identity?
2. Does Safari fall back to HTTP/1.1 when nothing else is offered?
3. Does Safari accept a locally trusted certificate for this site?

`provider.m` hands Safari's flows to `relay/` on `127.0.0.1:47443` and refuses QUIC.
The relay opens TLS, forwards everything unchanged except the prompt request, and prints
routes and outcomes, never headers, cookies, prompts or answers. Use a test account: the
session does pass through the relay's memory.

The decisions are markers, not the DLP engine. `MILVAGO-MASK` in a prompt is replaced by
`[MASKED]`; a prompt holding `MILVAGO-BLOCK` is refused.

## Run

```
python3 -I -B build.py <empty output directory> <Apple team identifier>
```

The output holds the unsigned app, both entitlement files and `trial-relay`. Sign the
provider first, then the app, each with its own provisioning profile embedded as
`Contents/embedded.provisionprofile`. The profiles must allow
`app-proxy-provider-systemextension`, and the app's one the system extension installation.
Move the signed app to `/Applications`, then, from a private directory:

```
./trial-relay issue .
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db trial-ca.pem
security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain > roots.pem
./trial-relay run . roots.pem
"/Applications/Milvago Safari Network Trial.app/Contents/MacOS/trial-app" start
log stream --predicate 'subsystem == "ai.milvago.safari-network-trial"'
```

Quit and reopen Safari, turn off iCloud Private Relay, then open `claude.ai`.

| Question | Read |
|---|---|
| Traffic seen | `tcp flow app=...` in the system log, with the identity macOS reports |
| Protocol | `client offers=h2,http/1.1`, then `protocol=http/1.1` in the relay output |
| Certificate | `client handshake=ok`; `failed` means Safari refused it |
| Rewriting | `prompt=masked`, and the answer speaks of `[MASKED]` |

If other applications appear under a WebKit identity, `sourceAppSigningIdentifier` alone
is not enough to recognise Safari: note it, it decides the product's design.

## Undo

Run `trial-app stop`, then `trial-app remove`. Delete the trust with
`security delete-certificate -c "Milvago Safari network trial"`, then the directory.
While the provider runs without the relay, `claude.ai` stays closed in Safari on purpose.

## Limits

The provider authenticates neither the relay nor Safari's code hash. There is no
WebSocket, HTTP/2 or HTTP/3, and only the known prompt route is read. A product version
belongs in `src/proxy` with the signed catalogue, which today refuses browsers there.
