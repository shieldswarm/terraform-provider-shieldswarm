# terraform-provider-shieldswarm

Terraform provider for ShieldSwarm, published as `shieldswarm/shieldswarm`. Version 0.1 connects Cloudflare WAF and AWS WAF and chooses which zones and Web ACLs ShieldSwarm protects. See [docs/index.md](docs/index.md) for usage and [examples/complete](examples/complete) for a full AWS + Cloudflare setup.

| Resource | API calls |
| --- | --- |
| `shieldswarm_cloudflare_connection` | `CreateConnectorConnection`; `RotateConnectorCredential` when `api_token` changes; `SetConnectorAlertCentre`; destroy disconnects, waits, then deletes |
| `shieldswarm_aws_waf_connection` | `PrepareConnectorConnection` (manual provisioning); `SetConnectorAlertCentre`; destroy as above |
| `shieldswarm_aws_waf_connection_verification` | `CreateConnectorConnection` with `role-arn`, retried while the new IAM role propagates; destroy only leaves state |
| `shieldswarm_enforcement_point` | `CreateConnectorInstallations` then waits for active; `SetEnforcementPointNickname`; destroy removes and waits for removed |

The provider generates connection and installation UUIDs and saves them to state before the first call, derives idempotency keys from them, retries transient failures with the same key, and sends `expected_version` on updates.

## Develop

The ShieldSwarm Go SDK is not published yet, so `go.mod` replaces it with a sibling checkout of `shieldswarm/platform`:

```sh
git clone git@github.com:shieldswarm/platform.git ../platform
task test     # vet and unit tests against an in-memory fake API; needs Terraform 1.11+ on PATH
task docs     # regenerate docs/ after changing a schema, templates/ or examples/
```

Every SDK import lives in [`internal/api`](internal/api). When `github.com/shieldswarm/shieldswarm-go` is published, change the imports there and drop the `replace` from `go.mod`; nothing else imports the SDK.

## Acceptance tests

`task testacc` runs the real provider against a ShieldSwarm stack on this machine and refuses any non-loopback endpoint. It needs:

| Variable | Value |
| --- | --- |
| `SHIELDSWARM_ENDPOINT` | Local control plane origin that serves `ExchangeApiKey` |
| `SHIELDSWARM_WORKSPACE`, `SHIELDSWARM_API_KEY` | A local workspace and a service account key with Enforcement points: Write |
| `SHIELDSWARM_ACC_CLOUDFLARE_TOKEN`, `SHIELDSWARM_ACC_CLOUDFLARE_ZONE_ID` | Token and zone accepted by the stack's Cloudflare stub |
| `SHIELDSWARM_ACC_AWS_ACCOUNT_ID`, `SHIELDSWARM_ACC_AWS_ROLE_ARN`, `SHIELDSWARM_ACC_AWS_WEB_ACL_ARN` | Optional; AWS steps skip without them |

Tests skip when a variable is missing.

## Pending platform work

| Dependency | Effect until it lands |
| --- | --- |
| ENG-701, ENG-702: service account keys on connector RPCs | The API rejects every call from the provider; acceptance tests cannot pass. |
| ENG-703: `RotateConnectorCredential` | Changing `api_token` fails with a clear error; [`internal/api`](internal/api/api.go) has the stub to replace. |
| ENG-704: `WithAPIKeyExchange` and `shieldswarm-go` | [`internal/api/exchange.go`](internal/api/exchange.go) does the exchange itself. The provider also needs the token's tenant to name resources, which the SDK option should expose. |
| ENG-705: `shieldswarm/waf-role/aws` | The complete example's `module` source does not resolve yet. |

## Release

Push a `v*` tag. The release workflow builds with GoReleaser and signs the checksums with the GPG key registered on the `shieldswarm` Registry namespace (`GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`). Both workflows need `PLATFORM_READ_TOKEN` to check out the SDK until it is public.
