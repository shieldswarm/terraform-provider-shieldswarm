# terraform-provider-shieldswarm

Terraform provider for ShieldSwarm, published as `shieldswarm/shieldswarm`. It connects Cloudflare WAF, AWS WAF and Google Cloud Armor and chooses which zones, Web ACLs and security policies ShieldSwarm protects. See [docs/index.md](docs/index.md) for usage, [docs/guides/import.md](docs/guides/import.md) for bringing existing connections under Terraform, [examples/complete](examples/complete) for a full AWS + Cloudflare setup, and [examples/gcp-cloud-armor](examples/gcp-cloud-armor) for Cloud Armor.

## Cloudflare API token

Create the token once, preferably account-owned, with Zone Read, Zone WAF Write and Analytics Read on the zones to protect. Keep it in a secrets manager and pass it through an ephemeral resource, so it never reaches plan or state and the Terraform runner needs no Cloudflare credential:

```hcl
ephemeral "aws_secretsmanager_secret_version" "cloudflare" { # AWS provider >= 5.77.0
  secret_id = var.cloudflare_token_secret_id
}

resource "shieldswarm_cloudflare_connection" "main" {
  display_name = "Cloudflare"
  api_token    = ephemeral.aws_secretsmanager_secret_version.cloudflare.secret_string
}
```

Updating the secret rotates the token in place on the next apply. Without a secrets manager, declare an ephemeral variable and set `TF_VAR_cloudflare_api_token`:

```hcl
variable "cloudflare_api_token" {
  type      = string
  ephemeral = true
  sensitive = true
}
```

[examples/cloudflare-token-automated](examples/cloudflare-token-automated) creates the token with `cloudflare_api_token` instead. Avoid it unless you accept that the runner needs a Cloudflare credential with API Tokens: Edit (effectively account admin) and that the token value is stored in plaintext in state.

| Resource | API calls |
| --- | --- |
| `shieldswarm_cloudflare_connection` | `CreateConnectorConnection`; `RotateConnectorCredential` when `api_token` changes; `SetConnectorAlertCentre`; destroy disconnects, waits, then deletes |
| `shieldswarm_aws_waf_connection` | `PrepareConnectorConnection` (manual provisioning); `SetConnectorAlertCentre`; destroy as above |
| `shieldswarm_aws_waf_connection_verification` | `CreateConnectorConnection` with `role-arn`, retried while the new IAM role propagates; destroy only leaves state |
| `shieldswarm_gcp_cloud_armor_connection` | `PrepareConnectorConnection` with `workload-identity`; reads the trust values from the pending setup; `SetConnectorAlertCentre`; destroy as above |
| `shieldswarm_gcp_cloud_armor_connection_verification` | `CreateConnectorConnection` with no fields, retried while Google refuses the new trust (a failed precondition, `conflict` in the SDK); destroy only leaves state |
| `shieldswarm_enforcement_point` | Finds the connection's connector, then `CreateConnectorInstallations` and waits for active; `SetEnforcementPointNickname`; destroy removes and waits for removed |

The provider generates connection and installation UUIDs and saves them to state before the first call, derives idempotency keys from them, retries transient failures with the same key, and sends `expected_version` on updates.

## Develop

The provider uses the ShieldSwarm Go SDK, `github.com/shieldswarm/shieldswarm-go`, pinned to a commit until it is tagged. The repository is private for now, so set `GOPRIVATE=github.com/shieldswarm/shieldswarm-go` and make sure git can read it.

```sh
task test     # vet and unit tests against an in-memory fake API; needs Terraform 1.11+ on PATH
task docs     # regenerate docs/ after changing a schema, templates/ or examples/
```

Every SDK import lives in [`internal/api`](internal/api).

## Acceptance tests

`task testacc` runs the real provider against a ShieldSwarm stack on this machine and refuses any non-loopback endpoint. It needs:

| Variable | Value |
| --- | --- |
| `SHIELDSWARM_ENDPOINT` | Local control plane origin that serves `ExchangeApiKey` |
| `SHIELDSWARM_WORKSPACE`, `SHIELDSWARM_API_KEY` | A local workspace and a key for a service account with only Enforcement points: Write |
| `SHIELDSWARM_ACC_CLOUDFLARE_TOKEN`, `SHIELDSWARM_ACC_CLOUDFLARE_TOKEN_2`, `SHIELDSWARM_ACC_CLOUDFLARE_ZONE_ID` | Two tokens (the second tests rotation) and a zone accepted by the stack |
| `SHIELDSWARM_ACC_AWS_ACCOUNT_ID`, `SHIELDSWARM_ACC_AWS_WEB_ACL_ARN` | Optional; AWS steps skip without them. The stack's AWS stub must accept the role `ShieldSwarmAWSWAF-{connection id}` in that account |

The tests create, rename, rotate and destroy resources. They import each ShieldSwarm resource through an `import` block using the IDs the UI copies. Only the Cloudflare connection should plan a one-time token resend. The tests skip when a variable is missing.

With the complete example, matching IAM roles and policies should import without an update. The example uses `nonsensitive()` only for the [external ID passed to the role module](docs/guides/import.md#iam-role-trust-policy), so the ID can appear in trust policy diffs. After the one-time Cloudflare resend, the next plan should be empty.

## Pending platform work

The provider needs platform 0.115.0 or later: service account keys on connector RPCs (ENG-701/702), `RotateConnectorCredential` (ENG-703), nicknames on installations and role setup on active AWS connections. The complete example's `shieldswarm/waf-role/aws` module is published by ENG-705. The Cloud Armor example's `shieldswarm/cloud-armor-access/google` module is mirrored from `deploy/integrations/gcp-cloud-armor/terraform` in shieldswarm/platform to shieldswarm/terraform-google-cloud-armor-access.

Importing a verified Cloud Armor connection needs a platform that returns its setup after verification (shieldswarm/platform `feat(regional): return Google trust setup for active Cloud Armor connections`). Against an older platform the provider refuses that import instead of planning a replacement.

## Release

Push a `v*` tag. The release workflow builds with GoReleaser and signs the checksums with the GPG key registered on the `shieldswarm` Registry namespace (`GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`). Both workflows need `SHIELDSWARM_GO_READ_TOKEN`, a token that can read `shieldswarm/shieldswarm-go`, until that repository is public.
