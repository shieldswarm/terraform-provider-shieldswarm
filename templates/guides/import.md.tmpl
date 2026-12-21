---
page_title: "Importing existing connections"
description: |-
  Bring Cloudflare and AWS WAF connections made in the ShieldSwarm UI under Terraform, with the IAM role that ShieldSwarm assumes.
---

# Importing existing connections

Every ShieldSwarm resource can be imported, so connections and enforcement points made in the ShieldSwarm UI can move to Terraform without disconnecting anything. Import the AWS role and its policy too, or Terraform tries to create a role that already exists.

## Find the IDs

| Resource | Import ID |
| --- | --- |
| `shieldswarm_cloudflare_connection` | Connection UUID |
| `shieldswarm_aws_waf_connection` | Connection UUID |
| `shieldswarm_aws_waf_connection_verification` | The same AWS connection UUID |
| `shieldswarm_enforcement_point` | `{connection_uuid}/{installation_uuid}` |
| `module.<name>.aws_iam_role.connection` | `ShieldSwarmAWSWAF-{aws_connection_uuid}` |
| `module.<name>.aws_iam_role_policy.connection` | `ShieldSwarmAWSWAF-{aws_connection_uuid}:ShieldSwarmAWSWAF` |

A connection UUID is the last segment of its resource name, `tenants/{tenant}/connectorConnections/{uuid}`, and an enforcement point's name adds `/connectorInstallations/{uuid}`. The AWS connection UUID is also the suffix of the IAM role name in your account.

## Write the import blocks

Add the resources to your configuration as in the complete example on the provider page, then add `import` blocks (Terraform 1.5 or later) and run `terraform plan`:

```terraform
import {
  to = shieldswarm_cloudflare_connection.main
  id = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
}

import {
  to = shieldswarm_enforcement_point.www
  id = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b/0b9e8d7c-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
}

import {
  to = shieldswarm_aws_waf_connection.prod
  id = "4f0d7c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
}

import {
  to = shieldswarm_aws_waf_connection_verification.prod
  id = "4f0d7c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
}

import {
  to = module.shieldswarm_role.aws_iam_role.connection
  id = "ShieldSwarmAWSWAF-4f0d7c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
}

import {
  to = module.shieldswarm_role.aws_iam_role_policy.connection
  id = "ShieldSwarmAWSWAF-4f0d7c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f:ShieldSwarmAWSWAF"
}

import {
  to = shieldswarm_enforcement_point.checkout
  id = "4f0d7c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f/9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
}
```

If the connection uses `permission_profile = "exact_arns"` with `alert_centre_enabled = true`, the module also creates a second policy; import it as `module.shieldswarm_role.aws_iam_role_policy.alert_centre[0]` with ID `ShieldSwarmAWSWAF-{aws_connection_uuid}:ShieldSwarmAlertCentre`.

The plan must not replace or destroy anything. If it does, the configuration differs from what is in ShieldSwarm or AWS (for example `account_id`, `regions` or `permission_profile`); fix the configuration rather than applying a replacement, because replacing a connection removes ShieldSwarm's rules from its zones or Web ACLs.

## The first apply resends the Cloudflare token

Terraform cannot read a Cloudflare connection's API token back, so after import it cannot tell whether `api_token` matches the stored one. The first apply after import sends the configured token once, as an in-place rotation. Zones stay protected throughout, and later applies send it only when it changes.
