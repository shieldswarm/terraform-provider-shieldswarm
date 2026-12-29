---
page_title: "Importing existing connections"
description: |-
  Bring Cloudflare and AWS WAF connections made in the ShieldSwarm UI under Terraform, with the IAM role that ShieldSwarm assumes.
---

# Importing existing connections

Every ShieldSwarm resource can be imported, so connections and enforcement points made in the ShieldSwarm UI can move to Terraform without disconnecting anything. Import the AWS role and its policy too, or Terraform tries to create a role that already exists.

## Find the IDs

In ShieldSwarm, open **Enforcement points** and select a point. Its detail sheet has copyable **Point ID** and **Connection ID** fields, which hold full resource names:

- Point ID: `tenants/{tenant}/connectorConnections/{connection_uuid}/connectorInstallations/{installation_uuid}`
- Connection ID: `tenants/{tenant}/connectorConnections/{connection_uuid}`

Every ShieldSwarm resource imports either that full name or its UUID form:

| Resource | Import ID |
| --- | --- |
| `shieldswarm_cloudflare_connection` | Connection ID, or the connection UUID |
| `shieldswarm_aws_waf_connection` | Connection ID, or the connection UUID |
| `shieldswarm_aws_waf_connection_verification` | The same AWS Connection ID or UUID |
| `shieldswarm_azure_waf_connection` | Connection ID, or the connection UUID |
| `shieldswarm_enforcement_point` | Point ID, or `{connection_uuid}/{installation_uuid}` |
| `module.<name>.aws_iam_role.connection` | `ShieldSwarmAWSWAF-{aws_connection_uuid}` |
| `module.<name>.aws_iam_role_policy.connection` | `ShieldSwarmAWSWAF-{aws_connection_uuid}:ShieldSwarmAWSWAF` |

A name from another workspace's tenant is rejected, so check the provider's `workspace` if an import fails that way.

Only connections that have enforcement points appear in that sheet. For an AWS connection without any, the connection UUID is the suffix of its IAM role, `ShieldSwarmAWSWAF-{connection_uuid}`, in your AWS account. A Cloudflare connection without enforcement points has no ID shown anywhere in ShieldSwarm; add a zone to it in the UI first, or replace it with a new connection created by Terraform.

## Write the import blocks

Add the resources to your configuration as in the complete example on the provider page, then add `import` blocks (Terraform 1.5 or later) and run `terraform plan`:

```terraform
# Connection ID and Point ID, as copied from the ShieldSwarm UI.
import {
  to = shieldswarm_cloudflare_connection.main
  id = "tenants/org-acme/connectorConnections/6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
}

import {
  to = shieldswarm_enforcement_point.www
  id = "tenants/org-acme/connectorConnections/6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b/connectorInstallations/0b9e8d7c-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
}

# The UUID forms work too.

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

## Review the first plan

### IAM role trust policy

A matching IAM role and its inline policies should import with no changes. Pass the external ID to the role module as shown in the complete example.

```terraform
external_id = nonsensitive(shieldswarm_aws_waf_connection.prod.external_id)
```

The provider marks `external_id` sensitive. Passing it directly to the module marks the whole trust policy sensitive, but an imported IAM role has no such marker. Terraform then proposes an in-place update even when the policy is identical.

The example clears the marker only on the module input. [AWS treats the external ID as a role identifier](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html). Anyone who can read the role can see it. Terraform can also show it when displaying a trust policy change. The provider still redacts the connection attribute.

If you previously applied the example with a sensitive policy, switching to this expression can produce a one-time change to remove the old marker. Check that Terraform says **The value is unchanged**. If the policy itself changes, verify the principal and external ID before applying.

### Cloudflare token resend

Terraform cannot read a Cloudflare connection's API token back, so after import it cannot tell whether `api_token` matches the stored one. The first apply after import sends the configured token once, as an in-place rotation. Zones stay protected throughout, and later applies send it only when it changes.

### Azure connection adoption

ShieldSwarm does not return an Azure connection's subscription, resource group, app IDs or client secret, so Terraform cannot check them on import. The first apply after import records the configured values as an in-place update without sending anything to ShieldSwarm. Make sure they match the connection in the UI: a later change to the subscription, resource group, tenant ID or client ID replaces the connection. A later change to `client_secret` plans an update that fails without changing the connection, because ShieldSwarm cannot rotate Azure secrets in place yet. An imported Azure policy keeps the casing of `resource_id` from your configuration; the provider compares Azure IDs case-insensitively.

After applying the reviewed imports, run `terraform plan -detailed-exitcode` again. Expect exit code 0 and no changes.
