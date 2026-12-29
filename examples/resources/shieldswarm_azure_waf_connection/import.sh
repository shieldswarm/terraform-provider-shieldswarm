# Import by the Connection ID from the ShieldSwarm UI, or the connection UUID.
# ShieldSwarm does not return the subscription, resource group, app IDs or
# secret, so the next apply adopts the configured values without sending them.
terraform import shieldswarm_azure_waf_connection.shop tenants/org-acme/connectorConnections/6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b
