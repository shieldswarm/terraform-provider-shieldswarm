package provider

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/shieldswarm/terraform-provider-shieldswarm/internal/api"
)

const (
	azureConn  = "shieldswarm_azure_waf_connection.prod"
	azurePoint = "shieldswarm_enforcement_point.shop"
	// The ID as azurerm_web_application_firewall_policy.id spells it.
	azurermPolicyID = "/subscriptions/2b1f6a3e-7c4d-4e5f-9a8b-1c2d3e4f5a6b/resourceGroups/shop-prod/providers/Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies/shop-waf"
	// The same policy as Azure lists it.
	azurePolicyID = "/subscriptions/2b1f6a3e-7c4d-4e5f-9a8b-1c2d3e4f5a6b/resourceGroups/shop-prod/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/shop-waf"
)

func azureConfig(secret string, alertCentre bool, policyID string) string {
	return providerBlock + fmt.Sprintf(`
resource "shieldswarm_azure_waf_connection" "prod" {
  display_name         = "Azure shop"
  subscription_id      = "2b1f6a3e-7c4d-4e5f-9a8b-1c2d3e4f5a6b"
  resource_group       = "shop-prod"
  tenant_id            = "7e3d9c1b-2a4f-4b6d-8e0a-3c5b7d9f1e2a"
  client_id            = "5a7c9e1b-3d5f-4a8c-9e2b-4d6f8a0c2e4b"
  client_secret        = %q
  alert_centre_enabled = %t
}

resource "shieldswarm_enforcement_point" "shop" {
  connection_name = shieldswarm_azure_waf_connection.prod.name
  resource_id     = %q
}
`, secret, alertCentre, policyID)
}

func TestAzureWAFConnectionLifecycle(t *testing.T) {
	fake := newFakeAPI()
	// A new role assignment has not propagated on the first attempt.
	fake.verifyErrors = []error{&api.Error{Code: "conflict", Message: "connector state conflicts with request"}}
	unitTest(t, fake,
		// The azurerm spelling of the policy ID is accepted, sent as Azure
		// lists it, and kept as configured so the next plan is empty.
		resource.TestStep{
			Config: azureConfig("secret-1", false, azurermPolicyID),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(azureConn, "status", "active"),
				resource.TestCheckNoResourceAttr(azureConn, "client_secret"),
				resource.TestCheckResourceAttr(azurePoint, "status", "active"),
				resource.TestCheckResourceAttr(azurePoint, "connector", "azure-appgw-waf"),
				resource.TestCheckResourceAttr(azurePoint, "resource_id", azurermPolicyID),
				func(s *terraform.State) error {
					name := s.RootModule().Resources[azureConn].Primary.Attributes["name"]
					c := fake.connection(name)
					if c == nil || c.token != "secret-1" || c.inputs["subscription-id"] != "2b1f6a3e-7c4d-4e5f-9a8b-1c2d3e4f5a6b" ||
						c.inputs["resource-group"] != "shop-prod" || c.inputs["directory-id"] != "7e3d9c1b-2a4f-4b6d-8e0a-3c5b7d9f1e2a" ||
						c.inputs["client-id"] != "5a7c9e1b-3d5f-4a8c-9e2b-4d6f8a0c2e4b" {
						return fmt.Errorf("connection not created with the configured fields: %+v", c)
					}
					id := name[strings.LastIndex(name, "/")+1:]
					want := "CreateConnectorConnection terraform:create:" + id
					if calls := fake.callsTo("CreateConnectorConnection"); len(calls) != 2 || calls[0] != want || calls[1] != want {
						return fmt.Errorf("calls = %q, want two %q", calls, want)
					}
					point := s.RootModule().Resources[azurePoint].Primary.Attributes["name"]
					if got := fake.installations[point].inst.ResourceID; got != azurePolicyID {
						return fmt.Errorf("installation resource ID = %q, want %q", got, azurePolicyID)
					}
					return nil
				},
			),
		},
		// Switching to Azure's own spelling names the same policy: no replacement.
		resource.TestStep{
			Config: azureConfig("secret-1", false, azurePolicyID),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(azurePoint, plancheck.ResourceActionUpdate),
			}},
			Check: resource.TestCheckResourceAttr(azurePoint, "resource_id", azurePolicyID),
		},
		resource.TestStep{
			Config: azureConfig("secret-1", true, azurePolicyID),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(azureConn, plancheck.ResourceActionUpdate),
				plancheck.ExpectResourceAction(azurePoint, plancheck.ResourceActionNoop),
			}},
			Check: resource.TestCheckResourceAttr(azureConn, "alert_centre_enabled", "true"),
		},
		// The platform cannot rotate Azure secrets: the apply fails and
		// explains, and nothing is replaced.
		resource.TestStep{
			Config: azureConfig("secret-2", true, azurePolicyID),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(azureConn, plancheck.ResourceActionUpdate),
				plancheck.ExpectResourceAction(azurePoint, plancheck.ResourceActionNoop),
			}},
			ExpectError: regexp.MustCompile(`cannot rotate Azure client secrets in place yet`),
		},
		resource.TestStep{Config: azureConfig("secret-1", true, azurePolicyID)},
	)
}

func TestAzureWAFImportAdoptsConfiguration(t *testing.T) {
	fake := newFakeAPI()
	id := "4f0d7c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
	instID := "0b9e8d7c-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
	name := "tenants/acme/connectorConnections/" + id
	ctx := t.Context()
	values := []api.FieldValue{
		{FieldID: "subscription-id", Value: []byte("2b1f6a3e-7c4d-4e5f-9a8b-1c2d3e4f5a6b")}, {FieldID: "resource-group", Value: []byte("shop-prod")},
		{FieldID: "directory-id", Value: []byte("7e3d9c1b-2a4f-4b6d-8e0a-3c5b7d9f1e2a")}, {FieldID: "client-id", Value: []byte("5a7c9e1b-3d5f-4a8c-9e2b-4d6f8a0c2e4b")},
		{FieldID: "client-secret", Value: []byte("ui-secret")},
	}
	if _, err := fake.CreateConnectorConnection(ctx, api.CreateConnectionParams{
		ConnectorID: api.ConnectorAzureWAF, AuthenticationMethodID: "credentials", Name: name, DisplayName: "Azure shop", IdempotencyKey: "seed", FieldValues: values,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fake.CreateConnectorInstallations(ctx, api.CreateInstallationsParams{
		ConnectorID: api.ConnectorAzureWAF, Parent: name, IdempotencyKey: "seed-install",
		Installations: []api.InstallationInput{{Name: name + "/connectorInstallations/" + instID, ResourceID: azurePolicyID}},
	}); err != nil {
		t.Fatal(err)
	}
	unitTest(t, fake,
		// Imported with the IDs the UI copies. The connection adopts the
		// configured fields and secret in place without sending them, and the
		// azurerm spelling of the policy ID does not replace the point.
		resource.TestStep{
			Config: azureConfig("ui-secret", false, azurermPolicyID) + `
import {
  to = shieldswarm_azure_waf_connection.prod
  id = "` + name + `"
}

import {
  to = shieldswarm_enforcement_point.shop
  id = "` + name + `/connectorInstallations/` + instID + `"
}
`,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(azureConn, plancheck.ResourceActionUpdate),
				plancheck.ExpectResourceAction(azurePoint, plancheck.ResourceActionUpdate),
			}},
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(azureConn, "resource_group", "shop-prod"),
				resource.TestCheckResourceAttr(azurePoint, "connector", "azure-appgw-waf"),
				resource.TestCheckResourceAttr(azurePoint, "resource_id", azurermPolicyID),
				func(*terraform.State) error {
					if calls := fake.callsTo("RotateConnectorCredential"); len(calls) != 0 {
						return fmt.Errorf("import sent the secret: %q", calls)
					}
					return nil
				},
			),
		},
		// A later scope change still replaces the connection.
		resource.TestStep{
			Config: strings.Replace(azureConfig("ui-secret", false, azurermPolicyID), `"shop-prod"`, `"shop-staging"`, 1),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(azureConn, plancheck.ResourceActionDestroyBeforeCreate),
			}},
		},
	)
}

func TestAzurePolicyIDValidation(t *testing.T) {
	const prefix = "/subscriptions/2b1f6a3e-7c4d-4e5f-9a8b-1c2d3e4f5a6b/resourceGroups/shop-prod/providers/"
	for _, tc := range []struct{ id, want string }{
		{prefix + "Microsoft.Network/frontDoorWebApplicationFirewallPolicies/shop", `Azure Front Door is not supported`},
		{prefix + "Microsoft.Cdn/cdnWebApplicationFirewallPolicies/shop", `Azure Front Door is not supported`},
		{prefix + "Microsoft.Network/applicationGateways/shop-gw", `Application Gateway ID instead of WAF policy ID`},
		{prefix + "Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies/shop/extra", `Invalid Azure WAF policy ID`},
		{"/subscriptions/not-a-uuid/resourceGroups/shop-prod/providers/Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies/shop", `Invalid Azure WAF policy ID`},
	} {
		t.Run(tc.id[strings.LastIndex(tc.id, "providers/")+10:], func(t *testing.T) {
			unitTest(t, newFakeAPI(), resource.TestStep{
				Config: providerBlock + `
resource "shieldswarm_enforcement_point" "x" {
  connection_name = "tenants/acme/connectorConnections/0d6c0c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
  resource_id     = "` + tc.id + `"
}
`,
				ExpectError: regexp.MustCompile(tc.want),
			})
		})
	}
}
