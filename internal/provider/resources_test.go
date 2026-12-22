package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"

	"github.com/shieldswarm/terraform-provider-shieldswarm/internal/api"
)

func TestMain(m *testing.M) {
	if os.Getenv("TF_ACC") == "" {
		pollInterval, retryInterval = time.Millisecond, time.Millisecond
	}
	os.Exit(m.Run())
}

const providerBlock = `
provider "shieldswarm" {
  api_key   = "test-key"
  workspace = "workspaces/0d6c0c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
}
`

func unitTest(t *testing.T, fake *fakeAPI, steps ...resource.TestStep) {
	t.Helper()
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks: []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_11_0)},
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"shieldswarm": providerserver.NewProtocol6WithError(NewWithConnect("test", fake.connect)()),
		},
		CheckDestroy: func(*terraform.State) error {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			for name := range fake.connections {
				return fmt.Errorf("%s left after destroy", name)
			}
			for name, i := range fake.installations {
				if i.inst.Status != 4 {
					return fmt.Errorf("%s left after destroy", name)
				}
			}
			return nil
		},
		Steps: steps,
	})
}

func attrFunc(address, attr string) resource.ImportStateIdFunc {
	return func(s *terraform.State) (string, error) {
		return s.RootModule().Resources[address].Primary.Attributes[attr], nil
	}
}

func cloudflareConfig(token string, alertCentre bool) string {
	return providerBlock + fmt.Sprintf(`
resource "shieldswarm_cloudflare_connection" "main" {
  display_name         = "Cloudflare"
  api_token            = %q
  alert_centre_enabled = %t
}

resource "shieldswarm_enforcement_point" "www" {
  connection_name = shieldswarm_cloudflare_connection.main.name
  resource_id = "023e105f4ecef8ad9ca31a8372d0c353"
  nickname    = "www-prod"
}
`, token, alertCentre)
}

func TestCloudflareConnectionLifecycle(t *testing.T) {
	fake := newFakeAPI()
	fake.failNext["CreateConnectorConnection"] = 1
	var connName string
	unitTest(t, fake,
		resource.TestStep{
			Config: cloudflareConfig("token-1", false),
			Check: resource.ComposeTestCheckFunc(
				resource.TestMatchResourceAttr("shieldswarm_cloudflare_connection.main", "name", regexp.MustCompile(`^tenants/acme/connectorConnections/[0-9a-f-]{36}$`)),
				resource.TestCheckResourceAttr("shieldswarm_cloudflare_connection.main", "status", "active"),
				resource.TestCheckResourceAttr("shieldswarm_cloudflare_connection.main", "version", "1"),
				resource.TestCheckNoResourceAttr("shieldswarm_cloudflare_connection.main", "api_token"),
				resource.TestCheckResourceAttr("shieldswarm_enforcement_point.www", "status", "active"),
				resource.TestCheckResourceAttr("shieldswarm_enforcement_point.www", "connector", "cloudflare-waf"),
				resource.TestCheckResourceAttr("shieldswarm_enforcement_point.www", "nickname", "www-prod"),
				func(s *terraform.State) error {
					connName = s.RootModule().Resources["shieldswarm_cloudflare_connection.main"].Primary.Attributes["name"]
					c := fake.connection(connName)
					if c == nil || c.token != "token-1" {
						return fmt.Errorf("connection not created with the configured token")
					}
					// The retried create reused the key derived from the UUID.
					calls := fake.callsTo("CreateConnectorConnection")
					id := connName[strings.LastIndex(connName, "/")+1:]
					want := "CreateConnectorConnection terraform:create:" + id
					if len(calls) != 2 || calls[0] != want || calls[1] != want {
						return fmt.Errorf("calls = %q, want two %q", calls, want)
					}
					return nil
				},
			),
		},
		// Alert Centre updates in place with the version Terraform read.
		resource.TestStep{
			Config: cloudflareConfig("token-1", true),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("shieldswarm_cloudflare_connection.main", plancheck.ResourceActionUpdate),
			}},
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("shieldswarm_cloudflare_connection.main", "alert_centre_enabled", "true"),
				resource.TestCheckResourceAttr("shieldswarm_cloudflare_connection.main", "version", "2"),
				func(*terraform.State) error {
					if calls := fake.callsTo("SetConnectorAlertCentre"); len(calls) != 1 || calls[0] != "SetConnectorAlertCentre 1" {
						return fmt.Errorf("SetConnectorAlertCentre calls = %q", calls)
					}
					if len(fake.callsTo("RotateConnectorCredential")) != 0 {
						return fmt.Errorf("unchanged token was rotated")
					}
					return nil
				},
			),
		},
		// A new token rotates in place; the enforcement point is untouched.
		resource.TestStep{
			Config: cloudflareConfig("token-2", true),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("shieldswarm_cloudflare_connection.main", plancheck.ResourceActionUpdate),
				plancheck.ExpectResourceAction("shieldswarm_enforcement_point.www", plancheck.ResourceActionNoop),
			}},
			Check: func(*terraform.State) error {
				c := fake.connection(connName)
				if c.token != "token-2" || c.generations != 2 {
					return fmt.Errorf("token %q, generations %d", c.token, c.generations)
				}
				if calls := fake.callsTo("RotateConnectorCredential"); len(calls) != 1 || !strings.HasSuffix(calls[0], ":2") {
					return fmt.Errorf("rotate calls = %q, want one with expected version 2", calls)
				}
				return nil
			},
		},
		// Same token: no changes.
		resource.TestStep{Config: cloudflareConfig("token-2", true), PlanOnly: true},
		resource.TestStep{
			ResourceName: "shieldswarm_cloudflare_connection.main", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"timeouts"},
		},
		resource.TestStep{
			ResourceName: "shieldswarm_enforcement_point.www", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"timeouts"},
		},
		// The Point ID the UI copies imports with no change.
		resource.TestStep{
			ResourceName: "shieldswarm_enforcement_point.www", ImportState: true, ImportStateKind: resource.ImportBlockWithID,
			ImportStateIdFunc: attrFunc("shieldswarm_enforcement_point.www", "name"),
		},
		// After import the token is resent once, as an in-place update.
		resource.TestStep{
			ResourceName: "shieldswarm_cloudflare_connection.main", ImportState: true, ImportStateKind: resource.ImportBlockWithID,
			ImportStateIdFunc: attrFunc("shieldswarm_cloudflare_connection.main", "name"), ExpectNonEmptyPlan: true,
			ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("shieldswarm_cloudflare_connection.main", plancheck.ResourceActionUpdate),
			}},
		},
		resource.TestStep{
			ResourceName: "shieldswarm_enforcement_point.www", ImportState: true,
			ImportStateId: "tenants/other/connectorConnections/6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b/connectorInstallations/0b9e8d7c-6a5f-4e3d-9c2b-1a0f9e8d7c6b",
			ExpectError:   regexp.MustCompile(`tenant "other", but the provider's workspace is\s+tenant\s+"acme"`),
		},
		resource.TestStep{
			ResourceName: "shieldswarm_cloudflare_connection.main", ImportState: true,
			ImportStateId: "tenants/other/connectorConnections/6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b",
			ExpectError:   regexp.MustCompile(`tenant "other", but the provider's workspace is\s+tenant\s+"acme"`),
		},
		// Clearing the nickname restores the provider's name in place.
		resource.TestStep{
			Config: strings.Replace(cloudflareConfig("token-2", true), `nickname    = "www-prod"`, "", 1),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("shieldswarm_enforcement_point.www", plancheck.ResourceActionUpdate),
			}},
			Check: resource.TestCheckNoResourceAttr("shieldswarm_enforcement_point.www", "nickname"),
		},
	)
	// Destroy removed the installation before disconnecting and deleting.
	if calls := fake.callsTo("RemoveConnectorInstallation"); len(calls) != 1 {
		t.Errorf("RemoveConnectorInstallation calls = %q", calls)
	}
	if calls := fake.callsTo("DisconnectConnectorConnection"); len(calls) != 1 {
		t.Errorf("DisconnectConnectorConnection calls = %q", calls)
	}
}

func TestNicknameFailureKeepsActiveInstallation(t *testing.T) {
	fake := newFakeAPI()
	fake.denied["SetEnforcementPointNickname"] = true
	config := cloudflareConfig("token-1", false)
	const point = "shieldswarm_enforcement_point.www"
	var installationID string
	unitTest(t, fake,
		resource.TestStep{
			Config:             config,
			ExpectNonEmptyPlan: true,
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(point, "status", "active"),
				resource.TestCheckResourceAttrWith(point, "installation_id", func(id string) error {
					installationID = id
					return nil
				}),
			),
		},
		resource.TestStep{
			PreConfig: func() {
				fake.mu.Lock()
				defer fake.mu.Unlock()
				delete(fake.denied, "SetEnforcementPointNickname")
			},
			Config: config,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(point, plancheck.ResourceActionUpdate),
			}},
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(point, "nickname", "www-prod"),
				resource.TestCheckResourceAttrPtr(point, "installation_id", &installationID),
			),
		},
	)
}

func TestAWSDestroyResumesAfterDisconnect(t *testing.T) {
	const config = providerBlock + `
resource "shieldswarm_aws_waf_connection" "prod" {
  display_name       = "CloudFront"
  account_id         = "123456789012"
  include_cloudfront = true
}
`
	fake := newFakeAPI()
	fake.denied["DeleteConnectorConnection"] = true
	unitTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			Config:      providerBlock,
			ExpectError: regexp.MustCompile("Cannot delete AWS WAF connection"),
		},
		resource.TestStep{
			PreConfig: func() {
				fake.mu.Lock()
				defer fake.mu.Unlock()
				delete(fake.denied, "DeleteConnectorConnection")
			},
			Config: providerBlock,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("shieldswarm_aws_waf_connection.prod", plancheck.ResourceActionDestroy),
			}},
		},
	)
}

// A connection disconnected outside Terraform, or by a destroy interrupted
// before its delete, stays in state and is replaced: the replacement deletes
// the leftover record, then creates a new connection.
func TestDisconnectedConnectionIsReplaced(t *testing.T) {
	fake := newFakeAPI()
	config := providerBlock + `
resource "shieldswarm_cloudflare_connection" "main" {
  display_name = "Cloudflare"
  api_token    = "token-1"
}
`
	var old string
	unitTest(t, fake,
		resource.TestStep{Config: config, Check: func(s *terraform.State) error {
			old = s.RootModule().Resources["shieldswarm_cloudflare_connection.main"].Primary.Attributes["name"]
			return nil
		}},
		resource.TestStep{
			PreConfig: func() {
				fake.mu.Lock()
				defer fake.mu.Unlock()
				fake.connections[old].conn.Status = 3 // disconnected
			},
			Config: config,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("shieldswarm_cloudflare_connection.main", plancheck.ResourceActionDestroyBeforeCreate),
			}},
			Check: func(*terraform.State) error {
				if fake.connection(old) != nil {
					return fmt.Errorf("disconnected record %s was not deleted", old)
				}
				return nil
			},
		},
	)
}

// Adding regions to a CloudFront-only connection replaces it; the API cannot
// change a connection's scope in place.
func TestAWSWAFConnectionAddingRegionsReplaces(t *testing.T) {
	fake := newFakeAPI()
	config := func(regions string) string {
		return providerBlock + `
resource "shieldswarm_aws_waf_connection" "prod" {
  display_name       = "AWS prod"
  account_id         = "123456789012"
  include_cloudfront = true
  ` + regions + `
}
`
	}
	unitTest(t, fake,
		resource.TestStep{Config: config("")},
		resource.TestStep{
			Config: config(`regions = ["eu-west-1"]`),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("shieldswarm_aws_waf_connection.prod", plancheck.ResourceActionDestroyBeforeCreate),
			}},
			Check: resource.TestCheckResourceAttr("shieldswarm_aws_waf_connection.prod", "regions.#", "1"),
		},
	)
}

// A transient failure setting the nickname of an already active point is
// retried instead of failing the create, which would taint the point.
func TestEnforcementPointNicknameRetriedAfterActivation(t *testing.T) {
	fake := newFakeAPI()
	fake.failNext["SetEnforcementPointNickname"] = 2
	unitTest(t, fake, resource.TestStep{
		Config: cloudflareConfig("token-1", false),
		Check:  resource.TestCheckResourceAttr("shieldswarm_enforcement_point.www", "nickname", "www-prod"),
	})
}

func awsConfig(profile, arns string, alertCentre bool) string {
	return providerBlock + fmt.Sprintf(`
resource "shieldswarm_aws_waf_connection" "prod" {
  display_name         = "AWS prod"
  account_id           = "123456789012"
  regions              = ["eu-west-1", "eu-west-2"]
  include_cloudfront   = true
  permission_profile   = %q
  %s
  alert_centre_enabled = %t
}

resource "shieldswarm_aws_waf_connection_verification" "prod" {
  connection_name = shieldswarm_aws_waf_connection.prod.name
  role_arn   = "arn:aws:iam::123456789012:role/ShieldSwarmAWSWAF-${shieldswarm_aws_waf_connection.prod.connection_id}"
}

resource "shieldswarm_enforcement_point" "checkout" {
  connection_name = shieldswarm_aws_waf_connection_verification.prod.connection_name
  resource_id = "arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/checkout/a1b2"
  nickname    = "checkout-prod"
}
`, profile, arns, alertCentre)
}

const trustFailure = "AWS role trust verification failed; check the principal, external ID and account"

func TestAWSWAFConnectionLifecycle(t *testing.T) {
	fake := newFakeAPI()
	fake.verifyErrors = []error{
		&api.Error{Code: "permission_denied", Message: trustFailure, RequestID: "first-attempt"},
		&api.Error{Code: "unknown", Message: "role cannot be assumed"},
		api.UnavailableError(),
	}
	const conn = "shieldswarm_aws_waf_connection.prod"
	unitTest(t, fake,
		resource.TestStep{
			Config: awsConfig("tagged", "", false),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttrPair(conn, "id", conn, "connection_id"),
				resource.TestCheckResourceAttr(conn, "trusted_principal_arn", "arn:aws:iam::999999999999:role/shieldswarm"),
				resource.TestCheckResourceAttrSet(conn, "external_id"),
				resource.TestCheckResourceAttr(conn, "tag_key", "shieldswarm:connection"),
				resource.TestCheckResourceAttrPair(conn, "tag_value", conn, "connection_id"),
				resource.TestCheckResourceAttr("shieldswarm_aws_waf_connection_verification.prod", "status", "active"),
				resource.TestCheckResourceAttr("shieldswarm_enforcement_point.checkout", "connector", "aws-waf"),
				resource.TestCheckResourceAttr("shieldswarm_enforcement_point.checkout", "status", "active"),
				func(s *terraform.State) error {
					c := fake.connection(s.RootModule().Resources[conn].Primary.Attributes["name"])
					if c.inputs["permission_profile"] != "tagged" || c.inputs["account_id"] != "123456789012" {
						return fmt.Errorf("prepared with %v", c.inputs)
					}
					calls := fake.callsTo("CreateConnectorConnection")
					if len(calls) != 4 || len(slices.Compact(calls)) != 1 {
						return fmt.Errorf("want four verification attempts with the same idempotency key, got %v", calls)
					}
					return nil
				},
			),
		},
		// After refresh the connection is active and no longer reports setup,
		// but outputs the role module needs stay in state.
		resource.TestStep{
			Config:             awsConfig("tagged", "", false),
			PlanOnly:           true,
			ExpectNonEmptyPlan: false,
		},
		resource.TestStep{
			Config: awsConfig("tagged", "", true),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(conn, plancheck.ResourceActionUpdate),
				plancheck.ExpectResourceAction("shieldswarm_aws_waf_connection_verification.prod", plancheck.ResourceActionNoop),
			}},
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(conn, "alert_centre_enabled", "true"),
				resource.TestCheckResourceAttrSet(conn, "external_id"),
			),
		},
	)
}

// An imported active connection reads back its arguments, role setup and
// verified role, so import plans no change; a real change still replaces it.
func TestAWSWAFConnectionImportWhenActive(t *testing.T) {
	fake := newFakeAPI()
	id := "4f0d7c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
	name := "tenants/acme/connectorConnections/" + id
	ctx := t.Context()
	if _, err := fake.PrepareConnectorConnection(ctx, api.PrepareConnectionParams{
		ConnectorID: api.ConnectorAWSWAF, AuthenticationMethodID: "assume-role", Name: name, DisplayName: "AWS prod", IdempotencyKey: "seed",
		Values: []api.SetupFieldValue{{FieldID: "account-id", Value: "123456789012"}, {FieldID: "regions", Value: "eu-west-1,eu-west-2"}, {FieldID: "include-cloudfront", Value: "true"}, {FieldID: "provisioning-method", Value: "manual"}, {FieldID: "permission-profile", Value: "tagged"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fake.CreateConnectorConnection(ctx, api.CreateConnectionParams{
		ConnectorID: api.ConnectorAWSWAF, AuthenticationMethodID: "assume-role", Name: name, DisplayName: "AWS prod", IdempotencyKey: "seed-verify",
		FieldValues: []api.FieldValue{{FieldID: "role-arn", Value: []byte("arn:aws:iam::123456789012:role/ShieldSwarmAWSWAF-" + id)}},
	}); err != nil {
		t.Fatal(err)
	}
	const conn = "shieldswarm_aws_waf_connection.prod"
	const verification = "shieldswarm_aws_waf_connection_verification.prod"
	config := awsConfig("tagged", "", false)
	config = config[:strings.Index(config, `resource "shieldswarm_enforcement_point"`)]
	unitTest(t, fake,
		// import blocks with the Connection ID the UI copies and with the bare
		// UUID: everything is read back, so the plan only imports.
		resource.TestStep{
			Config: config + `
import {
  to = shieldswarm_aws_waf_connection.prod
  id = "` + name + `"
}

import {
  to = shieldswarm_aws_waf_connection_verification.prod
  id = "` + id + `"
}
`,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(conn, plancheck.ResourceActionNoop),
				plancheck.ExpectResourceAction(verification, plancheck.ResourceActionNoop),
			}},
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(conn, "account_id", "123456789012"),
				resource.TestCheckResourceAttr(conn, "permission_profile", "tagged"),
				resource.TestCheckResourceAttr(conn, "regions.#", "2"),
				resource.TestCheckResourceAttr(conn, "trusted_principal_arn", "arn:aws:iam::999999999999:role/shieldswarm"),
				resource.TestCheckResourceAttr(conn, "external_id", "ext-"+id),
				resource.TestCheckResourceAttr(conn, "tag_value", id),
				resource.TestCheckResourceAttr(conn, "status", "active"),
				resource.TestCheckResourceAttr(verification, "role_arn", "arn:aws:iam::123456789012:role/ShieldSwarmAWSWAF-"+id),
			),
		},
		resource.TestStep{Config: config, PlanOnly: true},
		resource.TestStep{
			Config: strings.ReplaceAll(config, "123456789012", "210987654321"), // the role moves with the account
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(conn, plancheck.ResourceActionDestroyBeforeCreate),
			}},
			Check: resource.TestCheckResourceAttr(conn, "account_id", "210987654321"),
		},
	)
}

func TestAWSWAFConnectionExactARNsUsesAPIOptionID(t *testing.T) {
	fake := newFakeAPI()
	config := awsConfig("exact_arns", `allowed_web_acl_arns = ["arn:aws:wafv2:eu-west-1:123456789012:regional/webacl/checkout/a1b2"]`, false)
	unitTest(t, fake,
		resource.TestStep{
			Config: config,
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr("shieldswarm_aws_waf_connection.prod", "permission_profile", "exact_arns"),
				resource.TestCheckResourceAttr("shieldswarm_aws_waf_connection.prod", "allowed_web_acl_arns.#", "1"),
				resource.TestCheckNoResourceAttr("shieldswarm_aws_waf_connection.prod", "tag_key"),
				func(s *terraform.State) error {
					c := fake.connection(s.RootModule().Resources["shieldswarm_aws_waf_connection.prod"].Primary.Attributes["name"])
					if c.inputs["permission_profile"] != "exact-arns" {
						return fmt.Errorf("API received permission-profile %v", c.inputs["permission_profile"])
					}
					return nil
				},
			),
		},
		// Importing while pending would read the inputs back; here it is
		// active, so verify the round trip of the computed fields instead.
		resource.TestStep{
			ResourceName: "shieldswarm_enforcement_point.checkout", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"timeouts"},
		},
	)
}

func TestAWSWAFConnectionImportWhilePendingReadsSetup(t *testing.T) {
	fake := newFakeAPI()
	config := providerBlock + `
resource "shieldswarm_aws_waf_connection" "prod" {
  display_name       = "AWS prod"
  account_id         = "123456789012"
  regions            = ["eu-west-1"]
  permission_profile = "standard"
}
`
	unitTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			ResourceName: "shieldswarm_aws_waf_connection.prod", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"timeouts"},
		},
	)
}

func TestValidation(t *testing.T) {
	fake := newFakeAPI()
	unitTest(t, fake,
		resource.TestStep{
			Config:      awsConfig("exact_arns", "", false),
			ExpectError: regexp.MustCompile(`Set allowed_web_acl_arns when permission_profile is exact_arns`),
		},
		resource.TestStep{
			Config:      awsConfig("exact-arns", "", false),
			ExpectError: regexp.MustCompile(`value must be one of`),
		},
		resource.TestStep{
			Config: providerBlock + `
resource "shieldswarm_aws_waf_connection" "prod" {
  display_name = "AWS prod"
  account_id   = "123456789012"
}
`,
			ExpectError: regexp.MustCompile(`Set at least one region or include_cloudfront = true`),
		},
		resource.TestStep{
			Config: providerBlock + `
resource "shieldswarm_enforcement_point" "x" {
  connection_name = "tenants/other/connectorConnections/0d6c0c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
  resource_id = "zone"
}
`,
			ExpectError: regexp.MustCompile(`not a connection in this workspace`),
		},
	)
}

// A known role_arn must be the module's role for this connection and account;
// a wrong one fails at plan, before any verification call.
func TestAWSWAFVerificationRejectsUnexpectedRoleARN(t *testing.T) {
	fake := newFakeAPI()
	connection := providerBlock + `
resource "shieldswarm_aws_waf_connection" "prod" {
  display_name       = "AWS prod"
  account_id         = "123456789012"
  regions            = ["eu-west-1"]
}
`
	verification := func(role string) string {
		return connection + `
resource "shieldswarm_aws_waf_connection_verification" "prod" {
  connection_name = shieldswarm_aws_waf_connection.prod.name
  role_arn        = "` + role + `"
}
`
	}
	unitTest(t, fake,
		resource.TestStep{Config: connection},
		resource.TestStep{
			Config:      verification("arn:aws:iam::210987654321:role/ShieldSwarmAWSWAF-${shieldswarm_aws_waf_connection.prod.connection_id}"),
			ExpectError: regexp.MustCompile(`role_arn must be\s+arn:aws:iam::123456789012:role/ShieldSwarmAWSWAF-[0-9a-f-]{36}`),
		},
		resource.TestStep{
			Config:      verification("arn:aws:iam::123456789012:role/ShieldSwarmAWSWAF-other"),
			ExpectError: regexp.MustCompile(`role_arn must be\s+arn:aws:iam::123456789012:role/ShieldSwarmAWSWAF-`),
		},
		resource.TestStep{
			Config: verification("arn:aws:iam::123456789012:role/ShieldSwarmAWSWAF-${shieldswarm_aws_waf_connection.prod.connection_id}"),
			Check:  resource.TestCheckResourceAttr("shieldswarm_aws_waf_connection_verification.prod", "status", "active"),
		},
	)
	if n := len(fake.callsTo("CreateConnectorConnection")); n != 1 {
		t.Errorf("verification calls = %d, want only the one with the right role", n)
	}
}

func TestAWSVerificationStopsOnCapabilityDenial(t *testing.T) {
	fake := newFakeAPI()
	fake.verifyErrors = []error{api.PermissionDeniedError()}
	unitTest(t, fake, resource.TestStep{
		Config: awsConfig("standard", "", false),
		// The hint should immediately follow a single denial.
		ExpectError: regexp.MustCompile(`\n\nshieldswarm:\s+permission_denied:\s+permission denied\s+The service account key`),
	})
}

func TestAWSVerificationTimeoutPreservesLastError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		_, err := retryWhen(ctx, 5*time.Second, api.IsAWSRoleTrustFailure, func() (*api.Connection, error) {
			return nil, &api.Error{Code: "permission_denied", Message: trustFailure, RequestID: "verify-request"}
		})
		if !errors.Is(err, context.DeadlineExceeded) || strings.Count(err.Error(), "verify-request") != 1 {
			t.Fatalf("want timeout with the last request ID once, got %v", err)
		}
	})
}

func TestAWSVerificationStopsOnVendorPermissionDenial(t *testing.T) {
	fake := newFakeAPI()
	fake.verifyErrors = []error{&api.Error{Code: "permission_denied", Message: "AWS WAF read access denied; check the role policy and selected scope"}}
	unitTest(t, fake, resource.TestStep{
		Config:      awsConfig("standard", "", false),
		ExpectError: regexp.MustCompile(`permission_denied:\s+AWS WAF read access denied;[\s\S]*selected scope\s*$`),
	})
}

func TestPermissionHintOnlyForServiceAccount(t *testing.T) {
	for _, tc := range []struct {
		message string
		hint    bool
	}{
		{"permission denied", true},
		{trustFailure, false},
		{"the Cloudflare credential is missing the Zone WAF Write permission", false},
		{"AWS denied access to the Web ACL", false},
	} {
		t.Run(tc.message, func(t *testing.T) {
			var diags diag.Diagnostics
			cause := &api.Error{Code: "permission_denied", Message: tc.message, RequestID: "support-id"}
			addAPIError(&diags, "Operation failed", fmt.Errorf("wrapped: %w", cause))
			detail := diags[0].Detail()
			if !strings.Contains(detail, tc.message) || !strings.Contains(detail, "support-id") ||
				strings.Contains(detail, "Enforcement points: Write") != tc.hint {
				t.Fatalf("unexpected diagnostic: %s", detail)
			}
		})
	}
}

func TestPermissionDeniedNamesCapability(t *testing.T) {
	fake := newFakeAPI()
	fake.denied["CreateConnectorConnection"] = true
	unitTest(t, fake, resource.TestStep{
		Config:      cloudflareConfig("token-1", false),
		ExpectError: regexp.MustCompile(`"Enforcement\s+points:\s+Write"`),
	})
}

func TestEnforcementPointFailureIsReported(t *testing.T) {
	fake := newFakeAPI()
	unitTest(t, fake, resource.TestStep{
		Config:      strings.Replace(cloudflareConfig("token-1", false), "023e105f4ecef8ad9ca31a8372d0c353", "denied-zone", 1),
		ExpectError: regexp.MustCompile(`could not add denied-zone: missing_permission`),
	})
}

func gcpConfig(email string, alertCentre bool) string {
	return providerBlock + fmt.Sprintf(`
resource "shieldswarm_gcp_cloud_armor_connection" "prod" {
  display_name               = "Cloud Armor prod"
  project_id                 = "example-project"
  workload_identity_provider = "projects/123456789012/locations/global/workloadIdentityPools/shieldswarm/providers/shieldswarm-aws"
  service_account_email      = "shieldswarm-armor@example-project.iam.gserviceaccount.com"
  alert_centre_enabled       = %t
}

# Stands in for the shieldswarm/cloud-armor-access/google module.
resource "terraform_data" "access" {
  input = {
    aws_account_id  = shieldswarm_gcp_cloud_armor_connection.prod.aws_account_id
    trusted_subject = shieldswarm_gcp_cloud_armor_connection.prod.trusted_subject
    custom_role_id  = shieldswarm_gcp_cloud_armor_connection.prod.custom_role_id
    email           = %q
  }
}

resource "shieldswarm_gcp_cloud_armor_connection_verification" "prod" {
  connection_name       = shieldswarm_gcp_cloud_armor_connection.prod.name
  service_account_email = terraform_data.access.output.email
}

resource "shieldswarm_enforcement_point" "api" {
  connection_name = shieldswarm_gcp_cloud_armor_connection_verification.prod.connection_name
  resource_id     = "api-policy"
}
`, alertCentre, email)
}

const gcpEmail = "shieldswarm-armor@example-project.iam.gserviceaccount.com"

func TestGCPCloudArmorConnectionLifecycle(t *testing.T) {
	fake := newFakeAPI()
	// Google refuses until new grants propagate.
	fake.verifyErrors = []error{api.ConflictError("connector state blocks this action"), api.ConflictError("connector state blocks this action"), api.UnavailableError()}
	const conn = "shieldswarm_gcp_cloud_armor_connection.prod"
	unitTest(t, fake,
		resource.TestStep{
			Config: gcpConfig(gcpEmail, false),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(conn, "aws_account_id", "999999999999"),
				resource.TestMatchResourceAttr(conn, "trusted_subject", regexp.MustCompile(`^arn:aws:sts::999999999999:assumed-role/federation/ss-[0-9a-f]{40}$`)),
				resource.TestMatchResourceAttr(conn, "custom_role_id", regexp.MustCompile(`^ssArmor[0-9a-f]{16}$`)),
				resource.TestCheckResourceAttr("shieldswarm_gcp_cloud_armor_connection_verification.prod", "status", "active"),
				resource.TestCheckResourceAttr("shieldswarm_enforcement_point.api", "connector", "gcp-cloud-armor"),
				resource.TestCheckResourceAttr("shieldswarm_enforcement_point.api", "status", "active"),
				func(s *terraform.State) error {
					attrs := s.RootModule().Resources[conn].Primary.Attributes
					c := fake.connection(attrs["name"])
					if c.inputs["project-id"] != "example-project" || c.inputs["service-account-email"] != gcpEmail ||
						c.inputs["workload-identity-provider"] != "projects/123456789012/locations/global/workloadIdentityPools/shieldswarm/providers/shieldswarm-aws" {
						return fmt.Errorf("prepared with %v", c.inputs)
					}
					// The subject and role come from this connection's setup, not another's.
					session := attrs["trusted_subject"][strings.LastIndex(attrs["trusted_subject"], "/")+1:]
					if session != "ss-"+strings.Repeat(strings.ReplaceAll(attrs["id"], "-", "")[:20], 2) || attrs["custom_role_id"] != "ssArmor"+session[3:19] {
						return fmt.Errorf("trust values %q, %q do not belong to %s", attrs["trusted_subject"], attrs["custom_role_id"], attrs["id"])
					}
					calls := fake.callsTo("CreateConnectorConnection")
					if len(calls) != 4 || len(slices.Compact(calls)) != 1 {
						return fmt.Errorf("want four verification attempts with the same idempotency key, got %v", calls)
					}
					return nil
				},
			),
		},
		// Once verified, ShieldSwarm returns no setup; the trust values the
		// module uses stay in state, so nothing changes.
		resource.TestStep{Config: gcpConfig(gcpEmail, false), PlanOnly: true},
		resource.TestStep{
			Config: gcpConfig(gcpEmail, true),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(conn, plancheck.ResourceActionUpdate),
				plancheck.ExpectResourceAction("terraform_data.access", plancheck.ResourceActionNoop),
				plancheck.ExpectResourceAction("shieldswarm_gcp_cloud_armor_connection_verification.prod", plancheck.ResourceActionNoop),
			}},
			Check: resource.TestCheckResourceAttr(conn, "alert_centre_enabled", "true"),
		},
	)
}

func TestGCPVerificationRejectsOtherServiceAccount(t *testing.T) {
	fake := newFakeAPI()
	unitTest(t, fake,
		resource.TestStep{
			Config:      gcpConfig("other@example-project.iam.gserviceaccount.com", false),
			ExpectError: regexp.MustCompile(`service_account_email must be\s+` + regexp.QuoteMeta(gcpEmail)),
		},
	)
	if n := len(fake.callsTo("CreateConnectorConnection")); n != 0 {
		t.Errorf("verification calls = %d, want none for the wrong service account", n)
	}
}

func TestGCPVerificationStopsOnCapabilityDenial(t *testing.T) {
	fake := newFakeAPI()
	fake.verifyErrors = []error{api.PermissionDeniedError()}
	unitTest(t, fake, resource.TestStep{
		Config:      gcpConfig(gcpEmail, false),
		ExpectError: regexp.MustCompile(`permission denied\s+The service account key`),
	})
	if n := len(fake.callsTo("CreateConnectorConnection")); n != 1 {
		t.Errorf("verification calls = %d, want one", n)
	}
}

func TestGCPServiceAccountMustBeInProject(t *testing.T) {
	config := strings.Replace(gcpConfig(gcpEmail, false), `"shieldswarm-armor@example-project.iam`, `"shieldswarm-armor@other-project.iam`, 1)
	unitTest(t, newFakeAPI(), resource.TestStep{
		Config:      config,
		ExpectError: regexp.MustCompile(`service_account_email must belong to project_id example-project`),
	})
}

// Pending and verified connections import with their arguments and trust
// values, so the plan changes nothing.
func TestGCPCloudArmorConnectionImport(t *testing.T) {
	fake := newFakeAPI()
	config := gcpConfig(gcpEmail, false)
	connOnly := config[:strings.Index(config, `# Stands in`)]
	verify := plancheck.ExpectEmptyPlan()
	unitTest(t, fake,
		resource.TestStep{Config: connOnly},
		resource.TestStep{
			ResourceName: "shieldswarm_gcp_cloud_armor_connection.prod", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"timeouts"},
		},
		resource.TestStep{Config: config},
		// State keeps the status from preparation until the next refresh.
		resource.TestStep{
			ResourceName: "shieldswarm_gcp_cloud_armor_connection.prod", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"timeouts", "status", "version"},
		},
		resource.TestStep{
			ResourceName: "shieldswarm_gcp_cloud_armor_connection_verification.prod", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"timeouts"},
		},
		resource.TestStep{
			ResourceName: "shieldswarm_enforcement_point.api", ImportState: true, ImportStateVerify: true,
			ImportStateVerifyIgnore: []string{"timeouts"},
		},
		resource.TestStep{Config: config, ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{verify}}},
	)
}

// Importing a verified connection from a platform that hides its setup would
// plan a replacement, which disconnects every policy, so import refuses.
func TestGCPCloudArmorImportRefusedWithoutSetup(t *testing.T) {
	fake := newFakeAPI()
	config := gcpConfig(gcpEmail, false)
	unitTest(t, fake,
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig:    func() { fake.hideActiveGoogleSetup = true },
			ResourceName: "shieldswarm_gcp_cloud_armor_connection.prod", ImportState: true,
			ExpectError: regexp.MustCompile(`ShieldSwarm returned no Google trust setup`),
		},
		resource.TestStep{
			// Without setup the trust values stay in state and nothing changes.
			Config: config, PlanOnly: true,
		},
	)
}
