package provider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

// Acceptance tests run with TF_ACC=1 against a local stack (see README), and
// refuse any endpoint that is not on this machine: they must never reach
// production. SHIELDSWARM_API_KEY must belong to a service account with only
// the Enforcement points: Write capability, so the tests prove that is enough.
//
//	SHIELDSWARM_ENDPOINT, SHIELDSWARM_API_KEY, SHIELDSWARM_WORKSPACE
//	SHIELDSWARM_ACC_CLOUDFLARE_TOKEN, SHIELDSWARM_ACC_CLOUDFLARE_TOKEN_2 (rotation), SHIELDSWARM_ACC_CLOUDFLARE_ZONE_ID
//	SHIELDSWARM_ACC_AWS_ACCOUNT_ID, SHIELDSWARM_ACC_AWS_WEB_ACL_ARN (optional; AWS steps skip without them).
//	SHIELDSWARM_ACC_AWS_FAKE_URL: the regional backend of a `task dev` stack, whose AWS fake
//	only trusts account 123456789012 and the role ShieldSwarmAWSWAF-{connection id}.
func accPreCheck(t *testing.T, vars ...string) {
	t.Helper()
	for _, v := range append([]string{"SHIELDSWARM_ENDPOINT", "SHIELDSWARM_API_KEY", "SHIELDSWARM_WORKSPACE"}, vars...) {
		if os.Getenv(v) == "" {
			t.Skipf("%s is not set", v)
		}
	}
	if err := requireLocal(os.Getenv("SHIELDSWARM_ENDPOINT")); err != nil {
		t.Fatal(err)
	}
}

func requireLocal(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	host := u.Hostname()
	if host != "localhost" && !strings.HasSuffix(host, ".localhost") && host != "host.docker.internal" && !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("refusing to run acceptance tests against %s: use a local stack", host)
	}
	return nil
}

func accTest(t *testing.T, steps ...resource.TestStep) {
	resource.Test(t, resource.TestCase{
		TerraformVersionChecks:   []tfversion.TerraformVersionCheck{tfversion.SkipBelow(tfversion.Version1_11_0)},
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){"shieldswarm": providerserver.NewProtocol6WithError(New("acc")())},
		Steps:                    steps,
	})
}

// importNoChange imports address through an import block using the
// resource name the ShieldSwarm UI copies, and fails unless the plan only
// imports.
func importNoChange(address, attr string) resource.TestStep {
	return resource.TestStep{
		ResourceName: address, ImportState: true, ImportStateKind: resource.ImportBlockWithID,
		ImportStateIdFunc: func(s *terraform.State) (string, error) {
			return s.RootModule().Resources[address].Primary.Attributes[attr], nil
		},
	}
}

func TestAccCloudflare(t *testing.T) {
	accPreCheck(t, "SHIELDSWARM_ACC_CLOUDFLARE_TOKEN", "SHIELDSWARM_ACC_CLOUDFLARE_TOKEN_2", "SHIELDSWARM_ACC_CLOUDFLARE_ZONE_ID")
	config := func(nickname string) string {
		return fmt.Sprintf(`
variable "token" {
  type      = string
  ephemeral = true
  sensitive = true
}

resource "shieldswarm_cloudflare_connection" "acc" {
  display_name = "terraform acceptance"
  api_token    = var.token
}

resource "shieldswarm_enforcement_point" "acc" {
  connection_name = shieldswarm_cloudflare_connection.acc.name
  resource_id     = %q
  nickname        = %q
}
`, os.Getenv("SHIELDSWARM_ACC_CLOUDFLARE_ZONE_ID"), nickname)
	}
	t.Setenv("TF_VAR_token", os.Getenv("SHIELDSWARM_ACC_CLOUDFLARE_TOKEN"))
	const conn, point = "shieldswarm_cloudflare_connection.acc", "shieldswarm_enforcement_point.acc"
	accTest(t,
		resource.TestStep{
			Config: config("acc-one"),
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttr(conn, "status", "active"),
				resource.TestCheckResourceAttr(point, "status", "active"),
			),
		},
		resource.TestStep{Config: config("acc-two"), Check: resource.TestCheckResourceAttr(point, "nickname", "acc-two")},
		// A new token rotates in place and leaves the zone installed.
		resource.TestStep{
			PreConfig: func() { t.Setenv("TF_VAR_token", os.Getenv("SHIELDSWARM_ACC_CLOUDFLARE_TOKEN_2")) },
			Config:    config("acc-two"),
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(conn, plancheck.ResourceActionUpdate),
				plancheck.ExpectResourceAction(point, plancheck.ResourceActionNoop),
			}},
			Check: resource.TestCheckResourceAttr(point, "status", "active"),
		},
		importNoChange(point, "name"),
		// The token cannot be read back, so the first apply after import resends it.
		resource.TestStep{
			ResourceName: conn, ImportState: true, ImportStateKind: resource.ImportBlockWithID, ExpectNonEmptyPlan: true,
			ImportStateIdFunc: func(s *terraform.State) (string, error) {
				return s.RootModule().Resources[conn].Primary.Attributes["name"], nil
			},
			ImportPlanChecks: resource.ImportPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(conn, plancheck.ResourceActionUpdate)}},
		},
	)
}

// trustFakeRole tells the local stack's AWS fake (SHIELDSWARM_ACC_AWS_FAKE_URL,
// the regional backend's base URL) to trust the role for this connection, as
// the waf-role module would in a real account. It does nothing when unset.
func trustFakeRole(s *terraform.State) error {
	base := os.Getenv("SHIELDSWARM_ACC_AWS_FAKE_URL")
	if base == "" {
		return nil
	}
	if err := requireLocal(base); err != nil {
		return err
	}
	a := s.RootModule().Resources["shieldswarm_aws_waf_connection.acc"].Primary.Attributes
	body, _ := json.Marshal(map[string]string{"ConnectionID": a["connection_id"], "ExternalID": a["external_id"], "Scenario": "success"})
	resp, err := http.Post(strings.TrimSuffix(base, "/")+"/_test/aws-waf/scenario", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("AWS fake scenario: %s", resp.Status)
	}
	return nil
}

func TestAccAWSWAF(t *testing.T) {
	accPreCheck(t, "SHIELDSWARM_ACC_AWS_ACCOUNT_ID", "SHIELDSWARM_ACC_AWS_WEB_ACL_ARN")
	connection := fmt.Sprintf(`
resource "shieldswarm_aws_waf_connection" "acc" {
  display_name       = "terraform acceptance"
  account_id         = %q
  include_cloudfront = true
}
`, os.Getenv("SHIELDSWARM_ACC_AWS_ACCOUNT_ID"))
	config := connection + fmt.Sprintf(`
resource "shieldswarm_aws_waf_connection_verification" "acc" {
  connection_name = shieldswarm_aws_waf_connection.acc.name
  role_arn        = "arn:aws:iam::${shieldswarm_aws_waf_connection.acc.account_id}:role/ShieldSwarmAWSWAF-${shieldswarm_aws_waf_connection.acc.connection_id}"
}

resource "shieldswarm_enforcement_point" "acc" {
  connection_name = shieldswarm_aws_waf_connection_verification.acc.connection_name
  resource_id     = %q
}
`, os.Getenv("SHIELDSWARM_ACC_AWS_WEB_ACL_ARN"))
	accTest(t,
		resource.TestStep{
			Config: connection,
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttrSet("shieldswarm_aws_waf_connection.acc", "external_id"),
				trustFakeRole,
			),
		},
		resource.TestStep{
			Config: config,
			Check: resource.ComposeTestCheckFunc(
				resource.TestCheckResourceAttrSet("shieldswarm_aws_waf_connection.acc", "external_id"),
				resource.TestCheckResourceAttr("shieldswarm_aws_waf_connection_verification.acc", "status", "active"),
				resource.TestCheckResourceAttr("shieldswarm_enforcement_point.acc", "status", "active"),
			),
		},
		importNoChange("shieldswarm_aws_waf_connection.acc", "name"),
		importNoChange("shieldswarm_aws_waf_connection_verification.acc", "id"),
		importNoChange("shieldswarm_enforcement_point.acc", "name"),
	)
}
