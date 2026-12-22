package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
)

type diagDiagnostics = diag.Diagnostics

// requiresReplaceUnlessImported replaces the resource when the value changes,
// but fills it in place when import left it null.
func requiresReplaceUnlessImported(description string) planmodifier.String {
	return stringplanmodifier.RequiresReplaceIf(func(_ context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
		resp.RequiresReplace = !req.StateValue.IsNull()
	}, description, description)
}

var accountIDPattern = regexp.MustCompile(`^[0-9]{12}$`)
