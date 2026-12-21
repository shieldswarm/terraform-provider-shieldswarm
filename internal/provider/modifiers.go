package provider

import (
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

type diagDiagnostics = diag.Diagnostics

var accountIDPattern = regexp.MustCompile(`^[0-9]{12}$`)
