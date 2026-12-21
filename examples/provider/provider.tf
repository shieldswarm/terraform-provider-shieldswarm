terraform {
  required_providers {
    shieldswarm = {
      source = "shieldswarm/shieldswarm"
    }
  }
}

# Prefer SHIELDSWARM_API_KEY and SHIELDSWARM_WORKSPACE in the environment.
provider "shieldswarm" {
  api_key   = var.shieldswarm_api_key
  workspace = "workspaces/0d6c0c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
}

variable "shieldswarm_api_key" {
  type      = string
  sensitive = true
}
