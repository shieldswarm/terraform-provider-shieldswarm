# Connects one Google Cloud project to ShieldSwarm and adds one Cloud Armor
# security policy as an enforcement point. Google trusts ShieldSwarm through
# Workload Identity Federation, so there is no service account key.

terraform {
  required_providers {
    shieldswarm = {
      source  = "shieldswarm/shieldswarm"
      version = "~> 0.2"
    }
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0.0"
    }
  }
}

variable "shieldswarm_workspace" {
  type        = string
  description = "Workspace to manage, as workspaces/{uuid}."
}

variable "project_id" {
  type        = string
  description = "Project that holds the Cloud Armor policies."
}

variable "security_policy_name" {
  type        = string
  description = "Global Cloud Armor backend security policy, attached to a backend service, to protect."
}

provider "shieldswarm" {
  workspace = var.shieldswarm_workspace
}

provider "google" {
  project = var.project_id
}

data "google_project" "armor" {
  project_id = var.project_id
}

# Prepare: you name the pool, provider and service account; the module below
# creates them. ShieldSwarm returns the trust values for this connection.
resource "shieldswarm_gcp_cloud_armor_connection" "prod" {
  display_name               = "Cloud Armor prod"
  project_id                 = var.project_id
  workload_identity_provider = "projects/${data.google_project.armor.number}/locations/global/workloadIdentityPools/shieldswarm/providers/shieldswarm-aws"
  service_account_email      = "shieldswarm-armor@${var.project_id}.iam.gserviceaccount.com"
}

# Create the trust, the service account and the seven-permission custom role.
module "cloud_armor_access" {
  source = "shieldswarm/cloud-armor-access/google"

  project_id                 = shieldswarm_gcp_cloud_armor_connection.prod.project_id
  workload_identity_provider = shieldswarm_gcp_cloud_armor_connection.prod.workload_identity_provider
  service_account_email      = shieldswarm_gcp_cloud_armor_connection.prod.service_account_email
  aws_account_id             = shieldswarm_gcp_cloud_armor_connection.prod.aws_account_id
  trusted_subject            = shieldswarm_gcp_cloud_armor_connection.prod.trusted_subject
  custom_role_id             = shieldswarm_gcp_cloud_armor_connection.prod.custom_role_id
}

# Verify once the grants exist. Google can take minutes to apply them; the
# provider retries until the create timeout.
resource "shieldswarm_gcp_cloud_armor_connection_verification" "prod" {
  connection_name       = shieldswarm_gcp_cloud_armor_connection.prod.name
  service_account_email = module.cloud_armor_access.service_account_email
}

resource "shieldswarm_enforcement_point" "api" {
  connection_name = shieldswarm_gcp_cloud_armor_connection_verification.prod.connection_name
  resource_id     = var.security_policy_name
  nickname        = "api-prod"
}

# If you manage the policy with google_compute_security_policy, ignore its
# rules there; otherwise every apply removes ShieldSwarm's rules:
#
# resource "google_compute_security_policy" "api" {
#   ...
#   lifecycle {
#     ignore_changes = [rule]
#   }
# }
