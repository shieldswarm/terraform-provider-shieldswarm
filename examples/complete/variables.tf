variable "shieldswarm_workspace" {
  type        = string
  description = "Workspace to manage, as workspaces/{uuid}."
}

variable "cloudflare_token_secret_id" {
  type        = string
  description = "AWS Secrets Manager secret (name or ARN) whose value is the scoped Cloudflare API token."
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare zone to protect."
}

variable "aws_region" {
  type        = string
  description = "Region of the Web ACL to protect."
  default     = "eu-west-1"
}

variable "aws_web_acl_name" {
  type        = string
  description = "Name of the regional Web ACL to protect."
}

variable "permission_profile" {
  type        = string
  description = "standard, tagged or exact_arns. Passed to both the connection and the role module."
  default     = "standard"
}
