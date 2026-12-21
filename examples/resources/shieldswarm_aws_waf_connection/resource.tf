resource "shieldswarm_aws_waf_connection" "prod" {
  display_name       = "AWS prod"
  account_id         = "123456789012"
  regions            = ["eu-west-1"]
  include_cloudfront = true
  permission_profile = "tagged" # standard | tagged | exact_arns
}
