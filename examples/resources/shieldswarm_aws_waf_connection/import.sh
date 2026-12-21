# Import by connection UUID. A connection that is already active no longer
# reports its setup, so trusted_principal_arn and external_id stay empty and
# the next apply takes account_id, regions and the other arguments from config.
terraform import shieldswarm_aws_waf_connection.prod 4f0d7c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f
