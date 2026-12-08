from moto import mock_aws
import boto3
from rich.console import Console
from rich.table import Table

console = Console()

@mock_aws
def audit_iam():
    iam = boto3.client('iam', region_name='us-east-1')
    # --- SETUP ---
    # 1. Bad user: Admin
    iam.create_user(UserName='bad-admin')
    iam.put_user_policy(UserName='bad-admin', PolicyName='admin-simulated', PolicyDocument='{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}')
    # 2. Bad user: Wildcard
    iam.create_user(UserName='wildcard-user')
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }]
    }
    iam.put_user_policy(UserName='wildcard-user', PolicyName='bad-policy', PolicyDocument=str(policy_doc).replace("'", '"'))
    # 3. Good user: Least privilege
    iam.create_user(UserName='good-user')
    good_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "dynamodb:PutItem"],
            "Resource": "*"
        }]
    }
    iam.put_user_policy(UserName='good-user', PolicyName='good-policy', PolicyDocument=str(good_policy).replace("'", '"'))
    # --- AUDIT ---
    table = Table(title="=== IAM LEAST-PRIVILEGE AUDIT ===")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Details")
    users = iam.list_users()['Users']
    for user in users:
        name = user['UserName']
        attached = iam.list_attached_user_policies(UserName=name)['AttachedPolicies']
        has_admin = any(p['PolicyName'] == 'AdministratorAccess' for p in attached)
        inline_names = iam.list_user_policies(UserName=name)['PolicyNames']
        if 'admin-simulated' in inline_names:
            has_admin = True
        APPROVED_ADMINS = ["break-glass-admin"]
        if has_admin: 
            if name in APPROVED_ADMINS:
                table.add_row(f"Admin Access - {name}", "PASS", "Approved break-glass admin - MFA required")
            else:
                table.add_row(f"Admin Access - {name}", "FAIL", "Unapproved admin - remove it")
        else:
            table.add_row(f"Admin Access - {name}", "PASS", "No admin access")
        inline = iam.list_user_policies(UserName=name)['PolicyNames']
        has_wildcard = False
        for pol_name in inline:
            pol = iam.get_user_policy(UserName=name, PolicyName=pol_name)
            doc = pol['PolicyDocument']
            for stmt in doc.get('Statement', []):
                action = stmt.get('Action', [])
                if action == "*" or "*" in action:
                    has_wildcard = True
        if has_wildcard:
            table.add_row(f"Wildcard Policy - {name}", "FAIL", "Allows * on * - Fix to least privilege")
        else:
            table.add_row(f"Wildcard Policy - {name}", "PASS", "No wildcard")
    try:
        iam.get_account_password_policy()
        table.add_row("Password Policy", "PASS", "Password policy exists")
    except:
        table.add_row("Password Policy", "FAIL", "No password policy set")
    console.print(table)
    console.print("\nFIX: good-user has ONLY s3:GetObject + dynamodb:PutItem - that's least-privilege")

audit_iam()