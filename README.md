# IAM Least-Privilege Auditor

A simple CLI app that audits AWS IAM users and flags excessive permissions.

This is an IAM Security tool. It checks WHO has too much power in your AWS account and shows the least-privilege fix.

## What It Checks

| Check | Description |
| --- | --- |
| AdministratorAccess | Finds users with AdministratorAccess attached (too powerful) |
| Wildcard Policy `*` on `*` | Finds users with policies that allow everything on everything |
| Password Policy | Checks if an account password policy exists |
| Approved Admins | Allows only approved break-glass admins, flags all other admins |

## How To Use

### 1. Clone the repo
```bash
git clone https://github.com/Dacaisy23/iam-least-privilege-audit.git
cd iam-least-privilege-audit
