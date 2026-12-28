# Optional AWS lab

Nothing has been provisioned. The CloudFormation template in infra/lab.yaml is a private EC2 host foundation. It assumes an existing private subnet with outbound connectivity, a matching VPC and a least-privileged Systems Manager instance profile. It creates an encrypted root disk and no inbound rules. The host still requires Docker Engine, Compose v2, Python 3 and a reviewed copy of this project. Never upload the local .env or database.

1. Obtain budget and deployment approval first. Estimate the regional t3.large hourly rate times running hours, 32 GiB of gp3 per month prorated, outbound transfer, NAT or interface endpoints, monitoring, snapshots and possible CPU credits using the [AWS calculator](https://calculator.aws/) and [EC2 pricing](https://aws.amazon.com/ec2/pricing/on-demand/). Existing NAT or endpoints can cost more than a short demo. Configure billing alerts.
2. Review the template and parameters in CloudFormation. After explicit approval create the stack. Verify instance management in Systems Manager. Install prerequisites and run python3 demo.py on the host. Generate fresh role keys. Do not expose the web or API publicly.
3. Use two [Session Manager port forwarding sessions](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-sessions-start.html) for 3000 and 8000, keeping local and remote ports equal.
4. After the demo, export only sanitized evidence, stop Compose, terminate forwarding and delete the CloudFormation stack. Verify termination, volume deletion, network interfaces, log groups, snapshots and any separately created endpoints or NAT. Leave shared infrastructure alone. Check billing again after usage posts.

Template has not been deployed or validated against an AWS account. No fixed-price or free-tier assumption is made.
