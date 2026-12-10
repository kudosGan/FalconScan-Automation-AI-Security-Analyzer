# Falcon Scan

*Scan the automation. Understand the risk. Secure the workflow.*

Falcon Scan is a security assessment platform designed to analyze and evaluate automation workflows, RPA solutions, model-driven apps and AI agents before they are deployed to production. It helps organizations identify security risks, governance issues and misconfigurations across automation technologies from a single workbench.

**[Guide: how to run, use and deploy Falcon Scan, and the limits of each scanner](docs/guide.md)**

## What Falcon Scan Does

- Scans automation exports for security vulnerabilities and risky configurations
- Generates security findings with severity ratings and remediation guidance
- Produces Security Assessment & Authorization (SA&A) reports
- Relates findings to NIST 800-53, ISO 27001, SOC 2, CIS, PCI DSS, HIPAA and ITSG-33 controls (indicative mappings) and to the OWASP Low-Code/No-Code Top 10
- Exports findings in SARIF format for DevSecOps integration
- Supports release-gate checks to stop high-risk automations from moving into production
- Creates POA&M (Plan of Action and Milestones) reports
- Tracks findings, risk acceptance decisions, tickets, schedules and audit history
- Supports multi-user collaboration with role-based access control

## Supported Technologies

| Area | Supported |
|---|---|
| Power Platform | Power Automate cloud flows; solution `.zip` packages, including model-driven app components (security roles, tables and columns, web resources, plug-in registration, environment variables) |
| AI agents and MCP | AI agent configurations, MCP (Model Context Protocol) server configurations, OpenAI and Azure OpenAI style agent definitions |
| Workflow automation | n8n, Make (formerly Integromat) |
| Robotic process automation | UiPath; Automation Anywhere and Blue Prism (basic analysis) |

Canvas apps, compiled plug-in code and classic Dataverse workflows are not analyzed yet.

## Key Security Checks

Which checks apply depends on the technology. Falcon Scan helps detect:

- Hard-coded credentials and secrets
- Insecure HTTP communication and disabled TLS checks
- Excessive permissions and access controls
- Unsafe code execution and shell commands
- SQL injection and cross-site scripting risks
- Data exposure and data exfiltration paths
- Prompt injection risks in AI agents
- Insecure third-party integrations
- Governance and configuration issues

## Core Features

- Security risk analysis
- Release gate validation
- Remediation guidance, with automatic fixes for a few safe cases
- SARIF export
- SA&A report generation and POA&M export
- Role-based access control and audit logging
- Scheduled scanning of saved applications or a server folder
- Jira and Azure DevOps ticket integration
- Security dashboards and executive summary
- Custom security rules

## Typical Use Cases

- Security reviews before production deployment
- Governance assessments for automation platforms
- Security validation of model-driven apps, RPA solutions and AI agents
- Repeat checks on a schedule
- Evidence to support audit preparation
- Security documentation and reporting

## About the Results

Falcon Scan reads exported files. It does not run automations or test a live environment. A clean result does not prove that a system is safe, and control mappings do not certify compliance. See the [guide](docs/guide.md) for what each scanner covers.

Falcon Scan helps organizations understand the security posture of their automations, prioritize risk and improve governance across Power Platform, RPA, workflow automation and AI agent ecosystems.
