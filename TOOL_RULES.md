# DEVELOPMENT RULES v1.0
## Mandatory Development Standards for IT Tools

**Purpose:** Establish mandatory rules for scope control, standalone deployment, code quality, security analysis, reporting, testing, and release management across all IT tool development projects.

These rules apply to both new projects and existing codebases. Project-specific requirements may extend these rules but must not silently weaken their security, quality, or scope-control requirements.

---

# RULE 01 — STRICT SCOPE CONTROL

This is the highest-priority development rule.

1. Implement only features explicitly described in the user requirements, approved specifications, or an authorized implementation plan.
2. Do not independently expand the project scope.
3. Do not add the following unless explicitly requested or approved:
   - Graphical user interfaces when a CLI is required.
   - Web servers or API servers.
   - Databases when file-based storage is sufficient.
   - Background services, daemons, or automatic startup mechanisms.
   - Telemetry, analytics, or external data transmission.
   - Remote computer control capabilities.
   - AI modules, chatbots, or unrelated automation.
   - Automatic remediation, process termination, or system configuration changes.
4. Do not change the agreed programming language, framework, or architecture without a documented technical justification and approval.
5. Do not delete, overwrite, or refactor unrelated source code.
6. If an additional feature may be useful, document it under `Future Enhancements`. Do not implement it automatically.
7. If a requirement is ambiguous and could significantly affect architecture, security, or deployment, ask the user before proceeding.
8. Before writing code, identify:
   - The exact implementation scope.
   - The files or modules that may be changed.
   - Acceptance criteria.
   - Explicitly excluded features.

Every implementation change must be traceable to a specific requirement, approved decision, or identified defect.

Do not interpret convenience, personal preference, or an opportunity to improve the architecture as authorization to expand the scope.

# RULE 02 — STANDALONE DEPLOYMENT AND MINIMAL ENVIRONMENT DEPENDENCIES

The primary objective is to allow end users to run the application without manually installing Python, pip, Node.js, compilers, development frameworks, or application dependencies.

## Requirements

1. Bundle the required runtime and dependencies into the distributable package.
2. For Windows applications, prioritize a standalone `.exe` or portable package.
3. Normal application usage must not require the user to run:
   - `pip install`.
   - `npm install`.
   - Virtual environment creation commands.
   - Source compilation commands.
   - Dependency installation scripts.
4. Do not depend on libraries that happen to be installed on the target computer.
5. Do not assume that the target computer has the same PATH, working directory, user account, environment variables, or permissions as the development machine.
6. Do not require Administrator privileges unless the functionality genuinely needs them.
7. If elevated privileges are required for additional data collection, explain why and continue gracefully with reduced capabilities when running without elevation.
8. Pin build dependencies and verify their compatibility before packaging.
9. Do not silently download additional packages, DLLs, or executables from the Internet during normal startup.
10. Do not silently install runtimes or modify the target system.

## Compatibility Requirements

Document the following for every release:

- Supported operating system versions.
- Supported CPU architectures.
- Expected package size.
- Required permissions.
- Known compatibility limitations.

Never claim universal compatibility without appropriate testing.

For Python applications, PyInstaller or another suitable packaging technology may be used. The packaged application must be tested independently; successful execution from the development environment is not sufficient.

# RULE 03 — QUALITY VERIFICATION BEFORE DELIVERY

Creating source code does not mean that a project is complete.

Every feature must have:
- A corresponding requirement.
- An expected result.
- A verification method.
- Actual test results.
- Appropriate error handling.
- Acceptance criteria.

Before delivery, verify:

1. The application executes from start to finish.
2. Automated tests have been run.
3. Valid and invalid inputs are handled correctly.
4. Insufficient permissions are handled correctly.
5. Empty datasets are handled correctly.
6. Network errors, timeouts, and API failures are handled when external services are involved.
7. Output files have been inspected.
8. Portable packages or executables have been tested in an appropriate clean environment.
9. No unrequested features have been introduced.
10. Logs do not expose sensitive information.

Never claim that:
- Tests passed if they were not executed.
- A clean-machine test was completed if it was not performed.
- A vulnerability was confirmed when only a suspicious indicator was observed.
- The system is completely secure merely because no findings were detected.

If a Windows environment is unavailable, explicitly document the Windows-specific verification steps that remain untested.

# RULE 04 — DETAILED, EVIDENCE-BASED REPORTING

Every inspection tool must produce structured, traceable, and verifiable reports.

## Report Metadata

Include:

- Tool name and version.
- Scan ID or Report ID.
- Hostname, when appropriate.
- Operating system and version.
- Start and completion timestamps.
- Execution duration.
- Current privilege level.
- Inspection scope.
- Data sources used.
- Analysis rule-set version.
- Number of objects inspected.
- Number of findings.
- Number of collection errors.
- Number of incomplete or unavailable results.

## Required Finding Fields

Each finding must contain:

- Unique finding ID.
- Finding title.
- Description.
- Affected object.
- Supporting evidence.
- Data source.
- Collection timestamp.
- Severity.
- Confidence level.
- Limitations.
- Recommended next steps.
- Verification status.

## Result Statuses

Clearly distinguish:

- Verified.
- Suspected; further investigation required.
- Undetermined.
- Insufficient data.
- Collection error.
- Not applicable.

Missing data must never be interpreted as evidence that a system or object is safe.

Reports must explicitly state what was inspected, what was not inspected, and why.

# RULE 05 — EVIDENCE-BASED SECURITY ANALYSIS

Every security finding must be based on an explainable detection rule or identifiable evidence source.

## Severity Levels

- `INFO`: Informational or administrative observation.
- `LOW`: Low-risk indicator.
- `MEDIUM`: Configuration or behavior requiring verification.
- `HIGH`: Significant evidence of elevated risk.
- `CRITICAL`: Strong evidence of a severe and urgent risk requiring immediate investigation.

Do not increase severity merely to make a report appear more important.

## Assessment Principles

1. Distinguish indicators, suspicions, and verified conclusions.
2. Do not infer malware solely from a process name, port number, or file path.
3. Do not infer Internet accessibility solely from a socket's bind address.
4. Do not treat an unsigned executable as conclusive evidence of malware.
5. Do not classify uncommon software as malicious merely because it is unfamiliar.
6. Every alert must include evidence and an explanation of its severity.
7. Provide verification steps when the available evidence is insufficient.
8. Keep severity and confidence as separate attributes.
9. Never modify system configuration automatically after detecting a problem.
10. Never claim to detect every vulnerability or every instance of malware.

Prioritize low false-positive rates, transparent reasoning, and actionable verification steps.

# RULE 06 — CONTROLLED VIRUSTOTAL INTEGRATION

VirusTotal is an additional intelligence source, not the sole authority for determining whether a file is malicious.

## Default Workflow

1. Collect the executable path when permitted.
2. Calculate the file's SHA-256 hash when hash analysis is enabled.
3. Query the hash through VirusTotal API v3 when explicitly enabled or configured.
4. Record relevant results and lookup timestamps when a report is available.
5. If no report exists, record `Not found` or an equivalent explicit status.
6. Never automatically upload files to VirusTotal.
7. Never download or execute files obtained from VirusTotal.
8. Never treat a VirusTotal result as absolute proof.

## API Key Protection

- Never hardcode API keys in source code.
- Never commit API keys to version control.
- Never print API keys in logs or reports.
- Prefer environment variables or an appropriate operating-system secret storage mechanism.
- Support operation without a configured API key.
- Local inspection must remain functional when VirusTotal credentials are unavailable.

## API Limits and Error Handling

Handle at least:

- HTTP 401 or invalid API credentials.
- HTTP 403 or insufficient permissions.
- HTTP 404 or unavailable reports.
- HTTP 429 or rate-limit responses.
- Request timeouts.
- DNS and connectivity failures.
- HTTP 5xx responses.
- Invalid JSON responses.
- Incomplete analysis results.

Never retry indefinitely. Implement request timeouts, bounded retries, and appropriate backoff.

Follow the current VirusTotal API limits and terms of service.

## Privacy Requirements

- Use SHA-256 hash lookups by default.
- Never automatically transmit executables, documents, logs, or user data.
- Do not submit sensitive indicators or confidential data without an appropriate privacy assessment.
- Any future file-upload capability must be a separate feature, disabled by default, and require explicit confirmation.
- Before an upload, warn the user that the submitted sample may be stored or shared according to the provider's policies.
- Do not transmit hostnames, usernames, or other identifying information unless necessary and explicitly justified.

## VirusTotal Report Requirements

Clearly distinguish:

- Number of detecting engines.
- Total engines analyzed, when available.
- Classification returned by VirusTotal.
- Detection names reported by individual engines.
- SHA-256 hash queried.
- VirusTotal report update time, when available.
- Time of the current lookup.
- Lookup status.
- Reference URL.
- Data limitations.

Do not invent detection thresholds that imply certainty.

Multiple detections may increase investigation priority according to documented rules, but context and potential false positives must still be considered.

If no engines report a detection, state that no detections were reported by the engines represented in that particular result. Do not conclude that the file is guaranteed safe.

# RULE 07 — OFFLINE-FIRST OPERATION

Local inspection features must operate without an Internet connection unless they explicitly depend on an external service.

If VirusTotal is unavailable:

- Continue local data collection.
- Complete the local report.
- Mark VirusTotal analysis as unavailable or incomplete.
- Do not discard the entire report because an external service failed.

An Internet connection must not be required merely to start the application.

# RULE 08 — SYSTEM SAFETY AND PERMISSIONS

Inspection tools must operate in read-only mode by default.

Never automatically:

- Terminate processes.
- Stop services.
- Modify firewall rules.
- Modify the registry.
- Delete files.
- Modify executables.
- Install software.
- Change access permissions.
- Create Windows startup tasks.
- Transmit data externally.

Any future remediation feature must be separate from inspection mode and require explicit confirmation, appropriate permissions, and audit logging.

Request only the minimum privileges required for the task.

# RULE 09 — MODULAR ARCHITECTURE AND MAINTAINABILITY

- Give each module a clearly defined responsibility.
- Do not place the entire application in one large file.
- Separate data collection, analysis, reporting, and CLI logic.
- Avoid unnecessary abstractions.
- Do not introduce a database when file-based storage is sufficient.
- Do not introduce a large framework to solve a small problem.
- Avoid duplicated business logic.
- Prevent failures in nonessential data sources from unnecessarily terminating the entire report.
- Use explicit data models and schemas.
- Version report schemas when long-term storage or compatibility requires it.
- Apply consistent logging and exception handling.

Expand the architecture only when required by an approved feature or a demonstrated technical limitation.

# RULE 10 — DEPENDENCY AND SUPPLY-CHAIN MANAGEMENT

- Use only necessary dependencies.
- Prefer dependencies with identifiable maintainers, clear provenance, and adequate documentation.
- Pin build dependencies.
- Track licenses for distributed components.
- Check dependencies for known vulnerabilities before release.
- Never install packages from untrusted sources.
- Never execute installation scripts from untrusted sources.
- Never embed secrets in binaries.
- Verify which dependencies are actually included in the release package.
- Generate a SHA-256 checksum for release artifacts.
- Record the build version and relevant dependency versions.

Where practical, generate a Software Bill of Materials (SBOM).

Never claim an artifact is digitally signed unless it has actually been signed and the signature has been verified.

# RULE 11 — PERFORMANCE AND RELIABILITY

- One failing process or endpoint must not unnecessarily terminate the entire inspection.
- Apply timeouts to network operations.
- Limit retries.
- Avoid unnecessary CPU and memory consumption.
- Do not perform continuous scanning when the requirement specifies manual scanning.
- Reuse results only when doing so is safe and appropriate.
- Support realistic data volumes within the documented product scope.
- Prevent unbounded log and report growth.
- Display progress during long-running operations.
- Never report success when a significant portion of the operation has failed.

# RULE 12 — FILES, LOGGING, AND REPORT OUTPUT

- Define predictable output directory behavior.
- Do not assume the current working directory is the application directory.
- Do not write reports into protected installation directories without permission.
- Never silently overwrite existing reports.
- Use timestamps or unique Report IDs to avoid filename collisions.
- Handle Unicode and Windows paths correctly.
- Escape untrusted data when generating HTML.
- Minimize sensitive information in logs.
- Never include API keys in reports.
- Distinguish technical errors from security findings.
- Never delete existing reports unless explicitly requested.

# RULE 13 — TESTING AND SELF-VERIFICATION

Every new feature must include tests appropriate to its risk and complexity.

At minimum, include:

- Unit tests for business logic.
- Integration tests for collectors and reporters.
- Tests for errors and incomplete data.
- Tests for invalid inputs.
- Tests for permission-related failures.
- Tests for output formats and schemas.
- Packaging tests on the target operating system.

For VirusTotal integration:

- Use mocked API responses.
- Never use real API keys in CI.
- Never submit real files or sensitive data during tests.
- Test rate limiting, timeouts, and missing reports.

Never fabricate test results. Clearly distinguish automated tests, manual tests, and tests that could not be performed.

# RULE 14 — DOCUMENTATION AND USER INSTRUCTIONS

Every project must include a README appropriate for its intended users.

The documentation must cover:

- Purpose.
- Features.
- Supported operating systems.
- Required permissions.
- Execution instructions.
- Command syntax.
- Usage examples.
- Report formats.
- Common troubleshooting procedures.
- Known limitations.
- External service configuration, when applicable.
- Privacy and security considerations.

End users must not need to read the source code to use the application.

Documentation must accurately reflect implemented functionality. Do not document nonexistent features as available.

# RULE 15 — MANDATORY DEVELOPMENT WORKFLOW

## Before Implementation

1. Read the requirements and existing documentation.
2. Define the implementation scope.
3. Inspect the existing project structure.
4. Prepare an implementation plan.
5. Define acceptance criteria.

## During Implementation

1. Implement small, verifiable changes.
2. Keep changes within the approved scope.
3. Test each relevant component.
4. Handle errors and edge cases.
5. Update related documentation.

## After Implementation

1. Run the relevant tests.
2. Run linting and applicable type checks.
3. Review security and dependencies.
4. Test the packaged application.
5. Compare actual results against requirements.
6. Verify that no unrequested features were introduced.

Every delivery must include:

- Summary of changes.
- Files created or modified.
- Completed functionality.
- Commands used for testing.
- Actual test results.
- Remaining defects.
- Known limitations.
- Requirements that remain unimplemented.

# RULE 16 — CHANGE CONTROL

Every change must be traceable to a requirement, defect, or documented technical decision.

If an architectural change becomes necessary:

1. Explain the problem.
2. Present viable alternatives.
3. Assess the impact.
4. Recommend the least complex suitable solution.
5. Obtain approval when the change exceeds the agreed scope.

Do not remove working functionality merely to simplify the code unless authorized.

Do not sacrifice correctness, security, or standalone deployment merely to reduce the number of files.

# RULE 17 — DEFINITION OF DONE

A feature may be marked `DONE` only when:

1. The source code has been implemented.
2. The agreed requirements are satisfied.
3. Appropriate error handling is present.
4. Relevant tests exist.
5. Test results have been verified.
6. Related documentation has been updated.
7. No out-of-scope features have been introduced.
8. No unintended system modifications have occurred.

If an important condition remains unmet, mark the feature `PARTIAL` or `BLOCKED` and explain why.

# RULE 18 — PRIORITY ORDER WHEN REQUIREMENTS CONFLICT

When requirements conflict, apply the following priority order:

1. System safety and data protection.
2. Explicit user requirements and approved decisions.
3. Data accuracy and result correctness.
4. Compatibility and deployability.
5. Maintainability.
6. Performance.
7. Optional convenience features.

Never turn an optional enhancement into a mandatory feature without approval.

---

# MANDATORY PRE-RELEASE CHECKLIST

- [ ] Implementation matches the approved scope.
- [ ] No unauthorized features have been introduced.
- [ ] The application runs on its documented target environment.
- [ ] End users do not need to install a development environment.
- [ ] Permission failures and incomplete data are handled correctly.
- [ ] Reports contain evidence, timestamps, and verification status.
- [ ] Collection errors are distinguished from security findings.
- [ ] External integrations follow data-protection requirements.
- [ ] No secrets or API keys are exposed.
- [ ] Tests have been executed and actual results recorded.
- [ ] The packaged application has been tested.
- [ ] User instructions and known limitations are documented.

If any mandatory requirement remains unmet, report it honestly. Never claim that the entire project is complete when critical acceptance criteria have not been satisfied.