# Changelog

All notable changes to `thoth-go` are documented in this file.

## Unreleased

### Changed

- **Upgrade note: the enforcement mode is no longer read from the environment.** The SDK no longer reads `THOTH_ENFORCEMENT_MODE` or its older alias `THOTH_ENFORCEMENT`. If either variable is set, the SDK logs one warning. Whether an agent observes or enforces is set in Thoth for the agent (see the next note).
- **Upgrade note: the SDK now always applies Thoth's decision; the client's enforcement setting no longer changes it.** Until now, a client set to `Config{Enforcement: "observe"}` in code asked Thoth and then ran the tool whatever Thoth answered. Now a BLOCK refuses the call, a STEP_UP holds it until a person decides, a MODIFY applies the rewrite or refuses, and a DEFER refuses, whatever the client sets. If your code sets observe against an agent whose mode in Thoth is enforce, those calls are now blocked or held. To observe an agent, set its mode in Thoth: in the dashboard, with `thothctl agents mode set --agent-id <id> --mode observe`, with the Terraform resource `thoth_agent_enforcement`, or through the configuration MCP server's `preview_enforcement_mode`. A signed-in admin makes that change; an API key cannot move an agent toward observe, and the organisation's enforcement floor can forbid it. An agent observing in Thoth gets ALLOW, and what enforcing would have done is recorded in Thoth, so it loses nothing. The option stays for compatibility and only labels the request; set to anything other than `block`, the SDK logs one warning. `step_up` and `progressive` were labels already. With observe set in code, an enforcer failure now blocks unless fail-open is set in code, and a call whose request cannot be built is blocked; it is still recorded without its arguments.

## 0.1.26 - 2026-12-11

### Changed

- **Upgrade note: fail-open is now set in code only.** The SDK no longer reads `THOTH_FAIL_OPEN`. If you turned fail-open on with that variable, set it in code: `Config{FailOpen: true}`. If the variable is set, the SDK logs one warning, and enforcer failures block unless fail-open is set in code. The default is unchanged: off.
- **Upgrade note: a rate-limited check (HTTP 429) now blocks the call, whether or not fail-open is on.** The reason is `enforcer rate limited (status=429)`. Fail-open still covers network errors, timeouts and 5xx responses. Treat the refusal as temporary and retry the call later.

## 0.1.25 - 2026-12-09

### Changed

- A client with no `UserID` and no `THOTH_USER_ID` now sends the user `system`, as the Python and TypeScript SDKs do. Decisions for such a client are recorded with the user `system`, so set a user if your rules or reports depend on who the agent acts for.

### Fixed

- A billing error from Thoth now blocks the call with Thoth's own message and the reason code `billing_<code>`, whatever the fail-open setting, as the Python SDK does.

## 0.1.24 - 2026-11-29

Requires platform: v0.6.44

### Fixed

- Observe mode now records a call whose request cannot be built when the SDK talks to the hosted API. Needs platform v0.6.44 or later.

## 0.1.23 - 2026-11-28

### Added

- In observe mode, a call whose request cannot be built is now recorded, so it appears in the would-have-blocked summary. The tool still runs, and the record carries no tool arguments. Needs a Thoth platform release that supports it.

## 0.1.22 - 2026-11-28

### Changed

- A request too large for Thoth to evaluate is refused in the SDK before it is sent: the call is blocked with the reason `enforcer_request_too_large`, whether or not fail-open is on.

### Fixed

- Security fix in fail-open handling. Upgrade if you use fail-open.
- The reason for a request Thoth rejects now names the status.

### Added

- `Client.ReportUsage(thoth.Usage{...})` reports the model usage behind a governed call, so a workspace's daily budget for the agent has something to count.
- Opt-in withholding of values at the source: set `Config.DataHandlingToolArguments` (`hash`, `redact` or `drop`) and `Config.DataHandlingPrompts` (`hash` or `drop`), or the `THOTH_DATA_HANDLING_*` environment variables. Needs the matching Thoth platform release.
- Local scanning when tool arguments are withheld: the SDK scans the arguments in your process and sends counts and categories only (`client_findings`), never values. A workspace relies on the report only after it sets `accept_local_scan` and lists the scanner's ruleset hash in `accepted_scanner_ruleset_hashes`.
- Local scan adds two categories, `mrn` and `dob` (labelled medical record numbers and dates of birth). These are pattern detectors and make no compliance or PHI claim.

## 0.1.21 - 2026-11-06

### Added

- When a held action is approved or denied, the decision and `PolicyViolationError` carry the signed `TerminalReceipt`. While a hold is pending, the SDK logs where to approve or deny it.

### Fixed

- Security fix in argument handling for calls Thoth modifies or redacts. Upgrade.
- A held call now waits for approval as long as the Python and TypeScript SDKs do. Set `Config.StepUpTimeout` for a different limit.
- The SDK no longer writes your tool's own errors to the process log.

### Changed

- `Config.APIURL` defaults to `https://api.atensecurity.com`, the API for trial and self-serve workspaces. Enterprise workspaces keep setting their own host; an explicit value always wins.

## 0.1.20 - 2026-10-18

### Added

- Tool inventory: `RegisterToolInventory` sends tool names, descriptions and input-schema structure to your Thoth API, so Thoth can propose an effect class for an admin to confirm. Proposals are advisory: only an admin's confirmation changes decisions.

### Privacy

- Schema default and example values are removed before sending. Descriptions are sent as written, so keep secrets out of tool metadata.
- Set `THOTH_TOOL_INVENTORY=off` to disable collection.

## 0.1.19 - 2026-09-11

### Added

- A per-action attestation ID across enforcement decisions, behavioral events, logs and policy errors.
- Model, authentication and delegation context on authorization requests.
- Public delivery status and bounded shutdown APIs (`CloseWithTimeout`).

### Changed

- Telemetry retained by default is limited to an explicit allowlist; tool arguments, free-text context and results are not retained.
- Telemetry delivery retries never re-execute a governed tool.

## 0.1.18 - 2026-06-20

### Changed

- Added an opt-in fail-open mode via `Config.FailOpen` for when Thoth cannot be reached. Authentication failures always block. (The `THOTH_FAIL_OPEN` variable this release also read is no longer read from 0.1.26.)

## 0.1.17 - 2026-05-14

### Changed

- Added handling for `MODIFY` and `DEFER` decisions: `MODIFY` rewrites tool arguments before execution, and `DEFER` surfaces a `PolicyViolationError` with `DeferTimeoutSeconds` so callers can retry later.
- Older decision names are normalized (`DENY` to `BLOCK`, `CHALLENGE`/`ESCALATE` to `STEP_UP`, `TRANSFORM` to `MODIFY`, `HOLD` to `DEFER`).
- `observe` is the canonical enforcement mode; `shadow` remains accepted as a legacy alias.
- More policy context can be set on `Config`: `SessionIntent`, `Purpose`, `DataClassification` and `TaskContext`.
- Clearer error messages for 401 and 403 responses.

## 0.1.15 - 2026-05-05

Maintenance release.
