// Package thoth provides the Aten Thoth SDK for instrumenting Go AI agents
// with governance, policy enforcement, and behavioral monitoring.
//
// Thoth wraps your agent's tool functions with pre-execution policy checks
// (enforcer) and asynchronous behavioral event emission (HTTP). Enforcement is
// fail-closed by default; set Config.FailOpen in code to allow tool execution
// when enforcement infrastructure is unavailable.
//
// Quick start:
//
//	client, err := thoth.NewClient(thoth.Config{
//	    APIKey:   os.Getenv("THOTH_API_KEY"),
//	    APIURL:   os.Getenv("THOTH_API_URL"),
//	    TenantID: "your-tenant-id",
//	    AgentID:  "invoice-processor-v2",
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//	defer client.Close()
//
//	searchDocs := client.WrapTool("search_docs", func(ctx context.Context, query string) (string, error) {
//	    return mySearch(ctx, query)
//	})
//
//	result, err := searchDocs(ctx, "quarterly earnings")
//
// Environment variable fallbacks (lowest priority, overridden by Config fields):
//
//	THOTH_API_KEY    — API key for hosted Thoth authentication
//	THOTH_EVENT_INGEST_TOKEN — optional dedicated token for /v1/events/batch
//	THOTH_TENANT_ID  — tenant identifier
//	THOTH_AGENT_ID   — agent identifier
//	THOTH_API_URL    — tenant API base URL (enforcement + events); default https://api.atensecurity.com
//	THOTH_ENV        — environment scope (default: prod)
//	THOTH_ENVIRONMENT — alternate environment scope key (default: prod)
//	THOTH_ENFORCEMENT_TRACE_ID — explicit cross-service trace ID override
//	THOTH_ACTION_ATTESTATION_ID — optional per-action attestation ID override
//	THOTH_USER_ID    — user identifier for policy evaluation (default "system")
//	THOTH_APPROVED_SCOPE — comma-delimited approved tool names
//	THOTH_SESSION_INTENT — HIPAA minimum-necessary session intent
//	THOTH_PURPOSE — default purpose context for tool calls
//	THOTH_DATA_CLASSIFICATION — default data classification context
//	THOTH_TASK_CONTEXT_JSON — JSON object with initiated_by/task_id/chain
//	THOTH_MODEL_NAME — optional model name context for policy checks
//	THOTH_MODEL_PROVIDER — optional model provider context for policy checks
//	THOTH_MODEL_ARTIFACT_ID — optional model artifact ID for supply-chain gate
//	THOTH_MODEL_ARTIFACT_VERSION — optional model artifact version for supply-chain gate
//	THOTH_AUTH_CONTEXT_JSON — optional JSON auth context propagated to enforcer
//	THOTH_DELEGATION_CONTEXT_JSON — optional JSON delegation context propagated to enforcer
//	THOTH_MCP_RUNTIME_IDENTITY — optional runtime identity propagated for MCP capability checks
//	THOTH_REQUEST_METADATA_JSON — optional JSON metadata merged into enforce payload
//	THOTH_LOG_LEVEL — optional SDK decision-log level override (falls back to LOG_LEVEL)
//	THOTH_DATA_HANDLING_TOOL_ARGUMENTS — opt-in: hash, redact or drop tool-argument values before they leave the process
//	THOTH_DATA_HANDLING_PROMPTS — opt-in: hash or drop prompt-bearing text in the context maps you pass
//	THOTH_DATA_HANDLING_SALT — client-held salt for hash (never sent); default is a random per-process salt
//	THOTH_DATA_HANDLING_LOCAL_SCAN — on (default) or off: with arguments withheld, scan them locally and send client_findings
package thoth

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	ithoth "github.com/atensecurity/thoth-go/_internal_thoth"
)

const defaultTimeout = 5 * time.Second

// Config holds configuration for the Thoth SDK client.
type Config struct {
	// APIKey is the Thoth API key for hosted authentication.
	// Env fallback: THOTH_API_KEY.
	APIKey string

	// EventIngestToken is an optional dedicated token for event ingestion.
	// When set, SDK sends X-Thoth-Event-Ingest-Token on /v1/events/batch.
	// Env fallback: THOTH_EVENT_INGEST_TOKEN.
	EventIngestToken string

	// TenantID is your organization's Thoth tenant identifier.
	// Env fallback: THOTH_TENANT_ID.
	TenantID string

	// AgentID is the unique name for this agent instance.
	// Env fallback: THOTH_AGENT_ID.
	AgentID string

	// APIURL overrides the Thoth API base URL. This single URL is used for
	// both policy enforcement (/v1/enforce) and event ingestion (/v1/events/batch).
	// Env fallback: THOTH_API_URL, then DefaultAPIURL. Enterprise workspaces
	// set their own host.
	APIURL string

	// Environment scopes policy lookup (for example, dev vs prod).
	// Defaults to "prod".
	// Env fallback: THOTH_ENV, then THOTH_ENVIRONMENT.
	Environment string

	// UserID identifies the user on whose behalf the agent is acting.
	// Env fallback: THOTH_USER_ID. Default: "system", the same as the Python and
	// TypeScript SDKs, so an agent that acts for no one still has a caller.
	UserID string

	// IdentityBinding carries actor/tenant/user identity attributes used
	// for pre-execution binding checks.
	IdentityBinding map[string]any

	// ApprovedScope lists tool names authorized for this agent.
	// Env fallback: THOTH_APPROVED_SCOPE (comma-delimited).
	ApprovedScope []string

	// SessionIntent declares the workflow purpose for HIPAA minimum-necessary
	// enforcement.
	// Env fallback: THOTH_SESSION_INTENT.
	SessionIntent string

	// Purpose declares the default purpose context for calls emitted by this SDK.
	// Env fallback: THOTH_PURPOSE.
	Purpose string

	// DataClassification declares the default data sensitivity label sent with
	// enforcement requests and telemetry.
	// Env fallback: THOTH_DATA_CLASSIFICATION.
	DataClassification string

	// TaskContext is optional governance attribution context. Expected keys:
	// initiated_by, task_id, chain.
	// Env fallback: THOTH_TASK_CONTEXT_JSON.
	TaskContext map[string]any

	// ModelName is an optional model identifier propagated to policy checks.
	// Env fallback: THOTH_MODEL_NAME.
	ModelName string

	// ModelProvider is an optional model-provider identifier propagated to
	// policy checks.
	// Env fallback: THOTH_MODEL_PROVIDER.
	ModelProvider string

	// ModelArtifactID identifies the active model artifact for deterministic
	// supply-chain activation checks.
	// Env fallback: THOTH_MODEL_ARTIFACT_ID.
	ModelArtifactID string

	// ModelArtifactVersion is the expected version for the active model
	// artifact.
	// Env fallback: THOTH_MODEL_ARTIFACT_VERSION.
	ModelArtifactVersion string

	// AuthContext is optional principal/service identity context used by
	// policy checks.
	// Env fallback: THOTH_AUTH_CONTEXT_JSON.
	AuthContext map[string]any

	// DelegationContext is optional task-delegation context used by policy
	// checks.
	// Env fallback: THOTH_DELEGATION_CONTEXT_JSON.
	DelegationContext map[string]any

	// MCPRuntimeIdentity is an optional runtime identity propagated for MCP
	// capability-scoped checks.
	// Env fallback: THOTH_MCP_RUNTIME_IDENTITY.
	MCPRuntimeIdentity string

	// RequestMetadata is optional metadata merged into each enforcement request.
	// Env fallback: THOTH_REQUEST_METADATA_JSON.
	RequestMetadata map[string]any

	// EnforcementTraceID sets an explicit trace correlation ID for enforcement
	// requests. When empty, session ID is used.
	// Env fallback: THOTH_ENFORCEMENT_TRACE_ID.
	EnforcementTraceID string

	// ActionAttestationID sets an explicit action-attestation correlation ID for
	// enforce requests. When empty, SDK generates one per tool call.
	// Env fallback: THOTH_ACTION_ATTESTATION_ID.
	ActionAttestationID string

	// Timeout is the HTTP timeout for enforcer calls. Default: 5s.
	Timeout time.Duration

	// StepUpTimeout is how long a held call waits for a human to approve or
	// deny it before it is blocked. Default: 15m (the Python and TypeScript SDKs'
	// default). Set a shorter value for unattended jobs.
	StepUpTimeout time.Duration

	// Enforcement is kept for compatibility and only labels the request
	// (default "block"). It does not change enforcement: the SDK applies the
	// decision Thoth returns, and whether the agent observes or enforces is set
	// in Thoth for the agent. A value other than "block" logs one warning.
	// THOTH_ENFORCEMENT_MODE and THOTH_ENFORCEMENT are not read.
	Enforcement string

	// FailOpen allows tool execution when enforcement infrastructure is
	// unavailable (network error, timeout, or 5xx). Auth failures and rate
	// limiting (429) still block. Set in code only: THOTH_FAIL_OPEN is not read.
	FailOpen bool

	// DataHandlingToolArguments is opt-in withholding of tool-argument values
	// at the source: "hash" replaces every value with a keyed hash and keeps
	// the keys, "redact" with "<redacted>" and keeps the keys, "drop" sends no
	// arguments. An invalid value makes NewClient return an error. Empty sends
	// arguments as before.
	// Env fallback: THOTH_DATA_HANDLING_TOOL_ARGUMENTS.
	DataHandlingToolArguments string

	// DataHandlingPrompts is opt-in: "hash" or "drop" prompt-bearing text in
	// the context maps you pass (TaskContext, AuthContext, DelegationContext,
	// IdentityBinding, RequestMetadata).
	// Env fallback: THOTH_DATA_HANDLING_PROMPTS.
	DataHandlingPrompts string

	// DataHandlingSalt is the client-held salt for "hash". It is never sent to
	// Thoth. Empty uses a random salt made once per process, so hashes match
	// only within one process: set the same salt on every process that should
	// be able to match values.
	// Env fallback: THOTH_DATA_HANDLING_SALT.
	DataHandlingSalt string

	// DataHandlingLocalScan is "on" (the default) or "off". While tool
	// arguments are withheld, "on" scans the raw arguments in this process and
	// sends what was found (counts, categories, hostnames, recipient domains,
	// never values) as client_findings. The scan is heuristic.
	// Env fallback: THOTH_DATA_HANDLING_LOCAL_SCAN.
	DataHandlingLocalScan string
}

var failOpenEnvWarned sync.Once

// warnFailOpenEnvIgnored says once that THOTH_FAIL_OPEN, which used to turn fail-open on,
// is no longer read.
func warnFailOpenEnvIgnored() {
	if strings.TrimSpace(os.Getenv("THOTH_FAIL_OPEN")) == "" {
		return
	}
	failOpenEnvWarned.Do(func() {
		log.Printf("thoth: WARN: THOTH_FAIL_OPEN is set but is no longer honoured; enforcer failures block unless fail-open is set in code (Config.FailOpen: true)")
	})
}

var enforcementEnvWarned sync.Once

// warnEnforcementEnvIgnored says once that THOTH_ENFORCEMENT_MODE and THOTH_ENFORCEMENT,
// which used to set the enforcement mode, are no longer read.
func warnEnforcementEnvIgnored() {
	var set []string
	for _, name := range []string{"THOTH_ENFORCEMENT_MODE", "THOTH_ENFORCEMENT"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			set = append(set, name)
		}
	}
	if len(set) == 0 {
		return
	}
	verb := "is"
	if len(set) > 1 {
		verb = "are"
	}
	enforcementEnvWarned.Do(func() {
		log.Printf("thoth: WARN: %s %s set but %s no longer honoured; whether an agent observes or enforces is set in Thoth for the agent", strings.Join(set, " and "), verb, verb)
	})
}

var clientEnforcementWarned sync.Once

// warnClientEnforcementIgnored says once that Config.Enforcement, set to
// something other than the default, no longer changes enforcement.
func warnClientEnforcementIgnored(mode ithoth.EnforcementMode) {
	if mode == ithoth.Block {
		return
	}
	clientEnforcementWarned.Do(func() {
		log.Printf("thoth: WARN: Config.Enforcement=%q is set but no longer changes enforcement; whether an agent observes or enforces is set in Thoth for the agent, and the SDK applies Thoth's decision", string(mode))
	})
}

func applyEnvFallbacks(cfg Config) Config {
	if cfg.APIKey == "" {
		cfg.APIKey = os.Getenv("THOTH_API_KEY")
	}
	if cfg.EventIngestToken == "" {
		cfg.EventIngestToken = os.Getenv("THOTH_EVENT_INGEST_TOKEN")
	}
	if cfg.TenantID == "" {
		cfg.TenantID = os.Getenv("THOTH_TENANT_ID")
	}
	if cfg.AgentID == "" {
		cfg.AgentID = os.Getenv("THOTH_AGENT_ID")
	}
	// Config.APIURL, then THOTH_API_URL, then the default; blank values are ignored.
	cfg.APIURL = strings.TrimSpace(cfg.APIURL)
	if cfg.APIURL == "" {
		cfg.APIURL = strings.TrimSpace(os.Getenv("THOTH_API_URL"))
	}
	if cfg.APIURL == "" {
		cfg.APIURL = DefaultAPIURL
	}
	if cfg.Environment == "" {
		cfg.Environment = os.Getenv("THOTH_ENV")
		if cfg.Environment == "" {
			cfg.Environment = os.Getenv("THOTH_ENVIRONMENT")
		}
	}
	if cfg.UserID == "" {
		cfg.UserID = os.Getenv("THOTH_USER_ID")
	}
	// The Python and TypeScript SDKs send "system" when no user is given. Without
	// one the enforcer has no human principal and refuses the agent's first call
	// (identity_missing_fields), even in observe mode. "system" is a name for an
	// unattended caller, never a person: it is recorded as sent.
	if strings.TrimSpace(cfg.UserID) == "" {
		cfg.UserID = defaultUserID
	}
	if len(cfg.ApprovedScope) == 0 {
		if scope := os.Getenv("THOTH_APPROVED_SCOPE"); scope != "" {
			parts := strings.Split(scope, ",")
			cfg.ApprovedScope = make([]string, 0, len(parts))
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p != "" {
					cfg.ApprovedScope = append(cfg.ApprovedScope, p)
				}
			}
		}
	}
	if cfg.SessionIntent == "" {
		cfg.SessionIntent = os.Getenv("THOTH_SESSION_INTENT")
	}
	if cfg.Purpose == "" {
		cfg.Purpose = strings.TrimSpace(os.Getenv("THOTH_PURPOSE"))
	}
	if cfg.DataClassification == "" {
		cfg.DataClassification = strings.TrimSpace(os.Getenv("THOTH_DATA_CLASSIFICATION"))
	}
	if len(cfg.TaskContext) == 0 {
		cfg.TaskContext = parseJSONMap(os.Getenv("THOTH_TASK_CONTEXT_JSON"))
	}
	if cfg.ModelName == "" {
		cfg.ModelName = strings.TrimSpace(os.Getenv("THOTH_MODEL_NAME"))
	}
	if cfg.ModelProvider == "" {
		cfg.ModelProvider = strings.TrimSpace(os.Getenv("THOTH_MODEL_PROVIDER"))
	}
	if cfg.ModelArtifactID == "" {
		cfg.ModelArtifactID = strings.TrimSpace(os.Getenv("THOTH_MODEL_ARTIFACT_ID"))
	}
	if cfg.ModelArtifactVersion == "" {
		cfg.ModelArtifactVersion = strings.TrimSpace(os.Getenv("THOTH_MODEL_ARTIFACT_VERSION"))
	}
	if len(cfg.AuthContext) == 0 {
		cfg.AuthContext = parseJSONMap(os.Getenv("THOTH_AUTH_CONTEXT_JSON"))
	}
	if len(cfg.DelegationContext) == 0 {
		cfg.DelegationContext = parseJSONMap(os.Getenv("THOTH_DELEGATION_CONTEXT_JSON"))
	}
	if cfg.MCPRuntimeIdentity == "" {
		cfg.MCPRuntimeIdentity = strings.TrimSpace(os.Getenv("THOTH_MCP_RUNTIME_IDENTITY"))
	}
	if len(cfg.RequestMetadata) == 0 {
		cfg.RequestMetadata = parseJSONMap(os.Getenv("THOTH_REQUEST_METADATA_JSON"))
	}
	if cfg.EnforcementTraceID == "" {
		cfg.EnforcementTraceID = os.Getenv("THOTH_ENFORCEMENT_TRACE_ID")
	}
	if cfg.ActionAttestationID == "" {
		cfg.ActionAttestationID = os.Getenv("THOTH_ACTION_ATTESTATION_ID")
	}
	warnFailOpenEnvIgnored()
	warnEnforcementEnvIgnored()
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	return cfg
}

func toInternalConfig(cfg Config) ithoth.Config {
	internal := ithoth.Config{
		AgentID:          cfg.AgentID,
		TenantID:         cfg.TenantID,
		APIKey:           cfg.APIKey,
		EventIngestToken: cfg.EventIngestToken,
		APIURL:           cfg.APIURL,
		// Enforce a single URL contract for SDK users.
		EnforcerURL:          cfg.APIURL,
		Environment:          cfg.Environment,
		UserID:               cfg.UserID,
		IdentityBinding:      cfg.IdentityBinding,
		ApprovedScope:        cfg.ApprovedScope,
		SessionIntent:        cfg.SessionIntent,
		Purpose:              cfg.Purpose,
		DataClassification:   cfg.DataClassification,
		TaskContext:          cfg.TaskContext,
		ModelName:            cfg.ModelName,
		ModelProvider:        cfg.ModelProvider,
		ModelArtifactID:      cfg.ModelArtifactID,
		ModelArtifactVersion: cfg.ModelArtifactVersion,
		AuthContext:          cfg.AuthContext,
		DelegationContext:    cfg.DelegationContext,
		MCPRuntimeIdentity:   cfg.MCPRuntimeIdentity,
		RequestMetadata:      cfg.RequestMetadata,
		FailOpen:             cfg.FailOpen,
		StepUpTimeout:        cfg.StepUpTimeout,
		EnforcementTraceID:   cfg.EnforcementTraceID,
		ActionAttestationID:  cfg.ActionAttestationID,
	}
	if cfg.Enforcement != "" {
		internal.Enforcement = ithoth.EnforcementMode(strings.ToLower(strings.TrimSpace(cfg.Enforcement)))
	}
	return ithoth.ApplyConfigDefaults(internal)
}

// Client is the primary entry point for the Thoth SDK.
type Client struct {
	cfg     Config
	dh      *ithoth.DataHandling
	tracer  *ithoth.Tracer
	emitter ithoth.Emitter
	http    *http.Client
}

// DeliveryStatus reports process-local telemetry delivery counters.
type DeliveryStatus = ithoth.DeliveryStatus

// DefaultAPIURL is the API for trial and self-serve workspaces. Enterprise
// workspaces have their own host and set it with Config.APIURL or THOTH_API_URL.
const DefaultAPIURL = "https://api.atensecurity.com"

// defaultUserID is the user sent when neither Config.UserID nor THOTH_USER_ID is set.
const defaultUserID = "system"

// NewClient initializes a Thoth SDK client.
func NewClient(cfg Config) (*Client, error) {
	cfg = applyEnvFallbacks(cfg)
	// Resolved before anything else: an invalid setting is an error here, never
	// a fallback to sending values unprotected.
	dh, err := ithoth.ResolveDataHandling(
		cfg.DataHandlingToolArguments,
		cfg.DataHandlingPrompts,
		cfg.DataHandlingSalt,
		cfg.DataHandlingLocalScan,
	)
	if err != nil {
		return nil, err
	}
	internalCfg := toInternalConfig(cfg)
	internalCfg.DataHandling = dh
	warnClientEnforcementIgnored(internalCfg.Enforcement)
	emitter := ithoth.NewHTTPEmitterWithEventIngestToken(
		internalCfg.APIURL,
		internalCfg.APIKey,
		internalCfg.EventIngestToken,
	)
	sess := ithoth.NewSessionContext(internalCfg)
	tracer := ithoth.NewTracer(internalCfg, sess, emitter)

	c := &Client{
		cfg:     cfg,
		dh:      dh,
		tracer:  tracer,
		emitter: emitter,
		http:    &http.Client{Timeout: cfg.Timeout},
	}
	traceID := internalCfg.EnforcementTraceID
	if traceID == "" {
		traceID = sess.SessionID
	}
	startEvent := ithoth.NewBehavioralEvent(ithoth.BehavioralEventInput{
		AgentID:            internalCfg.AgentID,
		TenantID:           internalCfg.TenantID,
		SessionID:          sess.SessionID,
		UserID:             internalCfg.UserID,
		Purpose:            internalCfg.Purpose,
		DataClassification: internalCfg.DataClassification,
		TaskContext:        cloneAnyMap(internalCfg.TaskContext),
		InitiatedBy:        firstNonEmptyString(internalCfg.TaskContext, "initiated_by", "initiatedBy"),
		TaskID:             firstNonEmptyString(internalCfg.TaskContext, "task_id", "taskId"),
		DelegationChain:    stringSliceFromMap(internalCfg.TaskContext, "chain"),
		SourceType:         ithoth.SourceAgentLLM,
		EventType:          ithoth.EventLLMInvocation,
		ToolName:           "go_sdk",
		Content:            fmt.Sprintf("go_sdk_session_start enforcement=%s", internalCfg.Enforcement),
		Metadata:           map[string]any{"enforcement_trace_id": traceID, "environment": internalCfg.Environment},
		ApprovedScope:      append([]string{}, internalCfg.ApprovedScope...),
		EnforcementMode:    internalCfg.Enforcement,
		SessionToolCalls:   []string{},
	})
	emitter.Emit(&startEvent)

	log.Printf("thoth: client initialized (agent=%q tenant=%q enforcement=%s)",
		cfg.AgentID, cfg.TenantID, internalCfg.Enforcement)
	return c, nil
}

// Usage is the model usage of one or more model calls; see Client.ReportUsage.
type Usage = ithoth.Usage

// ReportUsage records the usage of a model call after it returns. The SDK sends it
// with the next governed call (the next enforcement request) as prompt_tokens and
// completion_tokens, and, only when you set CostUSD, as estimated_cost_usd, then
// forgets it: usage is sent once. Several reports before one governed call add up.
//
// Thoth counts tokens first and never works dollars out from tokens; set CostUSD
// only when you know the figure. Zero, negative and non-finite values are ignored,
// and one report is capped at 10,000,000 tokens and $1,000. Reporting never fails
// or blocks. A workspace's daily budget for the agent counts what you report.
func (c *Client) ReportUsage(u Usage) {
	if c != nil && c.tracer != nil {
		c.tracer.ReportUsage(u)
	}
}

// Close flushes buffered events and releases resources.
func (c *Client) Close() {
	if c.emitter != nil {
		c.emitter.Close()
	}
}

// TelemetryDeliveryStatus returns the current process-local delivery counters.
// Server persistence and customer-visible acknowledgement require a separate
// server-side delivery-status integration.
func (c *Client) TelemetryDeliveryStatus() DeliveryStatus {
	if reporter, ok := c.emitter.(interface{ Status() ithoth.DeliveryStatus }); ok {
		return reporter.Status()
	}
	return DeliveryStatus{}
}

// CloseWithTimeout bounds how long the caller waits for telemetry flushing.
func (c *Client) CloseWithTimeout(timeout time.Duration) DeliveryStatus {
	if closer, ok := c.emitter.(interface {
		CloseWithTimeout(time.Duration) ithoth.DeliveryStatus
	}); ok {
		return closer.CloseWithTimeout(timeout)
	}
	c.Close()
	return c.TelemetryDeliveryStatus()
}

func parseJSONMap(raw string) map[string]any {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil
	}
	if len(parsed) == 0 {
		return nil
	}
	return parsed
}

func firstNonEmptyString(values map[string]any, keys ...string) string {
	for _, key := range keys {
		value, ok := values[key]
		if !ok {
			continue
		}
		text, ok := value.(string)
		if !ok {
			continue
		}
		text = strings.TrimSpace(text)
		if text != "" {
			return text
		}
	}
	return ""
}

func stringSliceFromMap(values map[string]any, key string) []string {
	raw, ok := values[key]
	if !ok {
		return nil
	}
	switch typed := raw.(type) {
	case []string:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			item = strings.TrimSpace(item)
			if item != "" {
				out = append(out, item)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			text := strings.TrimSpace(fmt.Sprintf("%v", item))
			if text != "" {
				out = append(out, text)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	default:
		return nil
	}
}
